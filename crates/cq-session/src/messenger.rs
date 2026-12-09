//! Encrypt and decrypt between devices.
//!
//! Wire format of a sealed envelope's inner plaintext:
//! `u8 version | bytes sender_account | u8 sender_device | u8 kind |
//!  bytes signal_message | bytes handshake_auth (empty unless kind = PreKey) |
//!  u64 sent_at`

use crate::backend::Backend;
use crate::bundle::{DeviceBundle, OneTimePrekey, SignedPrekeys, verify_bundle};
use crate::device::{LocalDevice, address};
use crate::error::{Result, SessionError};
use crate::handshake::HandshakeAuth;
use crate::store::SignalStore;
use cq_core::encoding::{Reader, Writer};
use cq_core::envelope;
use cq_core::identity::DeviceCertificate;
use cq_core::sig::{Context, RootVerifyingKey};
use futures::executor::block_on;
use libsignal_protocol::{
    CiphertextMessage, GenericSignedPreKey, IdentityKey, IdentityKeyStore, KeyPair, KyberPreKeyId, KyberPreKeyRecord,
    KyberPreKeyStore, PreKeyId, PreKeyRecord, PreKeySignalMessage, PreKeyStore, SignalMessage, SignedPreKeyId,
    SignedPreKeyRecord, SignedPreKeyStore, Timestamp, initiate_session, kem, message_decrypt, message_encrypt,
};
use std::time::SystemTime;

const KIND_WHISPER: u8 = 2;
const KIND_PREKEY: u8 = 3;
const NS_PEER: &str = "cq/peer";

/// A remote device whose certificate chain we have verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerDevice {
    pub root: RootVerifyingKey,
    pub certificate: DeviceCertificate,
}

impl PeerDevice {
    pub fn account_id(&self) -> [u8; 32] {
        self.certificate.account_id
    }
    pub fn device_id(&self) -> u8 {
        self.certificate.device_id as u8
    }
}

/// A decrypted message.
#[derive(Debug)]
pub struct Received {
    pub sender_account: [u8; 32],
    pub sender_device: u8,
    pub plaintext: Vec<u8>,
    /// Set when this message opened a new session (first contact).
    pub new_session_from: Option<PeerDevice>,
    pub sent_at: u64,
}

pub struct Messenger<B: Backend> {
    pub device: LocalDevice,
    store: SignalStore<B>,
}

fn peer_key(account: &[u8; 32], device: u8) -> Vec<u8> {
    let mut k = account.to_vec();
    k.push(device);
    k
}

impl<B: Backend> Messenger<B> {
    pub fn new(device: LocalDevice, backend: B) -> Self {
        let store = SignalStore::new(backend, device.identity, device.registration_id);
        Self { device, store }
    }

    /// Run `f` with exclusive access to the storage backend.
    pub fn with_backend<R>(&self, f: impl FnOnce(&mut B) -> R) -> R {
        self.store.with_backend(f)
    }

    /// Generate and store a signed prekey, an ML-KEM-1024 last-resort prekey
    /// and `count` one-time prekeys, all signed with the device's hybrid key.
    pub fn generate_prekeys(
        &mut self,
        signed_id: u32,
        kyber_id: u32,
        one_time_start: u32,
        count: u32,
    ) -> Result<(SignedPrekeys, Vec<OneTimePrekey>)> {
        let mut rng = rand09::rng();
        let ik = self.device.identity;
        let now_ms = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);

        let spk = KeyPair::generate(&mut rng);
        let spk_sig = ik.private_key().calculate_signature(&spk.public_key.serialize(), &mut rng).map_err(crate::error::curve)?;
        let spk_rec =
            SignedPreKeyRecord::new(SignedPreKeyId::from(signed_id), Timestamp::from_epoch_millis(now_ms), &spk, &spk_sig);
        block_on(self.store.signed.save_signed_pre_key(SignedPreKeyId::from(signed_id), &spk_rec))?;

        let kyber = KyberPreKeyRecord::generate(kem::KeyType::MLKEM1024, KyberPreKeyId::from(kyber_id), ik.private_key())?;
        block_on(self.store.kyber.save_kyber_pre_key(KyberPreKeyId::from(kyber_id), &kyber))?;

        let mut prekeys = SignedPrekeys {
            registration_id: self.device.registration_id,
            signed_prekey_id: signed_id,
            signed_prekey: spk.public_key.serialize().to_vec(),
            signed_prekey_signature: spk_sig.to_vec(),
            kyber_prekey_id: kyber_id,
            kyber_prekey: kyber.public_key()?.serialize().to_vec(),
            kyber_prekey_signature: kyber.signature()?,
            pq_signature: Vec::new(),
        };
        let body = prekeys.body(&self.device.account_id, self.device.device_id as u32);
        prekeys.pq_signature = self.device.signing.sign(Context::PrekeyBundle, &body).to_bytes();

        let one_time = self.generate_one_time_prekeys(one_time_start, count)?;
        Ok((prekeys, one_time))
    }

    /// Generate and store `count` one-time prekeys with IDs from `start`.
    pub fn generate_one_time_prekeys(&mut self, start: u32, count: u32) -> Result<Vec<OneTimePrekey>> {
        let mut rng = rand09::rng();
        let mut one_time = Vec::with_capacity(count as usize);
        for id in start..start + count {
            let kp = KeyPair::generate(&mut rng);
            block_on(self.store.prekeys.save_pre_key(PreKeyId::from(id), &PreKeyRecord::new(PreKeyId::from(id), &kp)))?;
            let public = kp.public_key.serialize().to_vec();
            let body = OneTimePrekey::body(&self.device.account_id, self.device.device_id as u32, id, &public);
            one_time.push(OneTimePrekey {
                id,
                public,
                pq_signature: self.device.signing.sign(Context::PrekeyBundle, &body).to_bytes(),
            });
        }
        Ok(one_time)
    }

    /// Previously verified certificate chain for a remote device, if any.
    pub fn known_peer(&self, account: &[u8; 32], device: u8) -> Option<PeerDevice> {
        let raw = self.with_backend(|b| b.get(NS_PEER, &peer_key(account, device))).ok()??;
        let mut r = Reader::new(&raw);
        let certificate = DeviceCertificate::from_bytes(r.bytes().ok()?).ok()?;
        let root = RootVerifyingKey::from_bytes(r.bytes().ok()?).ok()?;
        Some(PeerDevice { root, certificate })
    }

    fn remember_peer(&self, peer: &PeerDevice) -> Result<()> {
        let v = Writer::new().bytes(&peer.certificate.to_bytes()).bytes(&peer.root.to_bytes()).finish();
        self.with_backend(|b| b.put(NS_PEER, &peer_key(&peer.account_id(), peer.device_id()), &v)).map_err(SessionError::Storage)
    }

    /// One-time prekeys still unused on this device.
    pub fn one_time_prekeys_left(&self) -> Result<usize> {
        Ok(self.with_backend(|b| b.keys(crate::store::NS_PREKEY)).map_err(SessionError::Storage)?.len())
    }

    /// Forget everything about a remote device (for example after the other
    /// side recovered their account onto new devices).
    pub fn forget_peer(&self, account: &[u8; 32], device: u8) -> Result<()> {
        let addr = crate::device::address(account, device);
        let k = format!("{}.{}", addr.name(), u32::from(addr.device_id())).into_bytes();
        self.with_backend(|b| -> std::result::Result<(), String> {
            b.delete(NS_PEER, &peer_key(account, device))?;
            b.delete(crate::store::NS_SESSION, &k)?;
            b.delete(crate::store::NS_IDENTITY, &k)
        })
        .map_err(SessionError::Storage)
    }

    pub fn has_session(&self, account: &[u8; 32], device: u8) -> bool {
        use libsignal_protocol::SessionStore;
        let addr = address(account, device);
        matches!(block_on(self.store.sessions.load_session(&addr)), Ok(Some(rec)) if rec.has_usable_sender_chain(SystemTime::now(), libsignal_protocol::SessionUsabilityRequirements::all()).unwrap_or(false))
    }

    /// Encrypt `plaintext` for one remote device and seal it into a
    /// post-quantum envelope for `mailbox_id`. A verified `bundle` is required
    /// the first time we talk to this device.
    pub fn encrypt(
        &mut self,
        root: &RootVerifyingKey,
        bundle: Option<&DeviceBundle>,
        target_device: u8,
        mailbox_id: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let account = root.account_id();
        let remote = address(&account, target_device);
        let local = self.device.address();
        let mut rng = rand09::rng();

        let peer = if let Some(bundle) = bundle {
            let (cert, prekey_bundle) = verify_bundle(bundle, root)?;
            if cert.device_id != target_device as u32 {
                return Err(SessionError::Untrusted("bundle is for another device"));
            }
            let peer = PeerDevice { root: root.clone(), certificate: cert };
            // The certificate chain is verified, so its Signal identity key is
            // authoritative for this address (this also handles reinstalls).
            let ik = IdentityKey::decode(&peer.certificate.signal_identity_key)?;
            block_on(self.store.identities.save_identity(&remote, &ik))?;
            block_on(initiate_session(
                &remote,
                &local,
                &mut self.store.sessions,
                &mut self.store.identities,
                &prekey_bundle,
                SystemTime::now(),
                &mut rng,
            ))?;
            self.remember_peer(&peer)?;
            peer
        } else {
            self.known_peer(&account, target_device).ok_or(SessionError::NoSession)?
        };

        let ct = block_on(message_encrypt(
            plaintext,
            &remote,
            &local,
            &mut self.store.sessions,
            &mut self.store.identities,
            SystemTime::now(),
            &mut rng,
        ))
        .map_err(|e| match e {
            libsignal_protocol::SignalProtocolError::SessionNotFound(_) => SessionError::NoSession,
            other => other.into(),
        })?;

        let (kind, msg_bytes, auth) = match &ct {
            CiphertextMessage::PreKeySignalMessage(m) => {
                let auth = HandshakeAuth::sign(
                    &self.device.signing,
                    &self.device.certificate,
                    &self.device.root,
                    &account,
                    target_device,
                    m.serialized(),
                );
                (KIND_PREKEY, m.serialized().to_vec(), auth.to_bytes())
            }
            CiphertextMessage::SignalMessage(m) => (KIND_WHISPER, m.serialized().to_vec(), Vec::new()),
            _ => return Err(SessionError::Format("unexpected ciphertext type")),
        };

        let inner = Writer::new()
            .u8(1)
            .bytes(&self.device.account_id)
            .u8(self.device.device_id)
            .u8(kind)
            .bytes(&msg_bytes)
            .bytes(&auth)
            .u64(cq_core::now_unix())
            .finish();
        Ok(envelope::seal(&peer.certificate.envelope_key, mailbox_id.as_bytes(), &inner)?)
    }

    /// Open a sealed envelope received in `mailbox_id` and decrypt it.
    pub fn decrypt(&mut self, mailbox_id: &str, sealed: &[u8]) -> Result<Received> {
        let inner = envelope::open(&self.device.envelope, mailbox_id.as_bytes(), sealed)?;
        let mut r = Reader::new(&inner);
        if r.u8()? != 1 {
            return Err(SessionError::Format("envelope version"));
        }
        let sender_account: [u8; 32] = r.bytes()?.try_into().map_err(|_| SessionError::Format("sender account"))?;
        let sender_device = r.u8()?;
        let kind = r.u8()?;
        let msg_bytes = r.bytes()?.to_vec();
        let auth_bytes = r.bytes()?.to_vec();
        let sent_at = r.u64()?;
        r.expect_end()?;

        let remote = address(&sender_account, sender_device);
        let local = self.device.address();
        let mut rng = rand09::rng();

        let (ct, new_session_from) = match kind {
            KIND_PREKEY => {
                let m = PreKeySignalMessage::try_from(msg_bytes.as_slice())?;
                if auth_bytes.is_empty() {
                    return Err(SessionError::Untrusted("new session without post-quantum handshake signature"));
                }
                let auth = HandshakeAuth::from_bytes(&auth_bytes)?;
                auth.verify(&sender_account, sender_device, &self.device.account_id, self.device.device_id, &m)?;
                let peer = PeerDevice { root: auth.root, certificate: auth.certificate };
                if let Some(known) = self.known_peer(&sender_account, sender_device)
                    && known.root != peer.root
                {
                    return Err(SessionError::Untrusted("sender root key changed"));
                }
                let ik = IdentityKey::decode(&peer.certificate.signal_identity_key)?;
                block_on(self.store.identities.save_identity(&remote, &ik))?;
                (CiphertextMessage::PreKeySignalMessage(m), Some(peer))
            }
            KIND_WHISPER => {
                if self.known_peer(&sender_account, sender_device).is_none() {
                    return Err(SessionError::Untrusted("message from a device we never verified"));
                }
                (CiphertextMessage::SignalMessage(SignalMessage::try_from(msg_bytes.as_slice())?), None)
            }
            _ => return Err(SessionError::Format("unknown message kind")),
        };

        let plaintext = block_on(message_decrypt(
            &ct,
            &remote,
            &local,
            &mut self.store.sessions,
            &mut self.store.identities,
            &mut self.store.prekeys,
            &self.store.signed,
            &mut self.store.kyber,
            &mut rng,
        ))?;
        if let Some(peer) = &new_session_from {
            self.remember_peer(peer)?;
        }
        Ok(Received { sender_account, sender_device, plaintext, new_session_from, sent_at })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::MemoryBackend;
    use cq_core::identity::MasterSeed;

    struct Party {
        m: Messenger<MemoryBackend>,
        bundle: DeviceBundle,
        mailbox: String,
    }

    fn party(device_id: u8, with_one_time: bool) -> Party {
        let seed = MasterSeed::generate();
        let dev = LocalDevice::create(&seed.root_key(), device_id).unwrap();
        let cert = dev.certificate.to_bytes();
        let mut m = Messenger::new(dev, MemoryBackend::default());
        let (prekeys, otps) = m.generate_prekeys(1, 1, 100, 3).unwrap();
        let bundle = DeviceBundle {
            device_id,
            certificate: cert,
            prekeys,
            one_time: if with_one_time { otps.into_iter().next() } else { None },
        };
        Party { m, bundle, mailbox: hex::encode(cq_core::rand::array::<16>()) }
    }

    #[test]
    fn full_conversation_with_pq_signed_handshake() {
        let mut alice = party(1, true);
        let mut bob = party(1, true);
        let bob_root = bob.m.device.root.clone();
        let alice_root = alice.m.device.root.clone();

        // Alice starts the conversation from Bob's bundle.
        let e1 = alice.m.encrypt(&bob_root, Some(&bob.bundle), 1, &bob.mailbox, b"hi bob").unwrap();
        let r1 = bob.m.decrypt(&bob.mailbox, &e1).unwrap();
        assert_eq!(r1.plaintext, b"hi bob");
        assert_eq!(r1.sender_account, alice.m.device.account_id);
        assert!(r1.new_session_from.is_some());

        // Bob replies without needing Alice's bundle.
        let e2 = bob.m.encrypt(&alice_root, None, 1, &alice.mailbox, b"hi alice").unwrap();
        let r2 = alice.m.decrypt(&alice.mailbox, &e2).unwrap();
        assert_eq!(r2.plaintext, b"hi alice");
        assert!(r2.new_session_from.is_none());

        // Several more turns in both directions.
        for i in 0..5 {
            let msg = format!("message {i}");
            let e = alice.m.encrypt(&bob_root, None, 1, &bob.mailbox, msg.as_bytes()).unwrap();
            assert_eq!(bob.m.decrypt(&bob.mailbox, &e).unwrap().plaintext, msg.as_bytes());
            let e = bob.m.encrypt(&alice_root, None, 1, &alice.mailbox, msg.as_bytes()).unwrap();
            assert_eq!(alice.m.decrypt(&alice.mailbox, &e).unwrap().plaintext, msg.as_bytes());
        }
        // Replaying an old envelope fails (ratchet keys are single-use).
        assert!(bob.m.decrypt(&bob.mailbox, &e1).is_err());
    }

    #[test]
    fn works_without_one_time_prekey_and_rejects_wrong_mailbox() {
        let mut alice = party(1, false);
        let mut bob = party(2, false);
        let e = alice.m.encrypt(&bob.m.device.root.clone(), Some(&bob.bundle), 2, &bob.mailbox, b"x").unwrap();
        assert!(bob.m.decrypt("some-other-mailbox", &e).is_err());
        assert_eq!(bob.m.decrypt(&bob.mailbox, &e).unwrap().plaintext, b"x");
    }

    #[test]
    fn server_cannot_swap_keys_in_a_bundle() {
        let mut alice = party(1, true);
        let bob = party(1, true);
        let mallory = party(1, true);
        // The server serves Mallory's prekeys under Bob's certificate.
        let mut evil = bob.bundle.clone();
        evil.prekeys = mallory.bundle.prekeys.clone();
        let err = alice.m.encrypt(&bob.m.device.root.clone(), Some(&evil), 1, &bob.mailbox, b"x");
        assert!(err.is_err());
        // Or Mallory's whole bundle under Bob's root key.
        let err = alice.m.encrypt(&bob.m.device.root.clone(), Some(&mallory.bundle), 1, &bob.mailbox, b"x");
        assert!(err.is_err());
    }

    #[test]
    fn handshake_without_valid_pq_signature_is_refused() {
        let mut alice = party(1, true);
        let mut bob = party(1, true);
        let bob_root = bob.m.device.root.clone();
        let e = alice.m.encrypt(&bob_root, Some(&bob.bundle), 1, &bob.mailbox, b"hello").unwrap();

        // Rebuild the envelope with the handshake signature stripped.
        let inner = envelope::open(&bob.m.device.envelope, bob.mailbox.as_bytes(), &e).unwrap();
        let mut r = Reader::new(&inner);
        let (_v, acct, dev, kind, msg) =
            (r.u8().unwrap(), r.bytes().unwrap().to_vec(), r.u8().unwrap(), r.u8().unwrap(), r.bytes().unwrap().to_vec());
        let stripped = Writer::new().u8(1).bytes(&acct).u8(dev).u8(kind).bytes(&msg).bytes(&[]).u64(0).finish();
        let forged = envelope::seal(&bob.m.device.envelope.public_key(), bob.mailbox.as_bytes(), &stripped).unwrap();
        assert!(matches!(bob.m.decrypt(&bob.mailbox, &forged), Err(SessionError::Untrusted(_))));

        // Claiming to be someone else (Mallory's account) is refused too.
        let mallory = party(1, true);
        let lie = Writer::new()
            .u8(1)
            .bytes(&mallory.m.device.account_id)
            .u8(dev)
            .u8(kind)
            .bytes(&msg)
            .bytes(
                &HandshakeAuth::sign(
                    &alice.m.device.signing,
                    &alice.m.device.certificate,
                    &alice.m.device.root,
                    &bob.m.device.account_id,
                    1,
                    &msg,
                )
                .to_bytes(),
            )
            .u64(0)
            .finish();
        let forged = envelope::seal(&bob.m.device.envelope.public_key(), bob.mailbox.as_bytes(), &lie).unwrap();
        assert!(bob.m.decrypt(&bob.mailbox, &forged).is_err());

        // The genuine envelope still works.
        assert_eq!(bob.m.decrypt(&bob.mailbox, &e).unwrap().plaintext, b"hello");
    }

    #[test]
    fn device_secrets_round_trip() {
        let seed = MasterSeed::generate();
        let dev = LocalDevice::create(&seed.root_key(), 5).unwrap();
        let bytes = dev.to_secret_bytes();
        let back = LocalDevice::from_secret_bytes(&bytes).unwrap();
        assert_eq!(back.account_id, dev.account_id);
        assert_eq!(back.certificate, dev.certificate);
        assert_eq!(back.signing.verifying_key(), dev.signing.verifying_key());
        assert_eq!(back.envelope.public_key(), dev.envelope.public_key());
    }
}
