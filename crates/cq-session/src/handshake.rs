//! Post-quantum handshake authentication.
//!
//! PQXDH authenticates the initiator only through X25519 identity keys. We add
//! a hybrid (Ed25519 + ML-DSA-87 + SLH-DSA-256f) signature by the initiator's device key over
//! the exact PQXDH message plus both parties' identifiers, and ship the signer's
//! certificate and root key with it. A recipient refuses any new session whose
//! initiator does not pass this check.
//!
//! Trade-off (accepted product decision): this signature lets a recipient
//! prove to a third party that the initiator's device started the session.
//! Message contents stay deniable, because they are only MAC-authenticated.

use crate::error::{Result, SessionError};
use cq_core::encoding::{Reader, Writer};
use cq_core::identity::DeviceCertificate;
use cq_core::kdf;
use cq_core::sig::{Context, DeviceSigningKey, HybridSignature, RootVerifyingKey};
use libsignal_protocol::PreKeySignalMessage;

pub struct HandshakeAuth {
    pub certificate: DeviceCertificate,
    pub root: RootVerifyingKey,
    pub signature: HybridSignature,
}

fn transcript(
    sender_account: &[u8; 32],
    sender_device: u8,
    recipient_account: &[u8; 32],
    recipient_device: u8,
    prekey_message: &[u8],
) -> [u8; 32] {
    kdf::hash_parts(
        b"cq/v1/handshake-transcript",
        &[sender_account, &[sender_device], recipient_account, &[recipient_device], prekey_message],
    )
}

impl HandshakeAuth {
    pub fn sign(
        signing: &DeviceSigningKey,
        certificate: &DeviceCertificate,
        root: &RootVerifyingKey,
        recipient_account: &[u8; 32],
        recipient_device: u8,
        prekey_message: &[u8],
    ) -> Self {
        let t =
            transcript(&certificate.account_id, certificate.device_id as u8, recipient_account, recipient_device, prekey_message);
        Self { certificate: certificate.clone(), root: root.clone(), signature: signing.sign(Context::Handshake, &t) }
    }

    /// Check everything a recipient must check before accepting a new session.
    pub fn verify(
        &self,
        claimed_sender_account: &[u8; 32],
        claimed_sender_device: u8,
        recipient_account: &[u8; 32],
        recipient_device: u8,
        message: &PreKeySignalMessage,
    ) -> Result<()> {
        if &self.root.account_id() != claimed_sender_account {
            return Err(SessionError::Untrusted("handshake root key does not match sender account"));
        }
        self.certificate.verify(&self.root)?;
        if self.certificate.device_id != claimed_sender_device as u32 {
            return Err(SessionError::Untrusted("handshake certificate is for another device"));
        }
        if self.certificate.signal_identity_key.as_slice() != message.identity_key().serialize().as_ref() {
            return Err(SessionError::Untrusted("PQXDH identity key is not the certified one"));
        }
        let t =
            transcript(claimed_sender_account, claimed_sender_device, recipient_account, recipient_device, message.serialized());
        self.certificate.signing_key.verify(Context::Handshake, &t, &self.signature)?;
        Ok(())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        Writer::new()
            .u8(1)
            .bytes(&self.certificate.to_bytes())
            .bytes(&self.root.to_bytes())
            .bytes(&self.signature.to_bytes())
            .finish()
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(SessionError::Format("handshake auth version"));
        }
        let certificate = DeviceCertificate::from_bytes(r.bytes()?)?;
        let root = RootVerifyingKey::from_bytes(r.bytes()?)?;
        let signature = HybridSignature::from_bytes(r.bytes()?)?;
        r.expect_end()?;
        Ok(Self { certificate, root, signature })
    }
}
