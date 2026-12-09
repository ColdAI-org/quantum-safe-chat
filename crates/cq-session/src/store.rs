//! libsignal store traits implemented over a [`Backend`].
//!
//! Each libsignal store is a separate struct sharing one backend, because
//! libsignal's decrypt API borrows several stores mutably at once.

use crate::backend::Backend;
use async_trait::async_trait;
use libsignal_protocol::{
    CiphertextMessageType, Direction, GenericSignedPreKey, IdentityChange, IdentityKey, IdentityKeyPair, IdentityKeyStore,
    KyberPreKeyId, KyberPreKeyRecord, KyberPreKeyStore, PreKeyId, PreKeyRecord, PreKeyStore, ProtocolAddress, PublicKey,
    SessionRecord, SessionStore, SignalProtocolError, SignedPreKeyId, SignedPreKeyRecord, SignedPreKeyStore,
};
use std::sync::{Arc, Mutex};

type LsResult<T> = std::result::Result<T, SignalProtocolError>;

pub const NS_SESSION: &str = "signal/session";
pub const NS_IDENTITY: &str = "signal/identity";
pub const NS_PREKEY: &str = "signal/prekey";
pub(crate) const NS_SIGNED: &str = "signal/signed-prekey";
pub(crate) const NS_KYBER: &str = "signal/kyber-prekey";
pub(crate) const NS_KYBER_USED: &str = "signal/kyber-used";

pub(crate) type Shared<B> = Arc<Mutex<B>>;

fn addr_key(a: &ProtocolAddress) -> Vec<u8> {
    format!("{}.{}", a.name(), u32::from(a.device_id())).into_bytes()
}

fn storage_err(e: impl std::fmt::Display) -> SignalProtocolError {
    SignalProtocolError::InvalidArgument(format!("storage: {e}"))
}

pub struct SessionSt<B: Backend> {
    pub(crate) b: Shared<B>,
}
pub struct IdentitySt<B: Backend> {
    pub(crate) b: Shared<B>,
    pub(crate) identity: IdentityKeyPair,
    pub(crate) registration_id: u32,
}
pub struct PreKeySt<B: Backend> {
    pub(crate) b: Shared<B>,
}
pub struct SignedSt<B: Backend> {
    pub(crate) b: Shared<B>,
}
pub struct KyberSt<B: Backend> {
    pub(crate) b: Shared<B>,
}

/// All the libsignal stores for one local device.
pub struct SignalStore<B: Backend> {
    pub(crate) backend: Shared<B>,
    pub sessions: SessionSt<B>,
    pub identities: IdentitySt<B>,
    pub prekeys: PreKeySt<B>,
    pub signed: SignedSt<B>,
    pub kyber: KyberSt<B>,
}

impl<B: Backend> SignalStore<B> {
    pub fn new(backend: B, identity: IdentityKeyPair, registration_id: u32) -> Self {
        let b = Arc::new(Mutex::new(backend));
        Self {
            backend: b.clone(),
            sessions: SessionSt { b: b.clone() },
            identities: IdentitySt { b: b.clone(), identity, registration_id },
            prekeys: PreKeySt { b: b.clone() },
            signed: SignedSt { b: b.clone() },
            kyber: KyberSt { b },
        }
    }

    pub fn with_backend<R>(&self, f: impl FnOnce(&mut B) -> R) -> R {
        let mut g = self.backend.lock().expect("backend lock");
        f(&mut g)
    }
}

#[async_trait(?Send)]
impl<B: Backend> SessionStore for SessionSt<B> {
    async fn load_session(&self, address: &ProtocolAddress) -> LsResult<Option<SessionRecord>> {
        let v = self.b.lock().map_err(storage_err)?.get(NS_SESSION, &addr_key(address)).map_err(storage_err)?;
        v.map(|bytes| SessionRecord::deserialize(&bytes)).transpose()
    }

    async fn store_session(&mut self, address: &ProtocolAddress, record: &SessionRecord) -> LsResult<()> {
        let bytes = record.serialize()?;
        self.b.lock().map_err(storage_err)?.put(NS_SESSION, &addr_key(address), &bytes).map_err(storage_err)?;
        Ok(())
    }
}

#[async_trait(?Send)]
impl<B: Backend> IdentityKeyStore for IdentitySt<B> {
    async fn get_identity_key_pair(&self) -> LsResult<IdentityKeyPair> {
        Ok(self.identity)
    }

    async fn get_local_registration_id(&self) -> LsResult<u32> {
        Ok(self.registration_id)
    }

    async fn save_identity(&mut self, address: &ProtocolAddress, identity: &IdentityKey) -> LsResult<IdentityChange> {
        let key = addr_key(address);
        let mut b = self.b.lock().map_err(storage_err)?;
        let new = identity.serialize();
        let change = match b.get(NS_IDENTITY, &key).map_err(storage_err)? {
            Some(old) if old.as_slice() != new.as_ref() => IdentityChange::ReplacedExisting,
            _ => IdentityChange::NewOrUnchanged,
        };
        b.put(NS_IDENTITY, &key, &new).map_err(storage_err)?;
        Ok(change)
    }

    async fn is_trusted_identity(
        &self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
        _direction: Direction,
    ) -> LsResult<bool> {
        // Identities only enter the store after their device certificate has
        // been verified against the account root key (see `messenger`), so a
        // mismatch here means an unverified key change and is refused.
        let b = self.b.lock().map_err(storage_err)?;
        Ok(match b.get(NS_IDENTITY, &addr_key(address)).map_err(storage_err)? {
            None => true,
            Some(known) => known.as_slice() == identity.serialize().as_ref(),
        })
    }

    async fn get_identity(&self, address: &ProtocolAddress) -> LsResult<Option<IdentityKey>> {
        let v = self.b.lock().map_err(storage_err)?.get(NS_IDENTITY, &addr_key(address)).map_err(storage_err)?;
        v.map(|bytes| IdentityKey::decode(&bytes)).transpose()
    }
}

#[async_trait(?Send)]
impl<B: Backend> PreKeyStore for PreKeySt<B> {
    async fn get_pre_key(&self, id: PreKeyId) -> LsResult<PreKeyRecord> {
        let v = self.b.lock().map_err(storage_err)?.get(NS_PREKEY, &u32::from(id).to_be_bytes()).map_err(storage_err)?;
        PreKeyRecord::deserialize(&v.ok_or(SignalProtocolError::InvalidPreKeyId)?)
    }

    async fn save_pre_key(&mut self, id: PreKeyId, record: &PreKeyRecord) -> LsResult<()> {
        let bytes = record.serialize()?;
        self.b.lock().map_err(storage_err)?.put(NS_PREKEY, &u32::from(id).to_be_bytes(), &bytes).map_err(storage_err)?;
        Ok(())
    }

    async fn remove_pre_key(&mut self, id: PreKeyId) -> LsResult<()> {
        self.b.lock().map_err(storage_err)?.delete(NS_PREKEY, &u32::from(id).to_be_bytes()).map_err(storage_err)?;
        Ok(())
    }
}

#[async_trait(?Send)]
impl<B: Backend> SignedPreKeyStore for SignedSt<B> {
    async fn get_signed_pre_key(&self, id: SignedPreKeyId) -> LsResult<SignedPreKeyRecord> {
        let v = self.b.lock().map_err(storage_err)?.get(NS_SIGNED, &u32::from(id).to_be_bytes()).map_err(storage_err)?;
        SignedPreKeyRecord::deserialize(&v.ok_or(SignalProtocolError::InvalidSignedPreKeyId)?)
    }

    async fn save_signed_pre_key(&mut self, id: SignedPreKeyId, record: &SignedPreKeyRecord) -> LsResult<()> {
        let bytes = record.serialize()?;
        self.b.lock().map_err(storage_err)?.put(NS_SIGNED, &u32::from(id).to_be_bytes(), &bytes).map_err(storage_err)?;
        Ok(())
    }
}

#[async_trait(?Send)]
impl<B: Backend> KyberPreKeyStore for KyberSt<B> {
    async fn get_kyber_pre_key(&self, id: KyberPreKeyId) -> LsResult<KyberPreKeyRecord> {
        let v = self.b.lock().map_err(storage_err)?.get(NS_KYBER, &u32::from(id).to_be_bytes()).map_err(storage_err)?;
        KyberPreKeyRecord::deserialize(&v.ok_or(SignalProtocolError::InvalidKyberPreKeyId)?)
    }

    async fn save_kyber_pre_key(&mut self, id: KyberPreKeyId, record: &KyberPreKeyRecord) -> LsResult<()> {
        let bytes = record.serialize()?;
        self.b.lock().map_err(storage_err)?.put(NS_KYBER, &u32::from(id).to_be_bytes(), &bytes).map_err(storage_err)?;
        Ok(())
    }

    /// Our Kyber prekeys are last-resort keys, so every (Kyber prekey, signed
    /// prekey, base key) combination may be used only once: a replayed
    /// PQXDH initiation is refused.
    async fn mark_kyber_pre_key_used(
        &mut self,
        kyber_id: KyberPreKeyId,
        ec_id: SignedPreKeyId,
        base_key: &PublicKey,
    ) -> LsResult<()> {
        let mut key = Vec::with_capacity(8 + 33);
        key.extend_from_slice(&u32::from(kyber_id).to_be_bytes());
        key.extend_from_slice(&u32::from(ec_id).to_be_bytes());
        key.extend_from_slice(&base_key.serialize());
        let mut b = self.b.lock().map_err(storage_err)?;
        if b.get(NS_KYBER_USED, &key).map_err(storage_err)?.is_some() {
            return Err(SignalProtocolError::InvalidMessage(CiphertextMessageType::PreKey, "reused base key".to_owned()));
        }
        b.put(NS_KYBER_USED, &key, &[1]).map_err(storage_err)?;
        Ok(())
    }
}
