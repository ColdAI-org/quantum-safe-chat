//! Conversion of verified Cold Quantum bundles into libsignal bundles.

use crate::error::{Result, SessionError};
use cq_core::identity::DeviceCertificate;
pub use cq_core::prekeys::{DeviceBundle, OneTimePrekey, SignedPrekeys};
use cq_core::sig::RootVerifyingKey;
use libsignal_protocol::{DeviceId, IdentityKey, KyberPreKeyId, PreKeyBundle, PreKeyId, PublicKey, SignedPreKeyId, kem};

/// Verify the full chain (root → certificate → prekeys) and build libsignal's
/// bundle. `root` must be the account's root key, which is self-certifying:
/// its hash is the account ID.
pub fn verify_bundle(bundle: &DeviceBundle, root: &RootVerifyingKey) -> Result<(DeviceCertificate, PreKeyBundle)> {
    let cert = bundle.verify_chain(root)?;
    let one_time = match &bundle.one_time {
        Some(o) => Some((PreKeyId::from(o.id), PublicKey::deserialize(&o.public).map_err(crate::error::curve)?)),
        None => None,
    };
    let device_id = DeviceId::new(bundle.device_id).map_err(|_| SessionError::Format("device id"))?;
    let pk = PreKeyBundle::new(
        bundle.prekeys.registration_id,
        device_id,
        one_time,
        SignedPreKeyId::from(bundle.prekeys.signed_prekey_id),
        PublicKey::deserialize(&bundle.prekeys.signed_prekey).map_err(crate::error::curve)?,
        bundle.prekeys.signed_prekey_signature.clone(),
        KyberPreKeyId::from(bundle.prekeys.kyber_prekey_id),
        kem::PublicKey::deserialize(&bundle.prekeys.kyber_prekey)?,
        bundle.prekeys.kyber_prekey_signature.clone(),
        IdentityKey::decode(&cert.signal_identity_key)?,
    )?;
    Ok((cert, pk))
}
