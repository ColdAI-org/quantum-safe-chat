//! The local device: its keys and its root-signed certificate.

use crate::error::{Result, SessionError};
use cq_core::encoding::{Reader, Writer};
use cq_core::identity::DeviceCertificate;
use cq_core::kem::HybridKemSecretKey;
use cq_core::sig::{DeviceSigningKey, RootSigningKey, RootVerifyingKey};
use libsignal_protocol::{DeviceId, IdentityKeyPair, ProtocolAddress};
use zeroize::Zeroizing;

/// libsignal limits device IDs to 1..=127.
pub const MAX_DEVICE_ID: u8 = 127;

pub struct LocalDevice {
    pub account_id: [u8; 32],
    pub device_id: u8,
    pub root: RootVerifyingKey,
    pub certificate: DeviceCertificate,
    pub signing: DeviceSigningKey,
    pub envelope: HybridKemSecretKey,
    pub identity: IdentityKeyPair,
    pub registration_id: u32,
}

impl LocalDevice {
    /// Create a new device for the account owning `root` and certify it.
    pub fn create(root: &RootSigningKey, device_id: u8) -> Result<Self> {
        if device_id == 0 || device_id > MAX_DEVICE_ID {
            return Err(SessionError::Format("device id must be 1..=127"));
        }
        let signing = DeviceSigningKey::generate();
        let envelope = HybridKemSecretKey::generate();
        let identity = IdentityKeyPair::generate(&mut rand09::rng());
        let registration_id = u32::from_le_bytes(cq_core::rand::array::<4>()) % 16_380 + 1;
        let root_vk = root.verifying_key();
        let certificate = DeviceCertificate::issue(
            root,
            device_id as u32,
            signing.verifying_key(),
            envelope.public_key(),
            identity.identity_key().serialize().to_vec(),
            cq_core::now_unix(),
        );
        Ok(Self {
            account_id: root_vk.account_id(),
            device_id,
            root: root_vk,
            certificate,
            signing,
            envelope,
            identity,
            registration_id,
        })
    }

    pub fn address(&self) -> ProtocolAddress {
        address(&self.account_id, self.device_id)
    }

    /// Serialise all secrets for encrypted local storage.
    pub fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(
            Writer::new()
                .u8(1)
                .bytes(&self.certificate.to_bytes())
                .bytes(&self.root.to_bytes())
                .bytes(self.signing.seed())
                .bytes(self.envelope.seed())
                .bytes(&self.identity.serialize())
                .u32(self.registration_id)
                .finish(),
        )
    }

    pub fn from_secret_bytes(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(SessionError::Format("device record version"));
        }
        let certificate = DeviceCertificate::from_bytes(r.bytes()?)?;
        let root = RootVerifyingKey::from_bytes(r.bytes()?)?;
        let signing_seed: [u8; 64] = r.bytes()?.try_into().map_err(|_| SessionError::Format("signing seed"))?;
        let envelope_seed: [u8; 32] = r.bytes()?.try_into().map_err(|_| SessionError::Format("envelope seed"))?;
        let identity = IdentityKeyPair::try_from(r.bytes()?)?;
        let registration_id = r.u32()?;
        r.expect_end()?;
        certificate.verify(&root)?;
        let device_id = u8::try_from(certificate.device_id).map_err(|_| SessionError::Format("device id"))?;
        Ok(Self {
            account_id: root.account_id(),
            device_id,
            root,
            certificate,
            signing: DeviceSigningKey::from_seed(signing_seed),
            envelope: HybridKemSecretKey::from_seed(envelope_seed),
            identity,
            registration_id,
        })
    }
}

pub fn address(account_id: &[u8; 32], device_id: u8) -> ProtocolAddress {
    ProtocolAddress::new(
        crate::address_name(account_id),
        DeviceId::new(device_id).unwrap_or_else(|_| DeviceId::new(1).expect("1 is valid")),
    )
}
