//! Key exchange for peer connections, at NIST category 5:
//!
//! * **X25519 + ML-KEM-1024**: always.
//! * **X25519 + ML-KEM-1024 + HQC-256**: when the HQC switch is on
//!   ([`cq_core::kem::set_hqc`]). HQC is code-based, NIST's chosen backup to
//!   ML-KEM (FIPS 207, still a draft), so recorded traffic stays secret even
//!   if lattices fall.
//!
//! Both ends run Cold Quantum, so the groups use code points from TLS 1.3's
//! private-use range. The shared secret is the concatenation of every
//! component's secret, fed to the TLS 1.3 key schedule as for the IETF
//! hybrids. X25519 and ML-KEM-1024 come from aws-lc-rs through rustls.

use quinn::rustls::crypto::aws_lc_rs::kx_group;
use quinn::rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use quinn::rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

use hqc_kem::hqc256;

pub const X25519_MLKEM1024: NamedGroup = NamedGroup::Unknown(0xFE10);
pub const X25519_MLKEM1024_HQC256: NamedGroup = NamedGroup::Unknown(0xFE11);

/// X25519 + ML-KEM-1024.
pub static CQ_X25519_MLKEM1024: &dyn SupportedKxGroup = &Composite { name: X25519_MLKEM1024, hqc: false };
/// X25519 + ML-KEM-1024 + HQC-256.
pub static CQ_X25519_MLKEM1024_HQC256: &dyn SupportedKxGroup = &Composite { name: X25519_MLKEM1024_HQC256, hqc: true };

const X25519_LEN: usize = 32;
const MLKEM_EK: usize = 1568;
const MLKEM_CT: usize = 1568;

fn invalid() -> Error {
    Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
}

#[derive(Debug)]
struct Composite {
    name: NamedGroup,
    hqc: bool,
}

impl SupportedKxGroup for Composite {
    /// Client side: our key shares, ML-KEM first (as in X25519MLKEM768).
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let pq = kx_group::MLKEM1024.start()?;
        let cl = kx_group::X25519.start()?;
        let mut pub_key = [pq.pub_key(), cl.pub_key()].concat();
        let hqc = if self.hqc {
            let (ek, dk) = hqc256::generate_key_deterministic(&cq_core::rand::array::<32>());
            pub_key.extend_from_slice(ek.as_ref());
            Some(dk)
        } else {
            None
        };
        Ok(Box::new(Active { name: self.name, pq, cl, hqc, pub_key }))
    }

    /// Server side: answer the client's shares and derive the secret.
    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let hqc_len = if self.hqc { hqc256::PUBLIC_KEY_SIZE } else { 0 };
        if client_share.len() != MLKEM_EK + X25519_LEN + hqc_len {
            return Err(invalid());
        }
        let pq = kx_group::MLKEM1024.start_and_complete(&client_share[..MLKEM_EK])?;
        let cl = kx_group::X25519.start_and_complete(&client_share[MLKEM_EK..MLKEM_EK + X25519_LEN])?;
        let mut pub_key = [&pq.pub_key[..], &cl.pub_key[..]].concat();
        let mut secret = [pq.secret.secret_bytes(), cl.secret.secret_bytes()].concat();
        if self.hqc {
            let ek = hqc256::EncapsulationKey::try_from(&client_share[MLKEM_EK + X25519_LEN..]).map_err(|_| invalid())?;
            let (ct, ss) = ek
                .encapsulate_deterministic(&cq_core::rand::array::<32>(), &cq_core::rand::array::<16>())
                .map_err(|_| invalid())?;
            pub_key.extend_from_slice(ct.as_ref());
            secret.extend_from_slice(ss.as_ref());
        }
        Ok(CompletedKeyExchange { group: self.name, pub_key, secret: SharedSecret::from(secret) })
    }

    fn name(&self) -> NamedGroup {
        self.name
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct Active {
    name: NamedGroup,
    pq: Box<dyn ActiveKeyExchange>,
    cl: Box<dyn ActiveKeyExchange>,
    hqc: Option<hqc256::DecapsulationKey>,
    pub_key: Vec<u8>,
}

impl ActiveKeyExchange for Active {
    fn complete(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, Error> {
        let hqc_len = if self.hqc.is_some() { hqc256::CIPHERTEXT_SIZE } else { 0 };
        if server_share.len() != MLKEM_CT + X25519_LEN + hqc_len {
            return Err(invalid());
        }
        let hqc_ct = &server_share[MLKEM_CT + X25519_LEN..];
        let hqc_ss = match &self.hqc {
            Some(dk) => {
                let ct = hqc256::Ciphertext::try_from(hqc_ct).map_err(|_| invalid())?;
                Some(dk.decapsulate(&ct).as_ref().to_vec())
            }
            None => None,
        };
        let pq = self.pq.complete(&server_share[..MLKEM_CT])?;
        let cl = self.cl.complete(&server_share[MLKEM_CT..MLKEM_CT + X25519_LEN])?;
        let mut secret = [pq.secret_bytes(), cl.secret_bytes()].concat();
        if let Some(ss) = hqc_ss {
            secret.extend_from_slice(&ss);
        }
        Ok(SharedSecret::from(secret))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn group(&self) -> NamedGroup {
        self.name
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_agree_with_and_without_hqc() {
        for g in [CQ_X25519_MLKEM1024, CQ_X25519_MLKEM1024_HQC256] {
            let client = g.start().unwrap();
            let server = g.start_and_complete(client.pub_key()).unwrap();
            let theirs = server.secret.secret_bytes().to_vec();
            let ours = client.complete(&server.pub_key).unwrap();
            assert_eq!(ours.secret_bytes(), &theirs[..]);
            let hqc = g.name() == X25519_MLKEM1024_HQC256;
            assert_eq!(theirs.len(), if hqc { 32 * 3 } else { 64 });
        }
    }

    #[test]
    fn shares_of_the_wrong_size_are_refused() {
        let client = CQ_X25519_MLKEM1024.start().unwrap();
        assert!(CQ_X25519_MLKEM1024_HQC256.start_and_complete(client.pub_key()).is_err());
        assert!(client.complete(&[0u8; 100]).is_err());
    }
}
