//! Anonymous tokens for Cold Quantum.
//!
//! * **Send tokens** (RFC 9474 RSA blind signatures, RSABSSA-SHA384-PSS-
//!   Randomized). An account fetches its monthly allowance blindly; each
//!   message upload spends one token. The server can count and refuse
//!   double-spends but cannot link a token to the account that fetched it.
//! * **Reply tokens** are ordinary send tokens that a Pro user hands to a
//!   contact inside an end-to-end encrypted message, so free users can always
//!   answer Pro users. The server cannot tell them apart from any other token.
//! * **Pro passes** are blind tokens issued against a verified payment (HBAR or
//!   Hedera tokens). Redeeming one unlocks Pro limits without linking the
//!   payment to the account.
//! * **Sign-up proof of work** throttles mass account creation without asking
//!   for any personal data.
//!
//! Security note: blindness (unlinkability) is information-theoretic and holds
//! even against quantum computers. Unforgeability rests on RSA, so a future
//! quantum attacker could mint tokens: a spam and billing risk, not a privacy
//! one. We will move to post-quantum anonymous credentials once standardised.

pub mod policy;
pub mod pow;

use blind_rsa_signatures::{
    BlindSignature, BlindingResult, DefaultRng, KeyPairSha384PSSRandomized, MessageRandomizer, PublicKeySha384PSSRandomized,
    Signature,
};
use cq_core::encoding::serde_b64;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TokenError {
    #[error("token signature invalid")]
    Invalid,
    #[error("token issued under an unknown or expired key")]
    UnknownKey,
    #[error("token is for a different purpose")]
    WrongPurpose,
    #[error("key error: {0}")]
    Key(String),
}

/// What a token may be spent on. Each purpose uses its own issuer key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Purpose {
    Send,
    ProPass,
}

impl Purpose {
    pub fn label(self) -> &'static str {
        match self {
            Purpose::Send => "send",
            Purpose::ProPass => "pro-pass",
        }
    }
}

fn token_message(purpose: Purpose, epoch: u32, nonce: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(64);
    m.extend_from_slice(b"cq/v1/token/");
    m.extend_from_slice(purpose.label().as_bytes());
    m.push(0);
    m.extend_from_slice(&epoch.to_be_bytes());
    m.extend_from_slice(nonce);
    m
}

/// Server-side issuer key for one purpose and epoch.
pub struct IssuerKey {
    pub purpose: Purpose,
    pub epoch: u32,
    kp: KeyPairSha384PSSRandomized,
}

/// The public half, published to clients.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct IssuerPublic {
    pub purpose: Purpose,
    pub epoch: u32,
    #[serde(with = "serde_b64")]
    pub der: Vec<u8>,
}

impl IssuerKey {
    pub fn generate(purpose: Purpose, epoch: u32) -> Result<Self, TokenError> {
        let kp = KeyPairSha384PSSRandomized::generate(&mut DefaultRng, 2048).map_err(|e| TokenError::Key(e.to_string()))?;
        Ok(Self { purpose, epoch, kp })
    }

    pub fn secret_der(&self) -> Result<Vec<u8>, TokenError> {
        self.kp.sk.to_der().map_err(|e| TokenError::Key(e.to_string()))
    }

    pub fn from_secret_der(purpose: Purpose, epoch: u32, der: &[u8]) -> Result<Self, TokenError> {
        let sk = blind_rsa_signatures::SecretKeySha384PSSRandomized::from_der(der).map_err(|e| TokenError::Key(e.to_string()))?;
        let pk = sk.public_key().map_err(|e| TokenError::Key(e.to_string()))?;
        Ok(Self { purpose, epoch, kp: KeyPairSha384PSSRandomized { pk, sk } })
    }

    pub fn public(&self) -> IssuerPublic {
        IssuerPublic { purpose: self.purpose, epoch: self.epoch, der: self.kp.pk.to_der().expect("public key encodes") }
    }

    /// Sign a blinded token request. The server never sees the token itself.
    pub fn sign_blinded(&self, blinded: &[u8]) -> Result<Vec<u8>, TokenError> {
        self.kp.sk.blind_sign(blinded).map(|s| s.0).map_err(|_| TokenError::Invalid)
    }

    pub fn verify(&self, token: &Token) -> Result<(), TokenError> {
        self.public().verify(token)
    }
}

impl IssuerPublic {
    /// Short identifier of this key, carried in tokens.
    pub fn key_id(&self) -> String {
        hex::encode(&Sha256::digest(&self.der)[..8])
    }

    fn pk(&self) -> Result<PublicKeySha384PSSRandomized, TokenError> {
        PublicKeySha384PSSRandomized::from_der(&self.der).map_err(|e| TokenError::Key(e.to_string()))
    }

    pub fn verify(&self, token: &Token) -> Result<(), TokenError> {
        if token.key_id != self.key_id() {
            return Err(TokenError::UnknownKey);
        }
        if token.purpose != self.purpose {
            return Err(TokenError::WrongPurpose);
        }
        let randomizer: [u8; 32] = token.randomizer.as_slice().try_into().map_err(|_| TokenError::Invalid)?;
        self.pk()?
            .verify(
                &Signature(token.signature.clone()),
                Some(MessageRandomizer(randomizer)),
                token_message(self.purpose, self.epoch, &token.nonce),
            )
            .map_err(|_| TokenError::Invalid)
    }
}

/// A finished, spendable token.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Token {
    pub purpose: Purpose,
    pub key_id: String,
    #[serde(with = "serde_b64")]
    pub nonce: Vec<u8>,
    #[serde(with = "serde_b64")]
    pub randomizer: Vec<u8>,
    #[serde(with = "serde_b64")]
    pub signature: Vec<u8>,
}

impl Token {
    /// What the server records to stop double spending.
    pub fn spend_id(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"cq/v1/token-spend");
        h.update(self.key_id.as_bytes());
        h.update(&self.nonce);
        hex::encode(h.finalize())
    }
}

/// Client-side state for a token being issued.
pub struct PendingToken {
    purpose: Purpose,
    epoch: u32,
    key_id: String,
    nonce: [u8; 32],
    result: BlindingResult,
}

impl PendingToken {
    pub fn new(issuer: &IssuerPublic) -> Result<Self, TokenError> {
        let nonce = cq_core::rand::array::<32>();
        let result = issuer
            .pk()?
            .blind(&mut DefaultRng, token_message(issuer.purpose, issuer.epoch, &nonce))
            .map_err(|e| TokenError::Key(e.to_string()))?;
        Ok(Self { purpose: issuer.purpose, epoch: issuer.epoch, key_id: issuer.key_id(), nonce, result })
    }

    /// The blinded message to send to the issuer.
    pub fn blinded(&self) -> Vec<u8> {
        self.result.blind_message.0.clone()
    }

    /// Unblind the issuer's answer into a spendable token.
    pub fn finalize(self, issuer: &IssuerPublic, blind_signature: &[u8]) -> Result<Token, TokenError> {
        if issuer.key_id() != self.key_id {
            return Err(TokenError::UnknownKey);
        }
        let sig = issuer
            .pk()?
            .finalize(
                &BlindSignature(blind_signature.to_vec()),
                &self.result,
                token_message(self.purpose, self.epoch, &self.nonce),
            )
            .map_err(|_| TokenError::Invalid)?;
        Ok(Token {
            purpose: self.purpose,
            key_id: self.key_id,
            nonce: self.nonce.to_vec(),
            randomizer: self.result.msg_randomizer.map(|r| r.0.to_vec()).unwrap_or_default(),
            signature: sig.0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_spend_and_unlinkability_shape() {
        let issuer = IssuerKey::generate(Purpose::Send, 202612).unwrap();
        let public = issuer.public();
        let p = PendingToken::new(&public).unwrap();
        let blinded = p.blinded();
        let blind_sig = issuer.sign_blinded(&blinded).unwrap();
        let token = p.finalize(&public, &blind_sig).unwrap();
        issuer.verify(&token).unwrap();
        // The server saw `blinded`; the token reveals neither it nor the signature it returned.
        assert_ne!(token.signature, blind_sig);
        assert!(!token.nonce.windows(8).any(|w| blinded.windows(8).any(|b| b == w)));

        // Tampering and wrong-purpose keys are refused.
        let mut bad = token.clone();
        bad.nonce[0] ^= 1;
        assert!(issuer.verify(&bad).is_err());
        let pro = IssuerKey::generate(Purpose::ProPass, 202612).unwrap();
        assert!(pro.verify(&token).is_err());

        // Keys survive persistence.
        let again = IssuerKey::from_secret_der(Purpose::Send, 202612, &issuer.secret_der().unwrap()).unwrap();
        again.verify(&token).unwrap();
        assert_eq!(token.spend_id(), token.clone().spend_id());
    }
}
