//! Cold Quantum sessions.
//!
//! Message encryption between devices uses Signal's libsignal: PQXDH for the
//! first contact and the Triple Ratchet (Double Ratchet + SPQR, an ML-KEM
//! ratchet) afterwards. Cold Quantum adds three things on top:
//!
//! 1. **Post-quantum signed prekey bundles.** Every bundle is signed by the
//!    device key (Ed25519 + ML-DSA-87 + SLH-DSA-256f), whose certificate is
//!    signed by the account root key (Ed25519 + ML-DSA-87 + SLH-DSA-256s).
//! 2. **Post-quantum signed handshakes.** The first message of every session
//!    carries a hybrid signature by the sender's device over the exact
//!    PQXDH message, so sender authentication does not rest on elliptic curves
//!    alone (product decision: "post-quantum now", at the cost of handshake
//!    deniability).
//! 3. **Post-quantum sealed envelopes.** The sender's identity and the Signal
//!    ciphertext travel inside a hybrid-KEM envelope, hiding who sent a message
//!    from the server, even against harvest-now-decrypt-later attackers.

pub mod backend;
pub mod bundle;
pub mod device;
pub mod error;
pub mod handshake;
pub mod messenger;
pub mod store;

pub use backend::{Backend, MemoryBackend};
pub use bundle::{DeviceBundle, OneTimePrekey, SignedPrekeys};
pub use device::LocalDevice;
pub use error::SessionError;
pub use messenger::{Messenger, PeerDevice, Received};

/// libsignal protocol address name for an account: lower-case hex account ID.
pub fn address_name(account_id: &[u8; 32]) -> String {
    hex::encode(account_id)
}
