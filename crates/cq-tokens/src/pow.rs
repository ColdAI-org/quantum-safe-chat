//! Sign-up proof of work: find `nonce` so that
//! `SHA-256("cq/v1/pow" || challenge || nonce)` starts with `bits` zero bits.
//! 20 bits costs about a second on a phone and makes bulk sign-ups expensive.

use sha2::{Digest, Sha256};

pub const SIGNUP_BITS: u8 = 20;

fn leading_zero_bits(h: &[u8]) -> u32 {
    let mut n = 0;
    for &b in h {
        if b == 0 {
            n += 8;
        } else {
            n += b.leading_zeros();
            break;
        }
    }
    n
}

fn digest(challenge: &[u8], nonce: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"cq/v1/pow");
    h.update(challenge);
    h.update(nonce.to_be_bytes());
    h.finalize().into()
}

pub fn verify(challenge: &[u8], bits: u8, nonce: u64) -> bool {
    leading_zero_bits(&digest(challenge, nonce)) >= bits as u32
}

pub fn solve(challenge: &[u8], bits: u8) -> u64 {
    (0u64..).find(|&n| verify(challenge, bits, n)).expect("a solution exists")
}

#[cfg(test)]
mod tests {
    #[test]
    fn solve_and_verify() {
        let n = super::solve(b"challenge", 10);
        assert!(super::verify(b"challenge", 10, n));
        assert!(!super::verify(b"challenge", 64, n));
    }
}
