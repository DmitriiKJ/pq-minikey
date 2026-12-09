//! Reference (out-of-circuit) implementation of the minikey relation.
//!
//! Statement (public):  `h160`  — the 20-byte pubkey hash of the P2PKH output being spent,
//!                      `msg`   — 32-byte digest binding the proof to the spending transaction.
//! Witness (private):   `minikey` — the Casascius mini private key (22 or 30 ASCII characters).
//!
//! Relation:
//!   sk   = SHA256(minikey)                       (big-endian 256-bit integer)
//!   P    = sk * G                                (secp256k1)
//!   h160 = RIPEMD160(SHA256(0x04 || P.x || P.y)) (uncompressed public key)
//!
//! `msg` takes no part in the computation: it is a public input the proof is bound to.

use k256::elliptic_curve::group::Group;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::elliptic_curve::PrimeField;
use k256::{ProjectivePoint, Scalar};
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

/// Lengths of the two minikey formats that exist in the wild.
pub const MINIKEY_LEN_SERIES1: usize = 22;
pub const MINIKEY_LEN: usize = 30;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub h160: [u8; 20],
    pub msg: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct Derived {
    /// SHA256(minikey).
    pub sk: [u8; 32],
    /// 0x04 || x || y.
    pub pubkey: [u8; 65],
    /// SHA256(pubkey).
    pub pubkey_sha: [u8; 32],
    /// RIPEMD160(SHA256(pubkey)).
    pub h160: [u8; 20],
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    BadLength(usize),
    /// SHA256(minikey) is zero or not below the group order: not a valid private key.
    InvalidScalar,
}

/// Runs the whole relation on a minikey.
pub fn derive(minikey: &[u8]) -> Result<Derived, Error> {
    if minikey.len() != MINIKEY_LEN && minikey.len() != MINIKEY_LEN_SERIES1 {
        return Err(Error::BadLength(minikey.len()));
    }
    let sk: [u8; 32] = Sha256::digest(minikey).into();
    let scalar: Scalar =
        Option::from(Scalar::from_repr(sk.into())).ok_or(Error::InvalidScalar)?;
    if bool::from(scalar.is_zero()) {
        return Err(Error::InvalidScalar);
    }
    let point = (<ProjectivePoint as Group>::generator() * scalar).to_affine();
    let encoded = point.to_encoded_point(false);
    let mut pubkey = [0u8; 65];
    pubkey.copy_from_slice(encoded.as_bytes());
    let pubkey_sha: [u8; 32] = Sha256::digest(pubkey).into();
    let h160: [u8; 20] = Ripemd160::digest(pubkey_sha).into();
    Ok(Derived { sk, pubkey, pubkey_sha, h160 })
}

/// The typo check of the minikey format: the first byte of SHA256(minikey || '?') is zero.
///
/// It is not part of the proven relation: it guards against typing errors and adds nothing
/// to the knowledge-of-preimage claim.
pub fn typo_check(minikey: &[u8]) -> bool {
    let mut h = Sha256::new();
    h.update(minikey);
    h.update(b"?");
    h.finalize()[0] == 0
}

/// Mainnet P2PKH address for a pubkey hash.
pub fn p2pkh_address(h160: &[u8; 20]) -> String {
    bs58::encode(h160).with_check_version(0x00).into_string()
}

/// Decodes a mainnet P2PKH address into its pubkey hash.
pub fn h160_from_address(addr: &str) -> Option<[u8; 20]> {
    let raw = bs58::decode(addr).with_check(Some(0x00)).into_vec().ok()?;
    raw.get(1..)?.try_into().ok()
}

/// Deterministically builds a well-formed test minikey of the given length from a counter
/// (searches for one passing the typo check). For tests and benchmarks only.
pub fn test_minikey(len: usize, seed: u64) -> Vec<u8> {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut counter = 0u64;
    loop {
        let mut key = vec![b'S'];
        let mut block = [0u8; 32];
        let mut used = 32;
        while key.len() < len {
            if used == 32 {
                let mut h = Sha256::new();
                h.update(seed.to_le_bytes());
                h.update(counter.to_le_bytes());
                h.update((key.len() as u64).to_le_bytes());
                block = h.finalize().into();
                used = 0;
            }
            // Rejection sampling keeps the characters uniform over the alphabet.
            let b = block[used];
            used += 1;
            if (b as usize) < 232 {
                key.push(ALPHABET[b as usize % 58]);
            }
        }
        if typo_check(&key) && derive(&key).is_ok() {
            return key;
        }
        counter += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sample key from the "Mini private key format" page of the Bitcoin wiki.
    #[test]
    fn wiki_vector() {
        let minikey = b"S6c56bnXQiBjk9mqSYE7ykVQ7NzrRy";
        assert!(typo_check(minikey));
        let d = derive(minikey).unwrap();
        assert_eq!(
            hex::encode_upper(d.sk),
            "4C7A9640C72DC2099F23715D0C8A0D8A35F8906E3CAB61DD3F78B67BF887C9AB"
        );
        assert_eq!(p2pkh_address(&d.h160), "1CciesT23BNionJeXrbxmjc7ywfiyM4oLW");
        assert_eq!(h160_from_address("1CciesT23BNionJeXrbxmjc7ywfiyM4oLW"), Some(d.h160));
    }

    #[test]
    fn generated_keys_are_well_formed() {
        for len in [MINIKEY_LEN, MINIKEY_LEN_SERIES1] {
            let k = test_minikey(len, 7);
            assert_eq!(k.len(), len);
            assert_eq!(k[0], b'S');
            assert!(typo_check(&k));
        }
    }

    #[test]
    fn rejects_other_lengths() {
        assert_eq!(derive(b"S123").unwrap_err(), Error::BadLength(4));
    }
}
