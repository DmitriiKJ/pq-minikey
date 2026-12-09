//! RISC Zero guest: the minikey relation, written against the precompiles directly.
//!
//! Private input: the minikey. Journal: the pubkey hash it leads to (20 bytes) followed by
//! the transaction digest the proof is bound to (32 bytes).
//!
//! The scalar multiplication is fixed-base: `sk * G` is the sum of the table entries
//! `2^i * G` over the set bits of `sk`, so it costs about 128 point additions and no
//! doublings, and the result is already affine.

use risc0_bigint2::ec::{AffinePoint, Secp256k1Curve};
use risc0_zkvm::guest::env;
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

include!(concat!(env!("OUT_DIR"), "/table.rs"));

type Point = AffinePoint<8, Secp256k1Curve>;

/// The group order, least significant word first.
const ORDER: [u32; 8] = [
    0xD0364141, 0xBFD25E8C, 0xAF48A03B, 0xBAAEDCE6, 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
];

fn main() {
    // Input: length, the minikey padded to 32 bytes, the transaction digest.
    let mut len = [0u32; 1];
    let mut padded = [0u8; 32];
    let mut msg = [0u8; 32];
    env::read_slice(&mut len);
    env::read_slice(&mut padded);
    env::read_slice(&mut msg);
    let len = len[0] as usize;
    assert!(len == 30 || len == 22, "not a valid minikey");

    // sk = SHA256(minikey), as little-endian words; it must be a valid private key.
    let digest = Sha256::digest(&padded[..len]);
    let mut sk = [0u32; 8];
    for (word, chunk) in sk.iter_mut().zip(digest.rchunks(4)) {
        *word = u32::from_be_bytes(chunk.try_into().unwrap());
    }
    assert!(sk != [0u32; 8], "not a valid private key");
    assert!(sk.iter().rev().lt(ORDER.iter().rev()), "not a valid private key");

    // P = sk * G. The partial sum is below 2^i * G when 2^i * G is added, so the two
    // operands are never equal or opposite; `add` also checks the result is reduced.
    // The sum alternates between two buffers instead of being copied back.
    let mut sums = [Point::IDENTITY; 2];
    let mut cur = 0;
    for (i, entry) in POWERS_OF_G.iter().enumerate() {
        if (sk[i / 32] >> (i % 32)) & 1 == 1 {
            let (first, second) = sums.split_at_mut(1);
            let (acc, next) = if cur == 0 { (&first[0], &mut second[0]) } else { (&second[0], &mut first[0]) };
            acc.add(&Point::new_unchecked(entry[0], entry[1]), next);
            cur ^= 1;
        }
    }
    let [x, y] = sums[cur].as_u32s().expect("sk is not zero");

    // h160 = RIPEMD160(SHA256(0x04 || x || y)).
    let mut pubkey = [0u8; 65];
    pubkey[0] = 0x04;
    for (i, word) in x.iter().rev().chain(y.iter().rev()).enumerate() {
        pubkey[1 + 4 * i..5 + 4 * i].copy_from_slice(&word.to_be_bytes());
    }
    let h160 = Ripemd160::digest(Sha256::digest(pubkey));

    env::commit_slice(h160.as_slice());
    env::commit_slice(&msg);
}
