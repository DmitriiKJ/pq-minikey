//! Minikey relation as a Cairo executable.
//!
//! Private arguments: the minikey bytes and a hint for the scalar multiplication.
//! Public output:     h160 (as one felt, big-endian) and the 256-bit transaction digest.
//!
//!   sk   = SHA256(minikey)
//!   P    = sk * G                                  (secp256k1, via garaga)
//!   h160 = RIPEMD160(SHA256(0x04 || P.x || P.y))

mod hash;

use garaga::definitions::{G1Point, get_G};
use core::circuit::u96;
use garaga::ec_ops::msm_g1;
use hash::{be_words_to_bytes, ripemd160, sha256};

const SECP256K1: usize = 2;

/// Appends the low `n` bytes of `value`, most significant first.
fn append_be(ref out: Array<u8>, value: u128, n: u32) {
    let mut bytes: Array<u8> = array![];
    let mut rest = value;
    for _ in 0..n {
        bytes.append((rest % 256).try_into().unwrap());
        rest = rest / 256;
    }
    assert(rest == 0, 'coordinate too large');
    let mut i = n;
    while i != 0 {
        i -= 1;
        out.append(*bytes[i]);
    }
}

/// Appends a field element held in 96-bit limbs as 32 big-endian bytes.
fn append_coordinate(ref out: Array<u8>, limb0: u128, limb1: u128, limb2: u128, limb3: u128) {
    assert(limb3 == 0, 'coordinate too large');
    append_be(ref out, limb2, 8);
    append_be(ref out, limb1, 12);
    append_be(ref out, limb0, 12);
}

fn limb(x: u96) -> u128 {
    let f: felt252 = x.into();
    f.try_into().unwrap()
}

pub fn derive_h160(minikey: Span<u8>, hint: Span<felt252>) -> felt252 {
    assert(minikey.len() == 30 || minikey.len() == 22, 'bad minikey length');

    let w = sha256(minikey);
    let w = w.span();
    let high: u128 = (*w[0]).into() * 0x1000000000000000000000000
        + (*w[1]).into() * 0x10000000000000000
        + (*w[2]).into() * 0x100000000
        + (*w[3]).into();
    let low: u128 = (*w[4]).into() * 0x1000000000000000000000000
        + (*w[5]).into() * 0x10000000000000000
        + (*w[6]).into() * 0x100000000
        + (*w[7]).into();
    let sk = u256 { low, high };
    assert(sk != 0, 'zero private key');

    // msm_g1 rejects scalars that are not below the group order.
    let p: G1Point = msm_g1(array![get_G(SECP256K1)].span(), array![sk].span(), SECP256K1, hint);

    let mut pubkey: Array<u8> = array![0x04];
    append_coordinate(ref pubkey, limb(p.x.limb0), limb(p.x.limb1), limb(p.x.limb2), limb(p.x.limb3));
    append_coordinate(ref pubkey, limb(p.y.limb0), limb(p.y.limb1), limb(p.y.limb2), limb(p.y.limb3));

    let mut digest: Array<u8> = array![];
    be_words_to_bytes(sha256(pubkey.span()).span(), ref digest);
    let h160 = ripemd160(digest.span());

    let mut packed: felt252 = 0;
    for b in h160.span() {
        packed = packed * 256 + (*b).into();
    }
    packed
}

#[executable]
fn main(minikey: Array<u8>, msg: u256, hint: Span<felt252>) -> (felt252, u256) {
    (derive_h160(minikey.span(), hint), msg)
}
