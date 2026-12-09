//! SHA-256 in plain Cairo. No builtin or syscall computes it here, so every
//! round is ordinary Cairo steps plus bitwise-builtin calls.

use core::num::traits::WrappingAdd;

const MASK: u128 = 0xffffffff;

/// 2^i for i in 0..=32.
const POW2: [u128; 33] = [
    0x1, 0x2, 0x4, 0x8, 0x10, 0x20, 0x40, 0x80, 0x100, 0x200, 0x400, 0x800, 0x1000, 0x2000, 0x4000,
    0x8000, 0x10000, 0x20000, 0x40000, 0x80000, 0x100000, 0x200000, 0x400000, 0x800000, 0x1000000,
    0x2000000, 0x4000000, 0x8000000, 0x10000000, 0x20000000, 0x40000000, 0x80000000, 0x100000000,
];

fn low32(x: u128) -> u32 {
    (x & MASK).try_into().unwrap()
}

// ---------------------------------------------------------------------------------------------
// SHA-256
// ---------------------------------------------------------------------------------------------

const SHA_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const SHA_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// XOR of three right-rotations of `x`. The result carries garbage above bit 31; callers mask.
fn rot3(x: u128, d1: u128, m1: u128, d2: u128, m2: u128, d3: u128, m3: u128) -> u128 {
    ((x / d1) | (x * m1)) ^ ((x / d2) | (x * m2)) ^ ((x / d3) | (x * m3))
}

fn big_sigma0(x: u32) -> u32 {
    low32(rot3(x.into(), 0x4, 0x40000000, 0x2000, 0x80000, 0x400000, 0x400))
}

fn big_sigma1(x: u32) -> u32 {
    low32(rot3(x.into(), 0x40, 0x4000000, 0x800, 0x200000, 0x2000000, 0x80))
}

fn small_sigma0(x: u32) -> u32 {
    let x: u128 = x.into();
    low32(((x / 0x80) | (x * 0x2000000)) ^ ((x / 0x40000) | (x * 0x4000)) ^ (x / 0x8))
}

fn small_sigma1(x: u32) -> u32 {
    let x: u128 = x.into();
    low32(((x / 0x20000) | (x * 0x8000)) ^ ((x / 0x80000) | (x * 0x2000)) ^ (x / 0x400))
}

/// Pads `data` (Merkle-Damgard, 64-bit length) and packs it into 32-bit words.
/// `big_endian` selects the SHA-256 convention.
fn pad_to_words(data: Span<u8>, big_endian: bool) -> Array<u32> {
    let mut bytes: Array<u8> = array![];
    for b in data {
        bytes.append(*b);
    }
    let bit_len: u64 = data.len().into() * 8;
    bytes.append(0x80);
    while bytes.len() % 64 != 56 {
        bytes.append(0);
    }
    let mut len_bytes: Array<u8> = array![];
    let mut rest = bit_len;
    for _ in 0..8_u32 {
        len_bytes.append((rest % 256).try_into().unwrap());
        rest = rest / 256;
    }
    // `len_bytes` is little-endian.
    for i in 0..8_u32 {
        let idx = if big_endian {
            7 - i
        } else {
            i
        };
        bytes.append(*len_bytes[idx]);
    }

    let mut words: Array<u32> = array![];
    let mut span = bytes.span();
    while let Option::Some(b0) = span.pop_front() {
        let b0: u32 = (*b0).into();
        let b1: u32 = (*span.pop_front().unwrap()).into();
        let b2: u32 = (*span.pop_front().unwrap()).into();
        let b3: u32 = (*span.pop_front().unwrap()).into();
        if big_endian {
            words.append(b0 * 0x1000000 + b1 * 0x10000 + b2 * 0x100 + b3);
        } else {
            words.append(b3 * 0x1000000 + b2 * 0x10000 + b1 * 0x100 + b0);
        }
    }
    words
}

fn sha256_block(state: Span<u32>, block: Span<u32>) -> Array<u32> {
    let mut w: Array<u32> = array![];
    for x in block {
        w.append(*x);
    }
    for i in 16..64_u32 {
        let v = (*w[i - 16])
            .wrapping_add(small_sigma0(*w[i - 15]))
            .wrapping_add(*w[i - 7])
            .wrapping_add(small_sigma1(*w[i - 2]));
        w.append(v);
    }

    let k = SHA_K.span();
    let mut a = *state[0];
    let mut b = *state[1];
    let mut c = *state[2];
    let mut d = *state[3];
    let mut e = *state[4];
    let mut f = *state[5];
    let mut g = *state[6];
    let mut h = *state[7];
    for i in 0..64_u32 {
        let ch = (e & f) ^ ((e ^ 0xffffffff) & g);
        let t1 = h.wrapping_add(big_sigma1(e)).wrapping_add(ch).wrapping_add(*k[i]).wrapping_add(*w[i]);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = big_sigma0(a).wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    array![
        a.wrapping_add(*state[0]), b.wrapping_add(*state[1]), c.wrapping_add(*state[2]),
        d.wrapping_add(*state[3]), e.wrapping_add(*state[4]), f.wrapping_add(*state[5]),
        g.wrapping_add(*state[6]), h.wrapping_add(*state[7]),
    ]
}

/// SHA-256 of `data` as eight big-endian words.
pub fn sha256(data: Span<u8>) -> Array<u32> {
    let words = pad_to_words(data, true);
    let mut blocks = words.span();
    let mut state: Array<u32> = array![];
    for x in SHA_IV.span() {
        state.append(*x);
    }
    while blocks.len() != 0 {
        state = sha256_block(state.span(), blocks.slice(0, 16));
        blocks = blocks.slice(16, blocks.len() - 16);
    }
    state
}
