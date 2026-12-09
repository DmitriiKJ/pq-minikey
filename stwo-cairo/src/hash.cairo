//! SHA-256 and RIPEMD-160 in plain Cairo. No builtin or syscall computes them here, so every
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
/// `big_endian` selects the SHA-256 convention; RIPEMD-160 uses little-endian.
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

/// Big-endian words to bytes.
pub fn be_words_to_bytes(words: Span<u32>, ref out: Array<u8>) {
    for w in words {
        let w = *w;
        out.append((w / 0x1000000).try_into().unwrap());
        out.append(((w / 0x10000) % 0x100).try_into().unwrap());
        out.append(((w / 0x100) % 0x100).try_into().unwrap());
        out.append((w % 0x100).try_into().unwrap());
    }
}

// ---------------------------------------------------------------------------------------------
// RIPEMD-160
// ---------------------------------------------------------------------------------------------

const RMD_IV: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
const RMD_KL: [u32; 5] = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e];
const RMD_KR: [u32; 5] = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000];

const RMD_RL: [u32; 80] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2,
    14, 11, 8, 3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8, 12, 4, 13,
    3, 7, 15, 14, 5, 6, 2, 4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
];
const RMD_RR: [u32; 80] = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12,
    4, 9, 1, 2, 15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11, 15, 0, 5,
    12, 2, 13, 9, 7, 10, 14, 12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
];
const RMD_SL: [u32; 80] = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9,
    11, 7, 13, 12, 11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14, 15, 14, 15,
    9, 8, 9, 14, 5, 6, 8, 6, 5, 12, 9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
];
const RMD_SR: [u32; 80] = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7,
    6, 15, 13, 11, 9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11, 14, 14, 6,
    14, 6, 9, 12, 9, 12, 5, 15, 8, 8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
];

fn rotl(x: u32, s: u32, pow2: Span<u128>) -> u32 {
    let x: u128 = x.into();
    low32((x * *pow2[s]) | (x / *pow2[32 - s]))
}

/// The five boolean functions of RIPEMD-160.
fn rmd_f(idx: u32, x: u32, y: u32, z: u32) -> u32 {
    if idx == 0 {
        x ^ y ^ z
    } else if idx == 1 {
        (x & y) | ((x ^ 0xffffffff) & z)
    } else if idx == 2 {
        (x | (y ^ 0xffffffff)) ^ z
    } else if idx == 3 {
        (x & z) | (y & (z ^ 0xffffffff))
    } else {
        x ^ (y | (z ^ 0xffffffff))
    }
}

/// One line of the compression function. `left` selects the line.
fn rmd_line(state: Span<u32>, block: Span<u32>, left: bool, pow2: Span<u128>) -> (u32, u32, u32, u32, u32) {
    let (order, shifts, consts) = if left {
        (RMD_RL.span(), RMD_SL.span(), RMD_KL.span())
    } else {
        (RMD_RR.span(), RMD_SR.span(), RMD_KR.span())
    };
    let mut a = *state[0];
    let mut b = *state[1];
    let mut c = *state[2];
    let mut d = *state[3];
    let mut e = *state[4];
    for j in 0..80_u32 {
        let round = j / 16;
        let f = if left {
            rmd_f(round, b, c, d)
        } else {
            rmd_f(4 - round, b, c, d)
        };
        let t = a.wrapping_add(f).wrapping_add(*block[*order[j]]).wrapping_add(*consts[round]);
        let t = rotl(t, *shifts[j], pow2).wrapping_add(e);
        a = e;
        e = d;
        d = rotl(c, 10, pow2);
        c = b;
        b = t;
    }
    (a, b, c, d, e)
}

/// RIPEMD-160 of `data` as 20 bytes.
pub fn ripemd160(data: Span<u8>) -> Array<u8> {
    let pow2 = POW2.span();
    let words = pad_to_words(data, false);
    let mut blocks = words.span();
    let mut h: Array<u32> = array![];
    for x in RMD_IV.span() {
        h.append(*x);
    }
    while blocks.len() != 0 {
        let block = blocks.slice(0, 16);
        blocks = blocks.slice(16, blocks.len() - 16);
        let (al, bl, cl, dl, el) = rmd_line(h.span(), block, true, pow2);
        let (ar, br, cr, dr, er) = rmd_line(h.span(), block, false, pow2);
        let s = h.span();
        h =
            array![
                (*s[1]).wrapping_add(cl).wrapping_add(dr), (*s[2]).wrapping_add(dl).wrapping_add(er),
                (*s[3]).wrapping_add(el).wrapping_add(ar), (*s[4]).wrapping_add(al).wrapping_add(br),
                (*s[0]).wrapping_add(bl).wrapping_add(cr),
            ];
    }
    // Little-endian words to bytes.
    let mut out: Array<u8> = array![];
    for w in h.span() {
        let w = *w;
        out.append((w % 0x100).try_into().unwrap());
        out.append(((w / 0x100) % 0x100).try_into().unwrap());
        out.append(((w / 0x10000) % 0x100).try_into().unwrap());
        out.append((w / 0x1000000).try_into().unwrap());
    }
    out
}
