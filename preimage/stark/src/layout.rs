//! Row schedule and column layout of the execution trace.
//!
//! ```text
//!  rows      what happens
//!  0..64     one SHA-256 compression round per row
//!  64        the last `a` and `e`, and the carries of the final addition
//!  65..127   idle
//!  127       carries the transaction digest
//! ```
//!
//! Columns: a pool of bits followed by a pool of registers holding small integers.

pub const LOG_N: usize = 7;
pub const N: usize = 1 << LOG_N;

pub const ROUNDS: usize = 64;
pub const FIN: usize = ROUNDS;
pub const BIND: usize = N - 1;

/// Offsets inside the bit pool.
///
/// Of the eight working variables only `a, b, e, f` are kept as bits. `c` and `g` are the
/// `b` and `f` of the previous row, so the two functions that need their bits (Maj and Ch)
/// are evaluated across two rows and their values kept in registers.
pub mod b {
    pub const A: usize = 0;
    pub const B: usize = 32;
    pub const E: usize = 64;
    pub const F: usize = 96;
    /// Message schedule word consumed by this round.
    pub const W: usize = 128;
    /// Carries of the two 16-bit limb additions producing the next `a` (3 bits each).
    pub const CA_LO: usize = 160;
    pub const CA_HI: usize = 163;
    /// Same for the next `e`.
    pub const CE_LO: usize = 166;
    pub const CE_HI: usize = 169;
    /// Carries of the addition producing the next schedule word (2 bits each).
    pub const CW_LO: usize = 172;
    pub const CW_HI: usize = 174;
    pub const NUM: usize = 176;

    /// Row `FIN`: two carry bits per word of the final addition, in the columns of `b`.
    pub const FC: usize = B;
}

/// Offsets inside the register pool (absolute column = `b::NUM + offset`).
pub mod r {
    /// Working variables `c, d, g, h` as two 16-bit limbs (lo, hi).
    pub const C: usize = 0;
    pub const D: usize = 2;
    pub const G: usize = 4;
    pub const H: usize = 6;
    /// Maj(a, b, c) and Ch(e, f, g) of this row, two limbs each.
    pub const MAJ: usize = 8;
    pub const CH: usize = 10;
    /// Partial sums of the next 15 schedule words, two limbs each.
    pub const PEND: usize = 12;
    pub const NUM: usize = PEND + 30;

    /// Row `BIND`: the transaction digest as 16 limbs.
    pub const BINDV: usize = 0;
}

pub const WIDTH: usize = b::NUM + r::NUM;

/// Public values: the private key (the SHA-256 digest, 8 words of two limbs) and the
/// 32-byte transaction digest, everything as 16-bit limbs.
pub const PUB_SK: usize = 0;
pub const PUB_MSG: usize = 16;
pub const NUM_PUBLIC: usize = 32;

/// Indices of the periodic (verifier-computed, never committed) columns, of period `N`.
pub mod p {
    /// Round rows, and round rows except the last.
    pub const RND: usize = 0;
    pub const RND_NL: usize = 1;
    /// Rows after which the next schedule word is computed from the accumulators.
    pub const SCHED: usize = 2;
    pub const K_LO: usize = 3;
    pub const K_HI: usize = 4;
    /// Limbs of the first 16 words that are padding: a flag and the value.
    pub const WFIX_LO: usize = 5;
    pub const WFIX_HI: usize = 6;
    pub const WVAL_LO: usize = 7;
    pub const WVAL_HI: usize = 8;
    pub const FIRST: usize = 9;
    pub const BIND: usize = 10;
    pub const NUM: usize = 11;
}
