//! Row schedule and column layout of the execution trace.
//!
//! The trace is one table of `N` rows. Sections are stacked vertically and reuse the same
//! columns, so the width is the width of the widest section and not the sum:
//!
//! ```text
//!  rows        section   what happens
//!  0..64       SHA-A     sk = SHA256(minikey), one compression round per row
//!  64          FIN-A     digest = chaining value + working state
//!  65..641     EC        P = sk*G: 64 window additions of 3 field multiplications,
//!                        3 rows per multiplication (witness bits, then two rows of carries)
//!  641         EC-OUT    canonical bit decomposition of P.x, P.y
//!  642..706    SHA-B1    first block of SHA256(04 || x || y)
//!  706         FIN-B1
//!  707..771    SHA-B2    second (padding) block
//!  771         FIN-B2
//!  772..852    RMD       RIPEMD160 of the digest, both lines of one step per row
//!  852         RMD-FIN   output words, compared with the public h160
//!  853..1023   idle      (the last row carries the transaction digest)
//! ```
//!
//! Columns come in two groups: a pool of small digits followed by a pool of registers
//! holding small integers.
//!
//! The first `b::DUAL` columns of the digit pool hold a bit on most rows and a base-4 digit
//! (0..=3) on the rows marked by the periodic selector `p::QROW`: the EC rows, the EC-OUT
//! row and the SHA-256 finalisation rows. There they carry values that only need a range
//! check (field elements, quotients, carries, digests), which takes half as many base-4
//! digits as bits. The remaining columns of the pool hold a bit on every row.

pub const LOG_N: usize = 10;
pub const N: usize = 1 << LOG_N;

pub const SHA_A: usize = 0;
pub const FIN_A: usize = SHA_A + 64;
pub const EC0: usize = FIN_A + 1;
/// Number of 4-bit windows of the scalar.
pub const NUM_ADDS: usize = 64;
/// Rows per window: three multiplications of three rows each.
pub const ROWS_PER_ADD: usize = 9;
pub const EO: usize = EC0 + ROWS_PER_ADD * NUM_ADDS;
pub const SHA_B1: usize = EO + 1;
pub const FIN_B1: usize = SHA_B1 + 64;
pub const SHA_B2: usize = FIN_B1 + 1;
pub const FIN_B2: usize = SHA_B2 + 64;
pub const RM0: usize = FIN_B2 + 1;
pub const RF: usize = RM0 + 80;
pub const BIND: usize = N - 1;

const _: () = assert!(RF < BIND);

/// Offsets inside the bit pool.
pub mod b {
    // --- SHA-256 round rows -------------------------------------------------------------
    pub const A: usize = 0;
    pub const B: usize = 32;
    pub const C: usize = 64;
    pub const E: usize = 96;
    pub const F: usize = 128;
    pub const G: usize = 160;
    /// Message schedule word consumed by this round.
    pub const W: usize = 192;
    /// Carries of the two 16-bit limb additions producing the next `a` (3 bits each).
    pub const CA_LO: usize = 224;
    pub const CA_HI: usize = 227;
    /// Same for the next `e`.
    pub const CE_LO: usize = 230;
    pub const CE_HI: usize = 233;
    /// Carries of the addition producing the next schedule word (2 bits each).
    pub const CW_LO: usize = 236;
    pub const CW_HI: usize = 238;
    // --- SHA-256 finalisation row -----------------------------------------------------------
    // It keeps the new `a` and `e` as bits at A and E. The other six words of the final
    // state are the previous row's a, b, c, e, f, g, so the columns B, C, F, G are free.
    /// Output chaining value: 8 words of 16 base-4 digits, in the columns B, C, F, G.
    pub const HOUT_QUADS: usize = 128;
    /// Column of digit `q` of the output (`q / 16` is the word, least significant digit first).
    pub const fn hout(q: usize) -> usize {
        if q < 64 { B + q } else { F + q - 64 }
    }
    /// Two carry bits per output word.
    pub const FC: usize = DUAL;

    // --- EC rows ------------------------------------------------------------------------
    // Witness row of a multiplication:
    /// The 256-bit value it introduces (lambda, x3 or y3), as 128 base-4 digits.
    pub const V: usize = 0;
    pub const V_QUADS: usize = 128;
    /// Quotient of the modular reduction, 264 bits, as 132 base-4 digits.
    pub const Q: usize = V + V_QUADS;
    pub const Q_QUADS: usize = 132;
    // Carry rows of a multiplication: 21 carries of 18 bits each (stored with an offset
    // of 2^17), 9 base-4 digits per carry. The first row covers carries 0..21, the second
    // 21..42.
    pub const ECW: usize = 0;
    pub const ECW_QUADS: usize = 9;
    pub const ECW_PER_ROW: usize = 21;
    /// Number of columns that hold a base-4 digit on `p::QROW` rows and a bit elsewhere.
    pub const DUAL: usize = Q + Q_QUADS;
    // All rows of a window (always bits):
    /// One-hot encoding of the 4-bit window digit.
    pub const OH: usize = DUAL;
    /// "Accumulator already holds a point" flag.
    pub const S: usize = OH + 16;
    /// "This window performs an addition" flag.
    pub const DA: usize = S + 1;

    // --- EC-OUT row ---------------------------------------------------------------------
    /// The coordinates as 128 base-4 digits each.
    pub const XB: usize = 0;
    pub const YB: usize = 128;
    pub const COORD_QUADS: usize = 128;

    // --- RIPEMD-160 rows: two lines, same layout ------------------------------------------
    pub const RL: usize = 0;
    pub const RR: usize = 134;
    pub const R_B: usize = 0;
    pub const R_C: usize = 32;
    pub const R_D: usize = 64;
    /// A + f(B,C,D) + X + K before the rotation.
    pub const R_S: usize = 96;
    pub const R_C1LO: usize = 128;
    pub const R_C1HI: usize = 130;
    pub const R_C2LO: usize = 132;
    pub const R_C2HI: usize = 133;
    /// RMD-FIN row: four carry bits per output word.
    pub const RFC: usize = 268;

    pub const NUM: usize = RFC + 20;

    const _: () = assert!(DA < NUM && FC + 16 <= NUM && ECW_QUADS * ECW_PER_ROW <= DUAL);
    const _: () = assert!(YB + COORD_QUADS <= DUAL && RFC >= RR + 134);
}

/// Offsets inside the register pool (absolute column = `b::NUM + offset`).
pub mod r {
    // --- SHA-256 ------------------------------------------------------------------------
    /// Working variables `d` and `h` as two 16-bit limbs (lo, hi).
    pub const D: usize = 0;
    pub const H: usize = 2;
    /// Partial sums of the next 15 schedule words, two limbs each.
    pub const PEND: usize = 4;
    /// Chaining value the block started from, 8 words of two limbs.
    pub const CH: usize = 34;
    /// Message words waiting to be consumed (17 words of two limbs).
    pub const MSG: usize = 50;
    pub const MSG_WORDS: usize = 17;

    // --- EC: 22 limbs of 12 bits per value ------------------------------------------------
    pub const X1: usize = 0;
    pub const Y1: usize = 22;
    pub const LAM: usize = 44;
    pub const X3: usize = 66;
    /// Limbs of the value and of the quotient of the multiplication in progress.
    pub const VL: usize = 88;
    pub const QL: usize = 110;
    /// Remaining scalar, 11 chunks of 24 bits.
    pub const SK: usize = 132;
    pub const SK_CHUNKS: usize = 11;
    /// Carry handed from the first carry row of a multiplication to the second.
    pub const WLINK: usize = 143;
    /// EC-OUT row: inverses proving that x and y are below the field prime.
    pub const INVX: usize = 44;
    pub const INVY: usize = 45;

    // --- RIPEMD-160 -----------------------------------------------------------------------
    pub const RA_L: usize = 0;
    pub const RE_L: usize = 2;
    pub const RA_R: usize = 4;
    pub const RE_R: usize = 6;
    /// The 8 message words that are not constant, two limbs each.
    pub const XR: usize = 8;

    // --- binding row ------------------------------------------------------------------------
    pub const BINDV: usize = 0;

    pub const NUM: usize = WLINK + 1;
}

pub const WIDTH: usize = b::NUM + r::NUM;

/// Public values: 5 output words of RIPEMD-160 and the 32-byte transaction digest,
/// everything as 16-bit limbs.
pub const PUB_H160: usize = 0;
pub const PUB_MSG: usize = 10;
pub const NUM_PUBLIC: usize = 26;

/// Indices of the periodic (verifier-computed, never committed) columns. All have period `N`.
pub mod p {
    pub const RND: usize = 0;
    pub const RND_NL: usize = 1;
    pub const SCHED: usize = 2;
    pub const K_LO: usize = 3;
    pub const K_HI: usize = 4;
    pub const WFIX_LO: usize = 5;
    pub const WFIX_HI: usize = 6;
    pub const WVAL_LO: usize = 7;
    pub const WVAL_HI: usize = 8;
    pub const WREG: usize = 9;
    pub const MSG_KEEP: usize = 10;
    pub const IV_FIRST: usize = 11;
    pub const BLK_FIRST: usize = 12;
    pub const FIN: usize = 13;
    pub const FIN_CHAIN: usize = 14;
    pub const FIN_SK: usize = 15;
    pub const FIN_RMD: usize = 16;

    /// First row of a window: the digit is fixed and leaves the scalar register.
    pub const EW: usize = 17;
    /// Same, split by whether the window finishes a 24-bit scalar chunk.
    pub const E1NB: usize = 18;
    pub const SKB: usize = 19;
    /// Witness row of a multiplication, and its first carry row.
    pub const EM0: usize = 20;
    pub const EM1: usize = 21;
    /// Carry rows of multiplication m (0..3): low half at `ERED + 2m`, high half at `ERED + 2m + 1`.
    pub const ERED: usize = 22;
    /// Last row of multiplication m.
    pub const EEND: usize = 28;
    /// Rows after which the accumulator / digit / flags, lambda, x3, the scalar stay put.
    pub const KEEP_ACC: usize = 31;
    pub const KEEP_LAM: usize = 32;
    pub const KEEP_X3: usize = 33;
    pub const KEEP_SK: usize = 34;
    pub const EC_FIRST: usize = 35;
    pub const EO: usize = 36;
    /// Window table: for digit k in 1..=15, 22 limbs of x then 22 limbs of y.
    pub const TAB: usize = 37;
    pub const TAB_ENTRY: usize = 44;

    pub const RM: usize = TAB + 15 * TAB_ENTRY;
    pub const RS: usize = RM + 1;
    pub const SELXL: usize = RS + 5;
    pub const SELXR: usize = SELXL + 8;
    pub const XCL_LO: usize = SELXR + 8;
    pub const XCL_HI: usize = XCL_LO + 1;
    pub const XCR_LO: usize = XCL_HI + 1;
    pub const XCR_HI: usize = XCR_LO + 1;
    pub const KL_LO: usize = XCR_HI + 1;
    pub const KL_HI: usize = KL_LO + 1;
    pub const KR_LO: usize = KL_HI + 1;
    pub const KR_HI: usize = KR_LO + 1;
    pub const WLOL: usize = KR_HI + 1;
    pub const WHIL: usize = WLOL + 32;
    pub const WLOR: usize = WHIL + 32;
    pub const WHIR: usize = WLOR + 32;
    pub const RM_FIRST: usize = WHIR + 32;
    pub const RF: usize = RM_FIRST + 1;
    pub const BIND: usize = RF + 1;
    /// Rows on which the first `b::DUAL` columns hold base-4 digits instead of bits.
    pub const QROW: usize = BIND + 1;

    pub const NUM: usize = QROW + 1;
}
