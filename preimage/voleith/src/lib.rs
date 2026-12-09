//! VOLE-in-the-head (FAEST-style) zero-knowledge proof of knowledge of a minikey with
//! SHA256(minikey) = sk, bound to the transaction digest `msg` through Fiat-Shamir: `sk`
//! and `msg` are the first things absorbed by the transcript, so every challenge, and
//! hence the proof, depends on both.
//!
//! Pipeline: tau GGM trees -> all-but-one vector commitments -> VOLE q = v + u*Delta over
//! GF(2^128) -> VOLE consistency check (universal hash) -> QuickSilver-style batched
//! check of degree-<=dmax constraints -> open all leaves but Delta.
pub mod backends;
pub mod circuit;
pub mod gf;
pub mod vole;

use backends::*;
use circuit::{minikey_relation, Ctx};
use gf::{poly_hash, F};
use rand::Rng;
use rayon::prelude::*;
use vole::*;

#[derive(Clone, Copy, Debug)]
pub struct Params {
    /// Number of GGM trees; 128/tau bits of Delta per tree.
    pub tau: usize,
    /// Degree budget of the constraints (2 = plain QuickSilver).
    pub dmax: usize,
    /// Max degree of an uncommitted carry.
    pub carry_cap: usize,
}

impl Params {
    /// Fastest of the 128-bit settings: 16 trees of 256 leaves (FAEST-128f-like).
    pub const FAST: Params = Params { tau: 16, dmax: 6, carry_cap: 3 };
    /// Smaller proofs, slower: 11 trees of 2^11-2^12 leaves (FAEST-128s-like).
    pub const SMALL: Params = Params { tau: 11, dmax: 6, carry_cap: 3 };
}

pub struct Layout {
    pub l: usize,
    pub m0: usize,
    pub l1: usize,
    pub len: usize,
    pub nw: usize,
    pub n_constraints: usize,
}

/// Evaluates the circuit in the clear: the committed bits, the number of constraints and
/// whether every constraint holds.
pub fn witness(p: &Params, minikey: &[u8], len: usize, sk: &[u8; 32]) -> (Vec<bool>, usize, bool) {
    let mut ctx = Ctx { core: WitnessCore { w: vec![], n_constraints: 0, ok: true }, dmax: p.dmax, carry_cap: p.carry_cap };
    minikey_relation(&mut ctx, minikey, len, sk);
    (ctx.core.w, ctx.core.n_constraints, ctx.core.ok)
}

pub fn layout(p: &Params, len: usize, sk: &[u8; 32]) -> Layout {
    let (w, n_constraints, _) = witness(p, &[], len, sk);
    layout_from(p, w.len(), n_constraints)
}

fn layout_from(p: &Params, l: usize, n_constraints: usize) -> Layout {
    assert!(p.dmax >= 2 && p.dmax <= DMAX);
    let m0 = l.div_ceil(128) * 128;
    let l1 = m0 + (p.dmax - 1) * 128;
    let total = l1 + 256;
    Layout { l, m0, l1, len: total, nw: total / 64, n_constraints }
}

pub struct Proof {
    pub salt: [u8; 32],
    pub h_com: [u8; 32],
    pub corrections: Vec<Vec<u64>>,
    pub u_tilde: [u128; 2],
    pub h_v: [u8; 32],
    pub d: Vec<u64>,
    pub a_tilde: Vec<F>,
    pub paths: Vec<Vec<Seed>>,
    pub hidden_coms: Vec<Com>,
}

impl Proof {
    /// Serialized size in bytes (bit strings packed to their exact length).
    pub fn size(&self, lay: &Layout) -> usize {
        32 + 32
            + self.corrections.len() * lay.len / 8
            + 32
            + 32
            + lay.l.div_ceil(8)
            + 16 * self.a_tilde.len()
            + 16 * self.paths.iter().map(|p| p.len()).sum::<usize>()
            + 32 * self.hidden_coms.len()
    }
}

impl Proof {
    /// Packed encoding: every bit string at its exact length, no length prefixes (the
    /// parameters, the minikey length and `sk` fix every length).
    pub fn to_bytes(&self, lay: &Layout) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.size(lay));
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.h_com);
        for c in &self.corrections {
            put_bits(&mut out, c, lay.len);
        }
        out.extend_from_slice(&self.u_tilde[0].to_le_bytes());
        out.extend_from_slice(&self.u_tilde[1].to_le_bytes());
        out.extend_from_slice(&self.h_v);
        put_bits(&mut out, &self.d, lay.l);
        for a in &self.a_tilde {
            out.extend_from_slice(&a.0.to_le_bytes());
        }
        for path in &self.paths {
            for s in path {
                out.extend_from_slice(s);
            }
        }
        for c in &self.hidden_coms {
            out.extend_from_slice(c);
        }
        out
    }

    pub fn from_bytes(p: &Params, lay: &Layout, bytes: &[u8]) -> Option<Proof> {
        let mut r = Reader(bytes);
        let salt = r.take(32)?.try_into().ok()?;
        let h_com = r.take(32)?.try_into().ok()?;
        let corrections = (1..p.tau).map(|_| r.bits(lay.len, lay.nw)).collect::<Option<Vec<_>>>()?;
        let u_tilde = [r.u128()?, r.u128()?];
        let h_v = r.take(32)?.try_into().ok()?;
        let d = r.bits(lay.l, lay.l.div_ceil(64))?;
        let a_tilde = (0..p.dmax).map(|_| r.u128().map(F)).collect::<Option<Vec<_>>>()?;
        let paths = tree_depths(p.tau)
            .iter()
            .map(|&k| (0..k).map(|_| r.take(16).and_then(|b| b.try_into().ok())).collect::<Option<Vec<Seed>>>())
            .collect::<Option<Vec<_>>>()?;
        let hidden_coms = (0..p.tau).map(|_| r.take(32).and_then(|b| b.try_into().ok())).collect::<Option<Vec<Com>>>()?;
        if !r.0.is_empty() {
            return None;
        }
        Some(Proof { salt, h_com, corrections, u_tilde, h_v, d, a_tilde, paths, hidden_coms })
    }
}

fn put_bits(out: &mut Vec<u8>, words: &[u64], nbits: usize) {
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let nb = nbits.div_ceil(8);
    out.extend_from_slice(&bytes[..nb]);
    if nbits % 8 != 0 {
        let last = out.len() - 1;
        out[last] &= (1u8 << (nbits % 8)) - 1;
    }
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u128(&mut self) -> Option<u128> {
        Some(u128::from_le_bytes(self.take(16)?.try_into().ok()?))
    }
    /// A bit string of `nbits` bits into `nw` words; padding bits must be zero.
    fn bits(&mut self, nbits: usize, nw: usize) -> Option<Vec<u64>> {
        let b = self.take(nbits.div_ceil(8))?;
        if nbits % 8 != 0 && b[b.len() - 1] >> (nbits % 8) != 0 {
            return None;
        }
        let mut w = vec![0u64; nw];
        for (i, &x) in b.iter().enumerate() {
            w[i / 8] |= (x as u64) << (8 * (i % 8));
        }
        Some(w)
    }
}

struct Transcript(blake3::Hasher);
impl Transcript {
    fn new(p: &Params, len: usize, sk: &[u8; 32], msg: &[u8; 32], salt: &[u8; 32]) -> Self {
        let mut h = blake3::Hasher::new();
        h.update(b"minikey-voleith v1");
        for x in [p.tau, p.dmax, p.carry_cap, len] {
            h.update(&(x as u64).to_le_bytes());
        }
        h.update(sk);
        h.update(msg);
        h.update(salt);
        Transcript(h)
    }
    fn absorb(&mut self, b: &[u8]) {
        self.0.update(b);
    }
    fn absorb_words(&mut self, w: &[u64]) {
        for x in w {
            self.0.update(&x.to_le_bytes());
        }
    }
    fn challenge(&mut self, label: &[u8], n: usize) -> Vec<u128> {
        let mut h = self.0.clone();
        h.update(label);
        let mut out = vec![0u8; 16 * n];
        h.finalize_xof().fill(&mut out);
        self.0.update(label);
        out.chunks(16).map(|c| u128::from_le_bytes(c.try_into().unwrap())).collect()
    }
}

fn chunks(words: &[u64], from: usize, to: usize) -> Vec<u128> {
    (from / 128..to / 128).map(|c| words[2 * c] as u128 | (words[2 * c + 1] as u128) << 64).collect()
}

fn vole_hash(words: &[u64], lay: &Layout, r: &[F; 2]) -> [u128; 2] {
    let x = chunks(words, 0, lay.l1);
    let m = chunks(words, lay.l1, lay.len);
    [poly_hash(&x, r[0]).0 ^ m[0], poly_hash(&x, r[1]).0 ^ m[1]]
}

fn hash_vtilde(vt: &[[u128; 2]]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    for v in vt {
        h.update(&v[0].to_le_bytes());
        h.update(&v[1].to_le_bytes());
    }
    *h.finalize().as_bytes()
}

fn hash_coms(coms: &[Vec<Com>]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    for t in coms {
        for c in t {
            h.update(c);
        }
    }
    *h.finalize().as_bytes()
}

fn bit(words: &[u64], j: usize) -> bool {
    (words[j / 64] >> (j % 64)) & 1 == 1
}

fn mask_elem(rows: &[u128], at: usize) -> F {
    let mut acc = F::ZERO;
    for b in 0..128 {
        acc += F(rows[at + b]) * F(1u128 << b);
    }
    acc
}

fn deltas(depths: &[usize], delta: u128) -> Vec<usize> {
    let mut off = 0;
    depths
        .iter()
        .map(|&k| {
            let x = ((delta >> off) as usize) & ((1 << k) - 1);
            off += k;
            x
        })
        .collect()
}

/// Proves in zero knowledge that the prover knows `minikey` with `SHA256(minikey) = sk`,
/// bound to `msg`. Returns the proof and `sk`. `None` for a minikey of the wrong length
/// or one whose hash is not a valid secp256k1 private key.
pub fn prove(p: &Params, minikey: &[u8], msg: &[u8; 32]) -> Option<(Proof, [u8; 32])> {
    let sk = minikey_relation::derive(minikey).ok()?.sk;
    let (w, nc, ok) = witness(p, minikey, minikey.len(), &sk);
    assert!(ok, "the circuit disagrees with the reference SHA-256");
    Some((prove_with(p, minikey, &sk, msg, w, nc), sk))
}

/// Runs the prover on an arbitrary assignment of the committed bits, satisfying or not.
/// For soundness tests only: the verifier must reject anything it produces from a bad
/// assignment.
#[doc(hidden)]
pub fn prove_with_witness(p: &Params, minikey: &[u8], sk: &[u8; 32], msg: &[u8; 32], w: Vec<bool>) -> Proof {
    let nc = witness(p, minikey, minikey.len(), sk).1;
    prove_with(p, minikey, sk, msg, w, nc)
}

fn prove_with(p: &Params, minikey: &[u8], sk: &[u8; 32], msg: &[u8; 32], w: Vec<bool>, nc: usize) -> Proof {
    let len = minikey.len();
    let lay = layout_from(p, w.len(), nc);
    let depths = tree_depths(p.tau);
    let mut rng = rand::rng();
    let mut salt = [0u8; 32];
    rng.fill_bytes(&mut salt);
    let roots: Vec<Seed> = (0..p.tau).map(|_| { let mut s = [0u8; 16]; rng.fill_bytes(&mut s); s }).collect();

    // 1. Trees, leaf commitments, small VOLEs.
    let trees: Vec<(Vec<Seed>, Vec<Com>, Vec<u64>, Vec<Vec<u64>>)> = (0..p.tau)
        .into_par_iter()
        .map(|i| {
            let k = depths[i];
            let tree = ggm_expand(roots[i], k);
            let first = (1usize << k) - 1;
            let leaves = &tree[first..];
            let coms: Vec<Com> = leaves.par_iter().enumerate().map(|(x, s)| leaf_com(&salt, i, x, s)).collect();
            let (u, cols) = convert(k, lay.nw, |x, out| expand_leaf(&leaves[x], out));
            (tree, coms, u, cols)
        })
        .collect();
    let coms: Vec<Vec<Com>> = trees.iter().map(|t| t.1.clone()).collect();
    let h_com = hash_coms(&coms);
    let u = trees[0].2.clone();
    let corrections: Vec<Vec<u64>> =
        trees[1..].iter().map(|t| t.2.iter().zip(&u).map(|(a, b)| a ^ b).collect()).collect();
    let cols: Vec<Vec<u64>> = trees.iter().flat_map(|t| t.3.iter().cloned()).collect();

    let mut tr = Transcript::new(p, len, sk, msg, &salt);
    tr.absorb(&h_com);
    for c in &corrections {
        tr.absorb_words(c);
    }
    let r = tr.challenge(b"vole-hash", 2);
    let r = [F(r[0]), F(r[1])];

    // 2. VOLE consistency check.
    let u_tilde = vole_hash(&u, &lay, &r);
    let vt: Vec<[u128; 2]> = cols.par_iter().map(|c| vole_hash(c, &lay, &r)).collect();
    let h_v = hash_vtilde(&vt);

    // 3. Witness correction.
    let mut d = vec![0u64; lay.l.div_ceil(64)];
    for (j, &b) in w.iter().enumerate() {
        if b ^ bit(&u, j) {
            d[j / 64] |= 1 << (j % 64);
        }
    }
    tr.absorb(&u_tilde[0].to_le_bytes());
    tr.absorb(&u_tilde[1].to_le_bytes());
    tr.absorb(&h_v);
    tr.absorb_words(&d);
    let chi = F(tr.challenge(b"quicksilver", 1)[0]);

    // 4. Constraint check.
    let rows = columns_to_rows(&cols, lay.l1);
    let v: Vec<F> = rows[..lay.l].iter().map(|&x| F(x)).collect();
    let mut ctx = Ctx {
        core: ProverCore { w: &w, v: &v, next: 0, dmax: p.dmax, chi, acc: [F::ZERO; DMAX] },
        dmax: p.dmax,
        carry_cap: p.carry_cap,
    };
    minikey_relation(&mut ctx, minikey, len, sk);
    let acc = ctx.core.acc;
    let nm = p.dmax - 1;
    let ustar: Vec<F> = (0..nm).map(|m| F(chunks(&u, lay.m0 + 128 * m, lay.m0 + 128 * (m + 1))[0])).collect();
    let vstar: Vec<F> = (0..nm).map(|m| mask_elem(&rows, lay.m0 + 128 * m)).collect();
    let a_tilde: Vec<F> = (0..p.dmax)
        .map(|m| {
            let mut x = acc[m];
            if m < nm { x += vstar[m]; }
            if m >= 1 { x += ustar[m - 1]; }
            x
        })
        .collect();
    for a in &a_tilde {
        tr.absorb(&a.0.to_le_bytes());
    }
    let delta = tr.challenge(b"delta", 1)[0];

    // 5. Open all leaves but Delta_i.
    let ds = deltas(&depths, delta);
    let paths = (0..p.tau).map(|i| ggm_open(&trees[i].0, depths[i], ds[i])).collect();
    let hidden_coms = (0..p.tau).map(|i| coms[i][ds[i]]).collect();
    Proof { salt, h_com, corrections, u_tilde, h_v, d, a_tilde, paths, hidden_coms }
}

/// Verifies a proof for the statement (`sk`, `msg`) and a minikey of the given length.
pub fn verify(p: &Params, pf: &Proof, sk: &[u8; 32], msg: &[u8; 32], len: usize) -> bool {
    if len != minikey_relation::MINIKEY_LEN && len != minikey_relation::MINIKEY_LEN_SERIES1 {
        return false;
    }
    let lay = layout(p, len, sk);
    let depths = tree_depths(p.tau);
    if pf.corrections.len() != p.tau - 1 || pf.paths.len() != p.tau || pf.a_tilde.len() != p.dmax
        || pf.d.len() != lay.l.div_ceil(64) || pf.corrections.iter().any(|c| c.len() != lay.nw)
        || pf.paths.iter().zip(&depths).any(|(pa, &k)| pa.len() != k)
    {
        return false;
    }
    let mut tr = Transcript::new(p, len, sk, msg, &pf.salt);
    tr.absorb(&pf.h_com);
    for c in &pf.corrections {
        tr.absorb_words(c);
    }
    let r = tr.challenge(b"vole-hash", 2);
    let r = [F(r[0]), F(r[1])];
    tr.absorb(&pf.u_tilde[0].to_le_bytes());
    tr.absorb(&pf.u_tilde[1].to_le_bytes());
    tr.absorb(&pf.h_v);
    tr.absorb_words(&pf.d);
    let chi = F(tr.challenge(b"quicksilver", 1)[0]);
    for a in &pf.a_tilde {
        tr.absorb(&a.0.to_le_bytes());
    }
    let delta = tr.challenge(b"delta", 1)[0];
    let ds = deltas(&depths, delta);

    // Rebuild the trees and the verifier's side of the VOLE.
    let per_tree: Vec<(Vec<Com>, Vec<Vec<u64>>)> = (0..p.tau)
        .into_par_iter()
        .map(|i| {
            let k = depths[i];
            let leaves = ggm_reconstruct(&pf.paths[i], k, ds[i]);
            let coms: Vec<Com> = leaves
                .par_iter()
                .enumerate()
                .map(|(x, s)| if x == ds[i] { pf.hidden_coms[i] } else { leaf_com(&pf.salt, i, x, s) })
                .collect();
            let di = ds[i];
            let (_, mut cols) = convert(k, lay.nw, |y, out| {
                if y == 0 { out.fill(0) } else { expand_leaf(&leaves[y ^ di], out) }
            });
            if i >= 1 {
                for (b, col) in cols.iter_mut().enumerate() {
                    if (di >> b) & 1 == 1 {
                        for (c, x) in col.iter_mut().zip(&pf.corrections[i - 1]) {
                            *c ^= x;
                        }
                    }
                }
            }
            (coms, cols)
        })
        .collect();
    let coms: Vec<Vec<Com>> = per_tree.iter().map(|t| t.0.clone()).collect();
    if hash_coms(&coms) != pf.h_com {
        return false;
    }
    let cols: Vec<Vec<u64>> = per_tree.into_iter().flat_map(|t| t.1).collect();

    // VOLE consistency check.
    let vt: Vec<[u128; 2]> = cols
        .par_iter()
        .enumerate()
        .map(|(gb, c)| {
            let mut h = vole_hash(c, &lay, &r);
            if (delta >> gb) & 1 == 1 {
                h[0] ^= pf.u_tilde[0];
                h[1] ^= pf.u_tilde[1];
            }
            h
        })
        .collect();
    if hash_vtilde(&vt) != pf.h_v {
        return false;
    }

    // Constraint check.
    let rows = columns_to_rows(&cols, lay.l1);
    let dl = F(delta);
    let q: Vec<F> = (0..lay.l).map(|j| if bit(&pf.d, j) { F(rows[j]) + dl } else { F(rows[j]) }).collect();
    let mut delta_pow = [F::ONE; DMAX + 1];
    for i in 1..=DMAX {
        delta_pow[i] = delta_pow[i - 1] * dl;
    }
    let mut ctx = Ctx {
        core: VerifierCore { q: &q, next: 0, dmax: p.dmax, chi, delta_pow, acc: F::ZERO },
        dmax: p.dmax,
        carry_cap: p.carry_cap,
    };
    minikey_relation(&mut ctx, &[], len, sk);
    let mut lhs = ctx.core.acc;
    for j in 0..p.dmax - 1 {
        lhs += delta_pow[j] * mask_elem(&rows, lay.m0 + 128 * j);
    }
    let mut rhs = F::ZERO;
    for (m, a) in pf.a_tilde.iter().enumerate() {
        rhs += *a * delta_pow[m];
    }
    lhs == rhs
}
