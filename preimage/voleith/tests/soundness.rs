//! Completeness, binding and soundness checks of the VOLE-in-the-head prover.

use minikey_preimage_voleith::circuit::{minikey_relation, Core, Ctx};
use minikey_preimage_voleith::{layout, prove, prove_with_witness, verify, witness, Params, Proof};
use minikey_relation::{derive, test_minikey};

const WIKI: &[u8] = b"S6c56bnXQiBjk9mqSYE7ykVQ7NzrRy";
const PARAMS: [Params; 2] = [Params::FAST, Params::SMALL];

fn sk_of(m: &[u8]) -> [u8; 32] {
    derive(m).unwrap().sk
}

#[test]
fn circuit_matches_reference() {
    for len in [30, 22] {
        for seed in 0..20 {
            let mk = test_minikey(len, seed);
            let (_, _, ok) = witness(&Params::FAST, &mk, len, &sk_of(&mk));
            assert!(ok, "circuit rejects an honest minikey");
            let mut sk = sk_of(&mk);
            sk[seed as usize % 32] ^= 1 << (seed % 8);
            assert!(!witness(&Params::FAST, &mk, len, &sk).2, "circuit accepts a wrong sk");
        }
    }
}

#[test]
fn honest_proofs_verify() {
    for p in PARAMS {
        for mk in [WIKI.to_vec(), test_minikey(22, 3)] {
            let msg = [0x42u8; 32];
            let (pf, sk) = prove(&p, &mk, &msg).unwrap();
            assert_eq!(sk, sk_of(&mk));
            assert!(verify(&p, &pf, &sk, &msg, mk.len()), "{p:?}, length {}", mk.len());
        }
    }
}

#[test]
fn proof_is_bound_to_statement() {
    for p in PARAMS {
        let msg = [0x42u8; 32];
        let (pf, sk) = prove(&p, WIKI, &msg).unwrap();
        for i in [0, 17, 31] {
            let mut m = msg;
            m[i] ^= 0x01;
            assert!(!verify(&p, &pf, &sk, &m, 30), "accepted for another msg");
            let mut s = sk;
            s[i] ^= 0x80;
            assert!(!verify(&p, &pf, &s, &msg, 30), "accepted for another sk");
        }
        assert!(!verify(&p, &pf, &sk, &msg, 22), "accepted for another length");
        // A different minikey proves its own sk, not this one.
        let other = test_minikey(30, 9);
        let (pf2, _) = prove(&p, &other, &msg).unwrap();
        assert!(!verify(&p, &pf2, &sk, &msg, 30));
        // Another parameter set does not accept it.
        let q = if p.tau == 16 { Params::SMALL } else { Params::FAST };
        assert!(!verify(&q, &pf, &sk, &msg, 30));
    }
}

#[test]
fn prover_refuses_bad_inputs() {
    assert!(prove(&Params::FAST, b"S123", &[0; 32]).is_none());
}

/// Evaluates the constraints on a given assignment of the committed bits.
struct Check<'a> {
    w: &'a [bool],
    next: usize,
    violated: usize,
}
impl Core for Check<'_> {
    type P = (u8, bool);
    fn deg(&self, p: &Self::P) -> usize { p.0 as usize }
    fn xor(&mut self, a: &Self::P, b: &Self::P) -> Self::P { (a.0.max(b.0), a.1 ^ b.1) }
    fn not(&mut self, a: &Self::P) -> Self::P { (a.0, !a.1) }
    fn mul(&mut self, a: &Self::P, b: &Self::P) -> Self::P { (a.0 + b.0, a.1 & b.1) }
    fn input(&mut self, _: bool) -> Self::P {
        self.next += 1;
        (1, self.w[self.next - 1])
    }
    fn commit(&mut self, a: &Self::P) -> Self::P {
        let n = self.input(false);
        if n.1 != a.1 { self.violated += 1; }
        n
    }
    fn assert_zero(&mut self, a: &Self::P) {
        if a.1 { self.violated += 1; }
    }
}

fn violations(p: &Params, w: &[bool], sk: &[u8; 32]) -> usize {
    let mut ctx = Ctx { core: Check { w, next: 0, violated: 0 }, dmax: p.dmax, carry_cap: p.carry_cap };
    minikey_relation(&mut ctx, &[], 30, sk);
    assert_eq!(ctx.core.next, w.len());
    ctx.core.violated
}

/// Every committed bit is constrained: flipping any one of them breaks a constraint
/// (for a minikey bit, the output constraints).
#[test]
fn every_committed_bit_is_constrained() {
    for p in PARAMS {
        let sk = sk_of(WIKI);
        let (w, _, ok) = witness(&p, WIKI, 30, &sk);
        assert!(ok);
        assert_eq!(violations(&p, &w, &sk), 0);
        for j in 0..w.len() {
            let mut bad = w.clone();
            bad[j] ^= true;
            assert!(violations(&p, &bad, &sk) > 0, "bit {j} of {} is unconstrained ({p:?})", w.len());
        }
    }
}

/// The verifier rejects proofs made from unsatisfying assignments (sampled bits).
#[test]
fn cheating_witness_is_rejected() {
    let msg = [3u8; 32];
    for p in PARAMS {
        let sk = sk_of(WIKI);
        let (w, _, _) = witness(&p, WIKI, 30, &sk);
        let n = w.len();
        let mut picks = vec![0, 1, 239, 240, n / 2, n - 2, n - 1];
        let mut state = 12345u64;
        for _ in 0..25 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            picks.push((state >> 33) as usize % n);
        }
        let honest = prove_with_witness(&p, WIKI, &sk, &msg, w.clone());
        assert!(verify(&p, &honest, &sk, &msg, 30));
        for j in picks {
            let mut bad = w.clone();
            bad[j] ^= true;
            let pf = prove_with_witness(&p, WIKI, &sk, &msg, bad);
            assert!(!verify(&p, &pf, &sk, &msg, 30), "flipped bit {j} accepted");
        }
    }
}

fn clone(p: &Proof) -> Proof {
    Proof {
        salt: p.salt, h_com: p.h_com, corrections: p.corrections.clone(), u_tilde: p.u_tilde,
        h_v: p.h_v, d: p.d.clone(), a_tilde: p.a_tilde.clone(), paths: p.paths.clone(),
        hidden_coms: p.hidden_coms.clone(),
    }
}

#[test]
fn tampered_proofs_are_rejected() {
    let p = Params::FAST;
    let msg = [7u8; 32];
    let (pf, sk) = prove(&p, WIKI, &msg).unwrap();
    let tamper: Vec<(&str, Box<dyn Fn(&mut Proof)>)> = vec![
        ("salt", Box::new(|q| q.salt[0] ^= 1)),
        ("leaf commitment hash", Box::new(|q| q.h_com[5] ^= 1)),
        ("correction", Box::new(|q| q.corrections[3][7] ^= 1 << 9)),
        ("VOLE check u", Box::new(|q| q.u_tilde[1] ^= 1)),
        ("VOLE check V", Box::new(|q| q.h_v[0] ^= 1)),
        ("masked witness", Box::new(|q| q.d[10] ^= 1 << 3)),
        ("QuickSilver coefficient", Box::new(|q| q.a_tilde[2].0 ^= 1)),
        ("co-path seed", Box::new(|q| q.paths[4][2][0] ^= 1)),
        ("hidden leaf commitment", Box::new(|q| q.hidden_coms[8][0] ^= 1)),
    ];
    for (what, f) in tamper {
        let mut q = clone(&pf);
        f(&mut q);
        assert!(!verify(&p, &q, &sk, &msg, 30), "tampered {what} accepted");
    }
}

#[test]
fn serialisation_round_trip() {
    for p in PARAMS {
        let msg = [9u8; 32];
        let (pf, sk) = prove(&p, WIKI, &msg).unwrap();
        let lay = layout(&p, 30, &sk);
        let bytes = pf.to_bytes(&lay);
        assert_eq!(bytes.len(), pf.size(&lay));
        let back = Proof::from_bytes(&p, &lay, &bytes).unwrap();
        assert!(verify(&p, &back, &sk, &msg, 30));
        assert!(Proof::from_bytes(&p, &lay, &bytes[..bytes.len() - 1]).is_none());
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(Proof::from_bytes(&p, &lay, &longer).is_none());
    }
}
