//! Benchmark of the VOLE-in-the-head prover of the preimage relation.
//!
//! Usage: bench [runs] [tau,dmax,carry_cap ...]
//! With no configuration: tau in {8, 10, 11, 16, 22} at degree 6, plus the plain
//! QuickSilver circuit (degree 3) at tau 16 for reference.

use std::time::{Duration, Instant};

use minikey_preimage_voleith::vole::tree_depths;
use minikey_preimage_voleith::{layout, prove, verify, Params};
use minikey_relation::test_minikey;

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[v.len() / 2]
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let runs: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(11);
    let mut cfgs: Vec<Params> = args
        .iter()
        .skip(2)
        .filter_map(|s| {
            let v: Vec<usize> = s.split(',').filter_map(|x| x.parse().ok()).collect();
            (v.len() == 3).then(|| Params { tau: v[0], dmax: v[1], carry_cap: v[2] })
        })
        .collect();
    if cfgs.is_empty() {
        cfgs = vec![
            Params { tau: 8, dmax: 6, carry_cap: 3 },
            Params { tau: 10, dmax: 6, carry_cap: 3 },
            Params::SMALL,
            Params::FAST,
            Params { tau: 22, dmax: 6, carry_cap: 3 },
            Params { tau: 16, dmax: 3, carry_cap: 2 },
        ];
    }
    let minikey = test_minikey(30, 1);
    let msg = [0x42u8; 32];
    println!("threads: {}", rayon::current_num_threads());
    println!("times are medians of {runs} runs after one warm-up; 128-bit target (FAEST-style parameters)");
    println!();
    println!("| trees | leaves per tree | degree | committed bits | constraints | prove | verify | proof size |");
    println!("|---|---|---|---|---|---|---|---|");
    let mut sk = [0u8; 32];
    for p in cfgs {
        let (mut pt, mut vt, mut size) = (vec![], vec![], 0);
        for _ in 0..=runs {
            let t = Instant::now();
            let (pf, s) = prove(&p, &minikey, &msg).unwrap();
            pt.push(t.elapsed());
            sk = s;
            size = pf.to_bytes(&layout(&p, minikey.len(), &sk)).len();
            let t = Instant::now();
            assert!(verify(&p, &pf, &sk, &msg, minikey.len()));
            vt.push(t.elapsed());
        }
        let lay = layout(&p, minikey.len(), &sk);
        let k = *tree_depths(p.tau).iter().max().unwrap();
        println!(
            "| {} | 2^{k} | {} | {} | {} | {:.1?} | {:.1?} | {:.1} KB |",
            p.tau, p.dmax, lay.l, lay.n_constraints,
            median(pt[1..].to_vec()), median(vt[1..].to_vec()), size as f64 / 1024.0
        );
    }
    println!();
    println!("statement: private key {} bound to digest {}", hex::encode(sk), hex::encode(msg));
}
