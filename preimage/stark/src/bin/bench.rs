//! Benchmark of the hand-written STARK of the preimage relation: proving time, verification time, proof size.
//!
//! Usage: bench [runs] [log_blowup ...]

use std::time::{Duration, Instant};

use minikey_preimage_stark::layout::{p, N, NUM_PUBLIC, WIDTH};
use minikey_preimage_stark::prover::{proof_size, prove, prove_zk, security, verify, verify_zk, Params, Val};
use minikey_preimage_stark::trace;
use minikey_relation::test_minikey;

#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[v.len() / 2]
}

#[derive(Clone, Copy, PartialEq)]
enum Target {
    Conjectured,
    Proven,
}

/// Fewest queries reaching 100 bits under the library's estimate of the given kind.
fn queries_for(base: Params, minikey_len: usize, zk: bool, target: Target) -> Option<Params> {
    let reaches = |q: usize| {
        let (conjectured, proven) = security(&Params { num_queries: q, ..base }, minikey_len, zk);
        (if target == Target::Conjectured { conjectured } else { proven }) >= 100
    };
    // The estimate does not decrease with the number of queries, so bisect.
    let (mut lo, mut hi) = (0, 300);
    if !reaches(hi) {
        return None;
    }
    while hi - lo > 1 {
        let mid = (lo + hi) / 2;
        if reaches(mid) { hi = mid } else { lo = mid }
    }
    Some(Params { num_queries: hi, ..base })
}

struct Measured {
    prove: Duration,
    verify: Duration,
    size: usize,
}

fn measure(minikey: &[u8], msg: &[u8; 32], params: &Params, zk: bool, runs: usize) -> Option<Measured> {
    let mut prove_times = Vec::new();
    let mut verify_times = Vec::new();
    let mut size = 0;
    // One extra run to warm up.
    for _ in 0..=runs {
        if zk {
            let t = Instant::now();
            let (proof, sk) = prove_zk(minikey, msg, params)?;
            prove_times.push(t.elapsed());
            let t = Instant::now();
            assert!(verify_zk(&proof, &sk, msg, minikey.len(), params));
            verify_times.push(t.elapsed());
            size = proof_size(&proof);
        } else {
            let t = Instant::now();
            let (proof, sk) = prove(minikey, msg, params).unwrap();
            prove_times.push(t.elapsed());
            let t = Instant::now();
            assert!(verify(&proof, &sk, msg, minikey.len(), params));
            verify_times.push(t.elapsed());
            size = proof_size(&proof);
        }
    }
    Some(Measured { prove: median(prove_times[1..].to_vec()), verify: median(verify_times[1..].to_vec()), size })
}

fn main() {
    let runs: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(10);
    let mut blowups: Vec<usize> = std::env::args().skip(2).filter_map(|s| s.parse().ok()).collect();
    if blowups.is_empty() {
        blowups = vec![2, 3, 4, 5, 6];
    }
    let threads = if cfg!(feature = "parallel") {
        std::thread::available_parallelism().map_or(1, |n| n.get())
    } else {
        1
    };
    println!("threads: {threads}");
    let minikey = test_minikey(30, 1);
    let msg = [0x42u8; 32];

    println!("trace: {N} rows x {WIDTH} columns ({} cells), {} periodic columns, {NUM_PUBLIC} public values", N * WIDTH, p::NUM);
    let t = Instant::now();
    for _ in 0..runs {
        std::hint::black_box(trace::generate::<Val>(&minikey, &msg).unwrap());
    }
    println!("trace generation: {:.2?}", t.elapsed() / runs as u32);
    println!("times are medians of {runs} runs and include trace generation and proof-of-work grinding");

    for (target, title) in [
        (Target::Conjectured, "100 bits, conjectured soundness"),
        (Target::Proven, "100 bits, proven soundness"),
    ] {
        for zk in [false, true] {
            println!();
            println!("### {title}{}", if zk { ", zero-knowledge" } else { ", not zero-knowledge" });
            println!();
            println!("| blowup | queries | grinding (query + batch) | conjectured | proven | prove | verify | proof size |");
            println!("|---|---|---|---|---|---|---|---|");
            for &log_blowup in &blowups {
                let mut base = Params::new(log_blowup, 1);
                if target == Target::Proven {
                    base.query_pow_bits = 20;
                    base.batch_pow_bits = 20;
                }
                if let Some(bits) = std::env::var("QUERY_POW").ok().and_then(|s| s.parse().ok()) {
                    base.query_pow_bits = bits;
                }
                let Some(params) = queries_for(base, minikey.len(), zk, target) else {
                    println!("| {} | not reachable with up to 300 queries | | | | | | |", 1 << log_blowup);
                    continue;
                };
                let (conj, proven) = security(&params, minikey.len(), zk);
                let Some(m) = measure(&minikey, &msg, &params, zk, runs) else {
                    println!(
                        "| {} | {} | the 128-row trace cannot hide this many queries | | | | | |",
                        1 << log_blowup,
                        params.num_queries
                    );
                    continue;
                };
                println!(
                    "| {} | {} | {} + {} bits | {} | {} | {:.0?} | {:.1?} | {:.0} KB |",
                    1 << log_blowup,
                    params.num_queries,
                    params.query_pow_bits,
                    params.batch_pow_bits,
                    conj,
                    proven,
                    m.prove,
                    m.verify,
                    m.size as f64 / 1024.0,
                );
            }
        }
    }
    let sk = trace::generate::<Val>(&minikey, &msg).unwrap().1;
    println!();
    println!("statement: private key {} bound to digest {}", hex::encode(sk), hex::encode(msg));
}
