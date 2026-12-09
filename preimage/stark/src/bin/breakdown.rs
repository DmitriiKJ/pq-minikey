//! Prints what the proof is made of, in bytes.
//!
//! Usage: breakdown [log_blowup] [queries]

use minikey_relation::test_minikey;
use minikey_preimage_stark::prover::{proof_size, prove, prove_zk, Params};

fn main() {
    let log_blowup: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(3);
    let queries: usize = std::env::args().nth(2).and_then(|s| s.parse().ok()).unwrap_or(29);
    let minikey = test_minikey(30, 1);
    let msg = [0x42u8; 32];
    let params = Params::new(log_blowup, queries);
    macro_rules! breakdown {
        ($name:expr, $proof:expr, $fri:expr, $extra:expr) => {{
            let p = $proof;
            let f = $fri(&p);
            println!("{}: total {}", $name, proof_size(&p));
            println!("  commitments            {}", proof_size(&p.commitments));
            println!("  out-of-domain values   {}", proof_size(&p.opened_values));
            println!("  hiding extra openings  {}", $extra(&p));
            println!("  fri commit-phase roots {}", proof_size(&f.commit_phase_commits));
            println!("  fri input openings     {}", proof_size(&f.input_openings));
            for (i, batch) in f.input_openings.iter().enumerate() {
                println!("    batch {i}: {} bytes", proof_size(batch));
            }
            println!("  fri commit-phase opens {}", proof_size(&f.commit_phase_openings));
            println!("  fri final poly         {}", proof_size(&f.final_poly));
        }};
    }
    breakdown!("no ZK", prove(&minikey, &msg, &params).unwrap().0, |p: &minikey_preimage_stark::prover::Proof| p.opening_proof.clone(), |_| 0);
    breakdown!(
        "ZK",
        prove_zk(&minikey, &msg, &params).unwrap().0,
        |p: &minikey_preimage_stark::prover::ZkProof| p.opening_proof.1.clone(),
        |p: &minikey_preimage_stark::prover::ZkProof| proof_size(&p.opening_proof.0)
    );
}
