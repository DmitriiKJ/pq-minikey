//! Prints what the proof is made of, in bytes.
//!
//! Usage: breakdown [log_blowup] [queries]

use minikey_relation::test_minikey;
use minikey_preimage_stark::prover::{proof_size, prove, Params};

fn main() {
    let log_blowup: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(3);
    let queries: usize = std::env::args().nth(2).and_then(|s| s.parse().ok()).unwrap_or(29);
    let minikey = test_minikey(30, 1);
    let msg = [0x42u8; 32];
    let params = Params::new(log_blowup, queries);
    let proof = prove(&minikey, &msg, &params).unwrap().0;
    let (hiding, fri) = &proof.opening_proof;
    println!("total {}", proof_size(&proof));
    println!("  commitments            {}", proof_size(&proof.commitments));
    println!("  out-of-domain values   {}", proof_size(&proof.opened_values));
    println!("  hiding extra openings  {}", proof_size(hiding));
    println!("  fri commit-phase roots {}", proof_size(&fri.commit_phase_commits));
    println!("  fri input openings     {}", proof_size(&fri.input_openings));
    for (i, batch) in fri.input_openings.iter().enumerate() {
        println!("    batch {i}: {} bytes", proof_size(batch));
    }
    println!("  fri commit-phase opens {}", proof_size(&fri.commit_phase_openings));
    println!("  fri final poly         {}", proof_size(&fri.final_poly));
}
