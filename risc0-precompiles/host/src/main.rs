//! RISC Zero host: proves the minikey relation and reports time and proof size.
//!
//! Run with `RISC0_DEV_MODE=0 cargo run --release`.

use std::time::Instant;

use methods::{MINIKEY_GUEST_ELF, MINIKEY_GUEST_ID};
use minikey_relation::{derive, test_minikey};
use risc0_zkvm::{default_prover, ExecutorEnv, ProverOpts};

fn main() {
    let minikey = test_minikey(30, 1);
    let msg = [0x42u8; 32];
    let expected = derive(&minikey).unwrap().h160;
    let mut padded = [0u8; 32];
    padded[..minikey.len()].copy_from_slice(&minikey);

    let env = ExecutorEnv::builder()
        .write_slice(&[minikey.len() as u32])
        .write_slice(&padded)
        .write_slice(&msg)
        .build()
        .unwrap();

    let start = Instant::now();
    let info = default_prover()
        .prove_with_opts(env, MINIKEY_GUEST_ELF, &ProverOpts::default())
        .expect("proving failed");
    println!("prove: {:?}", start.elapsed());
    // `total_cycles` is padded to the segment size (a power of two); `user_cycles` is what
    // the guest executed and is the figure comparable with other zkVMs.
    println!("cycles: {} (padded: {})", info.stats.user_cycles, info.stats.total_cycles);

    let receipt = info.receipt;
    let start = Instant::now();
    receipt.verify(MINIKEY_GUEST_ID).expect("verification failed");
    println!("verify: {:?}", start.elapsed());

    let (h160, bound_msg) = receipt.journal.bytes.split_at(20);
    assert_eq!(h160, expected);
    assert_eq!(bound_msg, msg);

    println!("proof size: {} bytes", bincode::serialize(&receipt).unwrap().len());
}
