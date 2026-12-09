//! SP1 host: proves the minikey relation and reports time and proof size.
//!
//! Run with `SP1_PROVER=cpu cargo run --release --bin minikey-script`.

use std::time::Instant;

use minikey_relation::{derive, test_minikey};
use sp1_sdk::{
    blocking::{ProveRequest, Prover, ProverClient},
    include_elf, Elf, ProvingKey, SP1Stdin,
};

const ELF: Elf = include_elf!("minikey-program");

fn main() {
    sp1_sdk::utils::setup_logger();

    let minikey = test_minikey(30, 1);
    let msg = [0x42u8; 32];
    let expected = derive(&minikey).unwrap().h160;

    let client = ProverClient::from_env();
    let mut stdin = SP1Stdin::new();
    stdin.write(&minikey);
    stdin.write(&msg);

    let (_, report) = client.execute(ELF, stdin.clone()).run().expect("execution failed");
    println!("cycles: {}", report.total_instruction_count());

    let pk = client.setup(ELF).expect("failed to setup elf");

    let start = Instant::now();
    let mut proof = client.prove(&pk, stdin).run().expect("failed to generate proof");
    println!("prove: {:?}", start.elapsed());

    let start = Instant::now();
    client.verify(&proof, pk.verifying_key(), None).expect("failed to verify proof");
    println!("verify: {:?}", start.elapsed());

    let h160 = proof.public_values.read::<[u8; 20]>();
    let bound_msg = proof.public_values.read::<[u8; 32]>();
    assert_eq!(h160, expected);
    assert_eq!(bound_msg, msg);

    proof.save("proof.bin").expect("failed to save proof");
    println!("proof size: {} bytes", std::fs::metadata("proof.bin").unwrap().len());
}
