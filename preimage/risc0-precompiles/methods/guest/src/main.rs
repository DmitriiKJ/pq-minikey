//! RISC Zero guest: the preimage relation.
//!
//! Private input: the minikey. Journal: the private key it hashes to and the transaction
//! digest the proof is bound to.

use risc0_zkvm::guest::env;
use sha2::{Digest, Sha256};

fn main() {
    let minikey: Vec<u8> = env::read();
    let msg: [u8; 32] = env::read();

    assert!(minikey.len() == 30 || minikey.len() == 22, "not a valid minikey");
    let sk: [u8; 32] = Sha256::digest(&minikey).into();

    env::commit(&(sk, msg));
}
