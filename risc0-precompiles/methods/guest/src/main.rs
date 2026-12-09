//! RISC Zero guest: the minikey relation.
//!
//! Private input: the minikey. Journal: the pubkey hash it leads to and the transaction
//! digest the proof is bound to.

use risc0_zkvm::guest::env;

fn main() {
    let minikey: Vec<u8> = env::read();
    let msg: [u8; 32] = env::read();

    let derived = minikey_relation::derive(&minikey).expect("not a valid minikey");

    env::commit(&(derived.h160, msg));
}
