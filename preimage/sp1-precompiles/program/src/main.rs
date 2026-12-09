//! SP1 guest: the preimage relation.
//!
//! Private input: the minikey. Public output: the private key it hashes to and the
//! transaction digest the proof is bound to.
#![no_main]
sp1_zkvm::entrypoint!(main);

use sha2::{Digest, Sha256};

pub fn main() {
    let minikey = sp1_zkvm::io::read::<Vec<u8>>();
    let msg = sp1_zkvm::io::read::<[u8; 32]>();

    assert!(minikey.len() == 30 || minikey.len() == 22, "not a valid minikey");
    let sk: [u8; 32] = Sha256::digest(&minikey).into();

    sp1_zkvm::io::commit(&sk);
    sp1_zkvm::io::commit(&msg);
}
