//! SP1 guest: the minikey relation.
//!
//! Private input: the minikey. Public output: the pubkey hash it leads to and the
//! transaction digest the proof is bound to.
#![no_main]
sp1_zkvm::entrypoint!(main);

pub fn main() {
    let minikey = sp1_zkvm::io::read::<Vec<u8>>();
    let msg = sp1_zkvm::io::read::<[u8; 32]>();

    let derived = minikey_relation::derive(&minikey).expect("not a valid minikey");

    sp1_zkvm::io::commit(&derived.h160);
    sp1_zkvm::io::commit(&msg);
}
