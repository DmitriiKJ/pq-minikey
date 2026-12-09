//! Prints the test statement the benchmarks use: `minikey h160 sk`, all but the minikey in hex.
//!
//! Usage: `cargo run -p minikey-relation --example statement [len] [seed]`

use minikey_relation::{derive, test_minikey};

fn main() {
    let mut args = std::env::args().skip(1);
    let len: usize = args.next().map(|s| s.parse().unwrap()).unwrap_or(30);
    let seed: u64 = args.next().map(|s| s.parse().unwrap()).unwrap_or(1);
    let minikey = test_minikey(len, seed);
    let d = derive(&minikey).unwrap();
    println!("{} {} {}", String::from_utf8(minikey).unwrap(), hex::encode(d.h160), hex::encode(d.sk));
}
