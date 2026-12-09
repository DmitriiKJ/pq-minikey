//! Preimage relation as a Cairo executable.
//!
//! Private argument: the minikey bytes.
//! Public output:    the private key `sk = SHA256(minikey)` and the 256-bit transaction digest.

mod hash;

use hash::sha256;

pub fn private_key(minikey: Span<u8>) -> u256 {
    assert(minikey.len() == 30 || minikey.len() == 22, 'bad minikey length');

    let w = sha256(minikey);
    let w = w.span();
    let high: u128 = (*w[0]).into() * 0x1000000000000000000000000
        + (*w[1]).into() * 0x10000000000000000
        + (*w[2]).into() * 0x100000000
        + (*w[3]).into();
    let low: u128 = (*w[4]).into() * 0x1000000000000000000000000
        + (*w[5]).into() * 0x10000000000000000
        + (*w[6]).into() * 0x100000000
        + (*w[7]).into();
    u256 { low, high }
}

#[executable]
fn main(minikey: Array<u8>, msg: u256) -> (u256, u256) {
    (private_key(minikey.span()), msg)
}
