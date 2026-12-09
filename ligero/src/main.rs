//! Ligero (Ligetron) guest: the minikey relation compiled to WebAssembly.
//!
//! Arguments:
//!     [1]: <str> minikey (private)
//!     [2]: <hex> h160 of the output being spent
//!     [3]: <hex> digest of the spending transaction

use ligetron::api::*;
use ligetron::fail_with_message;

fn main() {
    let args = get_args();
    if args.len() != 4 {
        fail_with_message!(b"Expect 3 arguments (minikey, h160, msg)");
    }
    // A `str` argument arrives with its terminating NUL. Drop it by length: the bytes are
    // witness values, and the VM cannot branch on them.
    let minikey = args.get_as_bytes(1);
    let minikey = &minikey[..minikey.len() - 1];
    let h160 = args.get_as_bytes(2);
    let msg = args.get_as_bytes(3);
    if h160.len() != 20 || msg.len() != 32 {
        fail_with_message!(b"Invalid public input size");
    }

    let derived = match minikey_relation::derive(minikey) {
        Ok(d) => d,
        Err(_) => fail_with_message!(b"Invalid minikey"),
    };
    for i in 0..20 {
        assert_one(derived.h160[i] == h160[i]);
    }
}
