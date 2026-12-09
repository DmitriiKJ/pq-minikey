//! Ligero (Ligetron) guest: the preimage relation with the SHA-256 gadget of the SDK.
//!
//! Arguments:
//!     [1]: <str> minikey (private)
//!     [2]: <hex> private key the minikey hashes to
//!     [3]: <hex> digest of the spending transaction

use ligetron::api::*;
use ligetron::fail_with_message;
use ligetron::sha2::sha256;

fn main() {
    let args = get_args();
    if args.len() != 4 {
        fail_with_message!(b"Expect 3 arguments (minikey, sk, msg)");
    }
    // A `str` argument arrives with its terminating NUL. Drop it by length: the bytes are
    // witness values, and the VM cannot branch on them.
    let minikey = args.get_as_bytes(1);
    let minikey = &minikey[..minikey.len() - 1];
    let sk = args.get_as_bytes(2);
    let msg = args.get_as_bytes(3);
    if (minikey.len() != 30 && minikey.len() != 22) || sk.len() != 32 || msg.len() != 32 {
        fail_with_message!(b"Invalid input size");
    }

    let digest = sha256(minikey);
    for i in 0..32 {
        assert_one(digest[i] == sk[i]);
    }
}
