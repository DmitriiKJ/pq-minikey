//! Ligero (Ligetron) guest built on the SDK's native gadgets: SHA-256 and secp256k1 run as
//! field-level circuits, and only RIPEMD-160 is ordinary WebAssembly.
//!
//! Arguments:
//!     [1]: <str> minikey (private)
//!     [2]: <hex> h160 of the output being spent
//!     [3]: <hex> digest of the spending transaction

use ligetron::api::*;
use ligetron::bn254fr::{assert_equal_u32, land_all, lnot};
use ligetron::bn254fr_bigint::Bn254FrBigint;
use ligetron::ecc::curves::{Secp256k1, Secp256k1Scalar};
use ligetron::ecc::AffineCurve;
use ligetron::fail_with_message;
use ligetron::ff::FieldElement;
use ligetron::sha2::sha256;
use ripemd::{Digest, Ripemd160};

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
    if (minikey.len() != 30 && minikey.len() != 22) || h160.len() != 20 || msg.len() != 32 {
        fail_with_message!(b"Invalid input size");
    }

    // sk = SHA256(minikey), required to lie in [1, n-1].
    let sk_bytes = sha256(minikey);
    let mut order = Bn254FrBigint::new();
    order.set_bytes_big(Secp256k1::ORDER_BE);
    let mut sk_int = Bn254FrBigint::new();
    sk_int.set_bytes_big(&sk_bytes);
    let not_zero = lnot(&sk_int.eqz());
    let below_order = Bn254FrBigint::lt(&sk_int, &order);
    assert_equal_u32(&land_all(&[&not_zero, &below_order]), 1);
    let sk = FieldElement::<Secp256k1Scalar>::from_bigint(sk_int, false);

    // P = sk * G
    let curve = Secp256k1::default();
    let p = curve.scalar_mul_generator(&sk);
    p.reduce();

    // h160 = RIPEMD160(SHA256(0x04 || x || y))
    let mut pubkey = [0u8; 65];
    pubkey[0] = 0x04;
    p.x.export_bytes_big(&mut pubkey[1..33]);
    p.y.export_bytes_big(&mut pubkey[33..65]);
    let digest: [u8; 20] = Ripemd160::digest(sha256(&pubkey)).into();

    for i in 0..20 {
        assert_one(digest[i] == h160[i]);
    }
}
