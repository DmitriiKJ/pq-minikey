//! Generates the fixed-base table for `sk * G`.
//!
//! The scalar is cut into windows of `WINDOW_BITS` bits. Entry `d` of window `w` is
//!
//!     d * 2^(WINDOW_BITS * w) * G + B_w
//!
//! where the offsets `B_w` are multiples of a point `H` that add up to the identity:
//! `B_w = 2^w * H` for every window but the last, and `B_last = -(2^last - 1) * H`. With the
//! offsets no entry and no partial sum is the identity, so the circuit can use the plain
//! chord formula, and the sum over all windows is exactly `sk * G`.
//!
//! `H` is derived by hashing, so nobody knows its discrete logarithm to the base `G`.
//!
//! Output: for every window, `2^bits` points, each as x then y, 32 bytes little-endian.

use k256::elliptic_curve::group::Group;
use k256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use k256::{AffinePoint, EncodedPoint, ProjectivePoint};
use sha2::{Digest, Sha256};

const WINDOW_BITS: usize = 7;
const SCALAR_BITS: usize = 256;

/// First valid x coordinate among SHA256(tag || counter), with the even y.
fn offset_base() -> ProjectivePoint {
    for counter in 0u32.. {
        let mut h = Sha256::new();
        h.update(b"minikey fixed-base offset");
        h.update(counter.to_be_bytes());
        let mut bytes = [0u8; 33];
        bytes[0] = 0x02;
        bytes[1..].copy_from_slice(&h.finalize());
        if let Ok(encoded) = EncodedPoint::from_bytes(bytes) {
            if let Some(point) = Option::<AffinePoint>::from(AffinePoint::from_encoded_point(&encoded)) {
                return point.into();
            }
        }
    }
    unreachable!()
}

fn main() {
    let windows = SCALAR_BITS.div_ceil(WINDOW_BITS);
    let h = offset_base();

    let mut out = Vec::new();
    let mut base = ProjectivePoint::GENERATOR; // 2^(WINDOW_BITS * w) * G
    let mut offset = h; // 2^w * H
    let mut offsets_so_far = ProjectivePoint::IDENTITY;
    for w in 0..windows {
        let bits = WINDOW_BITS.min(SCALAR_BITS - w * WINDOW_BITS);
        let b = if w + 1 < windows { offset } else { -offsets_so_far };
        let mut entry = b;
        for _ in 0..1usize << bits {
            assert!(!bool::from(entry.is_identity()));
            let encoded = entry.to_affine().to_encoded_point(false);
            for coordinate in [encoded.x().unwrap(), encoded.y().unwrap()] {
                out.extend(coordinate.iter().rev());
            }
            entry += base;
        }
        offsets_so_far += b;
        offset = offset.double();
        for _ in 0..bits {
            base = base.double();
        }
    }

    let dir = std::env::var("OUT_DIR").unwrap();
    std::fs::write(format!("{dir}/table.bin"), out).unwrap();
    std::fs::write(
        format!("{dir}/table.rs"),
        format!(
            "const WINDOW_BITS: usize = {WINDOW_BITS};\n\
             static TABLE: &[u8] = include_bytes!(concat!(env!(\"OUT_DIR\"), \"/table.bin\"));\n"
        ),
    )
    .unwrap();
    println!("cargo:rerun-if-changed=build.rs");
}
