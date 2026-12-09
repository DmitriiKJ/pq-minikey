//! Generates the fixed-base table `2^i * G`, i = 0..256, as little-endian 32-bit words
//! (x then y), the layout the elliptic-curve precompile works with.

use std::fmt::Write;

use k256::elliptic_curve::group::Group;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::ProjectivePoint;

fn main() {
    let mut out = String::from("pub static POWERS_OF_G: [[[u32; 8]; 2]; 256] = [\n");
    let mut point = ProjectivePoint::generator();
    for _ in 0..256 {
        let encoded = point.to_affine().to_encoded_point(false);
        let words = |be: &[u8]| -> Vec<u32> {
            be.rchunks(4).map(|c| u32::from_be_bytes(c.try_into().unwrap())).collect()
        };
        writeln!(
            out,
            "    [{:?}, {:?}],",
            words(encoded.x().unwrap()),
            words(encoded.y().unwrap())
        )
        .unwrap();
        point = point.double();
    }
    out.push_str("];\n");

    let dir = std::env::var("OUT_DIR").unwrap();
    std::fs::write(format!("{dir}/table.rs"), out).unwrap();
    println!("cargo:rerun-if-changed=build.rs");
}
