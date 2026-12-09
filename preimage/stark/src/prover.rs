//! Proving and verification. The STARK configuration is the one of the full relation
//! (KoalaBear, Poseidon2 Merkle trees, FRI).

pub use minikey_stark::prover::{proof_size, Params, Proof, Val};

use crate::air::PreimageAir;
use crate::layout::LOG_N;
use crate::trace;

/// Security estimates of the library for this AIR: (conjectured bits, proven bits).
pub fn security(params: &Params, minikey_len: usize) -> (usize, usize) {
    params.security_for(&PreimageAir::<Val>::new(minikey_len), LOG_N)
}

/// Proves in zero knowledge that the prover knows a minikey whose SHA-256 is a private
/// key, bound to `msg`. Returns the proof and the private key it is about.
///
/// Returns `None` for an invalid minikey length, and when the parameters ask for more
/// queries than the 128-row trace can hide (the hiding commitment masks a bounded number
/// of openings).
pub fn prove(minikey: &[u8], msg: &[u8; 32], params: &Params) -> Option<(Proof, [u8; 32])> {
    let air = PreimageAir::<Val>::new(minikey.len());
    let (trace, sk) = trace::generate::<Val>(minikey, msg)?;
    let public = trace::public_values::<Val>(&sk, msg);
    let proof = p3_uni_stark::prove(&params.config(), &air, trace, &public).ok()?;
    Some((proof, sk))
}

/// Verifies a proof for the statement (`sk`, `msg`) and a minikey of the given length.
pub fn verify(proof: &Proof, sk: &[u8; 32], msg: &[u8; 32], minikey_len: usize, params: &Params) -> bool {
    if !trace::is_valid_length(minikey_len) {
        return false;
    }
    let air = PreimageAir::<Val>::new(minikey_len);
    let public = trace::public_values::<Val>(sk, msg);
    p3_uni_stark::verify(&params.config(), &air, proof, &public).is_ok()
}
