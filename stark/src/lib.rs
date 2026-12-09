//! Hand-written STARK (AIR) for the minikey relation:
//!
//! "I know a minikey such that RIPEMD160(SHA256(pubkey(SHA256(minikey)))) = h160",
//! bound to a transaction digest.

pub mod air;
pub mod consts;
pub mod ec;
pub mod layout;
pub mod periodic;
pub mod prover;
pub mod trace;

#[cfg(test)]
mod tests {
    use minikey_relation::{derive, test_minikey};
    use p3_air::check_constraints;
    use p3_koala_bear::KoalaBear;

    use crate::air::MinikeyAir;
    use crate::trace::{generate, public_values};

    type F = KoalaBear;

    fn check(minikey: &[u8]) {
        let msg = [0x5au8; 32];
        let air = MinikeyAir::<F>::new(minikey.len());
        let (trace, h160) = generate::<F>(minikey, &msg).unwrap();
        assert_eq!(h160, derive(minikey).unwrap().h160);
        check_constraints(&air, &trace, &public_values::<F>(&h160, &msg));
    }

    #[test]
    fn constraints_hold_wiki_vector() {
        check(b"S6c56bnXQiBjk9mqSYE7ykVQ7NzrRy");
    }

    #[test]
    fn prove_and_verify() {
        use crate::prover::{prove, verify, Params};
        let minikey = b"S6c56bnXQiBjk9mqSYE7ykVQ7NzrRy";
        let msg = [7u8; 32];
        // Few queries: this checks the plumbing, not the security level.
        let params = Params { query_pow_bits: 1, batch_pow_bits: 1, log_final_poly_len: 0, ..Params::new(2, 4) };
        let (proof, h160) = prove(minikey, &msg, &params).unwrap();
        assert!(verify(&proof, &h160, &msg, 30, &params));

        // The proof is bound to the transaction digest and to the address.
        let mut other_msg = msg;
        other_msg[31] ^= 1;
        assert!(!verify(&proof, &h160, &other_msg, 30, &params));
        let mut other_h160 = h160;
        other_h160[0] ^= 1;
        assert!(!verify(&proof, &other_h160, &msg, 30, &params));
        // ... and to the key format.
        assert!(!verify(&proof, &h160, &msg, 22, &params));
    }

    #[test]
    fn prove_and_verify_series1_length() {
        use crate::prover::{prove, verify, Params};
        let minikey = test_minikey(22, 3);
        let msg = [9u8; 32];
        let params = Params { query_pow_bits: 1, batch_pow_bits: 1, log_final_poly_len: 0, ..Params::new(2, 4) };
        let (proof, h160) = prove(&minikey, &msg, &params).unwrap();
        assert!(verify(&proof, &h160, &msg, 22, &params));
        let mut other_msg = msg;
        other_msg[0] ^= 0x80;
        assert!(!verify(&proof, &h160, &other_msg, 22, &params));
    }

    #[test]
    fn constraints_hold_series1_length() {
        check(&test_minikey(22, 1));
    }
}
