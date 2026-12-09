//! Hand-written STARK (AIR) for the preimage relation:
//!
//! "I know a minikey such that SHA256(minikey) = sk", for a public private key `sk`,
//! bound to a transaction digest.

pub mod air;
pub mod layout;
pub mod prover;
pub mod trace;

#[cfg(test)]
mod tests {
    use minikey_relation::test_minikey;
    use p3_air::check_constraints;
    use p3_koala_bear::KoalaBear;

    use crate::air::PreimageAir;
    use crate::prover::{prove, verify, Params};
    use crate::trace::{generate, public_values};

    type F = KoalaBear;

    fn check(minikey: &[u8]) {
        let msg = [0x5au8; 32];
        let air = PreimageAir::<F>::new(minikey.len());
        let (trace, sk) = generate::<F>(minikey, &msg).unwrap();
        assert_eq!(sk, minikey_relation::derive(minikey).unwrap().sk);
        check_constraints(&air, &trace, &public_values::<F>(&sk, &msg));
    }

    #[test]
    fn constraints_hold() {
        check(b"S6c56bnXQiBjk9mqSYE7ykVQ7NzrRy");
        check(&test_minikey(22, 1));
        for seed in 2..6 {
            check(&test_minikey(30, seed));
        }
    }

    #[test]
    fn prove_and_verify() {
        let minikey = b"S6c56bnXQiBjk9mqSYE7ykVQ7NzrRy";
        let msg = [7u8; 32];
        // Few queries: this checks the plumbing, not the security level.
        let params = Params { query_pow_bits: 1, batch_pow_bits: 1, log_final_poly_len: 0, ..Params::new(2, 4) };
        let (proof, sk) = prove(minikey, &msg, &params).unwrap();
        assert!(verify(&proof, &sk, &msg, 30, &params));

        // The proof is bound to the transaction digest, to the key and to the format.
        let mut other_msg = msg;
        other_msg[31] ^= 1;
        assert!(!verify(&proof, &sk, &other_msg, 30, &params));
        for byte in [0, 13, 31] {
            let mut other_sk = sk;
            other_sk[byte] ^= 1;
            assert!(!verify(&proof, &other_sk, &msg, 30, &params));
        }
        assert!(!verify(&proof, &sk, &msg, 22, &params));
    }

    #[test]
    fn prove_and_verify_series1_length() {
        let minikey = test_minikey(22, 3);
        let msg = [9u8; 32];
        let params = Params { query_pow_bits: 1, batch_pow_bits: 1, log_final_poly_len: 0, ..Params::new(2, 4) };
        let (proof, sk) = prove(&minikey, &msg, &params).unwrap();
        assert!(verify(&proof, &sk, &msg, 22, &params));
        let mut other_msg = msg;
        other_msg[0] ^= 0x80;
        assert!(!verify(&proof, &sk, &other_msg, 22, &params));
        let mut other_sk = sk;
        other_sk[5] ^= 4;
        assert!(!verify(&proof, &other_sk, &msg, 22, &params));
    }

    #[test]
    fn invalid_length_is_refused() {
        assert!(generate::<F>(b"too short", &[0; 32]).is_none());
    }
}
