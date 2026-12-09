//! STARK configuration, proving and verification.
//!
//! Field: KoalaBear (p = 2^31 - 2^24 + 1) with a degree-4 extension for challenges.
//! Commitments: Merkle trees over Poseidon2, FRI as the low-degree test.

use minikey_relation::Error as RelationError;
use p3_air::symbolic::{AirLayout, SymbolicAirBuilder};
use p3_air::Air;
use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DFTSmallBatch;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::extension::BinomialExtensionField;
use p3_field::{Field, PrimeCharacteristicRing};
use p3_fri::{FriParameters, HidingFriPcs, TwoAdicFriPcs};
use p3_koala_bear::{
    default_koalabear_poseidon2_16, default_koalabear_poseidon2_24, KoalaBear, Poseidon2KoalaBear,
};
use p3_merkle_tree::{MerkleTreeHidingMmcs, MerkleTreeMmcs};
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::{
    ConjecturedSecurity, OpeningShape, ProvenSecurity, StarkConfig, StarkSecurityParams,
};

use rand::rngs::StdRng;
use rand::SeedableRng;

use crate::air::MinikeyAir;
use crate::layout::LOG_N;
use crate::trace;

pub type Val = KoalaBear;
pub type Challenge = BinomialExtensionField<Val, 4>;
type Perm16 = Poseidon2KoalaBear<16>;
type Perm24 = Poseidon2KoalaBear<24>;
type Hash = PaddingFreeSponge<Perm24, 24, 16, 8>;
type Compress = TruncatedPermutation<Perm16, 2, 8, 16>;
type ValMmcs = MerkleTreeMmcs<<Val as Field>::Packing, <Val as Field>::Packing, Hash, Compress, 2, 8>;
type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
// The trace is short and wide and the 859 periodic columns are extended one at a time,
// so a DFT tuned for small batches beats the parallel one by an order of magnitude here.
type Dft = Radix2DFTSmallBatch<Val>;
type Pcs = TwoAdicFriPcs<Val, Dft, ValMmcs, ChallengeMmcs>;
type Challenger = DuplexChallenger<Val, Perm24, 24, 16>;
pub type Config = StarkConfig<Pcs, Challenge, Challenger>;
pub type Proof = p3_uni_stark::Proof<Config>;

// Zero-knowledge variant: salted Merkle leaves, random codewords mixed into FRI and a
// randomised trace, so that the opened values reveal nothing about the minikey.
const SALT_ELEMS: usize = 4;
const NUM_RANDOM_CODEWORDS: usize = 4;
type ZkValMmcs = MerkleTreeHidingMmcs<
    <Val as Field>::Packing,
    <Val as Field>::Packing,
    Hash,
    Compress,
    StdRng,
    2,
    8,
    SALT_ELEMS,
>;
type ZkChallengeMmcs = ExtensionMmcs<Val, Challenge, ZkValMmcs>;
type ZkPcs = HidingFriPcs<Val, Dft, ZkValMmcs, ZkChallengeMmcs, StdRng>;
pub type ZkConfig = StarkConfig<ZkPcs, Challenge, Challenger>;
pub type ZkProof = p3_uni_stark::Proof<ZkConfig>;

/// Collision resistance of the Poseidon2 digests (8 KoalaBear elements, 248 bits).
const HASH_COLLISION_BITS: usize = 124;

#[derive(Clone, Copy, Debug)]
pub struct Params {
    /// log2 of the Reed-Solomon blowup. The AIR has degree 5, so at least 2.
    pub log_blowup: usize,
    pub num_queries: usize,
    /// Grinding before the FRI queries are sampled.
    pub query_pow_bits: usize,
    /// Grinding before the challenge that batches all openings is sampled.
    pub batch_pow_bits: usize,
    pub max_log_arity: usize,
    pub log_final_poly_len: usize,
}

impl Params {
    pub const fn new(log_blowup: usize, num_queries: usize) -> Self {
        Self {
            log_blowup,
            num_queries,
            query_pow_bits: 16,
            batch_pow_bits: 16,
            max_log_arity: 3,
            log_final_poly_len: 3,
        }
    }

    fn fri<M>(&self, mmcs: M) -> FriParameters<M> {
        FriParameters {
            log_blowup: self.log_blowup,
            log_final_poly_len: self.log_final_poly_len,
            max_log_arity: self.max_log_arity,
            num_queries: self.num_queries,
            batch_proof_of_work_bits: self.batch_pow_bits,
            commit_proof_of_work_bits: 0,
            query_proof_of_work_bits: self.query_pow_bits,
            mmcs,
        }
    }

    pub fn config(&self) -> Config {
        let perm16 = default_koalabear_poseidon2_16();
        let perm24 = default_koalabear_poseidon2_24();
        let val_mmcs = ValMmcs::new(Hash::new(perm24.clone()), Compress::new(perm16), 0);
        let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
        let pcs = Pcs::new(Dft::default(), val_mmcs, self.fri(challenge_mmcs));
        Config::new(pcs, Challenger::new(perm24))
    }

    /// Configuration of the zero-knowledge variant. The randomness must be unpredictable.
    pub fn zk_config(&self) -> ZkConfig {
        let perm16 = default_koalabear_poseidon2_16();
        let perm24 = default_koalabear_poseidon2_24();
        let mut seed = StdRng::from_rng(&mut rand::rng());
        let val_mmcs = ZkValMmcs::new(
            Hash::new(perm24.clone()),
            Compress::new(perm16),
            0,
            StdRng::from_rng(&mut seed),
        );
        let challenge_mmcs = ZkChallengeMmcs::new(val_mmcs.clone());
        let pcs = ZkPcs::new(
            Dft::default(),
            val_mmcs,
            self.fri(challenge_mmcs),
            NUM_RANDOM_CODEWORDS,
            StdRng::from_rng(&mut seed),
        );
        ZkConfig::new(pcs, Challenger::new(perm24))
    }

    /// Security estimates of the library for this AIR and these parameters:
    /// (conjectured bits, proven bits).
    pub fn security(&self, minikey_len: usize, zk: bool) -> (usize, usize) {
        self.security_for(&MinikeyAir::<Val>::new(minikey_len), LOG_N, zk)
    }

    /// The same estimates for any AIR with a trace of `2^log_n` rows.
    pub fn security_for<A>(&self, air: &A, log_n: usize, zk: bool) -> (usize, usize)
    where
        A: Air<SymbolicAirBuilder<Val, Challenge>>,
    {
        let perm16 = default_koalabear_poseidon2_16();
        let perm24 = default_koalabear_poseidon2_24();
        let val_mmcs = ValMmcs::new(Hash::new(perm24), Compress::new(perm16), 0);
        let fri = self.fri(ChallengeMmcs::new(val_mmcs));
        let params = StarkSecurityParams::from_air::<Val, Challenge, _>(
            fri.security_regime(),
            air,
            AirLayout::from_air(air),
            TwoAdicMultiplicativeCoset::new(Val::ONE, log_n).unwrap(),
            Challenge::bits(),
            HASH_COLLISION_BITS,
            2,
            if zk { OpeningShape::hiding(NUM_RANDOM_CODEWORDS) } else { OpeningShape::new() },
            fri.grinding_sites(),
        );
        // The hiding PCS commits to a trace of twice the height.
        let degree_bits = log_n + zk as usize;
        (
            ConjecturedSecurity::compute_from_params(&params, degree_bits).security_bits,
            ProvenSecurity::compute_from_proof(degree_bits, &params).security_bits(),
        )
    }
}

/// Proves knowledge of a minikey behind a pubkey hash, bound to `msg`.
/// Returns the proof and the pubkey hash it is about.
pub fn prove(minikey: &[u8], msg: &[u8; 32], params: &Params) -> Result<(Proof, [u8; 20]), RelationError> {
    let air = MinikeyAir::<Val>::new(minikey.len());
    let (trace, h160) = trace::generate::<Val>(minikey, msg)?;
    let public = trace::public_values::<Val>(&h160, msg);
    let proof = p3_uni_stark::prove(&params.config(), &air, trace, &public).expect("proving failed");
    Ok((proof, h160))
}

/// Verifies a proof for the statement (`h160`, `msg`) and a minikey of the given length.
pub fn verify(proof: &Proof, h160: &[u8; 20], msg: &[u8; 32], minikey_len: usize, params: &Params) -> bool {
    let air = MinikeyAir::<Val>::new(minikey_len);
    let public = trace::public_values::<Val>(h160, msg);
    p3_uni_stark::verify(&params.config(), &air, proof, &public).is_ok()
}

/// Zero-knowledge counterpart of [`prove`].
pub fn prove_zk(minikey: &[u8], msg: &[u8; 32], params: &Params) -> Result<(ZkProof, [u8; 20]), RelationError> {
    let air = MinikeyAir::<Val>::new(minikey.len());
    let (trace, h160) = trace::generate::<Val>(minikey, msg)?;
    let public = trace::public_values::<Val>(&h160, msg);
    let proof = p3_uni_stark::prove(&params.zk_config(), &air, trace, &public).expect("proving failed");
    Ok((proof, h160))
}

/// Zero-knowledge counterpart of [`verify`].
pub fn verify_zk(proof: &ZkProof, h160: &[u8; 20], msg: &[u8; 32], minikey_len: usize, params: &Params) -> bool {
    let air = MinikeyAir::<Val>::new(minikey_len);
    let public = trace::public_values::<Val>(h160, msg);
    p3_uni_stark::verify(&params.zk_config(), &air, proof, &public).is_ok()
}

pub fn proof_size<P: serde::Serialize>(proof: &P) -> usize {
    postcard::to_allocvec(proof).expect("serialisable").len()
}
