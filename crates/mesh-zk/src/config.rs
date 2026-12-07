//! Shared Plonky3 0.7.0 Zero-Knowledge Post-Quantum STARK configuration over Goldilocks.
//!
//! - Base field: Goldilocks `p = 2^64 - 2^32 + 1` (native 64-bit arithmetic; zero wrap for
//!   exact Greco RLWE ring identities up to `2^39 << p/2 = 2^63`).
//! - Extension field: `BinomialExtensionField<Goldilocks, 2>` (`|F| ~ 2^128`).
//! - Hash / Merkle / Fiat-Shamir: `Poseidon2Goldilocks<12>` (width 12, rate 8, capacity 4 = 256-bit).
//! - PCS: `HidingFriPcs` + `MerkleTreeHidingMmcs` (true zero-knowledge FRI, ZERO trusted setup!).
//! - Security: 128-bit conjectured PQ security (`log_blowup = 2`, `num_queries = 56`, `pow_bits = 16`).

use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_field::{Field, PrimeCharacteristicRing};
use p3_fri::{FriParameters, HidingFriPcs};
use p3_goldilocks::{Goldilocks, Poseidon2Goldilocks, default_goldilocks_poseidon2_12};
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::StarkConfig;
use rand::SeedableRng;
use rand::rngs::StdRng;

pub type Val = Goldilocks;
pub type Challenge = BinomialExtensionField<Val, 2>;
pub type Perm12 = Poseidon2Goldilocks<12>;
pub type MyHash = PaddingFreeSponge<Perm12, 12, 8, 4>;
pub type MyCompress = TruncatedPermutation<Perm12, 2, 4, 12>;
pub type ValHidingMmcs = MerkleTreeHidingMmcs<
    <Val as Field>::Packing,
    <Val as Field>::Packing,
    MyHash,
    MyCompress,
    StdRng,
    2,
    4,
    4,
>;
pub type ChallengeHidingMmcs = ExtensionMmcs<Val, Challenge, ValHidingMmcs>;
pub type Dft = Radix2DitParallel<Val>;
pub type MyHidingPcs = HidingFriPcs<Val, Dft, ValHidingMmcs, ChallengeHidingMmcs, StdRng>;
pub type MyChallenger = DuplexChallenger<Val, Perm12, 12, 8>;
pub type MeshStarkConfig = StarkConfig<MyHidingPcs, Challenge, MyChallenger>;

/// Security profile selector (Production 128-bit PQ vs. Fast Dev/CI).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SecurityLevel {
    /// 128-bit conjectured PQ FRI: log_blowup=2 (rate 1/4), 56 queries + 16-bit PoW = 128 bits.
    Prod128,
    /// 100-bit fast interactive profile: log_blowup=2, 42 queries + 16-bit PoW = 100 bits.
    Fast100,
}

/// Build a fresh zero-knowledge `MeshStarkConfig` seeded from OS CSPRNG for hiding masks.
pub fn make_stark_config(level: SecurityLevel) -> MeshStarkConfig {
    let perm = default_goldilocks_poseidon2_12();
    let hash = MyHash::new(perm.clone());
    let compress = MyCompress::new(perm.clone());

    let mut os_rng = rand::rng();
    let mmcs_rng = StdRng::from_rng(&mut os_rng);
    let pcs_rng = StdRng::from_rng(&mut os_rng);

    let val_mmcs = ValHidingMmcs::new(hash, compress, 0, mmcs_rng);
    let challenge_mmcs = ChallengeHidingMmcs::new(val_mmcs.clone());
    let dft = Dft::default();

    let (num_queries, pow_bits) = match level {
        SecurityLevel::Prod128 => (56, 16),
        SecurityLevel::Fast100 => (42, 16),
    };

    let fri_params = FriParameters {
        log_blowup: 2,
        log_final_poly_len: 2,
        max_log_arity: 1,
        num_queries,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: pow_bits,
        mmcs: challenge_mmcs,
    };

    let pcs = MyHidingPcs::new(dft, val_mmcs, fri_params, 4, pcs_rng);
    let challenger = MyChallenger::new(perm);
    MeshStarkConfig::new(pcs, challenger)
}

/// Helper: evaluate a polynomial `coeffs[0..N]` at an extension point `gamma = (re, im) in F_{p^2}`
/// where `w^2 = 7` (Goldilocks quadratic extension).
pub fn eval_poly_ext2(coeffs: &[Val], gamma: [Val; 2]) -> [Val; 2] {
    let w = Val::from_u64(7);
    let mut acc = [Val::ZERO, Val::ZERO];
    let mut pow = [Val::ONE, Val::ZERO];
    for &c in coeffs {
        acc[0] += c * pow[0];
        acc[1] += c * pow[1];
        // pow = pow * gamma
        let nr = pow[0] * gamma[0] + w * pow[1] * gamma[1];
        let ni = pow[0] * gamma[1] + pow[1] * gamma[0];
        pow = [nr, ni];
    }
    acc
}

/// Multiply two elements in `F_{p^2}` (`w^2 = 7`).
#[inline]
pub fn ext2_mul_val(a: [Val; 2], b: [Val; 2]) -> [Val; 2] {
    let w = Val::from_u64(7);
    [
        a[0] * b[0] + w * a[1] * b[1],
        a[0] * b[1] + a[1] * b[0],
    ]
}

/// Raise `gamma` to `exp` in `F_{p^2}`.
pub fn ext2_pow_val(mut base: [Val; 2], mut exp: u64) -> [Val; 2] {
    let mut res = [Val::ONE, Val::ZERO];
    while exp > 0 {
        if exp & 1 == 1 {
            res = ext2_mul_val(res, base);
        }
        base = ext2_mul_val(base, base);
        exp >>= 1;
    }
    res
}

/// Map a signed integer `v` into `Goldilocks` (`v >= 0 ? v : p + v`).
#[inline]
pub fn signed_to_goldilocks(v: i64) -> Val {
    if v >= 0 {
        Val::from_u64(v as u64)
    } else {
        Val::ZERO - Val::from_u64((-v) as u64)
    }
}

/// Derive a deterministic pair of `F_{p^2}` Fiat-Shamir challenges from a BLAKE3 transcript hash.
pub fn derive_ext2_challenges(domain: &[u8], parts: &[&[u8]]) -> [[Val; 2]; 2] {
    let mut h = blake3::Hasher::new();
    h.update(domain);
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; 32];
    h.finalize_xof().fill(&mut out);
    let mut res = [[Val::ZERO; 2]; 2];
    for j in 0..2 {
        for k in 0..2 {
            let idx = (j * 2 + k) * 8;
            let raw = u64::from_le_bytes(out[idx..idx + 8].try_into().unwrap());
            // Reduce cleanly into canonical Goldilocks range [1, p-1]
            let p = 0xffff_ffff_0000_0001u64;
            let val = (raw % (p - 1)) + 1;
            res[j][k] = Val::from_u64(val);
        }
    }
    res
}
