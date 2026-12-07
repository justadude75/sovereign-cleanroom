//! Strict 128-bit Post-Quantum RNS-CRT BFV RLWE parameters.
//!
//! Ring: R_Q = Z_Q[X] / (X^N + 1)
//! - N = 2048
//! - Q = q0 * q1 = 134,176,769 * 134,111,233 = 17,994,611,930,546,177 (~53.998 bits <= 54 bits)
//!   Per the Homomorphic Encryption Standard (Albrecht et al.), N=2048 with log2(Q) <= 54
//!   and ternary secret achieves >= 128-bit post-quantum RLWE security.
//! - Plaintext modulus t = 2^34 = 17,179,869,184 (holds 200-source u24 sums & 1000+ homomorphic adds).
//! - Scaling factor Delta = floor(Q / t) = 1,047,424 (~2^20).
//! - Both q0 and q1 are 27-bit NTT-friendly primes (q == 1 mod 4096) that fit natively
//!   inside a single 31-bit KoalaBear field element (p_KB = 2,130,706,433) with zero wrap!

pub const N: usize = 2048;
pub const LOG_N: usize = 11;

pub const Q0: u64 = 134_176_769;
pub const Q1: u64 = 134_111_233;
pub const Q_TOTAL: u128 = (Q0 as u128) * (Q1 as u128);

/// Primitive 4096-th roots of unity (2N-th roots) for negacyclic NTT mod X^2048 + 1.
pub const PSI0: u64 = 51_394_918;
pub const PSI0_INV: u64 = 97_512_195;
pub const PSI1: u64 = 97_796_203;
pub const PSI1_INV: u64 = 35_113_874;

/// q0^(-1) mod q1 for exact Garners/CRT reconstruction.
pub const Q0_INV_MOD_Q1: u64 = 50_289_666;

/// Plaintext modulus t = 2^34.
pub const PLAINTEXT_MODULUS_T: u64 = 1u64 << 34;

/// BFV scaling factor Delta = floor(Q / t) = 1,047,424.
pub const DELTA: u64 = (Q_TOTAL / (PLAINTEXT_MODULUS_T as u128)) as u64;

/// Delta mod q0 and Delta mod q1 (since Delta < q0, q1, both equal DELTA!).
pub const DELTA_MOD_Q0: u64 = DELTA % Q0;
pub const DELTA_MOD_Q1: u64 = DELTA % Q1;

/// Strict infinity-norm bound on encryption noise e0, e1 in [-ERR_BOUND, ERR_BOUND].
pub const ERR_BOUND: i64 = 7;

/// Slot index holding the exact verified 200-source cohort sum.
pub const SUM_SLOT: usize = 200;
