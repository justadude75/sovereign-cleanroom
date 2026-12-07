//! Track 2: Full 4-Round Cryptographic PASTA-3 Untrusted-Gateway Homomorphic Transciphering
//! + BFV Galois Automorphism Slot-Sum Collapse + Shamir `t`-of-`N` Threshold MHE Decryption
//! into Strict 128-bit PQ Depth-4+ SIMD BFV (`N = 8192, log2(Q) = 215.92 <= 218, t = 65,537`).
//!
//! Complete Zero-Trust Privacy End-to-End:
//! - Each of up to 4,096 edge devices holds a PASTA-3 symmetric key (`T = 16`, 512-bit key state)
//!   and emits an ultra-compact symmetric ciphertext `ct_s = (v_s + keystream_s) mod 65537`.
//! - The **untrusted gateway** evaluates full 4-round PASTA-3 homomorphically in SIMD BFV (ZERO
//!   gateway plaintext/keys), AND runs `ceil(log2(sensor_count))` BFV **Galois slot rotations** +
//!   slot-0 masking (`[1, 0, ..., 0]`) to collapse all sensors into a **single encrypted aggregate
//!   sum in slot 0**, destroying all individual sensor readings before the ciphertext even leaves
//!   the gateway!
//! - Finally, **any `t` of `N` distributed custodians** (e.g. `2-of-3` Shamir Threshold MHE) produce
//!   Lagrange-weighted, noise-flooded partial decryptions so even the recipient learns ONLY the
//!   aggregate sum and never holds an FHE secret key!

use crate::bfv::lagrange_coeff;
use crate::ntt::mod_pow;
use rand::RngExt;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const PASTA_N: usize = 8192;
pub const PASTA_HALF_SLOTS: usize = PASTA_N / 2; // 4,096 cyclically rotatable SIMD slots via g = 5
pub const PASTA_T: u64 = 65_537;

/// Full cryptographic PASTA-3: `T = 16` per branch (512-bit key state), 3 Feistel + 1 final square = depth 4.
pub const PASTA_BRANCH: usize = 16;
pub const PASTA_FEISTEL_ROUNDS: usize = 3;

pub const NUM_Q: usize = 8;
pub const NUM_P: usize = 10;

/// 8 x 27-bit NTT primes == 1 (mod 16384); `log2(Q) = 215.92 <= 218` (strict 128-bit PQ at N=8192!).
pub const PQ_LIMBS: [u64; NUM_Q] = [
    133_857_281,
    133_644_289,
    133_611_521,
    133_513_217,
    133_251_073,
    132_825_089,
    132_759_553,
    132_710_401,
];

/// 10 x 27-bit auxiliary NTT primes == 1 (mod 16384); `log2(P) = 269.76` (exact HPS BFV scaling!).
pub const PP_LIMBS: [u64; NUM_P] = [
    132_612_097,
    132_464_641,
    132_333_569,
    132_169_729,
    132_120_577,
    131_923_969,
    131_694_593,
    131_645_441,
    131_547_137,
    131_530_753,
];

const RELIN_RADIX_BITS: u32 = 14;
const RELIN_RADIX: u64 = 1u64 << RELIN_RADIX_BITS;
const RELIN_SUBDIGITS: usize = 2; // 2 x 14 = 28 bits > 27-bit RNS limb
const RELIN_TOTAL_DIGITS: usize = NUM_Q * RELIN_SUBDIGITS; // 16 digits

/// Canonical cyclic slot -> NTT index mapping (`slot m` maps to `((5^m mod 2N) - 1) / 2`).
/// Under polynomial automorphism `X -> X^(5^step) mod (X^N + 1)`, every slot `m in 0..4096`
/// cyclically shifts to `new_slot[m] = old_slot[(m + step) mod 4096]`!
#[inline]
pub fn slot_to_ntt_idx(slot: usize) -> usize {
    debug_assert!(slot < PASTA_HALF_SLOTS);
    let two_n = (2 * PASTA_N) as u64;
    let exp = mod_pow(5, slot as u64, two_n);
    ((exp - 1) / 2) as usize
}

/// Apply Galois automorphism `sigma_g(a)(X) = a(X^g) mod (X^N + 1)` to a polynomial mod `q`.
pub fn apply_automorphism_poly(a: &[u64], g: usize, q: u64) -> Vec<u64> {
    let two_n = 2 * PASTA_N;
    let mut out = vec![0u64; PASTA_N];
    for i in 0..PASTA_N {
        let e = (i * g) % two_n;
        if e < PASTA_N {
            out[e] = a[i];
        } else {
            let v = a[i];
            out[e - PASTA_N] = if v == 0 { 0 } else { q - v };
        }
    }
    out
}

pub fn apply_automorphism_rns(a: &[Vec<u64>; NUM_Q], g: usize) -> [Vec<u64>; NUM_Q] {
    core::array::from_fn(|l| apply_automorphism_poly(&a[l], g, PQ_LIMBS[l]))
}

/// Find deterministic primitive `2N`-th root of unity `psi` mod `q` (`psi^N == -1 mod q`).
fn find_primitive_2n_root(q: u64, n: usize) -> (u64, u64) {
    let exp = (q - 1) / (2 * n as u64);
    for g in 2..q {
        let psi = mod_pow(g, exp, q);
        if mod_pow(psi, n as u64, q) == q - 1 {
            let psi_inv = mod_pow(psi, q - 2, q);
            return (psi, psi_inv);
        }
    }
    panic!("no primitive 2N-th root found for prime {q}");
}

/// Negacyclic NTT plan for `N = PASTA_N = 8192` mod any prime `q == 1 (mod 16384)`.
#[derive(Clone)]
pub struct Ntt8192 {
    pub q: u64,
    pub psi_pows: Vec<u64>,
    pub psi_inv_pows: Vec<u64>,
    pub n_inv: u64,
    pub bitrev: Vec<usize>,
    pub twiddles: Vec<u64>,
    pub inv_twiddles: Vec<u64>,
}

impl Ntt8192 {
    pub fn new(q: u64) -> Self {
        let (psi, psi_inv) = find_primitive_2n_root(q, PASTA_N);
        let mut psi_pows = vec![1u64; PASTA_N];
        let mut psi_inv_pows = vec![1u64; PASTA_N];
        for i in 1..PASTA_N {
            psi_pows[i] = ((psi_pows[i - 1] as u128 * psi as u128) % q as u128) as u64;
            psi_inv_pows[i] = ((psi_inv_pows[i - 1] as u128 * psi_inv as u128) % q as u128) as u64;
        }
        let n_inv = mod_pow(PASTA_N as u64, q - 2, q);
        let log_n = PASTA_N.trailing_zeros();
        let bitrev: Vec<usize> = (0..PASTA_N)
            .map(|i| i.reverse_bits() >> (usize::BITS - log_n))
            .collect();
        let omega = ((psi as u128 * psi as u128) % q as u128) as u64;
        let omega_inv = ((psi_inv as u128 * psi_inv as u128) % q as u128) as u64;
        let mut twiddles = vec![1u64; PASTA_N / 2];
        let mut inv_twiddles = vec![1u64; PASTA_N / 2];
        for i in 1..PASTA_N / 2 {
            twiddles[i] = ((twiddles[i - 1] as u128 * omega as u128) % q as u128) as u64;
            inv_twiddles[i] = ((inv_twiddles[i - 1] as u128 * omega_inv as u128) % q as u128) as u64;
        }
        Self {
            q,
            psi_pows,
            psi_inv_pows,
            n_inv,
            bitrev,
            twiddles,
            inv_twiddles,
        }
    }

    pub fn forward(&self, a: &mut [u64]) {
        let q = self.q;
        for i in 0..PASTA_N {
            a[i] = (a[i] * self.psi_pows[i]) % q;
        }
        for i in 0..PASTA_N {
            let j = self.bitrev[i];
            if i < j {
                a.swap(i, j);
            }
        }
        let mut len = 2;
        while len <= PASTA_N {
            let half = len / 2;
            let step = PASTA_N / len;
            for start in (0..PASTA_N).step_by(len) {
                for j in 0..half {
                    let w = self.twiddles[j * step];
                    let u = a[start + j];
                    let v = (a[start + j + half] * w) % q;
                    let sum = u + v;
                    a[start + j] = if sum >= q { sum - q } else { sum };
                    a[start + j + half] = if u >= v { u - v } else { u + q - v };
                }
            }
            len <<= 1;
        }
    }

    pub fn inverse(&self, a: &mut [u64]) {
        let q = self.q;
        for i in 0..PASTA_N {
            let j = self.bitrev[i];
            if i < j {
                a.swap(i, j);
            }
        }
        let mut len = 2;
        while len <= PASTA_N {
            let half = len / 2;
            let step = PASTA_N / len;
            for start in (0..PASTA_N).step_by(len) {
                for j in 0..half {
                    let w = self.inv_twiddles[j * step];
                    let u = a[start + j];
                    let v = (a[start + j + half] * w) % q;
                    let sum = u + v;
                    a[start + j] = if sum >= q { sum - q } else { sum };
                    a[start + j + half] = if u >= v { u - v } else { u + q - v };
                }
            }
            len <<= 1;
        }
        let n_inv = self.n_inv;
        for i in 0..PASTA_N {
            let v = (a[i] * n_inv) % q;
            a[i] = (v * self.psi_inv_pows[i]) % q;
        }
    }

    pub fn mul_negacyclic(&self, a: &[u64], b: &[u64]) -> Vec<u64> {
        let mut fa = a.to_vec();
        let mut fb = b.to_vec();
        self.forward(&mut fa);
        self.forward(&mut fb);
        let q = self.q;
        for i in 0..PASTA_N {
            fa[i] = (fa[i] * fb[i]) % q;
        }
        self.inverse(&mut fa);
        fa
    }
}

/// Precomputed Halevi-Polyakov-Shoup (HPS) RNS & SIMD context for Depth-4+ BFV PASTA-3.
pub struct PastaBfvContext {
    pub q_plans: [Ntt8192; NUM_Q],
    pub p_plans: [Ntt8192; NUM_P],
    pub t_plan: Ntt8192,
    pub delta_mod_q: [u64; NUM_Q],
    pub q_hat_inv_mod_q: [u64; NUM_Q],
    pub q_hat_mod_p: [[u64; NUM_P]; NUM_Q],
    pub q_mod_p: [u64; NUM_P],
    pub q_inv_mod_p: [u64; NUM_P],
    pub p_hat_inv_mod_p: [u64; NUM_P],
    pub p_hat_mod_q: [[u64; NUM_Q]; NUM_P],
    pub p_mod_q: [u64; NUM_Q],
}

impl Default for PastaBfvContext {
    fn default() -> Self {
        Self::new()
    }
}

impl PastaBfvContext {
    pub fn new() -> Self {
        let q_plans: [Ntt8192; NUM_Q] = core::array::from_fn(|i| Ntt8192::new(PQ_LIMBS[i]));
        let p_plans: [Ntt8192; NUM_P] = core::array::from_fn(|j| Ntt8192::new(PP_LIMBS[j]));
        let t_plan = Ntt8192::new(PASTA_T);

        let mut q_mod_t = 1u64;
        for &qi in &PQ_LIMBS {
            q_mod_t = ((q_mod_t as u128 * (qi % PASTA_T) as u128) % PASTA_T as u128) as u64;
        }
        let delta_mod_q: [u64; NUM_Q] = core::array::from_fn(|i| {
            let qi = PQ_LIMBS[i];
            let t_inv = mod_pow(PASTA_T, qi - 2, qi);
            let neg_r = (qi - (q_mod_t % qi)) % qi;
            (neg_r * t_inv) % qi
        });

        let q_hat_inv_mod_q: [u64; NUM_Q] = core::array::from_fn(|i| {
            let qi = PQ_LIMBS[i];
            let mut prod = 1u64;
            for k in 0..NUM_Q {
                if k != i {
                    prod = (prod * (PQ_LIMBS[k] % qi)) % qi;
                }
            }
            mod_pow(prod, qi - 2, qi)
        });

        let mut q_hat_mod_p = [[0u64; NUM_P]; NUM_Q];
        let mut q_mod_p = [1u64; NUM_P];
        let mut q_inv_mod_p = [0u64; NUM_P];
        for j in 0..NUM_P {
            let pj = PP_LIMBS[j];
            let mut full = 1u64;
            for &qi in &PQ_LIMBS {
                full = (full * (qi % pj)) % pj;
            }
            q_mod_p[j] = full;
            q_inv_mod_p[j] = mod_pow(full, pj - 2, pj);
            for i in 0..NUM_Q {
                let qi_inv = mod_pow(PQ_LIMBS[i] % pj, pj - 2, pj);
                q_hat_mod_p[i][j] = (full * qi_inv) % pj;
            }
        }

        let p_hat_inv_mod_p: [u64; NUM_P] = core::array::from_fn(|j| {
            let pj = PP_LIMBS[j];
            let mut prod = 1u64;
            for k in 0..NUM_P {
                if k != j {
                    prod = (prod * (PP_LIMBS[k] % pj)) % pj;
                }
            }
            mod_pow(prod, pj - 2, pj)
        });

        let mut p_hat_mod_q = [[0u64; NUM_Q]; NUM_P];
        let mut p_mod_q = [1u64; NUM_Q];
        for i in 0..NUM_Q {
            let qi = PQ_LIMBS[i];
            let mut full = 1u64;
            for &pj in &PP_LIMBS {
                full = (full * (pj % qi)) % qi;
            }
            p_mod_q[i] = full;
            for j in 0..NUM_P {
                let pj_inv = mod_pow(PP_LIMBS[j] % qi, qi - 2, qi);
                p_hat_mod_q[j][i] = (full * pj_inv) % qi;
            }
        }

        Self {
            q_plans,
            p_plans,
            t_plan,
            delta_mod_q,
            q_hat_inv_mod_q,
            q_hat_mod_p,
            q_mod_p,
            q_inv_mod_p,
            p_hat_inv_mod_p,
            p_hat_mod_q,
            p_mod_q,
        }
    }

    pub fn encode_simd(&self, slots: &[u64; PASTA_N]) -> Vec<u64> {
        let mut poly = slots.to_vec();
        self.t_plan.inverse(&mut poly);
        poly
    }

    pub fn decode_simd(&self, poly: &[u64]) -> [u64; PASTA_N] {
        let mut slots = poly.to_vec();
        self.t_plan.forward(&mut slots);
        slots.try_into().unwrap()
    }

    /// Pack `sensor_vals[0..k]` (`k <= 4096`) into canonical cyclic-Galois slot positions.
    pub fn pack_cyclic_slots(sensor_vals: &[u64]) -> [u64; PASTA_N] {
        assert!(sensor_vals.len() <= PASTA_HALF_SLOTS);
        let mut raw = [0u64; PASTA_N];
        for (s, &v) in sensor_vals.iter().enumerate() {
            raw[slot_to_ntt_idx(s)] = v % PASTA_T;
        }
        raw
    }

    /// Extract canonical cyclic-Galois slot `s` from a decoded NTT vector.
    #[inline]
    pub fn read_cyclic_slot(decoded: &[u64; PASTA_N], s: usize) -> u64 {
        decoded[slot_to_ntt_idx(s)]
    }

    fn ext_q_to_p_centered(&self, a_q: &[Vec<u64>; NUM_Q]) -> [Vec<u64>; NUM_P] {
        let mut out_p: [Vec<u64>; NUM_P] = core::array::from_fn(|_| vec![0u64; PASTA_N]);
        for idx in 0..PASTA_N {
            let mut y = [0u64; NUM_Q];
            let mut sum_f = 0.0f64;
            for i in 0..NUM_Q {
                let yi = (a_q[i][idx] * self.q_hat_inv_mod_q[i]) % PQ_LIMBS[i];
                y[i] = yi;
                sum_f += (yi as f64) / (PQ_LIMBS[i] as f64);
            }
            let v = sum_f.round() as u64;
            for j in 0..NUM_P {
                let pj = PP_LIMBS[j] as u128;
                let mut acc = 0u128;
                for i in 0..NUM_Q {
                    acc += (y[i] as u128) * (self.q_hat_mod_p[i][j] as u128);
                }
                let sub = (v as u128) * (self.q_mod_p[j] as u128);
                let rem = ((acc % pj) + pj - (sub % pj)) % pj;
                out_p[j][idx] = rem as u64;
            }
        }
        out_p
    }

    fn ext_p_to_q_centered(&self, a_p: &[Vec<u64>; NUM_P]) -> [Vec<u64>; NUM_Q] {
        let mut out_q: [Vec<u64>; NUM_Q] = core::array::from_fn(|_| vec![0u64; PASTA_N]);
        for idx in 0..PASTA_N {
            let mut z = [0u64; NUM_P];
            let mut sum_f = 0.0f64;
            for j in 0..NUM_P {
                let zj = (a_p[j][idx] * self.p_hat_inv_mod_p[j]) % PP_LIMBS[j];
                z[j] = zj;
                sum_f += (zj as f64) / (PP_LIMBS[j] as f64);
            }
            let v = sum_f.round() as u64;
            for i in 0..NUM_Q {
                let qi = PQ_LIMBS[i] as u128;
                let mut acc = 0u128;
                for j in 0..NUM_P {
                    acc += (z[j] as u128) * (self.p_hat_mod_q[j][i] as u128);
                }
                let sub = (v as u128) * (self.p_mod_q[i] as u128);
                let rem = ((acc % qi) + qi - (sub % qi)) % qi;
                out_q[i][idx] = rem as u64;
            }
        }
        out_q
    }

    pub fn bfv_mul_scaled(&self, a_q: &[Vec<u64>; NUM_Q], b_q: &[Vec<u64>; NUM_Q]) -> [Vec<u64>; NUM_Q] {
        let a_p = self.ext_q_to_p_centered(a_q);
        let b_p = self.ext_q_to_p_centered(b_q);

        let c_q: [Vec<u64>; NUM_Q] =
            core::array::from_fn(|i| self.q_plans[i].mul_negacyclic(&a_q[i], &b_q[i]));
        let c_p: [Vec<u64>; NUM_P] =
            core::array::from_fn(|j| self.p_plans[j].mul_negacyclic(&a_p[j], &b_p[j]));

        let r_q: [Vec<u64>; NUM_Q] = core::array::from_fn(|i| {
            let qi = PQ_LIMBS[i];
            let t_mod = PASTA_T % qi;
            (0..PASTA_N).map(|idx| (c_q[i][idx] * t_mod) % qi).collect()
        });
        let r_p = self.ext_q_to_p_centered(&r_q);

        let d_p: [Vec<u64>; NUM_P] = core::array::from_fn(|j| {
            let pj = PP_LIMBS[j];
            let t_mod = PASTA_T % pj;
            let q_inv = self.q_inv_mod_p[j];
            (0..PASTA_N)
                .map(|idx| {
                    let tc = (c_p[j][idx] * t_mod) % pj;
                    let diff = if tc >= r_p[j][idx] {
                        tc - r_p[j][idx]
                    } else {
                        tc + pj - r_p[j][idx]
                    };
                    (diff * q_inv) % pj
                })
                .collect()
        });

        self.ext_p_to_q_centered(&d_p)
    }

    pub fn poly_mul_rns(&self, a: &[Vec<u64>; NUM_Q], b: &[Vec<u64>; NUM_Q]) -> [Vec<u64>; NUM_Q] {
        core::array::from_fn(|l| self.q_plans[l].mul_negacyclic(&a[l], &b[l]))
    }

    pub fn poly_add_rns(&self, a: &[Vec<u64>; NUM_Q], b: &[Vec<u64>; NUM_Q]) -> [Vec<u64>; NUM_Q] {
        core::array::from_fn(|l| {
            let q = PQ_LIMBS[l];
            (0..PASTA_N)
                .map(|i| {
                    let s = a[l][i] + b[l][i];
                    if s >= q { s - q } else { s }
                })
                .collect()
        })
    }

    pub fn poly_sub_rns(&self, a: &[Vec<u64>; NUM_Q], b: &[Vec<u64>; NUM_Q]) -> [Vec<u64>; NUM_Q] {
        core::array::from_fn(|l| {
            let q = PQ_LIMBS[l];
            (0..PASTA_N)
                .map(|i| {
                    if a[l][i] >= b[l][i] {
                        a[l][i] - b[l][i]
                    } else {
                        a[l][i] + q - b[l][i]
                    }
                })
                .collect()
        })
    }

    /// Generate a 16-digit RNS key-switching key encrypting `target_s` under `sk` (`s_rns`).
    fn build_ksk<R: RngExt + ?Sized>(
        &self,
        s_rns: &[Vec<u64>; NUM_Q],
        target_s: &[Vec<u64>; NUM_Q],
        rng: &mut R,
    ) -> KeySwitchKey {
        let mut k0_vec = Vec::with_capacity(RELIN_TOTAL_DIGITS);
        let mut k1_vec = Vec::with_capacity(RELIN_TOTAL_DIGITS);

        for target_l in 0..NUM_Q {
            let ql = PQ_LIMBS[target_l];
            let q_hat_mod_ql = mod_pow(self.q_hat_inv_mod_q[target_l], ql - 2, ql);
            for sub in 0..RELIN_SUBDIGITS {
                let shift_factor = if sub == 0 { 1u64 } else { RELIN_RADIX % ql };
                let scale = (q_hat_mod_ql * shift_factor) % ql;
                let mut ra: [Vec<u64>; NUM_Q] = core::array::from_fn(|_| vec![0u64; PASTA_N]);
                let mut re: [Vec<u64>; NUM_Q] = core::array::from_fn(|_| vec![0u64; PASTA_N]);
                for i in 0..PASTA_N {
                    let ei = rng.random_range(-3i64..=3i64);
                    for l in 0..NUM_Q {
                        let q = PQ_LIMBS[l];
                        ra[l][i] = rng.random_range(0..q);
                        re[l][i] = ei.rem_euclid(q as i64) as u64;
                    }
                }
                let ra_s = self.poly_mul_rns(&ra, s_rns);
                let mut k0 = self.poly_sub_rns(&re, &ra_s);
                for i in 0..PASTA_N {
                    let add = (target_s[target_l][i] * scale) % ql;
                    k0[target_l][i] = (k0[target_l][i] + add) % ql;
                }
                k0_vec.push(k0);
                k1_vec.push(ra);
            }
        }
        KeySwitchKey {
            k0: k0_vec,
            k1: k1_vec,
        }
    }

    /// Apply 16-digit RNS gadget key-switching to polynomial `d` using `ksk`, adding `(delta_c0, delta_c1)`
    /// into `(c0, c1)`.
    fn apply_ksk(
        &self,
        d_poly: &[Vec<u64>; NUM_Q],
        ksk: &KeySwitchKey,
        c0: &mut [Vec<u64>; NUM_Q],
        c1: &mut [Vec<u64>; NUM_Q],
    ) {
        let mask = (RELIN_RADIX as i64) - 1;
        let half = (RELIN_RADIX as i64) / 2;
        for target_l in 0..NUM_Q {
            let ql = PQ_LIMBS[target_l];
            let ql_half = (ql / 2) as i64;
            let inv_l = self.q_hat_inv_mod_q[target_l];
            let mut dig0: [Vec<u64>; NUM_Q] = core::array::from_fn(|_| vec![0u64; PASTA_N]);
            let mut dig1: [Vec<u64>; NUM_Q] = core::array::from_fn(|_| vec![0u64; PASTA_N]);

            for i in 0..PASTA_N {
                let u_pos = (d_poly[target_l][i] * inv_l) % ql;
                let u_signed: i64 = if (u_pos as i64) > ql_half {
                    (u_pos as i64) - (ql as i64)
                } else {
                    u_pos as i64
                };
                let mut g0 = u_signed & mask;
                if g0 >= half {
                    g0 -= RELIN_RADIX as i64;
                }
                let g1 = (u_signed - g0) >> RELIN_RADIX_BITS;
                for l in 0..NUM_Q {
                    let q = PQ_LIMBS[l] as i64;
                    dig0[l][i] = g0.rem_euclid(q) as u64;
                    dig1[l][i] = g1.rem_euclid(q) as u64;
                }
            }
            let idx0 = target_l * RELIN_SUBDIGITS;
            let idx1 = idx0 + 1;
            let t0_0 = self.poly_mul_rns(&dig0, &ksk.k0[idx0]);
            let t1_0 = self.poly_mul_rns(&dig0, &ksk.k1[idx0]);
            let t0_1 = self.poly_mul_rns(&dig1, &ksk.k0[idx1]);
            let t1_1 = self.poly_mul_rns(&dig1, &ksk.k1[idx1]);
            *c0 = self.poly_add_rns(c0, &t0_0);
            *c0 = self.poly_add_rns(c0, &t0_1);
            *c1 = self.poly_add_rns(c1, &t1_0);
            *c1 = self.poly_add_rns(c1, &t1_1);
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct KeySwitchKey {
    pub k0: Vec<[Vec<u64>; NUM_Q]>,
    pub k1: Vec<[Vec<u64>; NUM_Q]>,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PastaSecretKey {
    pub key_id: [u8; 32],
    pub s_rns: [Vec<u64>; NUM_Q],
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PastaThresholdKeyShare {
    pub party_id: u32,
    pub key_id: [u8; 32],
    pub s_rns: [Vec<u64>; NUM_Q],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PastaPartialDecryption {
    pub party_id: u32,
    pub key_id: [u8; 32],
    pub share_rns: [Vec<u64>; NUM_Q],
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PastaPublicKey {
    pub key_id: [u8; 32],
    pub pk0: [Vec<u64>; NUM_Q],
    pub pk1: [Vec<u64>; NUM_Q],
    /// Relinearization key for `s^2 -> s`.
    pub rlk: KeySwitchKey,
    /// Power-of-2 Galois rotation keys (`step = 1, 2, 4, ..., 2048` -> `g = 5^step mod 2N`)
    /// enabling gateway-side homomorphic slot-sum collapse across up to 4,096 sensors!
    pub galois_keys: BTreeMap<usize, KeySwitchKey>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PastaBfvCiphertext {
    pub key_id: [u8; 32],
    pub c0: [Vec<u64>; NUM_Q],
    pub c1: [Vec<u64>; NUM_Q],
}

impl PastaBfvContext {
    /// Generate PASTA-3 BFV keypair + relinearization key + power-of-2 Galois rotation keys
    /// for steps `1, 2, 4, 8, 16, 32, 64, 128` (supports homomorphic sum collapse up to 256 sensors;
    /// pass `max_rot_steps` via `keygen_with_rotations` for up to 4,096 sensors).
    pub fn keygen<R: RngExt + ?Sized>(&self, rng: &mut R) -> (PastaPublicKey, PastaSecretKey) {
        self.keygen_with_rotations(rng, &[1, 2, 4, 8, 16, 32, 64, 128])
    }

    pub fn keygen_with_rotations<R: RngExt + ?Sized>(
        &self,
        rng: &mut R,
        rot_steps: &[usize],
    ) -> (PastaPublicKey, PastaSecretKey) {
        let mut s_rns: [Vec<u64>; NUM_Q] = core::array::from_fn(|_| vec![0u64; PASTA_N]);
        let mut a_rns: [Vec<u64>; NUM_Q] = core::array::from_fn(|_| vec![0u64; PASTA_N]);
        let mut e_rns: [Vec<u64>; NUM_Q] = core::array::from_fn(|_| vec![0u64; PASTA_N]);

        for i in 0..PASTA_N {
            let si = (rng.random_range(0u8..3) as i64) - 1;
            let ei = rng.random_range(-3i64..=3i64);
            for l in 0..NUM_Q {
                let q = PQ_LIMBS[l];
                s_rns[l][i] = si.rem_euclid(q as i64) as u64;
                a_rns[l][i] = rng.random_range(0..q);
                e_rns[l][i] = ei.rem_euclid(q as i64) as u64;
            }
        }
        let a_s = self.poly_mul_rns(&a_rns, &s_rns);
        let pk0 = self.poly_sub_rns(&e_rns, &a_s);

        let s2 = self.poly_mul_rns(&s_rns, &s_rns);
        let rlk = self.build_ksk(&s_rns, &s2, rng);

        let two_n = (2 * PASTA_N) as u64;
        let mut galois_keys = BTreeMap::new();
        for &step in rot_steps {
            let g = mod_pow(5, step as u64, two_n) as usize;
            let s_rot = apply_automorphism_rns(&s_rns, g);
            let gk = self.build_ksk(&s_rns, &s_rot, rng);
            galois_keys.insert(step, gk);
        }

        let mut kh = blake3::Hasher::new();
        kh.update(b"SMESH-PASTA3-PK-V3\0");
        for l in 0..NUM_Q {
            for &v in &pk0[l] {
                kh.update(&v.to_le_bytes());
            }
        }
        let key_id = *kh.finalize().as_bytes();

        (
            PastaPublicKey {
                key_id,
                pk0,
                pk1: a_rns,
                rlk,
                galois_keys,
            },
            PastaSecretKey { key_id, s_rns },
        )
    }

    pub fn encrypt_simd<R: RngExt + ?Sized>(
        &self,
        pk: &PastaPublicKey,
        slots: &[u64; PASTA_N],
        rng: &mut R,
    ) -> PastaBfvCiphertext {
        let poly = self.encode_simd(slots);
        let mut u: [Vec<u64>; NUM_Q] = core::array::from_fn(|_| vec![0u64; PASTA_N]);
        let mut e0: [Vec<u64>; NUM_Q] = core::array::from_fn(|_| vec![0u64; PASTA_N]);
        let mut e1: [Vec<u64>; NUM_Q] = core::array::from_fn(|_| vec![0u64; PASTA_N]);
        for i in 0..PASTA_N {
            let ui = (rng.random_range(0u8..3) as i64) - 1;
            let e0i = rng.random_range(-3i64..=3i64);
            let e1i = rng.random_range(-3i64..=3i64);
            for l in 0..NUM_Q {
                let q = PQ_LIMBS[l] as i64;
                u[l][i] = ui.rem_euclid(q) as u64;
                e0[l][i] = e0i.rem_euclid(q) as u64;
                e1[l][i] = e1i.rem_euclid(q) as u64;
            }
        }
        let mut c0 = self.poly_add_rns(&self.poly_mul_rns(&pk.pk0, &u), &e0);
        let c1 = self.poly_add_rns(&self.poly_mul_rns(&pk.pk1, &u), &e1);
        for l in 0..NUM_Q {
            let q = PQ_LIMBS[l];
            let d_mod = self.delta_mod_q[l];
            for i in 0..PASTA_N {
                c0[l][i] = (c0[l][i] + (d_mod * poly[i]) % q) % q;
            }
        }
        PastaBfvCiphertext {
            key_id: pk.key_id,
            c0,
            c1,
        }
    }

    pub fn decrypt_simd(&self, sk: &PastaSecretKey, ct: &PastaBfvCiphertext) -> [u64; PASTA_N] {
        let c1s = self.poly_mul_rns(&ct.c1, &sk.s_rns);
        let v = self.poly_add_rns(&ct.c0, &c1s);
        self.decode_decrypted_v(&v)
    }

    fn decode_decrypted_v(&self, v: &[Vec<u64>; NUM_Q]) -> [u64; PASTA_N] {
        let mut poly = vec![0u64; PASTA_N];
        let t_f = PASTA_T as f64;
        for i in 0..PASTA_N {
            let mut frac = 0.0f64;
            for l in 0..NUM_Q {
                let yl = (v[l][i] * self.q_hat_inv_mod_q[l]) % PQ_LIMBS[l];
                frac += (yl as f64) / (PQ_LIMBS[l] as f64);
            }
            let rounded = (t_f * frac).round() as i64;
            poly[i] = rounded.rem_euclid(PASTA_T as i64) as u64;
        }
        self.decode_simd(&poly)
    }

    /// Split `PastaSecretKey` into `total_n` Shamir threshold shares with threshold `threshold_t`
    /// across all 8 prime RNS moduli (`1`-indexed party IDs).
    pub fn split_secret_key_shamir<R: RngExt + ?Sized>(
        &self,
        sk: &PastaSecretKey,
        threshold_t: usize,
        total_n: usize,
        rng: &mut R,
    ) -> Vec<PastaThresholdKeyShare> {
        assert!(threshold_t >= 2 && threshold_t <= total_n);
        let mut shares: Vec<PastaThresholdKeyShare> = (1..=total_n)
            .map(|p| PastaThresholdKeyShare {
                party_id: p as u32,
                key_id: sk.key_id,
                s_rns: core::array::from_fn(|_| vec![0u64; PASTA_N]),
            })
            .collect();

        for l in 0..NUM_Q {
            let ql = PQ_LIMBS[l];
            for i in 0..PASTA_N {
                let mut coeffs = Vec::with_capacity(threshold_t);
                coeffs.push(sk.s_rns[l][i]);
                for _ in 1..threshold_t {
                    coeffs.push(rng.random_range(0..ql));
                }
                for (idx, sh) in shares.iter_mut().enumerate() {
                    let x = (idx + 1) as u64;
                    let mut val = 0u64;
                    let mut xpow = 1u64;
                    for &c in &coeffs {
                        val = (val + (c * xpow) % ql) % ql;
                        xpow = (xpow * x) % ql;
                    }
                    sh.s_rns[l][i] = val;
                }
            }
        }
        shares
    }

    /// Compute one Shamir custodian's Lagrange-weighted, noise-flooded partial decryption share
    /// for a Track 2 PASTA-3 BFV ciphertext!
    pub fn partial_decrypt_shamir<R: RngExt + ?Sized>(
        &self,
        share: &PastaThresholdKeyShare,
        ct: &PastaBfvCiphertext,
        active_party_ids: &[u32],
        rng: &mut R,
    ) -> anyhow::Result<PastaPartialDecryption> {
        anyhow::ensure!(share.key_id == ct.key_id, "PASTA share key_id mismatch");
        anyhow::ensure!(
            active_party_ids.contains(&share.party_id),
            "party {} not in active PASTA quorum {:?}",
            share.party_id,
            active_party_ids
        );
        let xs: Vec<u64> = active_party_ids.iter().map(|&p| p as u64).collect();
        let prod = self.poly_mul_rns(&ct.c1, &share.s_rns);
        let mut share_rns: [Vec<u64>; NUM_Q] = core::array::from_fn(|_| vec![0u64; PASTA_N]);

        // Bounded smudging noise in [-2^16, 2^16] (tiny vs 2^200 budget, masks exact partial term)
        let mut smudges = vec![0i64; PASTA_N];
        for sm in &mut smudges {
            *sm = rng.random_range(-65_536i64..=65_536i64);
        }
        for l in 0..NUM_Q {
            let ql = PQ_LIMBS[l];
            let lam = lagrange_coeff(share.party_id as u64, &xs, ql);
            for i in 0..PASTA_N {
                let w = ((prod[l][i] * lam) % ql) as i64;
                share_rns[l][i] = (w + smudges[i]).rem_euclid(ql as i64) as u64;
            }
        }
        Ok(PastaPartialDecryption {
            party_id: share.party_id,
            key_id: share.key_id,
            share_rns,
        })
    }

    /// Combine `t` Shamir partial decryptions with `ct.c0` to recover the exact SIMD plaintext!
    pub fn combine_partial_decryptions(
        &self,
        ct: &PastaBfvCiphertext,
        partials: &[PastaPartialDecryption],
    ) -> anyhow::Result<[u64; PASTA_N]> {
        anyhow::ensure!(!partials.is_empty(), "no PASTA partial decryptions provided");
        let mut v = ct.c0.clone();
        for p in partials {
            anyhow::ensure!(p.key_id == ct.key_id, "PASTA partial key_id mismatch");
            v = self.poly_add_rns(&v, &p.share_rns);
        }
        Ok(self.decode_decrypted_v(&v))
    }

    pub fn add_ct(&self, a: &PastaBfvCiphertext, b: &PastaBfvCiphertext) -> PastaBfvCiphertext {
        PastaBfvCiphertext {
            key_id: a.key_id,
            c0: self.poly_add_rns(&a.c0, &b.c0),
            c1: self.poly_add_rns(&a.c1, &b.c1),
        }
    }

    pub fn sub_ct(&self, a: &PastaBfvCiphertext, b: &PastaBfvCiphertext) -> PastaBfvCiphertext {
        PastaBfvCiphertext {
            key_id: a.key_id,
            c0: self.poly_sub_rns(&a.c0, &b.c0),
            c1: self.poly_sub_rns(&a.c1, &b.c1),
        }
    }

    pub fn add_plain(&self, a: &PastaBfvCiphertext, plain_slots: &[u64; PASTA_N]) -> PastaBfvCiphertext {
        let poly = self.encode_simd(plain_slots);
        let mut c0 = a.c0.clone();
        for l in 0..NUM_Q {
            let q = PQ_LIMBS[l];
            let d_mod = self.delta_mod_q[l];
            for i in 0..PASTA_N {
                c0[l][i] = (c0[l][i] + (d_mod * poly[i]) % q) % q;
            }
        }
        PastaBfvCiphertext {
            key_id: a.key_id,
            c0,
            c1: a.c1.clone(),
        }
    }

    /// Multiply encrypted SIMD ciphertext by a plaintext SIMD vector (centered in `(-t/2, t/2]`).
    /// Used for slot-0 zero-masking `[1, 0, ..., 0]` so individual readings are cryptographically destroyed!
    pub fn mul_plain(&self, a: &PastaBfvCiphertext, plain_slots: &[u64; PASTA_N]) -> PastaBfvCiphertext {
        let poly_mod_t = self.encode_simd(plain_slots);
        let half_t = (PASTA_T / 2) as i64;
        let poly_rns: [Vec<u64>; NUM_Q] = core::array::from_fn(|l| {
            let q = PQ_LIMBS[l] as i64;
            poly_mod_t
                .iter()
                .map(|&v| {
                    let signed = if (v as i64) > half_t {
                        (v as i64) - (PASTA_T as i64)
                    } else {
                        v as i64
                    };
                    signed.rem_euclid(q) as u64
                })
                .collect()
        });
        PastaBfvCiphertext {
            key_id: a.key_id,
            c0: self.poly_mul_rns(&a.c0, &poly_rns),
            c1: self.poly_mul_rns(&a.c1, &poly_rns),
        }
    }

    pub fn mul_scalar(&self, a: &PastaBfvCiphertext, k: u64) -> PastaBfvCiphertext {
        let k = k % PASTA_T;
        let k_signed: i64 = if k > PASTA_T / 2 {
            (k as i64) - (PASTA_T as i64)
        } else {
            k as i64
        };
        let c0 = core::array::from_fn(|l| {
            let q = PQ_LIMBS[l] as i64;
            let ks = k_signed.rem_euclid(q) as u64;
            let qu = PQ_LIMBS[l];
            (0..PASTA_N).map(|i| (a.c0[l][i] * ks) % qu).collect()
        });
        let c1 = core::array::from_fn(|l| {
            let q = PQ_LIMBS[l] as i64;
            let ks = k_signed.rem_euclid(q) as u64;
            let qu = PQ_LIMBS[l];
            (0..PASTA_N).map(|i| (a.c1[l][i] * ks) % qu).collect()
        });
        PastaBfvCiphertext {
            key_id: a.key_id,
            c0,
            c1,
        }
    }

    /// Full HPS RNS BFV homomorphic ciphertext-ciphertext multiplication + RNS relinearization.
    pub fn mul_ct(
        &self,
        pk: &PastaPublicKey,
        a: &PastaBfvCiphertext,
        b: &PastaBfvCiphertext,
    ) -> PastaBfvCiphertext {
        let mut c0 = self.bfv_mul_scaled(&a.c0, &b.c0);
        let d1a = self.bfv_mul_scaled(&a.c0, &b.c1);
        let d1b = self.bfv_mul_scaled(&a.c1, &b.c0);
        let mut c1 = self.poly_add_rns(&d1a, &d1b);
        let d2 = self.bfv_mul_scaled(&a.c1, &b.c1);
        self.apply_ksk(&d2, &pk.rlk, &mut c0, &mut c1);
        PastaBfvCiphertext {
            key_id: a.key_id,
            c0,
            c1,
        }
    }

    /// Cyclically rotate the 4,096 canonical SIMD slots left by `step` (`new_slot[m] = old_slot[(m + step) mod 4096]`)
    /// using the precomputed Galois key for `g = 5^step mod 2N`.
    pub fn rotate_slots(
        &self,
        pk: &PastaPublicKey,
        ct: &PastaBfvCiphertext,
        step: usize,
    ) -> anyhow::Result<PastaBfvCiphertext> {
        let gk = pk
            .galois_keys
            .get(&step)
            .ok_or_else(|| anyhow::anyhow!("missing Galois rotation key for step {step}"))?;
        let two_n = (2 * PASTA_N) as u64;
        let g = mod_pow(5, step as u64, two_n) as usize;
        let mut c0 = apply_automorphism_rns(&ct.c0, g);
        let c1_rot = apply_automorphism_rns(&ct.c1, g);
        let mut c1: [Vec<u64>; NUM_Q] = core::array::from_fn(|_| vec![0u64; PASTA_N]);
        self.apply_ksk(&c1_rot, gk, &mut c0, &mut c1);
        Ok(PastaBfvCiphertext {
            key_id: ct.key_id,
            c0,
            c1,
        })
    }

    /// Untrusted-gateway homomorphic slot-sum collapse + slot-0 zero-masking!
    /// Collapses `sensor_count` active cyclic slots (`0..sensor_count`) into slot 0 via
    /// `ceil(log2(sensor_count))` Galois rotations, then multiplies by plaintext mask `[1, 0, ..., 0]`
    /// so ALL individual sensor readings in slots `1..4095` are cryptographically ZEROED OUT!
    pub fn collapse_cohort_sum_only(
        &self,
        pk: &PastaPublicKey,
        enc_readings: &PastaBfvCiphertext,
        sensor_count: usize,
    ) -> anyhow::Result<PastaBfvCiphertext> {
        anyhow::ensure!(
            sensor_count >= 1 && sensor_count <= PASTA_HALF_SLOTS,
            "invalid sensor_count {sensor_count}"
        );
        // First mask out any unused/garbage slots outside `0..sensor_count` so only active sensors sum!
        let mut active_mask = [0u64; PASTA_N];
        for s in 0..sensor_count {
            active_mask[slot_to_ntt_idx(s)] = 1;
        }
        let mut acc = self.mul_plain(enc_readings, &active_mask);

        // Log2 tree reduction: step = 1, 2, 4, ..., next_pow2/2
        let mut step = 1usize;
        let limit = sensor_count.next_power_of_two();
        while step < limit {
            let rot = self.rotate_slots(pk, &acc, step)?;
            acc = self.add_ct(&acc, &rot);
            step <<= 1;
        }

        // Finally mask to slot 0 ONLY (`[1, 0, ..., 0]`) so even the recipient learns ONLY the aggregate sum!
        let mut slot0_mask = [0u64; PASTA_N];
        slot0_mask[slot_to_ntt_idx(0)] = 1;
        Ok(self.mul_plain(&acc, &slot0_mask))
    }

    /// Untrusted-gateway encrypted weighted dot-product `sum_{s=0..k-1} weights[s] * v_s mod PASTA_T`
    /// with 0 extra multiplicative depth + slot-0 zero-masking (ideal for federated scoring,
    /// risk-weighted financial/supply-chain sums, and clinical weighted indices!).
    pub fn weighted_dot_product_collapse(
        &self,
        pk: &PastaPublicKey,
        enc_readings: &PastaBfvCiphertext,
        weights: &[u64],
    ) -> anyhow::Result<PastaBfvCiphertext> {
        anyhow::ensure!(
            !weights.is_empty() && weights.len() <= PASTA_HALF_SLOTS,
            "invalid weights len {}",
            weights.len()
        );
        let packed_w = Self::pack_cyclic_slots(weights);
        let weighted = self.mul_plain(enc_readings, &packed_w);
        self.collapse_cohort_sum_only(pk, &weighted, weights.len())
    }
}

// ---------------------------------------------------------------------------
// Exact Full 4-Round Cryptographic PASTA-3 Stream Cipher (Depth 4)
// ---------------------------------------------------------------------------

fn pasta_affine_params(
    nonce: &[u8; 16],
    round: usize,
) -> (
    [[u64; PASTA_BRANCH]; PASTA_BRANCH],
    [[u64; PASTA_BRANCH]; PASTA_BRANCH],
    [u64; PASTA_BRANCH],
    [u64; PASTA_BRANCH],
) {
    let mut h = blake3::Hasher::new();
    h.update(b"SMESH-PASTA3-FULL4R-AFFINE-V2\0");
    h.update(nonce);
    h.update(&(round as u32).to_le_bytes());
    let mut xof = h.finalize_xof();

    let mut next_ft = || -> u64 {
        let mut buf = [0u8; 4];
        xof.fill(&mut buf);
        u32::from_le_bytes(buf) as u64 % PASTA_T
    };

    let mut build_mat = || -> [[u64; PASTA_BRANCH]; PASTA_BRANCH] {
        let small = [1u64, PASTA_T - 1];
        let mut c = [0u64; PASTA_BRANCH];
        for ci in &mut c {
            *ci = small[(next_ft() as usize) % small.len()];
        }
        let mut m = [[0u64; PASTA_BRANCH]; PASTA_BRANCH];
        for i in 0..PASTA_BRANCH {
            if i + 1 < PASTA_BRANCH {
                m[i][i + 1] = 1;
            } else {
                for k in 0..PASTA_BRANCH {
                    m[i][k] = c[k];
                }
            }
        }
        m
    };

    let ml = build_mat();
    let mr = build_mat();
    let cl: [u64; PASTA_BRANCH] = core::array::from_fn(|_| next_ft());
    let cr: [u64; PASTA_BRANCH] = core::array::from_fn(|_| next_ft());
    (ml, mr, cl, cr)
}

pub fn pasta3_keystream_plain(
    key_l: &[u64; PASTA_BRANCH],
    key_r: &[u64; PASTA_BRANCH],
    nonce: &[u8; 16],
) -> [u64; PASTA_BRANCH] {
    let mut xl = *key_l;
    let mut xr = *key_r;

    let apply_affine = |x: &mut [u64; PASTA_BRANCH],
                        m: &[[u64; PASTA_BRANCH]; PASTA_BRANCH],
                        c: &[u64; PASTA_BRANCH]| {
        let mut y = [0u64; PASTA_BRANCH];
        for i in 0..PASTA_BRANCH {
            let mut acc = c[i];
            for j in 0..PASTA_BRANCH {
                acc = (acc + m[i][j] * x[j]) % PASTA_T;
            }
            y[i] = acc;
        }
        *x = y;
    };

    let mix_branches = |l: &mut [u64; PASTA_BRANCH], r: &mut [u64; PASTA_BRANCH]| {
        for i in 0..PASTA_BRANCH {
            let sum = (l[i] + r[i]) % PASTA_T;
            l[i] = (l[i] + sum) % PASTA_T;
            r[i] = (r[i] + sum) % PASTA_T;
        }
    };

    for r in 0..PASTA_FEISTEL_ROUNDS {
        let (ml, mr, cl, cr) = pasta_affine_params(nonce, r);
        apply_affine(&mut xl, &ml, &cl);
        apply_affine(&mut xr, &mr, &cr);
        mix_branches(&mut xl, &mut xr);
        let prev_l = xl;
        let prev_r = xr;
        for i in 1..PASTA_BRANCH {
            xl[i] = (prev_l[i] + (prev_l[i - 1] * prev_l[i - 1]) % PASTA_T) % PASTA_T;
            xr[i] = (prev_r[i] + (prev_r[i - 1] * prev_r[i - 1]) % PASTA_T) % PASTA_T;
        }
    }

    let (ml, mr, cl, cr) = pasta_affine_params(nonce, PASTA_FEISTEL_ROUNDS);
    apply_affine(&mut xl, &ml, &cl);
    apply_affine(&mut xr, &mr, &cr);
    mix_branches(&mut xl, &mut xr);
    for i in 0..PASTA_BRANCH {
        xl[i] = (xl[i] * xl[i]) % PASTA_T;
    }
    xl
}

pub fn transcipher_cohort_homomorphic(
    ctx: &PastaBfvContext,
    pk: &PastaPublicKey,
    enc_key_l: &[PastaBfvCiphertext; PASTA_BRANCH],
    enc_key_r: &[PastaBfvCiphertext; PASTA_BRANCH],
    nonce: &[u8; 16],
    symmetric_cts: &[u64; PASTA_N],
) -> PastaBfvCiphertext {
    let mut xl = enc_key_l.to_vec();
    let mut xr = enc_key_r.to_vec();

    let apply_affine_he = |x: &[PastaBfvCiphertext],
                           m: &[[u64; PASTA_BRANCH]; PASTA_BRANCH],
                           c: &[u64; PASTA_BRANCH]|
     -> Vec<PastaBfvCiphertext> {
        (0..PASTA_BRANCH)
            .into_par_iter()
            .map(|i| {
                let mut acc = ctx.mul_scalar(&x[0], m[i][0]);
                for j in 1..PASTA_BRANCH {
                    if m[i][j] != 0 {
                        let term = ctx.mul_scalar(&x[j], m[i][j]);
                        acc = ctx.add_ct(&acc, &term);
                    }
                }
                let c_slots = [c[i]; PASTA_N];
                ctx.add_plain(&acc, &c_slots)
            })
            .collect()
    };

    let mix_branches_he = |l: &mut Vec<PastaBfvCiphertext>, r: &mut Vec<PastaBfvCiphertext>| {
        let pairs: Vec<(PastaBfvCiphertext, PastaBfvCiphertext)> = (0..PASTA_BRANCH)
            .into_par_iter()
            .map(|i| {
                let sum = ctx.add_ct(&l[i], &r[i]);
                (ctx.add_ct(&l[i], &sum), ctx.add_ct(&r[i], &sum))
            })
            .collect();
        for (i, (nl, nr)) in pairs.into_iter().enumerate() {
            l[i] = nl;
            r[i] = nr;
        }
    };

    for r in 0..PASTA_FEISTEL_ROUNDS {
        let (ml, mr, cl, cr) = pasta_affine_params(nonce, r);
        xl = apply_affine_he(&xl, &ml, &cl);
        xr = apply_affine_he(&xr, &mr, &cr);
        mix_branches_he(&mut xl, &mut xr);

        let prev_l = xl.clone();
        let prev_r = xr.clone();
        let (new_l, new_r) = rayon::join(
            || {
                (0..PASTA_BRANCH)
                    .into_par_iter()
                    .map(|i| {
                        if i == 0 {
                            prev_l[0].clone()
                        } else {
                            let sq = ctx.mul_ct(pk, &prev_l[i - 1], &prev_l[i - 1]);
                            ctx.add_ct(&prev_l[i], &sq)
                        }
                    })
                    .collect::<Vec<_>>()
            },
            || {
                (0..PASTA_BRANCH)
                    .into_par_iter()
                    .map(|i| {
                        if i == 0 {
                            prev_r[0].clone()
                        } else {
                            let sq = ctx.mul_ct(pk, &prev_r[i - 1], &prev_r[i - 1]);
                            ctx.add_ct(&prev_r[i], &sq)
                        }
                    })
                    .collect::<Vec<_>>()
            },
        );
        xl = new_l;
        xr = new_r;
    }

    let (ml, mr, cl, cr) = pasta_affine_params(nonce, PASTA_FEISTEL_ROUNDS);
    let mut l0 = ctx.mul_scalar(&xl[0], ml[0][0]);
    let mut r0 = ctx.mul_scalar(&xr[0], mr[0][0]);
    for j in 1..PASTA_BRANCH {
        if ml[0][j] != 0 {
            l0 = ctx.add_ct(&l0, &ctx.mul_scalar(&xl[j], ml[0][j]));
        }
        if mr[0][j] != 0 {
            r0 = ctx.add_ct(&r0, &ctx.mul_scalar(&xr[j], mr[0][j]));
        }
    }
    l0 = ctx.add_plain(&l0, &[cl[0]; PASTA_N]);
    r0 = ctx.add_plain(&r0, &[cr[0]; PASTA_N]);
    let sum0 = ctx.add_ct(&l0, &r0);
    let pre_sq = ctx.add_ct(&l0, &sum0);
    let enc_ks0 = ctx.mul_ct(pk, &pre_sq, &pre_sq);

    let zero_ct = PastaBfvCiphertext {
        key_id: pk.key_id,
        c0: core::array::from_fn(|_| vec![0u64; PASTA_N]),
        c1: core::array::from_fn(|_| vec![0u64; PASTA_N]),
    };
    let enc_c = ctx.add_plain(&zero_ct, symmetric_cts);
    ctx.sub_ct(&enc_c, &enc_ks0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use std::time::Instant;

    #[test]
    fn bfv_mul_depth_4_and_galois_rotation_check() {
        let mut rng = StdRng::seed_from_u64(123);
        let ctx = PastaBfvContext::new();
        let (pk, sk) = ctx.keygen(&mut rng);
        let mut vals = vec![0u64; 200];
        let mut expected_sum = 0u64;
        for s in 0..200 {
            vals[s] = (10 + s as u64) % 300;
            expected_sum = (expected_sum + vals[s]) % PASTA_T;
        }
        let packed = PastaBfvContext::pack_cyclic_slots(&vals);
        let ct = ctx.encrypt_simd(&pk, &packed, &mut rng);

        // Verify exact cyclic rotation by 1 and 4
        let r1 = ctx.rotate_slots(&pk, &ct, 1).unwrap();
        let d1 = ctx.decrypt_simd(&sk, &r1);
        assert_eq!(PastaBfvContext::read_cyclic_slot(&d1, 0), vals[1]);
        assert_eq!(PastaBfvContext::read_cyclic_slot(&d1, 5), vals[6]);

        // Verify full Galois sum collapse + slot-0 zero-masking!
        let collapsed = ctx.collapse_cohort_sum_only(&pk, &ct, 200).unwrap();
        let dec = ctx.decrypt_simd(&sk, &collapsed);
        assert_eq!(PastaBfvContext::read_cyclic_slot(&dec, 0), expected_sum);
        for s in 1..200 {
            assert_eq!(
                PastaBfvContext::read_cyclic_slot(&dec, s),
                0,
                "slot {s} must be zeroed out so individual readings are destroyed!"
            );
        }
    }

    #[test]
    fn untrusted_gateway_full4r_pasta3_galois_collapse_and_shamir_2of3_mhe() {
        let mut rng = StdRng::seed_from_u64(777);
        let ctx = PastaBfvContext::new();
        let (pk, sk) = ctx.keygen(&mut rng);

        // Split PASTA-3 secret key into 2-of-3 Shamir Threshold MHE shares!
        let shares = ctx.split_secret_key_shamir(&sk, 2, 3, &mut rng);

        let num_sensors = 200usize;
        let mut keys_l = vec![[0u64; PASTA_BRANCH]; num_sensors];
        let mut keys_r = vec![[0u64; PASTA_BRANCH]; num_sensors];
        for s in 0..num_sensors {
            for b in 0..PASTA_BRANCH {
                keys_l[s][b] = rng.random_range(0..PASTA_T);
                keys_r[s][b] = rng.random_range(0..PASTA_T);
            }
        }

        // Pack transposed keys in canonical cyclic Galois slot order!
        let enc_key_l: [PastaBfvCiphertext; PASTA_BRANCH] = core::array::from_fn(|b| {
            let vals: Vec<u64> = (0..num_sensors).map(|s| keys_l[s][b]).collect();
            let slots = PastaBfvContext::pack_cyclic_slots(&vals);
            ctx.encrypt_simd(&pk, &slots, &mut rng)
        });
        let enc_key_r: [PastaBfvCiphertext; PASTA_BRANCH] = core::array::from_fn(|b| {
            let vals: Vec<u64> = (0..num_sensors).map(|s| keys_r[s][b]).collect();
            let slots = PastaBfvContext::pack_cyclic_slots(&vals);
            ctx.encrypt_simd(&pk, &slots, &mut rng)
        });

        // 200 edge sensors emit pure symmetric PASTA-3 ciphertexts
        let nonce = [0x42u8; 16];
        let mut readings = Vec::with_capacity(num_sensors);
        let mut sym_vec = Vec::with_capacity(num_sensors);
        let mut expected_sum = 0u64;
        for s in 0..num_sensors {
            let v = (50 + (s as u64) % 200) % PASTA_T;
            readings.push(v);
            expected_sum = (expected_sum + v) % PASTA_T;
            let ks = pasta3_keystream_plain(&keys_l[s], &keys_r[s], &nonce);
            sym_vec.push((v + ks[0]) % PASTA_T);
        }
        let sym_cts = PastaBfvContext::pack_cyclic_slots(&sym_vec);

        // UNTRUSTED GATEWAY: full 4-round PASTA-3 transciphering + 8-step Galois sum collapse + zero-mask!
        let t0 = Instant::now();
        let enc_readings =
            transcipher_cohort_homomorphic(&ctx, &pk, &enc_key_l, &enc_key_r, &nonce, &sym_cts);
        let t1 = Instant::now();
        let enc_sum_only = ctx
            .collapse_cohort_sum_only(&pk, &enc_readings, num_sensors)
            .unwrap();
        let t2 = Instant::now();
        println!(
            "TRACK 2 FULL 4-ROUND PASTA-3 (N=8192, Q=216b 128-PQ): transcipher={:.1}ms, galois_collapse={:.1}ms, total={:.1}ms",
            (t1 - t0).as_secs_f64() * 1000.0,
            (t2 - t1).as_secs_f64() * 1000.0,
            (t2 - t0).as_secs_f64() * 1000.0,
        );

        // ANY 2 of 3 Shamir custodians decrypt ONLY the exact cohort sum (slots 1..199 == 0!)
        for subset in [[1u32, 2], [1, 3], [2, 3]] {
            let p_a = ctx
                .partial_decrypt_shamir(&shares[(subset[0] - 1) as usize], &enc_sum_only, &subset, &mut rng)
                .unwrap();
            let p_b = ctx
                .partial_decrypt_shamir(&shares[(subset[1] - 1) as usize], &enc_sum_only, &subset, &mut rng)
                .unwrap();
            let dec = ctx.combine_partial_decryptions(&enc_sum_only, &[p_a, p_b]).unwrap();
            assert_eq!(PastaBfvContext::read_cyclic_slot(&dec, 0), expected_sum);
            for s in 1..num_sensors {
                assert_eq!(
                    PastaBfvContext::read_cyclic_slot(&dec, s),
                    0,
                    "individual reading at slot {s} leaked!"
                );
            }
        }
    }
}
