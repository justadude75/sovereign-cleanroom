//! Fast negacyclic NTT/INTT over R_q = Z_q[X]/(X^2048 + 1) plus exact Z[X] polynomial
//! product and Greco ring-quotient witness computation.

use crate::params::{N, PSI0, PSI0_INV, PSI1, PSI1_INV, Q0, Q1};

#[inline]
pub fn mod_pow(base: u64, mut exp: u64, q: u64) -> u64 {
    let mut res = 1u128;
    let mut b = (base % q) as u128;
    let m = q as u128;
    while exp > 0 {
        if exp & 1 == 1 {
            res = (res * b) % m;
        }
        b = (b * b) % m;
        exp >>= 1;
    }
    res as u64
}

#[derive(Clone, Debug)]
pub struct NttPlan {
    pub q: u64,
    pub psi_pows: Vec<u64>,
    pub psi_inv_pows: Vec<u64>,
    pub n_inv: u64,
    pub bitrev: Vec<usize>,
    pub twiddles: Vec<u64>,
    pub inv_twiddles: Vec<u64>,
}

impl NttPlan {
    pub fn new(q: u64, psi: u64, psi_inv: u64) -> Self {
        let mut psi_pows = vec![1u64; N];
        let mut psi_inv_pows = vec![1u64; N];
        for i in 1..N {
            psi_pows[i] = ((psi_pows[i - 1] as u128 * psi as u128) % q as u128) as u64;
            psi_inv_pows[i] = ((psi_inv_pows[i - 1] as u128 * psi_inv as u128) % q as u128) as u64;
        }
        let n_inv = mod_pow(N as u64, q - 2, q);
        let log_n = N.trailing_zeros();
        let bitrev: Vec<usize> = (0..N)
            .map(|i| i.reverse_bits() >> (usize::BITS - log_n))
            .collect();

        // Standard cyclic root omega = psi^2 (primitive N-th root of unity)
        let omega = ((psi as u128 * psi as u128) % q as u128) as u64;
        let omega_inv = ((psi_inv as u128 * psi_inv as u128) % q as u128) as u64;

        let mut twiddles = vec![1u64; N / 2];
        let mut inv_twiddles = vec![1u64; N / 2];
        for i in 1..N / 2 {
            twiddles[i] = ((twiddles[i - 1] as u128 * omega as u128) % q as u128) as u64;
            inv_twiddles[i] =
                ((inv_twiddles[i - 1] as u128 * omega_inv as u128) % q as u128) as u64;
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

    pub fn for_q0() -> Self {
        Self::new(Q0, PSI0, PSI0_INV)
    }

    pub fn for_q1() -> Self {
        Self::new(Q1, PSI1, PSI1_INV)
    }

    /// Forward negacyclic NTT in place (twist by psi^i, then radix-2 DIT FFT).
    pub fn forward(&self, a: &mut [u64; N]) {
        let q = self.q as u128;
        for i in 0..N {
            a[i] = ((a[i] as u128 * self.psi_pows[i] as u128) % q) as u64;
        }
        for i in 0..N {
            let j = self.bitrev[i];
            if i < j {
                a.swap(i, j);
            }
        }
        let mut len = 2;
        while len <= N {
            let half = len / 2;
            let step = N / len;
            for start in (0..N).step_by(len) {
                for j in 0..half {
                    let w = self.twiddles[j * step] as u128;
                    let u = a[start + j] as u128;
                    let v = (a[start + j + half] as u128 * w) % q;
                    let sum = u + v;
                    a[start + j] = if sum >= q { (sum - q) as u64 } else { sum as u64 };
                    let diff = if u >= v { u - v } else { u + q - v };
                    a[start + j + half] = diff as u64;
                }
            }
            len <<= 1;
        }
    }

    /// Inverse negacyclic NTT in place.
    pub fn inverse(&self, a: &mut [u64; N]) {
        let q = self.q as u128;
        for i in 0..N {
            let j = self.bitrev[i];
            if i < j {
                a.swap(i, j);
            }
        }
        let mut len = 2;
        while len <= N {
            let half = len / 2;
            let step = N / len;
            for start in (0..N).step_by(len) {
                for j in 0..half {
                    let w = self.inv_twiddles[j * step] as u128;
                    let u = a[start + j] as u128;
                    let v = (a[start + j + half] as u128 * w) % q;
                    let sum = u + v;
                    a[start + j] = if sum >= q { (sum - q) as u64 } else { sum as u64 };
                    let diff = if u >= v { u - v } else { u + q - v };
                    a[start + j + half] = diff as u64;
                }
            }
            len <<= 1;
        }
        let n_inv = self.n_inv as u128;
        for i in 0..N {
            let v = (a[i] as u128 * n_inv) % q;
            a[i] = ((v * self.psi_inv_pows[i] as u128) % q) as u64;
        }
    }

    /// Exact linear transpose `INTT^T(v)` satisfying `dot(INTT(x), v) == dot(x, INTT^T(v)) mod q`.
    pub fn inverse_transpose(&self, v: &mut [u64; N]) {
        let q = self.q as u128;
        let n_inv = self.n_inv as u128;
        for i in 0..N {
            let t = (v[i] as u128 * n_inv) % q;
            v[i] = ((t * self.psi_inv_pows[i] as u128) % q) as u64;
        }
        for i in 0..N {
            let j = self.bitrev[i];
            if i < j {
                v.swap(i, j);
            }
        }
        let mut len = 2;
        while len <= N {
            let half = len / 2;
            let step = N / len;
            for start in (0..N).step_by(len) {
                for j in 0..half {
                    let w = self.inv_twiddles[j * step] as u128;
                    let u = v[start + j] as u128;
                    let t = (v[start + j + half] as u128 * w) % q;
                    let sum = u + t;
                    v[start + j] = if sum >= q { (sum - q) as u64 } else { sum as u64 };
                    let diff = if u >= t { u - t } else { u + q - t };
                    v[start + j + half] = diff as u64;
                }
            }
            len <<= 1;
        }
    }

    /// Negacyclic polynomial multiplication in R_q = Z_q[X]/(X^N + 1).
    pub fn mul_negacyclic(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let mut fa = *a;
        let mut fb = *b;
        self.forward(&mut fa);
        self.forward(&mut fb);
        let q = self.q as u128;
        for i in 0..N {
            fa[i] = ((fa[i] as u128 * fb[i] as u128) % q) as u64;
        }
        self.inverse(&mut fa);
        fa
    }
}

/// Exact integer polynomial multiplication `a(X) * u(X)` in `Z[X]` where `a` has coefficients
/// centered in `(-q/2, q/2]` and `u` is ternary in `{-1, 0, 1}`.
///
/// Decomposes into exact Greco ring quotients `(c, k, r)` satisfying the EXACT polynomial
/// identity in `Z[X]`:
///   `a(X) * u(X) + e(X) + msg(X) == c(X) + k(X) * (X^N + 1) + r(X) * q`
///
/// where:
/// - `c` has coefficients in `[0, q)` (the public RLWE ciphertext limb!)
/// - `k` has degree `< N - 1` (the exact upper-half coefficients of `a*u` folded via `X^N = -1`)
/// - `r` has degree `< N` (the exact integer quotient by `q`, bounded by `|r_i| <= N`!)
pub fn exact_greco_ring_mul_add(
    pk_mod_q: &[u64; N],
    u: &[i8; N],
    e: &[i8; N],
    unreduced_delta_m: Option<&[i128; N]>,
    q: u64,
) -> ([u64; N], [i64; N], [i64; N]) {
    let qi = q as i128;
    let half_q = (q as i64) / 2;

    // Center pk into (-q/2, q/2] so products stay minimal and bounded.
    let mut pk_c = [0i64; N];
    for i in 0..N {
        let v = pk_mod_q[i] as i64;
        pk_c[i] = if v > half_q { v - (q as i64) } else { v };
    }

    // Exact product in Z[X] of degree <= 2N - 2.
    let mut prod = vec![0i64; 2 * N];
    for i in 0..N {
        let ui = u[i];
        if ui == 0 {
            continue;
        }
        if ui == 1 {
            for j in 0..N {
                prod[i + j] += pk_c[j];
            }
        } else {
            for j in 0..N {
                prod[i + j] -= pk_c[j];
            }
        }
    }

    // Fold via X^N + 1:
    // prod(X) + e(X) + Delta*m(X) == c(X) + k(X)*(X^N + 1) + r(X)*q   EXACTLY in Z[X]!
    let mut k = [0i64; N];
    let mut c = [0u64; N];
    let mut r = [0i64; N];

    for i in 0..N {
        let upper = prod[i + N];
        k[i] = upper;
        let msg_term = match unreduced_delta_m {
            Some(m) => m[i],
            None => 0i128,
        };
        let total = (prod[i] - upper) as i128 + (e[i] as i128) + msg_term;
        let rem = total.rem_euclid(qi);
        let quot = (total - rem) / qi;
        debug_assert_eq!(quot * qi + rem, total);
        c[i] = rem as u64;
        r[i] = quot as i64;
    }

    (c, k, r)
}
