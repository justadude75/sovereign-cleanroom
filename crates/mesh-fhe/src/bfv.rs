//! Key-parameterized RNS-CRT BFV RLWE encryption, homomorphic evaluation,
//! exact Greco witness extraction, and threshold MHE decryption.

use crate::ntt::{NttPlan, exact_greco_ring_mul_add, mod_pow};
use crate::params::{
    DELTA, ERR_BOUND, N, PLAINTEXT_MODULUS_T, Q0, Q0_INV_MOD_Q1, Q1, Q_TOTAL, SUM_SLOT,
};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Public RLWE key `(pk0, pk1)` in R_Q = R_{q0} x R_{q1}.
/// Completely parameterized: rotating keys requires ZERO circuit or setup changes!
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicKey {
    pub key_id: [u8; 32],
    pub pk0_q0: Vec<u64>,
    pub pk0_q1: Vec<u64>,
    pub pk1_q0: Vec<u64>,
    pub pk1_q1: Vec<u64>,
}

impl PublicKey {
    pub fn compute_key_id(
        pk0_q0: &[u64],
        pk0_q1: &[u64],
        pk1_q0: &[u64],
        pk1_q1: &[u64],
    ) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"SMESH-BFV-PK-V1\0");
        for slice in [pk0_q0, pk0_q1, pk1_q0, pk1_q1] {
            for &v in slice {
                h.update(&v.to_le_bytes());
            }
        }
        *h.finalize().as_bytes()
    }

    pub fn validate(&self) -> bool {
        self.pk0_q0.len() == N
            && self.pk0_q1.len() == N
            && self.pk1_q0.len() == N
            && self.pk1_q1.len() == N
            && self.pk0_q0.iter().all(|&x| x < Q0)
            && self.pk1_q0.iter().all(|&x| x < Q0)
            && self.pk0_q1.iter().all(|&x| x < Q1)
            && self.pk1_q1.iter().all(|&x| x < Q1)
            && Self::compute_key_id(&self.pk0_q0, &self.pk0_q1, &self.pk1_q0, &self.pk1_q1)
                == self.key_id
    }
}

/// Ternary RLWE secret key `s in {-1, 0, 1}^N`.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey {
    pub key_id: [u8; 32],
    pub s: Vec<i8>,
}

pub struct KeyPair {
    pub pk: PublicKey,
    pub sk: SecretKey,
}

impl KeyPair {
    pub fn generate<R: RngExt + ?Sized>(rng: &mut R) -> Self {
        let plan0 = NttPlan::for_q0();
        let plan1 = NttPlan::for_q1();

        let mut s = vec![0i8; N];
        let mut s_q0 = [0u64; N];
        let mut s_q1 = [0u64; N];
        let mut a_q0 = [0u64; N];
        let mut a_q1 = [0u64; N];
        let mut e_q0 = [0u64; N];
        let mut e_q1 = [0u64; N];

        for i in 0..N {
            let si = (rng.random_range(0u8..3) as i8) - 1;
            s[i] = si;
            s_q0[i] = if si >= 0 { si as u64 } else { Q0 - 1 };
            s_q1[i] = if si >= 0 { si as u64 } else { Q1 - 1 };

            a_q0[i] = rng.random_range(0..Q0);
            a_q1[i] = rng.random_range(0..Q1);

            let ei = rng.random_range(-ERR_BOUND..=ERR_BOUND);
            e_q0[i] = (ei.rem_euclid(Q0 as i64)) as u64;
            e_q1[i] = (ei.rem_euclid(Q1 as i64)) as u64;
        }

        // pk0 = -(a * s) + e mod Q, pk1 = a
        let as_q0 = plan0.mul_negacyclic(&a_q0, &s_q0);
        let as_q1 = plan1.mul_negacyclic(&a_q1, &s_q1);

        let mut pk0_q0 = vec![0u64; N];
        let mut pk0_q1 = vec![0u64; N];
        for i in 0..N {
            pk0_q0[i] = (Q0 - as_q0[i] + e_q0[i]) % Q0;
            pk0_q1[i] = (Q1 - as_q1[i] + e_q1[i]) % Q1;
        }

        let pk1_q0 = a_q0.to_vec();
        let pk1_q1 = a_q1.to_vec();
        let key_id = PublicKey::compute_key_id(&pk0_q0, &pk0_q1, &pk1_q0, &pk1_q1);

        Self {
            pk: PublicKey {
                key_id,
                pk0_q0,
                pk0_q1,
                pk1_q0,
                pk1_q1,
            },
            sk: SecretKey { key_id, s },
        }
    }
}

/// RNS-CRT BFV RLWE Ciphertext `(c0, c1) in R_Q^2`.
/// Compact packed wire representation: `2 * 2048 * 7 = 28,672 bytes` (fits in 1 cell!).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Ciphertext {
    pub key_id: [u8; 32],
    pub cohort_count: u32,
    pub c0_q0: Vec<u64>,
    pub c0_q1: Vec<u64>,
    pub c1_q0: Vec<u64>,
    pub c1_q1: Vec<u64>,
}

impl Ciphertext {
    pub fn digest(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"SMESH-BFV-CT-V1\0");
        h.update(&self.key_id);
        h.update(&self.cohort_count.to_le_bytes());
        for slice in [&self.c0_q0, &self.c0_q1, &self.c1_q0, &self.c1_q1] {
            for &v in slice {
                h.update(&v.to_le_bytes());
            }
        }
        *h.finalize().as_bytes()
    }

    pub fn validate(&self) -> bool {
        self.c0_q0.len() == N
            && self.c0_q1.len() == N
            && self.c1_q0.len() == N
            && self.c1_q1.len() == N
            && self.c0_q0.iter().all(|&x| x < Q0)
            && self.c1_q0.iter().all(|&x| x < Q0)
            && self.c0_q1.iter().all(|&x| x < Q1)
            && self.c1_q1.iter().all(|&x| x < Q1)
    }

    /// Homomorphic addition of two BFV ciphertexts under the same `key_id`.
    /// Adds all 200 individual sensor slots AND slot 200 (the exact cohort SUM) in ciphertext space!
    pub fn add(&self, other: &Self) -> anyhow::Result<Self> {
        anyhow::ensure!(
            self.key_id == other.key_id,
            "cannot homomorphically add ciphertexts under different FHE keys"
        );
        let mut c0_q0 = vec![0u64; N];
        let mut c0_q1 = vec![0u64; N];
        let mut c1_q0 = vec![0u64; N];
        let mut c1_q1 = vec![0u64; N];
        for i in 0..N {
            c0_q0[i] = (self.c0_q0[i] + other.c0_q0[i]) % Q0;
            c0_q1[i] = (self.c0_q1[i] + other.c0_q1[i]) % Q1;
            c1_q0[i] = (self.c1_q0[i] + other.c1_q0[i]) % Q0;
            c1_q1[i] = (self.c1_q1[i] + other.c1_q1[i]) % Q1;
        }
        Ok(Self {
            key_id: self.key_id,
            cohort_count: self.cohort_count + other.cohort_count,
            c0_q0,
            c0_q1,
            c1_q0,
            c1_q1,
        })
    }

    /// Homomorphic scalar multiplication by a small positive integer `k` (weighted analytics).
    pub fn mul_scalar(&self, k: u64) -> Self {
        let mut c0_q0 = vec![0u64; N];
        let mut c0_q1 = vec![0u64; N];
        let mut c1_q0 = vec![0u64; N];
        let mut c1_q1 = vec![0u64; N];
        for i in 0..N {
            c0_q0[i] = ((self.c0_q0[i] as u128 * k as u128) % Q0 as u128) as u64;
            c0_q1[i] = ((self.c0_q1[i] as u128 * k as u128) % Q1 as u128) as u64;
            c1_q0[i] = ((self.c1_q0[i] as u128 * k as u128) % Q0 as u128) as u64;
            c1_q1[i] = ((self.c1_q1[i] as u128 * k as u128) % Q1 as u128) as u64;
        }
        Self {
            key_id: self.key_id,
            cohort_count: self.cohort_count,
            c0_q0,
            c0_q1,
            c1_q0,
            c1_q1,
        }
    }

    /// Compact 54-bit packed serialization (`2 * 2048 * 7 = 28,672 B`).
    pub fn to_packed_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(36 + 2 * N * 7);
        out.extend_from_slice(&self.key_id);
        out.extend_from_slice(&self.cohort_count.to_le_bytes());
        for i in 0..N {
            let v0 = crt_reconstruct(self.c0_q0[i], self.c0_q1[i]);
            out.extend_from_slice(&v0.to_le_bytes()[0..7]);
        }
        for i in 0..N {
            let v1 = crt_reconstruct(self.c1_q0[i], self.c1_q1[i]);
            out.extend_from_slice(&v1.to_le_bytes()[0..7]);
        }
        out
    }
}

/// Complete exact Greco polynomial-ring witness for proving valid RLWE encryption
/// without any in-circuit NTTs and without hardcoding `pk` into the circuit!
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct GrecoWitness {
    pub m: Vec<u64>,   // length N: slots 0..200 = readings, slot 200 = exact sum, rest = 0
    pub u: Vec<i8>,    // length N: ternary randomness in {-1, 0, 1}
    pub e0: Vec<i8>,   // length N: error in [-ERR_BOUND, ERR_BOUND]
    pub e1: Vec<i8>,   // length N: error in [-ERR_BOUND, ERR_BOUND]
    pub k0_q0: Vec<i64>,
    pub r0_q0: Vec<i64>,
    pub k0_q1: Vec<i64>,
    pub r0_q1: Vec<i64>,
    pub k1_q0: Vec<i64>,
    pub r1_q0: Vec<i64>,
    pub k1_q1: Vec<i64>,
    pub r1_q1: Vec<i64>,
}

/// Encrypt 200 verified sensor readings into a BFV RLWE ciphertext and extract the exact
/// Greco polynomial-ring witness for `GrecoRlweAir`.
pub fn encrypt_cohort_with_greco_witness<R: RngExt + ?Sized>(
    pk: &PublicKey,
    readings: &[u64],
    rng: &mut R,
) -> (Ciphertext, GrecoWitness) {
    assert_eq!(readings.len(), SUM_SLOT, "expected exactly 200 readings");
    let mut m = vec![0u64; N];
    let mut sum = 0u64;
    for (i, &v) in readings.iter().enumerate() {
        m[i] = v;
        sum += v;
    }
    m[SUM_SLOT] = sum;

    // Sample ternary u and bounded errors e0, e1
    let mut u = [0i8; N];
    let mut e0 = [0i8; N];
    let mut e1 = [0i8; N];
    for i in 0..N {
        u[i] = (rng.random_range(0u8..3) as i8) - 1;
        e0[i] = rng.random_range(-ERR_BOUND..=ERR_BOUND) as i8;
        e1[i] = rng.random_range(-ERR_BOUND..=ERR_BOUND) as i8;
    }

    // Exact unreduced scaled message `Delta * m[i]` in Z (< 2^52 << p_GL/2 = 2^63):
    // satisfies `pk0_c * u + e0 + Delta * m == c0 + k0*(X^N + 1) + r0*q_ell` identically in Z[X]!
    let mut delta_m = [0i128; N];
    for i in 0..N {
        delta_m[i] = (DELTA as i128) * (m[i] as i128);
    }

    let pk0_q0: [u64; N] = pk.pk0_q0.as_slice().try_into().unwrap();
    let pk0_q1: [u64; N] = pk.pk0_q1.as_slice().try_into().unwrap();
    let pk1_q0: [u64; N] = pk.pk1_q0.as_slice().try_into().unwrap();
    let pk1_q1: [u64; N] = pk.pk1_q1.as_slice().try_into().unwrap();

    let (c0_q0, k0_q0, r0_q0) = exact_greco_ring_mul_add(&pk0_q0, &u, &e0, Some(&delta_m), Q0);
    let (c0_q1, k0_q1, r0_q1) = exact_greco_ring_mul_add(&pk0_q1, &u, &e0, Some(&delta_m), Q1);
    let (c1_q0, k1_q0, r1_q0) = exact_greco_ring_mul_add(&pk1_q0, &u, &e1, None, Q0);
    let (c1_q1, k1_q1, r1_q1) = exact_greco_ring_mul_add(&pk1_q1, &u, &e1, None, Q1);

    let ct = Ciphertext {
        key_id: pk.key_id,
        cohort_count: 1,
        c0_q0: c0_q0.to_vec(),
        c0_q1: c0_q1.to_vec(),
        c1_q0: c1_q0.to_vec(),
        c1_q1: c1_q1.to_vec(),
    };

    let witness = GrecoWitness {
        m,
        u: u.to_vec(),
        e0: e0.to_vec(),
        e1: e1.to_vec(),
        k0_q0: k0_q0.to_vec(),
        r0_q0: r0_q0.to_vec(),
        k0_q1: k0_q1.to_vec(),
        r0_q1: r0_q1.to_vec(),
        k1_q0: k1_q0.to_vec(),
        r1_q0: r1_q0.to_vec(),
        k1_q1: k1_q1.to_vec(),
        r1_q1: r1_q1.to_vec(),
    };

    (ct, witness)
}

#[inline]
pub fn crt_reconstruct(v0: u64, v1: u64) -> u128 {
    // Garner's algorithm: x = v0 + q0 * (((v1 - v0) mod q1) * q0_inv mod q1)
    let diff = if v1 >= v0 % Q1 {
        v1 - (v0 % Q1)
    } else {
        v1 + Q1 - (v0 % Q1)
    };
    let h = ((diff as u128 * Q0_INV_MOD_Q1 as u128) % Q1 as u128) as u128;
    (v0 as u128) + (Q0 as u128) * h
}

/// Exact BFV decryption: `m = round(t * (c0 + c1 * s mod Q) / Q) mod t`.
/// Returns all `N` decrypted slots (slots `0..200` = per-sensor sums, slot `200` = exact aggregate SUM).
pub fn decrypt(sk: &SecretKey, ct: &Ciphertext) -> anyhow::Result<Vec<u64>> {
    anyhow::ensure!(sk.key_id == ct.key_id, "secret key ID does not match ciphertext");
    let plan0 = NttPlan::for_q0();
    let plan1 = NttPlan::for_q1();

    let mut s_q0 = [0u64; N];
    let mut s_q1 = [0u64; N];
    for i in 0..N {
        s_q0[i] = if sk.s[i] >= 0 { sk.s[i] as u64 } else { Q0 - 1 };
        s_q1[i] = if sk.s[i] >= 0 { sk.s[i] as u64 } else { Q1 - 1 };
    }
    let c1_q0: [u64; N] = ct.c1_q0.as_slice().try_into().unwrap();
    let c1_q1: [u64; N] = ct.c1_q1.as_slice().try_into().unwrap();

    let c1s_q0 = plan0.mul_negacyclic(&c1_q0, &s_q0);
    let c1s_q1 = plan1.mul_negacyclic(&c1_q1, &s_q1);

    let mut out = vec![0u64; N];
    for i in 0..N {
        let v0 = (ct.c0_q0[i] + c1s_q0[i]) % Q0;
        let v1 = (ct.c0_q1[i] + c1s_q1[i]) % Q1;
        let v = crt_reconstruct(v0, v1);
        let half_delta = (DELTA as u128) / 2;
        out[i] = if v >= Q_TOTAL - half_delta {
            0
        } else {
            (((v + half_delta) / (DELTA as u128)) % (PLAINTEXT_MODULUS_T as u128)) as u64
        };
    }
    Ok(out)
}

/// Additive threshold MHE secret share for distributed Sanctuary Core decryption
/// (PANTHERIA / Lattigo noise-flooded partial decryption model).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ThresholdKeyShare {
    pub party_id: u32,
    pub key_id: [u8; 32],
    pub s_q0: Vec<u64>,
    pub s_q1: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartialDecryptionShare {
    pub party_id: u32,
    pub key_id: [u8; 32],
    pub share_q0: Vec<u64>,
    pub share_q1: Vec<u64>,
}

/// Lagrange interpolation coefficient `lambda_i(0) mod q` for 1-indexed Shamir party `party_x`
/// among the participating `active_xs` (`|active_xs| == threshold_t`).
pub fn lagrange_coeff(party_x: u64, active_xs: &[u64], q: u64) -> u64 {
    let mut num = 1u128;
    let mut den = 1u128;
    let qu = q as u128;
    let xi = party_x % q;
    for &xj_raw in active_xs {
        let xj = xj_raw % q;
        if xj == xi {
            continue;
        }
        num = (num * ((q - xj) as u128)) % qu;
        let diff = if xi >= xj { xi - xj } else { xi + q - xj };
        den = (den * (diff as u128)) % qu;
    }
    let den_inv = mod_pow(den as u64, q - 2, q) as u128;
    ((num * den_inv) % qu) as u64
}

/// Split `sk` into `total_n` Shamir threshold shares with reconstruction threshold `threshold_t`
/// over both prime RNS moduli `Q0` and `Q1` (1-indexed party IDs `1..=total_n`).
pub fn split_secret_key_shamir<R: RngExt + ?Sized>(
    sk: &SecretKey,
    threshold_t: usize,
    total_n: usize,
    rng: &mut R,
) -> Vec<ThresholdKeyShare> {
    assert!(threshold_t >= 2 && threshold_t <= total_n);
    let mut shares: Vec<ThresholdKeyShare> = (1..=total_n)
        .map(|p| ThresholdKeyShare {
            party_id: p as u32,
            key_id: sk.key_id,
            s_q0: vec![0u64; N],
            s_q1: vec![0u64; N],
        })
        .collect();

    for i in 0..N {
        let s0 = if sk.s[i] >= 0 { sk.s[i] as u64 } else { Q0 - 1 };
        let s1 = if sk.s[i] >= 0 { sk.s[i] as u64 } else { Q1 - 1 };
        let mut coeffs0 = Vec::with_capacity(threshold_t);
        let mut coeffs1 = Vec::with_capacity(threshold_t);
        coeffs0.push(s0);
        coeffs1.push(s1);
        for _ in 1..threshold_t {
            coeffs0.push(rng.random_range(0..Q0));
            coeffs1.push(rng.random_range(0..Q1));
        }
        for (idx, sh) in shares.iter_mut().enumerate() {
            let x = (idx + 1) as u64;
            let mut val0 = 0u64;
            let mut val1 = 0u64;
            let mut xpow0 = 1u64;
            let mut xpow1 = 1u64;
            for k in 0..threshold_t {
                val0 = ((val0 as u128 + coeffs0[k] as u128 * xpow0 as u128) % Q0 as u128) as u64;
                val1 = ((val1 as u128 + coeffs1[k] as u128 * xpow1 as u128) % Q1 as u128) as u64;
                xpow0 = ((xpow0 as u128 * x as u128) % Q0 as u128) as u64;
                xpow1 = ((xpow1 as u128 * x as u128) % Q1 as u128) as u64;
            }
            sh.s_q0[i] = val0;
            sh.s_q1[i] = val1;
        }
    }
    shares
}

/// Compute one Shamir custodian's Lagrange-weighted, noise-flooded partial decryption share.
pub fn partial_decrypt_shamir<R: RngExt + ?Sized>(
    share: &ThresholdKeyShare,
    ct: &Ciphertext,
    active_party_ids: &[u32],
    rng: &mut R,
) -> anyhow::Result<PartialDecryptionShare> {
    anyhow::ensure!(share.key_id == ct.key_id, "share key_id mismatch");
    anyhow::ensure!(
        active_party_ids.contains(&share.party_id),
        "party {} not in active quorum {:?}",
        share.party_id,
        active_party_ids
    );
    let xs: Vec<u64> = active_party_ids.iter().map(|&p| p as u64).collect();
    let lam0 = lagrange_coeff(share.party_id as u64, &xs, Q0);
    let lam1 = lagrange_coeff(share.party_id as u64, &xs, Q1);

    let plan0 = NttPlan::for_q0();
    let plan1 = NttPlan::for_q1();
    let c1_q0: [u64; N] = ct.c1_q0.as_slice().try_into().unwrap();
    let c1_q1: [u64; N] = ct.c1_q1.as_slice().try_into().unwrap();
    let s_q0: [u64; N] = share.s_q0.as_slice().try_into().unwrap();
    let s_q1: [u64; N] = share.s_q1.as_slice().try_into().unwrap();

    let mut d0 = plan0.mul_negacyclic(&c1_q0, &s_q0);
    let mut d1 = plan1.mul_negacyclic(&c1_q1, &s_q1);
    for i in 0..N {
        let smudge = rng.random_range(-256i64..=256i64);
        let w0 = ((d0[i] as u128 * lam0 as u128) % Q0 as u128) as i64;
        let w1 = ((d1[i] as u128 * lam1 as u128) % Q1 as u128) as i64;
        d0[i] = (w0 + smudge).rem_euclid(Q0 as i64) as u64;
        d1[i] = (w1 + smudge).rem_euclid(Q1 as i64) as u64;
    }
    Ok(PartialDecryptionShare {
        party_id: share.party_id,
        key_id: share.key_id,
        share_q0: d0.to_vec(),
        share_q1: d1.to_vec(),
    })
}

/// Split `sk` into `parties` additive RNS shares (`sum s_i == s mod Q`).
pub fn split_secret_key<R: RngExt + ?Sized>(
    sk: &SecretKey,
    parties: usize,
    rng: &mut R,
) -> Vec<ThresholdKeyShare> {
    assert!(parties >= 2);
    let mut shares = Vec::with_capacity(parties);
    let mut acc_q0 = vec![0u64; N];
    let mut acc_q1 = vec![0u64; N];

    for p in 0..(parties - 1) {
        let mut sq0 = vec![0u64; N];
        let mut sq1 = vec![0u64; N];
        for i in 0..N {
            sq0[i] = rng.random_range(0..Q0);
            sq1[i] = rng.random_range(0..Q1);
            acc_q0[i] = (acc_q0[i] + sq0[i]) % Q0;
            acc_q1[i] = (acc_q1[i] + sq1[i]) % Q1;
        }
        shares.push(ThresholdKeyShare {
            party_id: p as u32,
            key_id: sk.key_id,
            s_q0: sq0,
            s_q1: sq1,
        });
    }
    let mut last_q0 = vec![0u64; N];
    let mut last_q1 = vec![0u64; N];
    for i in 0..N {
        let target0 = if sk.s[i] >= 0 { sk.s[i] as u64 } else { Q0 - 1 };
        let target1 = if sk.s[i] >= 0 { sk.s[i] as u64 } else { Q1 - 1 };
        last_q0[i] = (target0 + Q0 - acc_q0[i]) % Q0;
        last_q1[i] = (target1 + Q1 - acc_q1[i]) % Q1;
    }
    shares.push(ThresholdKeyShare {
        party_id: (parties - 1) as u32,
        key_id: sk.key_id,
        s_q0: last_q0,
        s_q1: last_q1,
    });
    shares
}

/// Compute one party's noise-flooded partial decryption share `d_i = c1 * s_i + e_smudge`.
pub fn partial_decrypt<R: RngExt + ?Sized>(
    share: &ThresholdKeyShare,
    ct: &Ciphertext,
    rng: &mut R,
) -> anyhow::Result<PartialDecryptionShare> {
    anyhow::ensure!(share.key_id == ct.key_id, "share key_id mismatch");
    let plan0 = NttPlan::for_q0();
    let plan1 = NttPlan::for_q1();
    let c1_q0: [u64; N] = ct.c1_q0.as_slice().try_into().unwrap();
    let c1_q1: [u64; N] = ct.c1_q1.as_slice().try_into().unwrap();
    let s_q0: [u64; N] = share.s_q0.as_slice().try_into().unwrap();
    let s_q1: [u64; N] = share.s_q1.as_slice().try_into().unwrap();

    let mut d0 = plan0.mul_negacyclic(&c1_q0, &s_q0);
    let mut d1 = plan1.mul_negacyclic(&c1_q1, &s_q1);
    // Bounded smudging noise (well within Delta/2 = 523,712)
    for i in 0..N {
        let smudge = rng.random_range(-256i64..=256i64);
        d0[i] = ((d0[i] as i64 + smudge).rem_euclid(Q0 as i64)) as u64;
        d1[i] = ((d1[i] as i64 + smudge).rem_euclid(Q1 as i64)) as u64;
    }
    Ok(PartialDecryptionShare {
        party_id: share.party_id,
        key_id: share.key_id,
        share_q0: d0.to_vec(),
        share_q1: d1.to_vec(),
    })
}

/// Combine all threshold partial decryptions with `ct.c0` to recover the exact plaintext vector.
pub fn combine_partial_decryptions(
    ct: &Ciphertext,
    partials: &[PartialDecryptionShare],
) -> anyhow::Result<Vec<u64>> {
    anyhow::ensure!(!partials.is_empty(), "no partial decryptions provided");
    let mut out = vec![0u64; N];
    for i in 0..N {
        let mut v0 = ct.c0_q0[i];
        let mut v1 = ct.c0_q1[i];
        for p in partials {
            anyhow::ensure!(p.key_id == ct.key_id, "partial key_id mismatch");
            v0 = (v0 + p.share_q0[i]) % Q0;
            v1 = (v1 + p.share_q1[i]) % Q1;
        }
        let v = crt_reconstruct(v0, v1);
        let half_delta = (DELTA as u128) / 2;
        out[i] = if v >= Q_TOTAL - half_delta {
            0
        } else {
            (((v + half_delta) / (DELTA as u128)) % (PLAINTEXT_MODULUS_T as u128)) as u64
        };
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    #[test]
    fn bfv_homomorphic_multi_cohort_sum_and_threshold_decryption() {
        let mut rng = StdRng::seed_from_u64(42);
        let kp = KeyPair::generate(&mut rng);
        assert!(kp.pk.validate());

        let r1: Vec<u64> = (0..SUM_SLOT).map(|i| 1000 + (i as u64) * 17).collect();
        let r2: Vec<u64> = (0..SUM_SLOT).map(|i| 5000 + (i as u64) * 31).collect();
        let expected_sum1: u64 = r1.iter().sum();
        let expected_sum2: u64 = r2.iter().sum();

        let (ct1, _w1) = encrypt_cohort_with_greco_witness(&kp.pk, &r1, &mut rng);
        let (ct2, _w2) = encrypt_cohort_with_greco_witness(&kp.pk, &r2, &mut rng);
        assert_eq!(ct1.to_packed_bytes().len(), 36 + 2 * N * 7);

        // Decrypt single cohort
        let dec1 = decrypt(&kp.sk, &ct1).unwrap();
        assert_eq!(dec1[SUM_SLOT], expected_sum1);
        for i in 0..SUM_SLOT {
            assert_eq!(dec1[i], r1[i]);
        }

        // Real homomorphic addition of 2 cohorts without decrypting!
        let ct_sum = ct1.add(&ct2).unwrap();
        assert_eq!(ct_sum.cohort_count, 2);
        let dec_sum = decrypt(&kp.sk, &ct_sum).unwrap();
        assert_eq!(dec_sum[SUM_SLOT], expected_sum1 + expected_sum2);
        for i in 0..SUM_SLOT {
            assert_eq!(dec_sum[i], r1[i] + r2[i]);
        }

        // Threshold 3-party MHE decryption!
        let shares = split_secret_key(&kp.sk, 3, &mut rng);
        let partials: Vec<_> = shares
            .iter()
            .map(|sh| partial_decrypt(sh, &ct_sum, &mut rng).unwrap())
            .collect();
        let dec_thresh = combine_partial_decryptions(&ct_sum, &partials).unwrap();
        assert_eq!(dec_thresh[SUM_SLOT], expected_sum1 + expected_sum2);

        // True 2-of-3 Shamir Threshold MHE: EVERY 2-party subset decrypts identically!
        let shamir_shares = split_secret_key_shamir(&kp.sk, 2, 3, &mut rng);
        for subset in [[1u32, 2], [1, 3], [2, 3]] {
            let p_a = partial_decrypt_shamir(
                &shamir_shares[(subset[0] - 1) as usize],
                &ct_sum,
                &subset,
                &mut rng,
            )
            .unwrap();
            let p_b = partial_decrypt_shamir(
                &shamir_shares[(subset[1] - 1) as usize],
                &ct_sum,
                &subset,
                &mut rng,
            )
            .unwrap();
            let dec_s = combine_partial_decryptions(&ct_sum, &[p_a, p_b]).unwrap();
            assert_eq!(dec_s[SUM_SLOT], expected_sum1 + expected_sum2);
        }

        // Zero-setup key rotation: generate new keypair immediately
        let kp2 = KeyPair::generate(&mut rng);
        assert_ne!(kp.pk.key_id, kp2.pk.key_id);
        let (ct_rot, _) = encrypt_cohort_with_greco_witness(&kp2.pk, &r1, &mut rng);
        assert_eq!(decrypt(&kp2.sk, &ct_rot).unwrap()[SUM_SLOT], expected_sum1);
    }
}
