//! Dealerless Interactive `t`-of-`N` Threshold RLWE Distributed Key Generation (DKG)
//! + Homomorphic Multi-Cohort Encrypted Analytics (`COUNT`, `SUM`, `SUM_OF_SQUARES`, `VARIANCE`, `8-BIN HISTOGRAM`)
//! + Strict BFV Noise-Floor Byzantine Corruption Detector.
//!
//! Zero Trusted Dealer:
//! - Every custodian `p in 1..=N` samples its own independent local ternary RLWE secret `s_p in {-1,0,1}^N`
//!   and error `e_p`, publishes ONLY `pk0_share_p = -(a * s_p) + e_p mod Q`, and Shamir-splits `s_p` into
//!   `t`-of-`N` sub-shares `{sub_{p -> j}}` for peers `j in 1..=N`, immediately zeroizing `s_p`!
//! - Joint public key `pk0 = sum_p pk0_share_p mod Q`, `pk1 = a`.
//! - Each custodian `j` aggregates its received sub-shares `s_j = sum_p sub_{p -> j} mod Q`, producing
//!   an exact `t`-of-`N` Shamir sharing of the joint secret `s = sum_p s_p` WITHOUT ANY MACHINE EVER
//!   COMPUTING OR HOLDING `s`!

use crate::bfv::{
    Ciphertext, PartialDecryptionShare, PublicKey, ThresholdKeyShare, encrypt_cohort_with_greco_witness,
};
use crate::ntt::NttPlan;
use crate::params::{DELTA, ERR_BOUND, N, PLAINTEXT_MODULUS_T, Q0, Q0_INV_MOD_Q1, Q1, Q_TOTAL, SUM_SLOT};
use anyhow::Result;
use rand::RngExt;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

// ---------------------------------------------------------------------------
// 1. Dealerless 2-Round Threshold RLWE DKG
// ---------------------------------------------------------------------------

/// Public CRS polynomial `a = (a_q0, a_q1)` deterministically expanded from `session_id`.
pub fn expand_dkg_crs(session_id: &[u8; 32]) -> (Vec<u64>, Vec<u64>) {
    let mut h = blake3::Hasher::new();
    h.update(b"SMESH-DKG-CRS-A-V1\0");
    h.update(session_id);
    let mut xof = h.finalize_xof();
    let mut a_q0 = vec![0u64; N];
    let mut a_q1 = vec![0u64; N];
    let mut buf = [0u8; 8];
    for i in 0..N {
        xof.fill(&mut buf);
        let r0 = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as u64;
        let r1 = u32::from_le_bytes(buf[4..8].try_into().unwrap()) as u64;
        a_q0[i] = r0 % Q0;
        a_q1[i] = r1 % Q1;
    }
    (a_q0, a_q1)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DkgPublicShare {
    pub session_id: [u8; 32],
    pub party_id: u32,
    pub pk0_q0: Vec<u64>,
    pub pk0_q1: Vec<u64>,
}

/// One party's private Shamir sub-share sent confidentially from `from_party` to `to_party`.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct DkgSubShare {
    pub session_id: [u8; 32],
    pub from_party: u32,
    pub to_party: u32,
    pub s_q0: Vec<u64>,
    pub s_q1: Vec<u64>,
}

pub struct DkgRound1Output {
    pub public_share: DkgPublicShare,
    /// `total_n` sub-shares indexed `0..total_n` for recipients `1..=total_n`.
    pub sub_shares: Vec<DkgSubShare>,
}

/// Round 1 on Custodian `party_id`: samples local secret `s_p`, computes `pk0_share_p`,
/// Shamir-splits `s_p` into `threshold_t`-of-`total_n` sub-shares, and drops `s_p` immediately!
pub fn dkg_round1<R: RngExt + ?Sized>(
    session_id: [u8; 32],
    party_id: u32,
    threshold_t: usize,
    total_n: usize,
    rng: &mut R,
) -> DkgRound1Output {
    assert!(threshold_t >= 2 && threshold_t <= total_n);
    assert!(party_id >= 1 && (party_id as usize) <= total_n);

    let (a_q0, a_q1) = expand_dkg_crs(&session_id);
    let plan0 = NttPlan::for_q0();
    let plan1 = NttPlan::for_q1();

    let mut s_q0 = [0u64; N];
    let mut s_q1 = [0u64; N];
    let mut e_q0 = [0u64; N];
    let mut e_q1 = [0u64; N];
    for i in 0..N {
        let si = (rng.random_range(0u8..3) as i64) - 1; // local ternary s_p in {-1, 0, 1}
        let ei = rng.random_range(-ERR_BOUND..=ERR_BOUND);
        s_q0[i] = si.rem_euclid(Q0 as i64) as u64;
        s_q1[i] = si.rem_euclid(Q1 as i64) as u64;
        e_q0[i] = ei.rem_euclid(Q0 as i64) as u64;
        e_q1[i] = ei.rem_euclid(Q1 as i64) as u64;
    }

    let a0_arr: [u64; N] = a_q0.as_slice().try_into().unwrap();
    let a1_arr: [u64; N] = a_q1.as_slice().try_into().unwrap();
    let as0 = plan0.mul_negacyclic(&a0_arr, &s_q0);
    let as1 = plan1.mul_negacyclic(&a1_arr, &s_q1);

    let mut pk0_q0 = vec![0u64; N];
    let mut pk0_q1 = vec![0u64; N];
    for i in 0..N {
        pk0_q0[i] = (Q0 - as0[i] + e_q0[i]) % Q0;
        pk0_q1[i] = (Q1 - as1[i] + e_q1[i]) % Q1;
    }

    // Shamir-split local `s_p` into `total_n` sub-shares of threshold `threshold_t`
    let mut sub_shares: Vec<DkgSubShare> = (1..=total_n)
        .map(|j| DkgSubShare {
            session_id,
            from_party: party_id,
            to_party: j as u32,
            s_q0: vec![0u64; N],
            s_q1: vec![0u64; N],
        })
        .collect();

    for i in 0..N {
        let mut c0 = Vec::with_capacity(threshold_t);
        let mut c1 = Vec::with_capacity(threshold_t);
        c0.push(s_q0[i]);
        c1.push(s_q1[i]);
        for _ in 1..threshold_t {
            c0.push(rng.random_range(0..Q0));
            c1.push(rng.random_range(0..Q1));
        }
        for (idx, sub) in sub_shares.iter_mut().enumerate() {
            let x = (idx + 1) as u64;
            let mut v0 = 0u64;
            let mut v1 = 0u64;
            let mut xp0 = 1u64;
            let mut xp1 = 1u64;
            for k in 0..threshold_t {
                v0 = ((v0 as u128 + c0[k] as u128 * xp0 as u128) % Q0 as u128) as u64;
                v1 = ((v1 as u128 + c1[k] as u128 * xp1 as u128) % Q1 as u128) as u64;
                xp0 = ((xp0 as u128 * x as u128) % Q0 as u128) as u64;
                xp1 = ((xp1 as u128 * x as u128) % Q1 as u128) as u64;
            }
            sub.s_q0[i] = v0;
            sub.s_q1[i] = v1;
        }
    }

    // Zeroize local secret immediately before returning!
    s_q0.zeroize();
    s_q1.zeroize();

    DkgRound1Output {
        public_share: DkgPublicShare {
            session_id,
            party_id,
            pk0_q0,
            pk0_q1,
        },
        sub_shares,
    }
}

/// Combine all `N` public key shares into the joint BFV `PublicKey` (runs publicly on any node!).
pub fn dkg_combine_public_key(
    session_id: [u8; 32],
    public_shares: &[DkgPublicShare],
) -> Result<PublicKey> {
    anyhow::ensure!(!public_shares.is_empty(), "empty DKG public shares");
    let (pk1_q0, pk1_q1) = expand_dkg_crs(&session_id);
    let mut pk0_q0 = vec![0u64; N];
    let mut pk0_q1 = vec![0u64; N];
    for ps in public_shares {
        anyhow::ensure!(ps.session_id == session_id, "DKG session_id mismatch");
        anyhow::ensure!(ps.pk0_q0.len() == N && ps.pk0_q1.len() == N);
        for i in 0..N {
            pk0_q0[i] = (pk0_q0[i] + ps.pk0_q0[i]) % Q0;
            pk0_q1[i] = (pk0_q1[i] + ps.pk0_q1[i]) % Q1;
        }
    }
    let key_id = PublicKey::compute_key_id(&pk0_q0, &pk0_q1, &pk1_q0, &pk1_q1);
    Ok(PublicKey {
        key_id,
        pk0_q0,
        pk0_q1,
        pk1_q0,
        pk1_q1,
    })
}

/// Round 2 on Custodian `party_id`: aggregates all `N` received sub-shares into this party's
/// final `ThresholdKeyShare` for the dealerless joint public key!
pub fn dkg_finalize_party(
    party_id: u32,
    joint_pk: &PublicKey,
    received_sub_shares: &[DkgSubShare],
) -> Result<ThresholdKeyShare> {
    anyhow::ensure!(!received_sub_shares.is_empty(), "no sub-shares received");
    let mut s_q0 = vec![0u64; N];
    let mut s_q1 = vec![0u64; N];
    for sub in received_sub_shares {
        anyhow::ensure!(sub.to_party == party_id, "sub-share addressed to wrong party");
        for i in 0..N {
            s_q0[i] = (s_q0[i] + sub.s_q0[i]) % Q0;
            s_q1[i] = (s_q1[i] + sub.s_q1[i]) % Q1;
        }
    }
    Ok(ThresholdKeyShare {
        party_id,
        key_id: joint_pk.key_id,
        s_q0,
        s_q1,
    })
}

// ---------------------------------------------------------------------------
// 2. Strict BFV Noise-Floor Byzantine Corruption Detector
// ---------------------------------------------------------------------------

/// Combine partial decryptions AND enforce strict BFV noise-floor bounds across all `N = 2048`
/// polynomial coefficients (`|residual| <= max_noise_residual << DELTA/2 = 523,712`).
/// Immediately rejects any random/malformed Byzantine custodian partial decryption!
pub fn combine_partial_decryptions_checked(
    ct: &Ciphertext,
    partials: &[PartialDecryptionShare],
    max_noise_residual: u64,
) -> Result<Vec<u64>> {
    anyhow::ensure!(!partials.is_empty(), "no partial decryptions provided");
    let mut out = vec![0u64; N];
    let half_delta = (DELTA as u128) / 2;
    for i in 0..N {
        let mut v0 = ct.c0_q0[i];
        let mut v1 = ct.c0_q1[i];
        for p in partials {
            anyhow::ensure!(p.key_id == ct.key_id, "partial key_id mismatch");
            v0 = (v0 + p.share_q0[i]) % Q0;
            v1 = (v1 + p.share_q1[i]) % Q1;
        }
        let diff = (v1 + Q1 - (v0 % Q1)) % Q1;
        let k = ((diff as u128) * (Q0_INV_MOD_Q1 as u128)) % (Q1 as u128);
        let v = (v0 as u128) + k * (Q0 as u128);
        let (msg, residual) = if v >= Q_TOTAL - half_delta {
            (0u64, (Q_TOTAL - v) as u64)
        } else {
            let m = ((v + half_delta) / (DELTA as u128)) as u64;
            let ideal = (m as u128) * (DELTA as u128);
            let res = if v >= ideal { v - ideal } else { ideal - v };
            (m % PLAINTEXT_MODULUS_T, res as u64)
        };
        anyhow::ensure!(
            residual <= max_noise_residual,
            "BFV noise-floor check FAILED at slot {i}: residual={residual} > cap={max_noise_residual} (possible Byzantine custodian!)"
        );
        out[i] = msg;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// 3. Expanded Homomorphic Encrypted Analytics (COUNT, SUM, VARIANCE, STD-DEV, 8-BIN HISTOGRAM)
// ---------------------------------------------------------------------------

pub const ANALYTICS_COUNT_SLOT: usize = 201;
pub const ANALYTICS_SUM_SQ_LO_SLOT: usize = 202;
pub const ANALYTICS_SUM_SQ_HI_SLOT: usize = 203;
pub const ANALYTICS_HIST_BASE: usize = 204;
pub const ANALYTICS_HIST_BINS: usize = 8;
pub const SUM_SQ_RADIX_BITS: u32 = 28; // radix 2^28 -> up to 64 homomorphic cohort adds never wrap mod 2^34!

/// Map a 24-bit sensor reading into one of 8 log-scale encrypted histogram buckets.
#[inline]
pub fn reading_to_hist_bin(v: u64) -> usize {
    match v {
        0..=127 => 0,
        128..=511 => 1,
        512..=2_047 => 2,
        2_048..=8_191 => 3,
        8_192..=32_767 => 4,
        32_768..=131_071 => 5,
        131_072..=524_287 => 6,
        _ => 7,
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct CohortAnalyticsSummary {
    pub count: u64,
    pub sum: u64,
    pub sum_of_squares: u128,
    pub mean: f64,
    pub variance: f64,
    pub std_dev: f64,
    pub histogram: [u64; ANALYTICS_HIST_BINS],
}

impl CohortAnalyticsSummary {
    /// Compute exact analytics from plaintext active readings (for reference or Track 1 single cohort).
    pub fn from_active_readings(readings: &[u64]) -> Self {
        let mut count = 0u64;
        let mut sum = 0u64;
        let mut sum_sq = 0u128;
        let mut hist = [0u64; ANALYTICS_HIST_BINS];
        for &v in readings {
            if v == 0 {
                continue;
            }
            count += 1;
            sum += v;
            sum_sq += (v as u128) * (v as u128);
            hist[reading_to_hist_bin(v)] += 1;
        }
        Self::finalize(count, sum, sum_sq, hist)
    }

    pub fn merge(&mut self, other: &Self) {
        self.count += other.count;
        self.sum += other.sum;
        self.sum_of_squares += other.sum_of_squares;
        for b in 0..ANALYTICS_HIST_BINS {
            self.histogram[b] += other.histogram[b];
        }
        *self = Self::finalize(self.count, self.sum, self.sum_of_squares, self.histogram);
    }

    fn finalize(count: u64, sum: u64, sum_sq: u128, histogram: [u64; ANALYTICS_HIST_BINS]) -> Self {
        let (mean, variance) = if count > 0 {
            let m = (sum as f64) / (count as f64);
            let e_x2 = (sum_sq as f64) / (count as f64);
            (m, (e_x2 - m * m).max(0.0))
        } else {
            (0.0, 0.0)
        };
        Self {
            count,
            sum,
            sum_of_squares: sum_sq,
            mean,
            variance,
            std_dev: variance.sqrt(),
            histogram,
        }
    }

    /// Decode exact homomorphically-accumulated multi-cohort analytics from a decrypted BFV vector!
    pub fn from_bfv_analytics_slots(dec: &[u64]) -> Self {
        let sum = dec[SUM_SLOT];
        let count = dec[ANALYTICS_COUNT_SLOT];
        let sq_lo = dec[ANALYTICS_SUM_SQ_LO_SLOT] as u128;
        let sq_hi = dec[ANALYTICS_SUM_SQ_HI_SLOT] as u128;
        let sum_sq = sq_lo + (sq_hi << SUM_SQ_RADIX_BITS);
        let mut hist = [0u64; ANALYTICS_HIST_BINS];
        for b in 0..ANALYTICS_HIST_BINS {
            hist[b] = dec[ANALYTICS_HIST_BASE + b];
        }
        Self::finalize(count, sum, sum_sq, hist)
    }
}

/// Encrypt an arbitrary `N`-slot BFV plaintext vector under `pk`.
pub fn encrypt_slots_bfv<R: RngExt + ?Sized>(
    pk: &PublicKey,
    msg: &[u64],
    rng: &mut R,
) -> Ciphertext {
    assert_eq!(msg.len(), N, "msg must have length N={N}");
    let (mut ct, _) = encrypt_cohort_with_greco_witness(pk, &[0u64; SUM_SLOT], rng);
    let plan0 = NttPlan::for_q0();
    let plan1 = NttPlan::for_q1();
    let mut u_q0 = [0u64; N];
    let mut u_q1 = [0u64; N];
    let mut e0_q0 = [0u64; N];
    let mut e0_q1 = [0u64; N];
    let mut e1_q0 = [0u64; N];
    let mut e1_q1 = [0u64; N];
    for i in 0..N {
        let ui = (rng.random_range(0u8..3) as i64) - 1;
        let e0i = rng.random_range(-ERR_BOUND..=ERR_BOUND);
        let e1i = rng.random_range(-ERR_BOUND..=ERR_BOUND);
        u_q0[i] = ui.rem_euclid(Q0 as i64) as u64;
        u_q1[i] = ui.rem_euclid(Q1 as i64) as u64;
        e0_q0[i] = e0i.rem_euclid(Q0 as i64) as u64;
        e0_q1[i] = e0i.rem_euclid(Q1 as i64) as u64;
        e1_q0[i] = e1i.rem_euclid(Q0 as i64) as u64;
        e1_q1[i] = e1i.rem_euclid(Q1 as i64) as u64;
    }
    let pk0_0: [u64; N] = pk.pk0_q0.as_slice().try_into().unwrap();
    let pk0_1: [u64; N] = pk.pk0_q1.as_slice().try_into().unwrap();
    let pk1_0: [u64; N] = pk.pk1_q0.as_slice().try_into().unwrap();
    let pk1_1: [u64; N] = pk.pk1_q1.as_slice().try_into().unwrap();
    let p0u0 = plan0.mul_negacyclic(&pk0_0, &u_q0);
    let p0u1 = plan1.mul_negacyclic(&pk0_1, &u_q1);
    let p1u0 = plan0.mul_negacyclic(&pk1_0, &u_q0);
    let p1u1 = plan1.mul_negacyclic(&pk1_1, &u_q1);
    let mut c0_q0 = vec![0u64; N];
    let mut c0_q1 = vec![0u64; N];
    let mut c1_q0 = vec![0u64; N];
    let mut c1_q1 = vec![0u64; N];
    for i in 0..N {
        let dm0 = ((DELTA as u128 * msg[i] as u128) % Q0 as u128) as u64;
        let dm1 = ((DELTA as u128 * msg[i] as u128) % Q1 as u128) as u64;
        c0_q0[i] = (p0u0[i] + e0_q0[i] + dm0) % Q0;
        c0_q1[i] = (p0u1[i] + e0_q1[i] + dm1) % Q1;
        c1_q0[i] = (p1u0[i] + e1_q0[i]) % Q0;
        c1_q1[i] = (p1u1[i] + e1_q1[i]) % Q1;
    }
    ct.c0_q0 = c0_q0;
    ct.c0_q1 = c0_q1;
    ct.c1_q0 = c1_q0;
    ct.c1_q1 = c1_q1;
    ct
}

/// Encrypt a cohort's full additive analytics vector (`SUM`, `COUNT`, `SUM_OF_SQUARES` in 28-bit
/// limbs, and 8-bin `HISTOGRAM`) into ONE homomorphically additive BFV ciphertext!
pub fn encrypt_analytics_bfv<R: RngExt + ?Sized>(
    pk: &PublicKey,
    readings: &[u64],
    rng: &mut R,
) -> Ciphertext {
    let summary = CohortAnalyticsSummary::from_active_readings(readings);
    let mask = (1u128 << SUM_SQ_RADIX_BITS) - 1;
    let sq_lo = (summary.sum_of_squares & mask) as u64;
    let sq_hi = (summary.sum_of_squares >> SUM_SQ_RADIX_BITS) as u64;

    let mut msg = vec![0u64; N];
    msg[SUM_SLOT] = summary.sum;
    msg[ANALYTICS_COUNT_SLOT] = summary.count;
    msg[ANALYTICS_SUM_SQ_LO_SLOT] = sq_lo;
    msg[ANALYTICS_SUM_SQ_HI_SLOT] = sq_hi;
    for b in 0..ANALYTICS_HIST_BINS {
        msg[ANALYTICS_HIST_BASE + b] = summary.histogram[b];
    }
    encrypt_slots_bfv(pk, &msg, rng)
}

// ---------------------------------------------------------------------------
// 4. Vectorized Poison-Resistant Federated Learning Aggregation (`FedAvg`)
// ---------------------------------------------------------------------------

/// Configuration for fixed-point vectorized $L_\infty$-clipped Federated Averaging in BFV (`dims <= 2047`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederatedVectorConfig {
    pub dims: usize,
    /// Fixed-point integer scaling factor (e.g., `1000.0` for 3 decimal places).
    pub scale: f64,
    /// Per-coordinate $L_\infty$ integer clipping bound (`[-clip_bound, +clip_bound]`) blocking poisoning!
    pub clip_bound: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederatedVectorResult {
    pub client_count: u64,
    pub sum_int_vector: Vec<i64>,
    pub mean_vector: Vec<f64>,
}

/// Quantize, $L_\infty$-clip (poison-defense!), offset-encode, and BFV-encrypt a client's
/// `dims`-dimensional model/gradient update into a single additive BFV ciphertext!
pub fn encrypt_federated_vector_bfv<R: RngExt + ?Sized>(
    pk: &PublicKey,
    cfg: &FederatedVectorConfig,
    client_update: &[f64],
    rng: &mut R,
) -> Result<Ciphertext> {
    anyhow::ensure!(
        cfg.dims >= 1 && cfg.dims <= N - 1,
        "federated vector dims {} must be in 1..={}",
        cfg.dims,
        N - 1
    );
    anyhow::ensure!(
        client_update.len() == cfg.dims,
        "client update len {} != cfg.dims {}",
        client_update.len(),
        cfg.dims
    );
    anyhow::ensure!(
        cfg.clip_bound > 0 && cfg.clip_bound <= 1_000_000 && cfg.scale > 0.0,
        "invalid federated vector config"
    );
    let mut msg = vec![0u64; N];
    msg[0] = 1; // client count slot
    for (j, &val) in client_update.iter().enumerate() {
        anyhow::ensure!(val.is_finite(), "non-finite federated gradient at dim {j}");
        let q = (val * cfg.scale)
            .round()
            .clamp(-(cfg.clip_bound as f64), cfg.clip_bound as f64) as i64;
        // Offset by +clip_bound so every coordinate is strictly non-negative in [0, 2 * clip_bound]
        msg[1 + j] = (q + cfg.clip_bound) as u64;
    }
    Ok(encrypt_slots_bfv(pk, &msg, rng))
}

/// Decode a decrypted homomorphically-summed BFV federated vector back into exact signed averages!
pub fn decode_federated_vector_bfv(
    cfg: &FederatedVectorConfig,
    dec_slots: &[u64],
) -> Result<FederatedVectorResult> {
    anyhow::ensure!(dec_slots.len() >= 1 + cfg.dims, "decrypted slot slice too short");
    let client_count = dec_slots[0];
    anyhow::ensure!(client_count >= 1, "zero clients in federated vector");
    let total_offset = (client_count as i128) * (cfg.clip_bound as i128);
    let mut sum_int_vector = Vec::with_capacity(cfg.dims);
    let mut mean_vector = Vec::with_capacity(cfg.dims);
    for j in 0..cfg.dims {
        let signed_sum = (dec_slots[1 + j] as i128) - total_offset;
        sum_int_vector.push(signed_sum as i64);
        mean_vector.push((signed_sum as f64) / ((client_count as f64) * cfg.scale));
    }
    Ok(FederatedVectorResult {
        client_count,
        sum_int_vector,
        mean_vector,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bfv::partial_decrypt_shamir;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    #[test]
    fn dealerless_2of3_rlwe_dkg_and_multi_cohort_encrypted_analytics() {
        let mut rng = StdRng::seed_from_u64(2026);
        let session_id = [0xABu8; 32];

        // Round 1: 3 independent custodians run dkg_round1 (ZERO dealer ever sees joint secret!)
        let r1: Vec<DkgRound1Output> = (1..=3u32)
            .map(|pid| dkg_round1(session_id, pid, 2, 3, &mut rng))
            .collect();
        let pub_shares: Vec<DkgPublicShare> = r1.iter().map(|o| o.public_share.clone()).collect();
        let joint_pk = dkg_combine_public_key(session_id, &pub_shares).unwrap();
        assert!(joint_pk.validate());

        // Round 2: each custodian aggregates ONLY the sub-shares addressed to it
        let final_shares: Vec<ThresholdKeyShare> = (1..=3u32)
            .map(|pid| {
                let inbox: Vec<DkgSubShare> = r1
                    .iter()
                    .map(|o| o.sub_shares[(pid - 1) as usize].clone())
                    .collect();
                dkg_finalize_party(pid, &joint_pk, &inbox).unwrap()
            })
            .collect();

        // Encrypt 2 cohorts of rich analytics under the dealerless joint PK & sum homomorphically!
        let c1_vals: Vec<u64> = (0..200).map(|i| 100 + (i as u64) * 25).collect();
        let c2_vals: Vec<u64> = (0..200).map(|i| 5000 + (i as u64) * 100).collect();
        let ct1 = encrypt_analytics_bfv(&joint_pk, &c1_vals, &mut rng);
        let ct2 = encrypt_analytics_bfv(&joint_pk, &c2_vals, &mut rng);
        let ct_total = ct1.add(&ct2).unwrap();

        let mut expected = CohortAnalyticsSummary::from_active_readings(&c1_vals);
        expected.merge(&CohortAnalyticsSummary::from_active_readings(&c2_vals));

        // EVERY 2-of-3 subset decrypts exact multi-cohort COUNT, SUM, SUM_OF_SQUARES, VARIANCE, HISTOGRAM!
        for subset in [[1u32, 2], [1, 3], [2, 3]] {
            let p_a = partial_decrypt_shamir(&final_shares[(subset[0] - 1) as usize], &ct_total, &subset, &mut rng).unwrap();
            let p_b = partial_decrypt_shamir(&final_shares[(subset[1] - 1) as usize], &ct_total, &subset, &mut rng).unwrap();
            let dec = combine_partial_decryptions_checked(&ct_total, &[p_a, p_b], 65_536).unwrap();
            let got = CohortAnalyticsSummary::from_bfv_analytics_slots(&dec);
            assert_eq!(got.count, expected.count);
            assert_eq!(got.sum, expected.sum);
            assert_eq!(got.sum_of_squares, expected.sum_of_squares);
            assert_eq!(got.histogram, expected.histogram);
            assert!((got.variance - expected.variance).abs() < 1e-6);
        }

        // Verify Byzantine noise-floor rejection on corrupted partial decryption!
        let subset = [1u32, 2];
        let mut bad_p = partial_decrypt_shamir(&final_shares[0], &ct_total, &subset, &mut rng).unwrap();
        let good_p = partial_decrypt_shamir(&final_shares[1], &ct_total, &subset, &mut rng).unwrap();
        for idx in 0..8 {
            bad_p.share_q0[idx] = (bad_p.share_q0[idx] + 123_456 + idx as u64 * 999) % Q0;
        }
        assert!(
            combine_partial_decryptions_checked(&ct_total, &[bad_p, good_p], 8_192).is_err(),
            "corrupted Byzantine partial decryption MUST fail noise-floor check"
        );
    }

    #[test]
    fn vectorized_clipped_federated_averaging_over_dealerless_dkg() {
        let mut rng = StdRng::seed_from_u64(4242);
        let session_id = [0xCDu8; 32];
        let r1: Vec<DkgRound1Output> = (1..=3u32)
            .map(|pid| dkg_round1(session_id, pid, 2, 3, &mut rng))
            .collect();
        let pub_shares: Vec<DkgPublicShare> = r1.iter().map(|o| o.public_share.clone()).collect();
        let joint_pk = dkg_combine_public_key(session_id, &pub_shares).unwrap();
        let shares: Vec<ThresholdKeyShare> = (1..=3u32)
            .map(|pid| {
                let inbox: Vec<DkgSubShare> = r1
                    .iter()
                    .map(|o| o.sub_shares[(pid - 1) as usize].clone())
                    .collect();
                dkg_finalize_party(pid, &joint_pk, &inbox).unwrap()
            })
            .collect();

        let cfg = FederatedVectorConfig {
            dims: 32,
            scale: 1000.0,
            clip_bound: 5000, // clips updates to [-5.0, +5.0]
        };
        // 4 honest clients + 1 poisoning client trying to inject +99999.0 (clamped to +5.0!)
        let clients: Vec<Vec<f64>> = vec![
            (0..32).map(|j| -1.25 + (j as f64) * 0.1).collect(),
            (0..32).map(|j| 0.75 - (j as f64) * 0.05).collect(),
            (0..32).map(|j| 2.0 + (j as f64) * 0.02).collect(),
            (0..32).map(|j| -0.5 + (j as f64) * 0.03).collect(),
            vec![99_999.0; 32],
        ];

        let mut acc_ct = encrypt_federated_vector_bfv(&joint_pk, &cfg, &clients[0], &mut rng).unwrap();
        for c in &clients[1..] {
            let ct = encrypt_federated_vector_bfv(&joint_pk, &cfg, c, &mut rng).unwrap();
            acc_ct = acc_ct.add(&ct).unwrap();
        }
        let subset = [1u32, 3];
        let p1 = partial_decrypt_shamir(&shares[0], &acc_ct, &subset, &mut rng).unwrap();
        let p3 = partial_decrypt_shamir(&shares[2], &acc_ct, &subset, &mut rng).unwrap();
        let dec = combine_partial_decryptions_checked(&acc_ct, &[p1, p3], 65_536).unwrap();
        let res = decode_federated_vector_bfv(&cfg, &dec).unwrap();
        assert_eq!(res.client_count, 5);
        for j in 0..32 {
            let expected_mean: f64 = clients
                .iter()
                .map(|c| (c[j] * cfg.scale).round().clamp(-5000.0, 5000.0) / cfg.scale)
                .sum::<f64>()
                / 5.0;
            assert!((res.mean_vector[j] - expected_mean).abs() < 1e-6);
        }
    }
}
