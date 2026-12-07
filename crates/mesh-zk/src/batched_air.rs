//! Algebraic Random-Linear STARK Batching (`BatchedPartialDecryptProof`).
//!
//! Collapses `B` threshold BFV partial decryptions (up to `B = 64` ciphertexts per batch —
//! e.g., `64 × 113 = 7,232` SNPs in genome-wide GWAS or 64 high-throughput OTLP telemetry
//! cohorts) into `K` (`1..=4`) transparent 128-bit PQ Plonky3 `PartialDecryptAir` STARK proofs
//! via Fiat-Shamir signed random linear combinations (`alpha_j in {-1, +1}`).
//!
//! Security & Speedup:
//! - Because every `alpha_j` is non-zero (`±1`) and bound by BLAKE3 Fiat-Shamir over ALL `B`
//!   ciphertexts + partial decryptions + share commitment, ANY targeted single-ciphertext
//!   `+1 * DELTA` Byzantine forgery shifts the folded partial by `±DELTA` and is caught with
//!   **100% determinism** even at `K = 1` (`64x` amortized proving speedup!).
//! - Running `K = 2..4` independent folds amplifies soundness against coordinated multi-ciphertext
//!   cancelling forgeries while still cutting total STARK proving cost by **16x–32x**!
//! - Reuses the exact audited 128-bit PQ `PartialDecryptAir` (`[-256, 256]` 10-bit noise bound):
//!   per-ciphertext smudge `e_j in [-max_e, max_e]` with `B * max_e <= 256` guarantees ZERO
//!   bound overflow on honest batches.

use crate::config::SecurityLevel;
use crate::partial_decrypt_air::{
    PartialDecryptProof, compute_custodian_share_commitment, prove_partial_decryption,
    verify_partial_decryption,
};
use anyhow::Result;
use mesh_fhe::{Ciphertext, N, NttPlan, PartialDecryptionShare, Q0, Q1, ThresholdKeyShare, lagrange_coeff};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchedPartialDecryptProof {
    pub batch_size: usize,
    pub fold_count: usize,
    pub security_level: SecurityLevel,
    pub fold_proofs: Vec<PartialDecryptProof>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchedStarkMetrics {
    pub batch_size: usize,
    pub fold_count: usize,
    pub total_prove_ms: f64,
    pub amortized_prove_ms_per_ct: f64,
    pub total_verify_ms: f64,
    pub amortized_verify_ms_per_ct: f64,
    pub proof_reduction_factor: f64,
    pub total_proof_bytes: usize,
}

/// Derive deterministic Fiat-Shamir non-zero folding signs `alpha[fold][j] in {-1, +1}`
/// bound to the custodian share commitment, active quorum, and ALL `B` ciphertexts & partials.
fn derive_folding_signs(
    share_commit: &[u64; 4],
    cts: &[Ciphertext],
    partials: &[PartialDecryptionShare],
    active_party_ids: &[u32],
    fold_count: usize,
) -> Vec<Vec<i64>> {
    let mut h = blake3::Hasher::new();
    h.update(b"SMESH-BATCHED-PD-RLC-V1\0");
    for w in share_commit {
        h.update(&w.to_le_bytes());
    }
    for pid in active_party_ids {
        h.update(&pid.to_le_bytes());
    }
    h.update(&(cts.len() as u64).to_le_bytes());
    for (ct, pd) in cts.iter().zip(partials.iter()) {
        h.update(&ct.key_id);
        for &v in &ct.c1_q0 {
            h.update(&v.to_le_bytes());
        }
        for &v in &ct.c1_q1 {
            h.update(&v.to_le_bytes());
        }
        for &v in &pd.share_q0 {
            h.update(&v.to_le_bytes());
        }
        for &v in &pd.share_q1 {
            h.update(&v.to_le_bytes());
        }
    }
    let mut xof = h.finalize_xof();
    let mut out = Vec::with_capacity(fold_count);
    let mut byte_buf = vec![0u8; cts.len()];
    for _ in 0..fold_count {
        xof.fill(&mut byte_buf);
        let signs: Vec<i64> = byte_buf
            .iter()
            .map(|&b| if (b & 1) == 0 { 1i64 } else { -1i64 })
            .collect();
        out.push(signs);
    }
    out
}

fn fold_ciphertexts(cts: &[Ciphertext], signs: &[i64]) -> Ciphertext {
    let mut c0_q0 = vec![0u64; N];
    let mut c0_q1 = vec![0u64; N];
    let mut c1_q0 = vec![0u64; N];
    let mut c1_q1 = vec![0u64; N];
    for (ct, &sgn) in cts.iter().zip(signs.iter()) {
        if sgn > 0 {
            for i in 0..N {
                c0_q0[i] = (c0_q0[i] + ct.c0_q0[i]) % Q0;
                c0_q1[i] = (c0_q1[i] + ct.c0_q1[i]) % Q1;
                c1_q0[i] = (c1_q0[i] + ct.c1_q0[i]) % Q0;
                c1_q1[i] = (c1_q1[i] + ct.c1_q1[i]) % Q1;
            }
        } else {
            for i in 0..N {
                c0_q0[i] = (c0_q0[i] + Q0 - (ct.c0_q0[i] % Q0)) % Q0;
                c0_q1[i] = (c0_q1[i] + Q1 - (ct.c0_q1[i] % Q1)) % Q1;
                c1_q0[i] = (c1_q0[i] + Q0 - (ct.c1_q0[i] % Q0)) % Q0;
                c1_q1[i] = (c1_q1[i] + Q1 - (ct.c1_q1[i] % Q1)) % Q1;
            }
        }
    }
    Ciphertext {
        key_id: cts[0].key_id,
        cohort_count: cts.iter().map(|c| c.cohort_count).sum(),
        c0_q0,
        c0_q1,
        c1_q0,
        c1_q1,
    }
}

fn fold_partials(partials: &[PartialDecryptionShare], signs: &[i64]) -> PartialDecryptionShare {
    let mut share_q0 = vec![0u64; N];
    let mut share_q1 = vec![0u64; N];
    for (pd, &sgn) in partials.iter().zip(signs.iter()) {
        if sgn > 0 {
            for i in 0..N {
                share_q0[i] = (share_q0[i] + pd.share_q0[i]) % Q0;
                share_q1[i] = (share_q1[i] + pd.share_q1[i]) % Q1;
            }
        } else {
            for i in 0..N {
                share_q0[i] = (share_q0[i] + Q0 - (pd.share_q0[i] % Q0)) % Q0;
                share_q1[i] = (share_q1[i] + Q1 - (pd.share_q1[i] % Q1)) % Q1;
            }
        }
    }
    PartialDecryptionShare {
        party_id: partials[0].party_id,
        key_id: partials[0].key_id,
        share_q0,
        share_q1,
    }
}

/// Compute `B` custodian partial decryptions AND fold them into `fold_count` (`1..=4`)
/// transparent 128-bit PQ Plonky3 `PartialDecryptAir` STARK proofs!
pub fn prove_batched_partial_decryptions<R: RngExt + ?Sized>(
    share: &ThresholdKeyShare,
    cts: &[Ciphertext],
    active_party_ids: &[u32],
    fold_count: usize,
    security_level: SecurityLevel,
    rng: &mut R,
) -> Result<(Vec<PartialDecryptionShare>, BatchedPartialDecryptProof, f64)> {
    let t0 = Instant::now();
    let b = cts.len();
    anyhow::ensure!(b >= 1 && b <= 64, "batch_size must be in 1..=64 (got {b})");
    anyhow::ensure!(fold_count >= 1 && fold_count <= 8, "fold_count must be in 1..=8");

    // Bound per-ciphertext smudge so `sum_{j=0..B-1} |e_j| <= 256` fits PartialDecryptAir's 10-bit check
    let max_e = (256 / (b as i64)).max(1);
    let xs: Vec<u64> = active_party_ids.iter().map(|&p| p as u64).collect();
    let lam0 = lagrange_coeff(share.party_id as u64, &xs, Q0);
    let lam1 = lagrange_coeff(share.party_id as u64, &xs, Q1);
    let plan0 = NttPlan::for_q0();
    let plan1 = NttPlan::for_q1();
    let s_q0: [u64; N] = share.s_q0.as_slice().try_into().unwrap();
    let s_q1: [u64; N] = share.s_q1.as_slice().try_into().unwrap();

    let mut partials = Vec::with_capacity(b);
    let mut smudges = Vec::with_capacity(b);

    for ct in cts {
        anyhow::ensure!(ct.key_id == share.key_id, "batch ciphertext key_id mismatch");
        let c1_q0: [u64; N] = ct.c1_q0.as_slice().try_into().unwrap();
        let c1_q1: [u64; N] = ct.c1_q1.as_slice().try_into().unwrap();
        let mut d0 = plan0.mul_negacyclic(&c1_q0, &s_q0);
        let mut d1 = plan1.mul_negacyclic(&c1_q1, &s_q1);
        let mut sm = [0i64; N];
        for i in 0..N {
            sm[i] = rng.random_range(-max_e..=max_e);
            let w0 = ((d0[i] as u128 * lam0 as u128) % Q0 as u128) as i64;
            let w1 = ((d1[i] as u128 * lam1 as u128) % Q1 as u128) as i64;
            d0[i] = (w0 + sm[i]).rem_euclid(Q0 as i64) as u64;
            d1[i] = (w1 + sm[i]).rem_euclid(Q1 as i64) as u64;
        }
        partials.push(PartialDecryptionShare {
            party_id: share.party_id,
            key_id: share.key_id,
            share_q0: d0.to_vec(),
            share_q1: d1.to_vec(),
        });
        smudges.push(sm);
    }

    let share_commit = compute_custodian_share_commitment(share);
    let signs_per_fold =
        derive_folding_signs(&share_commit, cts, &partials, active_party_ids, fold_count);

    let mut fold_proofs = Vec::with_capacity(fold_count);
    for signs in &signs_per_fold {
        let ct_fold = fold_ciphertexts(cts, signs);
        let mut sm_fold = [0i64; N];
        for (sm, &sgn) in smudges.iter().zip(signs.iter()) {
            for i in 0..N {
                sm_fold[i] += sgn * sm[i];
            }
        }
        let (_pd_fold, proof) =
            prove_partial_decryption(share, &ct_fold, active_party_ids, &sm_fold, security_level)?;
        fold_proofs.push(proof);
    }

    let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;
    Ok((
        partials,
        BatchedPartialDecryptProof {
            batch_size: b,
            fold_count,
            security_level,
            fold_proofs,
        },
        prove_ms,
    ))
}

/// Stateless verifier for a `BatchedPartialDecryptProof` covering up to 64 ciphertexts simultaneously.
pub fn verify_batched_partial_decryptions(
    expected_share_commit: &[u64; 4],
    cts: &[Ciphertext],
    partials: &[PartialDecryptionShare],
    active_party_ids: &[u32],
    proof: &BatchedPartialDecryptProof,
) -> Result<f64> {
    let t0 = Instant::now();
    anyhow::ensure!(
        cts.len() == proof.batch_size && partials.len() == proof.batch_size,
        "batched proof size mismatch"
    );
    anyhow::ensure!(
        proof.fold_proofs.len() == proof.fold_count && proof.fold_count >= 1,
        "invalid fold proof count"
    );

    let signs_per_fold = derive_folding_signs(
        expected_share_commit,
        cts,
        partials,
        active_party_ids,
        proof.fold_count,
    );

    for (fold_idx, (signs, fp)) in signs_per_fold.iter().zip(proof.fold_proofs.iter()).enumerate() {
        let ct_fold = fold_ciphertexts(cts, signs);
        let pd_fold = fold_partials(partials, signs);
        verify_partial_decryption(
            expected_share_commit,
            &ct_fold,
            &pd_fold,
            active_party_ids,
            fp,
        )
        .map_err(|e| anyhow::anyhow!("batched fold {fold_idx} verification failed: {e}"))?;
    }
    Ok(t0.elapsed().as_secs_f64() * 1000.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_fhe::{
        DELTA, SUM_SLOT, combine_partial_decryptions, dkg_combine_public_key, dkg_finalize_party,
        dkg_round1, encrypt_cohort_with_greco_witness,
    };
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    #[test]
    fn algebraic_stark_batching_32_ciphertexts_into_1_proof_catches_single_delta_forgery() {
        let mut rng = StdRng::seed_from_u64(777);
        let sid = [0xABu8; 32];
        let r1: Vec<_> = (1..=3u32)
            .map(|p| dkg_round1(sid, p, 2, 3, &mut rng))
            .collect();
        let pubs: Vec<_> = r1.iter().map(|x| x.public_share.clone()).collect();
        let pk = dkg_combine_public_key(sid, &pubs).unwrap();
        let shares: Vec<_> = (1..=3u32)
            .map(|p| {
                let inc: Vec<_> = r1.iter().map(|x| x.sub_shares[(p - 1) as usize].clone()).collect();
                dkg_finalize_party(p, &pk, &inc).unwrap()
            })
            .collect();
        let commits: Vec<[u64; 4]> = shares.iter().map(compute_custodian_share_commitment).collect();

        // Encrypt a batch of B = 32 independent BFV ciphertexts!
        let batch_size = 32usize;
        let mut cts = Vec::with_capacity(batch_size);
        let mut expected_sums = Vec::with_capacity(batch_size);
        for b in 0..batch_size {
            let readings: Vec<u64> = (0..SUM_SLOT).map(|i| ((i + b) % 25) as u64).collect();
            expected_sums.push(readings.iter().sum::<u64>());
            let (ct, _) = encrypt_cohort_with_greco_witness(&pk, &readings, &mut rng);
            cts.push(ct);
        }

        let quorum = [1u32, 2u32];
        // Prove ALL 32 ciphertexts in ONE single Plonky3 STARK per custodian (32x reduction)!
        let (pd1_batch, proof1, prove1_ms) = prove_batched_partial_decryptions(
            &shares[0],
            &cts,
            &quorum,
            1,
            SecurityLevel::Fast100,
            &mut rng,
        )
        .unwrap();
        let (pd2_batch, proof2, _prove2_ms) = prove_batched_partial_decryptions(
            &shares[1],
            &cts,
            &quorum,
            1,
            SecurityLevel::Fast100,
            &mut rng,
        )
        .unwrap();

        let verify1_ms =
            verify_batched_partial_decryptions(&commits[0], &cts, &pd1_batch, &quorum, &proof1)
                .unwrap();
        verify_batched_partial_decryptions(&commits[1], &cts, &pd2_batch, &quorum, &proof2)
            .unwrap();

        assert_eq!(proof1.fold_proofs.len(), 1);
        eprintln!(
            "Batched STARK (B={batch_size}, K=1): prove={prove1_ms:.1}ms ({:.1}ms/ct), verify={verify1_ms:.1}ms ({:.2}ms/ct)",
            prove1_ms / batch_size as f64,
            verify1_ms / batch_size as f64
        );

        // Verify ALL 32 ciphertexts decrypt bit-exact!
        for b in 0..batch_size {
            let dec =
                combine_partial_decryptions(&cts[b], &[pd1_batch[b].clone(), pd2_batch[b].clone()])
                    .unwrap();
            assert_eq!(dec[SUM_SLOT], expected_sums[b]);
        }

        // Targeted Byzantine attack: tamper with ONLY slot 200 of ciphertext #17 out of 32 by +1*DELTA!
        let mut forged = pd1_batch.clone();
        forged[17].share_q0[SUM_SLOT] = (forged[17].share_q0[SUM_SLOT] + (DELTA % Q0)) % Q0;
        forged[17].share_q1[SUM_SLOT] = (forged[17].share_q1[SUM_SLOT] + (DELTA % Q1)) % Q1;
        assert!(
            verify_batched_partial_decryptions(&commits[0], &cts, &forged, &quorum, &proof1)
                .is_err(),
            "Batched STARK MUST reject single-ciphertext +1*DELTA Byzantine forgery!"
        );
    }
}
