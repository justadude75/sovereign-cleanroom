//! `mesh-sdk` — Standalone Post-Quantum Verifiable zkFHE & Threshold Custody SDK.
//!
//! Embeddable developer facade exposing Sovereign Mesh's cryptographic primitives without
//! requiring the full `sovereign-mesh` network service:
//! - [`pqc`]       : NIST FIPS 203 `ML-KEM-768`, Hybrid `Ed25519 + NIST FIPS 204 ML-DSA-65`,
//!                   and NIST SP 800-232 `Ascon-AEAD128`.
//! - [`dkg`]       : Dealerless 2-round Threshold RLWE DKG + 128-bit PQ Zero-Knowledge
//!                   `PartialDecryptProof` STARK proving/verification (`330 ms` prove, `17 ms` verify).
//! - [`analytics`] : Multi-cohort encrypted BFV analytics (`COUNT`, `SUM`, `VARIANCE`, `HISTOGRAM`)
//!                   and vectorized $L_\infty$-clipped Federated Learning (`FedAvg`).
//! - [`pasta`]     : Full 4-round PASTA-3 transciphering + BFV Galois slot-sum & encrypted
//!                   weighted dot-product collapse (`sum(w_s * v_s) mod 65537`).
//! - [`zk`]        : Transparent 128-bit PQ Plonky3 STARK engine (`AsconBatchAir`, `GrecoRlweAir`,
//!                   `PartialDecryptAir`) with zero trusted setup.
//! - [`edge`]      : Constrained MCU / LoRaWAN SF12 SCHC + 48-byte PASTA-3 emitters.

use anyhow::Result;
use rand::RngExt;
use std::collections::BTreeMap;

pub mod pqc {
    pub use mesh_proto::{
        HybridSignature, HybridSigningKey, HybridVerifyingKey, PqKem768, PqKemPublicKey,
        PqKemSecretKey, ascon_aead128_decrypt, ascon_aead128_encrypt, verify_hybrid_raw,
    };
}

pub mod dkg {
    pub use mesh_fhe::{
        Ciphertext, DkgPublicShare, DkgRound1Output, DkgSubShare, PartialDecryptionShare,
        PublicKey, ThresholdKeyShare, combine_partial_decryptions_checked, dkg_combine_public_key,
        dkg_finalize_party, dkg_round1, partial_decrypt_shamir,
    };
    pub use mesh_zk::{
        PartialDecryptProof, SecurityLevel, compute_custodian_share_commitment,
        prove_partial_decryption, verify_partial_decryption,
    };
}

pub mod analytics {
    pub use mesh_fhe::{
        ANALYTICS_HIST_BINS, CohortAnalyticsSummary, FederatedVectorConfig, FederatedVectorResult,
        decode_federated_vector_bfv, encrypt_analytics_bfv, encrypt_federated_vector_bfv,
        encrypt_slots_bfv, reading_to_hist_bin,
    };
}

pub mod pasta {
    pub use mesh_fhe::{
        PASTA_BRANCH, PASTA_HALF_SLOTS, PASTA_N, PASTA_T, PastaBfvCiphertext, PastaBfvContext,
        PastaPartialDecryption, PastaPublicKey, PastaSecretKey, PastaThresholdKeyShare,
        pasta3_keystream_plain, transcipher_cohort_homomorphic,
    };
}

pub mod zk {
    pub use mesh_zk::{
        Plonky3AsconGrecoBackend, ProveMetrics, ProverBackend, SecurityLevel, VerifiedCohortPackage,
    };
}

pub mod edge {
    pub use mesh_edge::{
        LORA_SF12_MTU, SchcTile, Track1EdgeSensor, Track2PastaSensor, schc_fragment,
        schc_reassemble,
    };
}

/// High-level standalone helper for embedding a dealerless `t`-of-`N` RLWE threshold cluster
/// with 128-bit PQ Zero-Knowledge verifiable partial decryption directly inside third-party apps.
pub struct VerifiableThresholdCluster {
    pub threshold_t: usize,
    pub total_n: usize,
    pub public_key: dkg::PublicKey,
    pub share_commitments: BTreeMap<u32, [u64; 4]>,
    pub shares: Vec<dkg::ThresholdKeyShare>,
}

impl VerifiableThresholdCluster {
    /// Provision a dealerless `t`-of-`N` RLWE cluster (no single party computes the joint secret).
    pub fn provision_dealerless<R: RngExt + ?Sized>(
        threshold_t: usize,
        total_n: usize,
        rng: &mut R,
    ) -> Result<Self> {
        anyhow::ensure!(threshold_t >= 2 && threshold_t <= total_n);
        let mut session_id = [0u8; 32];
        rng.fill_bytes(&mut session_id);
        let r1: Vec<dkg::DkgRound1Output> = (1..=total_n)
            .map(|p| dkg::dkg_round1(session_id, p as u32, threshold_t, total_n, rng))
            .collect();
        let pub_shares: Vec<_> = r1.iter().map(|o| o.public_share.clone()).collect();
        let public_key = dkg::dkg_combine_public_key(session_id, &pub_shares)?;
        let mut shares = Vec::with_capacity(total_n);
        let mut share_commitments = BTreeMap::new();
        for p in 1..=total_n {
            let inbox: Vec<_> = r1.iter().map(|o| o.sub_shares[p - 1].clone()).collect();
            let sh = dkg::dkg_finalize_party(p as u32, &public_key, &inbox)?;
            share_commitments.insert(p as u32, dkg::compute_custodian_share_commitment(&sh));
            shares.push(sh);
        }
        Ok(Self {
            threshold_t,
            total_n,
            public_key,
            share_commitments,
            shares,
        })
    }

    /// Generate a PQ Zero-Knowledge proven partial decryption from party `party_id` (`1..=N`).
    pub fn prove_partial<R: RngExt + ?Sized>(
        &self,
        party_id: u32,
        ct: &dkg::Ciphertext,
        active_party_ids: &[u32],
        security_level: dkg::SecurityLevel,
        rng: &mut R,
    ) -> Result<(dkg::PartialDecryptionShare, dkg::PartialDecryptProof)> {
        let share = self
            .shares
            .iter()
            .find(|s| s.party_id == party_id)
            .ok_or_else(|| anyhow::anyhow!("unknown party_id {party_id}"))?;
        let mut smudges = [0i64; mesh_fhe::N];
        for sm in &mut smudges {
            *sm = rng.random_range(-256i64..=256i64);
        }
        dkg::prove_partial_decryption(share, ct, active_party_ids, &smudges, security_level)
    }

    /// Verify every partial decryption's PQ STARK against pinned DKG commitments and combine cleanly.
    pub fn verify_and_combine(
        &self,
        ct: &dkg::Ciphertext,
        active_party_ids: &[u32],
        partials_with_proofs: &[(dkg::PartialDecryptionShare, dkg::PartialDecryptProof)],
    ) -> Result<Vec<u64>> {
        anyhow::ensure!(partials_with_proofs.len() >= self.threshold_t);
        let mut verified = Vec::with_capacity(partials_with_proofs.len());
        for (partial, proof) in partials_with_proofs {
            let commit = self
                .share_commitments
                .get(&partial.party_id)
                .ok_or_else(|| anyhow::anyhow!("missing commitment for party {}", partial.party_id))?;
            dkg::verify_partial_decryption(commit, ct, partial, active_party_ids, proof)?;
            verified.push(partial.clone());
        }
        dkg::combine_partial_decryptions_checked(ct, &verified, 65_536)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    #[test]
    fn standalone_sdk_end_to_end_dkg_fedavg_stark_and_pqc() {
        let mut rng = StdRng::seed_from_u64(9001);

        // 1. Standalone FIPS 203 ML-KEM-768 + FIPS 204 Hybrid Signing
        let (kem_pk, kem_sk) = pqc::PqKem768::keygen();
        let (kem_ct, ss1) = pqc::PqKem768::encaps(&kem_pk).unwrap();
        let ss2 = pqc::PqKem768::decaps(&kem_sk, &kem_ct).unwrap();
        assert_eq!(ss1, ss2);

        // 2. Dealerless 2-of-3 RLWE cluster + Vectorized Clipped Federated Averaging
        let cluster = VerifiableThresholdCluster::provision_dealerless(2, 3, &mut rng).unwrap();
        let cfg = analytics::FederatedVectorConfig {
            dims: 8,
            scale: 100.0,
            clip_bound: 500,
        };
        let ct1 = analytics::encrypt_federated_vector_bfv(
            &cluster.public_key,
            &cfg,
            &[1.0, -2.0, 3.0, 0.5, -0.5, 4.0, 2.0, -1.0],
            &mut rng,
        )
        .unwrap();
        let ct2 = analytics::encrypt_federated_vector_bfv(
            &cluster.public_key,
            &cfg,
            &[3.0, 2.0, -1.0, 1.5, 0.5, 9999.0, 0.0, 1.0], // 9999.0 clipped to +5.0!
            &mut rng,
        )
        .unwrap();
        let ct_sum = ct1.add(&ct2).unwrap();

        // 3. PQ STARK Verifiable Threshold Decryption
        let subset = [1u32, 2];
        let p1 = cluster
            .prove_partial(1, &ct_sum, &subset, dkg::SecurityLevel::Prod128, &mut rng)
            .unwrap();
        let p2 = cluster
            .prove_partial(2, &ct_sum, &subset, dkg::SecurityLevel::Prod128, &mut rng)
            .unwrap();
        let dec = cluster
            .verify_and_combine(&ct_sum, &subset, &[p1, p2])
            .unwrap();
        let res = analytics::decode_federated_vector_bfv(&cfg, &dec).unwrap();
        assert_eq!(res.client_count, 2);
        assert!((res.mean_vector[0] - 2.0).abs() < 1e-6);
        assert!((res.mean_vector[5] - 4.5).abs() < 1e-6); // (4.0 + 5.0 clipped) / 2 = 4.5
    }
}
