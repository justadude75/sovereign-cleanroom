//! Unified Post-Quantum Zero-Knowledge Batch Prover & Public Verifier (`mesh-zk`).
//!
//! Composes:
//! 1. `AsconBatchAir`: 200x NIST SP 800-232 Ascon-AEAD128 openings + keytags + 24-bit range + sum.
//! 2. `GrecoRlweAir`: Key-parameterized BFV RLWE ciphertext formation under ANY rotated public key.
//! Linked via a salted 256-bit hiding Poseidon2-8 commitment `H_msg` — ZERO trusted setup,
//! 128-bit post-quantum Zero-Knowledge (`HidingFriPcs`), and sub-5s CPU proving!

pub mod ascon_air;
pub mod batched_air;
pub mod config;
pub mod greco_air;
pub mod partial_decrypt_air;
pub mod poseidon2_gadget;

pub use ascon_air::{AsconBatchProof, prove_ascon_batch, verify_ascon_batch};
pub use batched_air::{
    BatchedPartialDecryptProof, BatchedStarkMetrics, prove_batched_partial_decryptions,
    verify_batched_partial_decryptions,
};
pub use config::{SecurityLevel, Val};
pub use greco_air::{GrecoRlweProof, prove_greco_rlwe, verify_greco_rlwe};
pub use partial_decrypt_air::{
    PartialDecryptProof, compute_custodian_share_commitment, prove_partial_decryption,
    verify_partial_decryption,
};

use mesh_fhe::{Ciphertext, PublicKey, encrypt_cohort_with_greco_witness};
use mesh_proto::{
    COHORT_SIZE, CohortBatch, EnrolledSourceSecret, SourceRoster, decrypt_telemetry_reading,
    encode_telemetry_ad,
};
use p3_field::PrimeCharacteristicRing;
use rand::RngExt;
use serde::{Deserialize, Serialize};
use std::time::Instant;

/// Complete public-only verifiable proof package submitted from Source to Gateway.
/// Contains ZERO secret keys, ZERO plaintext readings, and ZERO trusted-setup artifacts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedCohortPackage {
    pub request_id: [u8; 32],
    pub batch: CohortBatch,
    pub fhe_key_id: [u8; 32],
    pub ciphertext: Ciphertext,
    pub ascon_proof: AsconBatchProof,
    pub greco_proof: GrecoRlweProof,
}

impl VerifiedCohortPackage {
    pub fn digest(&self) -> [u8; 32] {
        let bytes = bincode::serialize(self).expect("package serialize");
        *blake3::hash(&bytes).as_bytes()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProveMetrics {
    pub open_and_fhe_ms: f64,
    pub ascon_prove_ms: f64,
    pub greco_prove_ms: f64,
    pub total_prove_ms: f64,
    pub ascon_proof_bytes: usize,
    pub greco_proof_bytes: usize,
    pub ciphertext_packed_bytes: usize,
    pub total_package_bytes: usize,
}

/// Pluggable prover backend trait (allows swapping in future LatticeFold+/Symphony/Groth16-wrap).
pub trait ProverBackend: Send + Sync {
    fn name(&self) -> &'static str;
    fn prove_cohort(
        &self,
        roster: &SourceRoster,
        secrets: &[EnrolledSourceSecret],
        batch: &CohortBatch,
        pk: &PublicKey,
    ) -> anyhow::Result<(VerifiedCohortPackage, ProveMetrics)>;
    fn verify_cohort(
        &self,
        roster: &SourceRoster,
        pk: &PublicKey,
        pkg: &VerifiedCohortPackage,
    ) -> anyhow::Result<()>;
}

/// Default production backend: Plonky3 Goldilocks Hiding-FRI PQ STARK (Ascon + Greco BFV RLWE).
#[derive(Debug, Clone, Copy)]
pub struct Plonky3AsconGrecoBackend {
    pub security_level: SecurityLevel,
}

impl Default for Plonky3AsconGrecoBackend {
    fn default() -> Self {
        Self {
            security_level: SecurityLevel::Prod128,
        }
    }
}

impl ProverBackend for Plonky3AsconGrecoBackend {
    fn name(&self) -> &'static str {
        match self.security_level {
            SecurityLevel::Prod128 => "plonky3-goldilocks-hiding-fri-128pq-ascon-greco",
            SecurityLevel::Fast100 => "plonky3-goldilocks-hiding-fri-100pq-ascon-greco",
        }
    }

    fn prove_cohort(
        &self,
        roster: &SourceRoster,
        secrets: &[EnrolledSourceSecret],
        batch: &CohortBatch,
        pk: &PublicKey,
    ) -> anyhow::Result<(VerifiedCohortPackage, ProveMetrics)> {
        let t_total = Instant::now();
        anyhow::ensure!(roster.sources.len() == COHORT_SIZE);
        anyhow::ensure!(secrets.len() == COHORT_SIZE);
        anyhow::ensure!(batch.packets.len() == COHORT_SIZE);
        anyhow::ensure!(pk.validate(), "invalid FHE public key");

        // 1. Open all 200 Ascon-AEAD128 packets at the trusted source boundary & encrypt into BFV RLWE
        let t0 = Instant::now();
        let mut readings = Vec::with_capacity(COHORT_SIZE);
        for s in 0..COHORT_SIZE {
            let pkt = &batch.packets[s];
            let sec = &secrets[s];
            anyhow::ensure!(
                pkt.verify_signature(batch.deployment_tag, &roster.sources[s].verifying_key),
                "source {s} signature invalid before proving"
            );
            let ad = encode_telemetry_ad(batch.deployment_tag, batch.epoch, pkt.source_id, pkt.counter);
            let val = decrypt_telemetry_reading(&sec.aead_key, &pkt.nonce, &ad, pkt.ct_word, &pkt.tag)
                .ok_or_else(|| anyhow::anyhow!("source {s} Ascon-AEAD128 authentication failed"))?;
            anyhow::ensure!(val <= mesh_proto::MAX_READING_VALUE, "source {s} reading out of 24-bit range");
            readings.push(val);
        }

        let mut rng = rand::rng();
        let (ciphertext, greco_witness) = encrypt_cohort_with_greco_witness(pk, &readings, &mut rng);
        let msg_salt: [Val; 4] = core::array::from_fn(|_| {
            Val::from_u64(rng.random::<u64>() % 0xffff_ffff_0000_0001)
        });
        let open_and_fhe_ms = t0.elapsed().as_secs_f64() * 1000.0;

        // 2 & 3. Prove AsconBatchAir and GrecoRlweAir in parallel!
        let t_par = Instant::now();
        let level = self.security_level;
        let (ascon_res, greco_res) = rayon::join(
            || {
                let t = Instant::now();
                let r = prove_ascon_batch(roster, secrets, batch, &readings, msg_salt, level);
                (r, t.elapsed().as_secs_f64() * 1000.0)
            },
            || {
                let t = Instant::now();
                let mut local_rng = rand::rng();
                let r = prove_greco_rlwe(pk, &ciphertext, &greco_witness, msg_salt, level, &mut local_rng);
                (r, t.elapsed().as_secs_f64() * 1000.0)
            },
        );
        let (ascon_proof, ascon_prove_ms) = (ascon_res.0?, ascon_res.1);
        let (greco_proof, greco_prove_ms) = (greco_res.0?, greco_res.1);
        let _ = t_par;

        anyhow::ensure!(
            ascon_proof.h_msg == greco_proof.h_msg,
            "internal error: H_msg mismatch between Ascon and Greco proofs"
        );

        let pkg = VerifiedCohortPackage {
            request_id: batch.request_id(),
            batch: batch.clone(),
            fhe_key_id: pk.key_id,
            ciphertext,
            ascon_proof,
            greco_proof,
        };
        let total_package_bytes = bincode::serialized_size(&pkg)? as usize;
        let metrics = ProveMetrics {
            open_and_fhe_ms,
            ascon_prove_ms,
            greco_prove_ms,
            total_prove_ms: t_total.elapsed().as_secs_f64() * 1000.0,
            ascon_proof_bytes: pkg.ascon_proof.stark_proof_bytes.len(),
            greco_proof_bytes: pkg.greco_proof.stark_proof_bytes.len(),
            ciphertext_packed_bytes: pkg.ciphertext.to_packed_bytes().len(),
            total_package_bytes,
        };
        Ok((pkg, metrics))
    }

    fn verify_cohort(
        &self,
        roster: &SourceRoster,
        pk: &PublicKey,
        pkg: &VerifiedCohortPackage,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            pkg.request_id == pkg.batch.request_id(),
            "package request_id mismatch"
        );
        anyhow::ensure!(pkg.fhe_key_id == pk.key_id, "package fhe_key_id mismatch");
        anyhow::ensure!(
            pkg.ascon_proof.h_msg == pkg.greco_proof.h_msg,
            "Ascon/Greco H_msg linkage mismatch"
        );
        // Verify both proofs in parallel on multi-core gateway!
        let (r1, r2) = rayon::join(
            || verify_ascon_batch(roster, &pkg.batch, &pkg.ascon_proof),
            || verify_greco_rlwe(pk, &pkg.ciphertext, &pkg.ascon_proof.h_msg, &pkg.greco_proof),
        );
        r1?;
        r2?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_fhe::{KeyPair, SUM_SLOT, decrypt};
    use mesh_proto::{EnrolledSourceSecret, SourceRoster, now_unix_ms};
    use rand::{Rng, SeedableRng};
    use rand::rngs::StdRng;

    #[test]
    fn full_200_source_pq_zk_ascon_greco_end_to_end_and_tamper_refusal() {
        let mut rng = StdRng::seed_from_u64(2026);
        let deployment_tag = 0x534f_5645_5245_4947u64;
        let epoch = 1u32;
        let counter = 1u32;

        let mut secrets = Vec::with_capacity(COHORT_SIZE);
        let mut pub_sources = Vec::with_capacity(COHORT_SIZE);
        let mut packets = Vec::with_capacity(COHORT_SIZE);
        let mut expected_sum = 0u64;

        for s in 0..COHORT_SIZE {
            let mut aead_key = [0u8; 16];
            let mut signing_seed = [0u8; 32];
            let mut nonce = [0u8; 16];
            rng.fill_bytes(&mut aead_key);
            rng.fill_bytes(&mut signing_seed);
            rng.fill_bytes(&mut nonce);
            let sec = EnrolledSourceSecret {
                source_id: s as u32,
                aead_key,
                signing_seed,
            };
            let reading = 1_000 + (s as u64) * 37;
            expected_sum += reading;
            pub_sources.push(sec.public_record(epoch, deployment_tag));
            let pkt = sec.emit_packet(deployment_tag, epoch, counter, reading, nonce);
            assert!(pkt.wire_len() <= mesh_proto::MAX_EDGE_PACKET_BYTES);
            packets.push(pkt);
            secrets.push(sec);
        }
        let roster = SourceRoster {
            deployment_tag,
            epoch,
            sources: pub_sources,
        };
        let now = now_unix_ms();
        let batch = CohortBatch {
            deployment_tag,
            epoch,
            counter,
            intended_offer_ms: now,
            admitted_ms: now,
            deadline_ms: now + 60_000,
            packets,
        };

        let kp1 = KeyPair::generate(&mut rng);
        let backend = Plonky3AsconGrecoBackend {
            security_level: SecurityLevel::Prod128,
        };
        let (pkg, metrics) = backend.prove_cohort(&roster, &secrets, &batch, &kp1.pk).unwrap();
        println!("PROVE METRICS (128-bit PQ ZK): {metrics:#?}");

        // Public-only verification
        let tv = Instant::now();
        backend.verify_cohort(&roster, &kp1.pk, &pkg).unwrap();
        println!("VERIFY MS: {:.2}", tv.elapsed().as_secs_f64() * 1000.0);

        // Exact BFV decryption check
        let dec = decrypt(&kp1.sk, &pkg.ciphertext).unwrap();
        assert_eq!(dec[SUM_SLOT], expected_sum);

        // Tamper controls:
        // 1. Mutate 1 ciphertext coefficient -> MUST reject
        let mut bad_ct = pkg.clone();
        bad_ct.ciphertext.c0_q0[5] = (bad_ct.ciphertext.c0_q0[5] + 1) % mesh_fhe::Q0;
        assert!(backend.verify_cohort(&roster, &kp1.pk, &bad_ct).is_err());

        // 2. Verify under a different rotated public key -> MUST reject
        let kp2 = KeyPair::generate(&mut rng);
        assert!(backend.verify_cohort(&roster, &kp2.pk, &pkg).is_err());

        // 3. Zero-setup FHE key rotation: prove & verify under kp2 immediately!
        let (pkg2, _) = backend.prove_cohort(&roster, &secrets, &batch, &kp2.pk).unwrap();
        backend.verify_cohort(&roster, &kp2.pk, &pkg2).unwrap();
        assert_eq!(decrypt(&kp2.sk, &pkg2.ciphertext).unwrap()[SUM_SLOT], expected_sum);
    }
}
