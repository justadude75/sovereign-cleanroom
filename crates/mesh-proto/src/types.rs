//! Canonical domain-separated wire schemas, edge packets, receipts, and manifests.

use crate::ascon::{encode_telemetry_ad, encrypt_telemetry_reading, poseidon2_keytag};
use crate::pq::{HybridSigningKey, verify_hybrid_raw};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const COHORT_SIZE: usize = 200;
/// Maximum per-sensor reading value (`< 2^24`), guaranteeing exact non-wrapping
/// 200-source SUM (`< 200 * 2^24 < 2^32 < t = 2^34`) and multi-cohort aggregation.
pub const MAX_READING_VALUE: u64 = (1 << 24) - 1;
/// LoRaWAN-compatible edge packet wire ceiling.
pub const MAX_EDGE_PACKET_BYTES: usize = 222;

pub const DOMAIN_EDGE_PACKET: &[u8] = b"SMESH-EDGE-PKT-V1\0";
pub const DOMAIN_PENDING_RECEIPT: &[u8] = b"SMESH-PENDING-V1\0";
pub const DOMAIN_COMMIT_RECEIPT: &[u8] = b"SMESH-COMMIT-V1\0";
pub const DOMAIN_SETTLEMENT_ACK: &[u8] = b"SMESH-SETTLE-ACK-V1\0";
pub const DOMAIN_RELEASE_MANIFEST: &[u8] = b"SMESH-RELEASE-V1\0";

/// Single LoRa-ready authenticated edge telemetry packet (<= 222 bytes).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SourcePacket {
    pub source_id: u32,
    pub epoch: u32,
    pub counter: u32,
    pub nonce: [u8; 16],
    pub ct_word: u64,
    pub tag: [u8; 16],
    pub signature: Vec<u8>, // 64-byte Ed25519 signature over domain + fields
}

impl SourcePacket {
    pub fn signing_bytes(&self, deployment_tag: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(80);
        out.extend_from_slice(DOMAIN_EDGE_PACKET);
        out.extend_from_slice(&deployment_tag.to_le_bytes());
        out.extend_from_slice(&self.source_id.to_le_bytes());
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.counter.to_le_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ct_word.to_le_bytes());
        out.extend_from_slice(&self.tag);
        out
    }

    pub fn verify_signature(&self, deployment_tag: u64, vk: &[u8; 32]) -> bool {
        let Ok(verifying_key) = VerifyingKey::from_bytes(vk) else {
            return false;
        };
        let Ok(sig) = Signature::from_slice(&self.signature) else {
            return false;
        };
        verifying_key
            .verify(&self.signing_bytes(deployment_tag), &sig)
            .is_ok()
    }

    pub fn wire_len(&self) -> usize {
        bincode::serialized_size(self).unwrap_or(u64::MAX) as usize
    }
}

/// Public enrollment record for one edge device (stored on gateway + source roster).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrolledSourcePublic {
    pub source_id: u32,
    pub verifying_key: [u8; 32],
    pub keytag: [u8; 16],
}

/// Private secret material held ONLY on the edge device / trusted source compositor.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct EnrolledSourceSecret {
    pub source_id: u32,
    pub aead_key: [u8; 16],
    pub signing_seed: [u8; 32],
}

impl EnrolledSourceSecret {
    pub fn public_record(&self, epoch: u32, deployment_tag: u64) -> EnrolledSourcePublic {
        let sk = SigningKey::from_bytes(&self.signing_seed);
        let keytag = poseidon2_keytag(&self.aead_key, self.source_id, epoch, deployment_tag);
        EnrolledSourcePublic {
            source_id: self.source_id,
            verifying_key: sk.verifying_key().to_bytes(),
            keytag,
        }
    }

    pub fn emit_packet(
        &self,
        deployment_tag: u64,
        epoch: u32,
        counter: u32,
        reading: u64,
        nonce: [u8; 16],
    ) -> SourcePacket {
        assert!(reading <= MAX_READING_VALUE, "reading exceeds 24-bit bound");
        let ad = encode_telemetry_ad(deployment_tag, epoch, self.source_id, counter);
        let (ct_word, tag) = encrypt_telemetry_reading(&self.aead_key, &nonce, &ad, reading);
        let sk = SigningKey::from_bytes(&self.signing_seed);
        let mut pkt = SourcePacket {
            source_id: self.source_id,
            epoch,
            counter,
            nonce,
            ct_word,
            tag,
            signature: Vec::new(),
        };
        let msg = pkt.signing_bytes(deployment_tag);
        pkt.signature = sk.sign(&msg).to_bytes().to_vec();
        pkt
    }
}

/// Public roster of enrolled edge sources (exactly 200 positions in production profile).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SourceRoster {
    pub deployment_tag: u64,
    pub epoch: u32,
    pub sources: Vec<EnrolledSourcePublic>,
}

impl SourceRoster {
    pub fn digest(&self) -> [u8; 32] {
        let bytes = bincode::serialize(self).expect("roster serialize");
        *blake3::hash(&bytes).as_bytes()
    }
}

/// Raw authenticated 200-source cohort batch admitted BEFORE proving.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CohortBatch {
    pub deployment_tag: u64,
    pub epoch: u32,
    pub counter: u32,
    pub intended_offer_ms: u64,
    pub admitted_ms: u64,
    pub deadline_ms: u64,
    pub packets: Vec<SourcePacket>,
}

impl CohortBatch {
    pub fn batch_digest(&self) -> [u8; 32] {
        let bytes = bincode::serialize(self).expect("batch serialize");
        *blake3::hash(&bytes).as_bytes()
    }

    pub fn request_id(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"SMESH-REQ-ID-V1\0");
        h.update(&self.deployment_tag.to_le_bytes());
        h.update(&self.epoch.to_le_bytes());
        h.update(&self.counter.to_le_bytes());
        h.update(&self.batch_digest());
        *h.finalize().as_bytes()
    }
}

/// Dynamic device lifecycle status in the enrolled registry.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum DeviceStatus {
    Active,
    Revoked,
}

impl Default for DeviceStatus {
    fn default() -> Self {
        Self::Active
    }
}

/// Ultra-compact Track 2 PASTA-3 edge packet (`<= 56 bytes`, fits in LoRa SF12 worst-case MTU!).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PastaEdgePacket {
    pub source_id: u32,
    pub epoch: u32,
    pub counter: u32,
    pub nonce: [u8; 16],
    /// Symmetric ciphertext `ct = (v + ks[0]) mod PASTA_T` (only 2 bytes in F_65537!).
    pub sym_ct: u32,
    /// 16-byte BLAKE3 MAC keyed with device PASTA auth key (authenticates edge packet on untrusted gateway).
    pub mac: [u8; 16],
}

impl PastaEdgePacket {
    pub fn compute_mac(
        auth_key: &[u8; 32],
        deployment_tag: u64,
        source_id: u32,
        epoch: u32,
        counter: u32,
        nonce: &[u8; 16],
        sym_ct: u32,
    ) -> [u8; 16] {
        let mut h = blake3::Hasher::new_keyed(auth_key);
        h.update(b"SMESH-PASTA-EDGE-V1\0");
        h.update(&deployment_tag.to_le_bytes());
        h.update(&source_id.to_le_bytes());
        h.update(&epoch.to_le_bytes());
        h.update(&counter.to_le_bytes());
        h.update(nonce);
        h.update(&sym_ct.to_le_bytes());
        h.finalize().as_bytes()[0..16].try_into().unwrap()
    }

    pub fn wire_len(&self) -> usize {
        // Fixed binary encoding: 4+4+4+16+4+16 = 48 bytes!
        48
    }
}

/// Signed, result-free durable PENDING receipt returned immediately upon raw intake (< 2 s).
/// Protected by hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 signature!
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingReceipt {
    pub request_id: [u8; 32],
    pub batch_digest: [u8; 32],
    pub deployment_tag: u64,
    pub epoch: u32,
    pub counter: u32,
    pub fencing_token: u64,
    pub intended_offer_ms: u64,
    pub admitted_ms: u64,
    pub deadline_ms: u64,
    pub signer_vk: [u8; 32],
    pub signature: Vec<u8>,
    #[serde(default)]
    pub pq_vk: Vec<u8>,
    #[serde(default)]
    pub pq_signature: Vec<u8>,
}

impl PendingReceipt {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(140);
        out.extend_from_slice(DOMAIN_PENDING_RECEIPT);
        out.extend_from_slice(&self.request_id);
        out.extend_from_slice(&self.batch_digest);
        out.extend_from_slice(&self.deployment_tag.to_le_bytes());
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.counter.to_le_bytes());
        out.extend_from_slice(&self.fencing_token.to_le_bytes());
        out.extend_from_slice(&self.intended_offer_ms.to_le_bytes());
        out.extend_from_slice(&self.admitted_ms.to_le_bytes());
        out.extend_from_slice(&self.deadline_ms.to_le_bytes());
        out
    }

    pub fn sign(mut self, sk: &SigningKey) -> Self {
        let hsk = HybridSigningKey::from_ed25519(sk);
        let hvk = hsk.verifying_key();
        let hsig = hsk.sign(&self.signing_bytes());
        self.signer_vk = hvk.ed_vk;
        self.signature = hsig.ed_sig;
        self.pq_vk = hvk.ml_vk;
        self.pq_signature = hsig.ml_sig;
        self
    }

    pub fn verify(&self) -> bool {
        verify_hybrid_raw(
            &self.signer_vk,
            &self.pq_vk,
            &self.signing_bytes(),
            &self.signature,
            &self.pq_signature,
        )
    }
}

/// Signed gateway commit receipt (hybrid Ed25519 + NIST FIPS 204 ML-DSA-65).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommitReceipt {
    pub request_id: [u8; 32],
    pub package_digest: [u8; 32],
    pub fhe_key_id: [u8; 32],
    pub fencing_token: u64,
    pub committed_ms: u64,
    pub gateway_vk: [u8; 32],
    pub signature: Vec<u8>,
    #[serde(default)]
    pub pq_vk: Vec<u8>,
    #[serde(default)]
    pub pq_signature: Vec<u8>,
}

impl CommitReceipt {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(140);
        out.extend_from_slice(DOMAIN_COMMIT_RECEIPT);
        out.extend_from_slice(&self.request_id);
        out.extend_from_slice(&self.package_digest);
        out.extend_from_slice(&self.fhe_key_id);
        out.extend_from_slice(&self.fencing_token.to_le_bytes());
        out.extend_from_slice(&self.committed_ms.to_le_bytes());
        out
    }

    pub fn sign(mut self, sk: &SigningKey) -> Self {
        let hsk = HybridSigningKey::from_ed25519(sk);
        let hvk = hsk.verifying_key();
        let hsig = hsk.sign(&self.signing_bytes());
        self.gateway_vk = hvk.ed_vk;
        self.signature = hsig.ed_sig;
        self.pq_vk = hvk.ml_vk;
        self.pq_signature = hsig.ml_sig;
        self
    }

    pub fn verify(&self) -> bool {
        verify_hybrid_raw(
            &self.gateway_vk,
            &self.pq_vk,
            &self.signing_bytes(),
            &self.signature,
            &self.pq_signature,
        )
    }
}

/// Idempotent recipient settlement ACK (hybrid Ed25519 + NIST FIPS 204 ML-DSA-65).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SettlementAck {
    pub request_id: [u8; 32],
    pub package_digest: [u8; 32],
    pub effect_id: [u8; 32],
    pub decrypted_sum: u64,
    pub cumulative_sum: u64,
    pub settled_ms: u64,
    pub recipient_vk: [u8; 32],
    pub signature: Vec<u8>,
    #[serde(default)]
    pub pq_vk: Vec<u8>,
    #[serde(default)]
    pub pq_signature: Vec<u8>,
}

impl SettlementAck {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(160);
        out.extend_from_slice(DOMAIN_SETTLEMENT_ACK);
        out.extend_from_slice(&self.request_id);
        out.extend_from_slice(&self.package_digest);
        out.extend_from_slice(&self.effect_id);
        out.extend_from_slice(&self.decrypted_sum.to_le_bytes());
        out.extend_from_slice(&self.cumulative_sum.to_le_bytes());
        out.extend_from_slice(&self.settled_ms.to_le_bytes());
        out
    }

    pub fn sign(mut self, sk: &SigningKey) -> Self {
        let hsk = HybridSigningKey::from_ed25519(sk);
        let hvk = hsk.verifying_key();
        let hsig = hsk.sign(&self.signing_bytes());
        self.recipient_vk = hvk.ed_vk;
        self.signature = hsig.ed_sig;
        self.pq_vk = hvk.ml_vk;
        self.pq_signature = hsig.ml_sig;
        self
    }

    pub fn verify(&self) -> bool {
        verify_hybrid_raw(
            &self.recipient_vk,
            &self.pq_vk,
            &self.signing_bytes(),
            &self.signature,
            &self.pq_signature,
        )
    }
}

/// TUF-style versioned release & key-pinning manifest (hybrid Ed25519 + NIST FIPS 204 ML-DSA-65).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseManifest {
    pub version: u64,
    pub deployment_tag: u64,
    pub epoch: u32,
    pub not_before_ms: u64,
    pub expires_ms: u64,
    pub roster_digest: [u8; 32],
    pub active_fhe_key_id: [u8; 32],
    pub previous_fhe_key_ids: Vec<[u8; 32]>,
    pub security_profile: String,
    pub authority_vk: [u8; 32],
    pub signature: Vec<u8>,
    #[serde(default)]
    pub pq_vk: Vec<u8>,
    #[serde(default)]
    pub pq_signature: Vec<u8>,
}

impl ReleaseManifest {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut h = blake3::Hasher::new();
        h.update(DOMAIN_RELEASE_MANIFEST);
        h.update(&self.version.to_le_bytes());
        h.update(&self.deployment_tag.to_le_bytes());
        h.update(&self.epoch.to_le_bytes());
        h.update(&self.not_before_ms.to_le_bytes());
        h.update(&self.expires_ms.to_le_bytes());
        h.update(&self.roster_digest);
        h.update(&self.active_fhe_key_id);
        for prev in &self.previous_fhe_key_ids {
            h.update(prev);
        }
        h.update(self.security_profile.as_bytes());
        h.finalize().as_bytes().to_vec()
    }

    pub fn sign(mut self, sk: &SigningKey) -> Self {
        let hsk = HybridSigningKey::from_ed25519(sk);
        let hvk = hsk.verifying_key();
        let hsig = hsk.sign(&self.signing_bytes());
        self.authority_vk = hvk.ed_vk;
        self.signature = hsig.ed_sig;
        self.pq_vk = hvk.ml_vk;
        self.pq_signature = hsig.ml_sig;
        self
    }

    pub fn verify(&self, now_ms: u64) -> bool {
        if now_ms < self.not_before_ms || now_ms >= self.expires_ms {
            return false;
        }
        verify_hybrid_raw(
            &self.authority_vk,
            &self.pq_vk,
            &self.signing_bytes(),
            &self.signature,
            &self.pq_signature,
        )
    }
}

pub fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
