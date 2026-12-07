//! Production Unified Multi-Role Hybrid-PQ mTLS Servers:
//! - Gateway: Stateless 128-bit PQ STARK + Greco verifier, FIFO outbox drainer, Track 2
//!   full 4-round PASTA-3 + BFV Galois slot-sum collapse + external `/v1/ingest-pasta`.
//! - Recipient: ZERO FHE secret keys; calls 2-of-3 distributed Shamir custodians over hybrid
//!   PQ mTLS; idempotent WAL settlement with hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 ACKs.
//! - Source: External `/v1/ingest-packet` + partial-cohort auto-padding `/v1/flush-ingested`,
//!   dynamic device revocation enforcement, serialized prover queue, crash recovery & watchdog.
//! - Observability: Bounded-memory Prometheus `/metrics`, `/healthz`, `/readyz`.

use crate::anchor_client::FencingClient;
use crate::config::MeshConfig;
use crate::custodian::CustodianQuorumClient;
use crate::keystore::{
    GatewaySecrets, PastaPublicEnrollment, PublicFheKeyring, RecipientSecrets, SourceSecrets,
    load_public_bundle, load_source_secrets,
};
use crate::metrics::Telemetry;
use crate::mtls_http::{ConcurrencyGate, call_mtls_rpc_timeout, serve_one_mtls_rpc_timeout};
use crate::pki::{
    OrgCa, RotatingCertResolver, build_mtls_client_config_from_der,
    build_mtls_server_config_from_der,
};
use anyhow::Result;
use ed25519_dalek::SigningKey;
use mesh_fhe::{
    Ciphertext, FederatedVectorConfig, PASTA_BRANCH, PASTA_HALF_SLOTS, PASTA_T,
    PastaBfvCiphertext, PastaBfvContext, PublicKey, SUM_SLOT, decode_federated_vector_bfv,
    pasta3_keystream_plain, transcipher_cohort_homomorphic,
};
use mesh_proto::{
    COHORT_SIZE, CellFrame, CohortBatch, CommitReceipt, DeviceStatus, HybridSigningKey,
    PastaEdgePacket, PendingReceipt, ReleaseManifest, SettlementAck, SourcePacket, SourceRoster,
    now_unix_ms, reassemble_cells, split_into_cells, verify_hybrid_raw,
};
use mesh_store::{
    GatewayCommitRecord, GatewayStore, OutboxStatus, RecipientEffectRecord, RecipientStore,
    SourceStage, SourceStore,
};
use mesh_zk::{Plonky3AsconGrecoBackend, ProverBackend, VerifiedCohortPackage};
use rand::Rng;
use rustls::ClientConfig;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Wire RPC Request / Response Schemas
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
pub struct CommitRpcRequest {
    pub fencing_token: u64,
    pub frames: Vec<CellFrame>,
}

#[derive(Serialize, Deserialize)]
pub struct DeliverRpcRequest {
    pub request_id: [u8; 32],
    pub package_digest: [u8; 32],
    pub fhe_key_id: [u8; 32],
    pub ciphertext: Ciphertext,
}

#[derive(Serialize, Deserialize)]
pub struct DecryptFederatedVectorReq {
    pub ciphertext: Ciphertext,
    pub cfg: FederatedVectorConfig,
}

#[derive(Serialize, Deserialize)]
pub struct ReloadFhePkRequest {
    pub new_pk: PublicKey,
    pub manifest: ReleaseManifest,
}

#[derive(Serialize, Deserialize)]
pub struct PastaTranscipherRequest {
    pub request_id: [u8; 32],
    pub nonce: [u8; 16],
    pub sensor_count: usize,
    pub symmetric_cts: Vec<u64>,
    pub deliver_to_recipient: bool,
}

#[derive(Serialize, Deserialize)]
pub struct IngestPastaPacketsRequest {
    pub request_id: [u8; 32],
    pub nonce: [u8; 16],
    pub packets: Vec<PastaEdgePacket>,
    #[serde(default)]
    pub weights: Option<Vec<u64>>,
}

#[derive(Serialize, Deserialize)]
pub struct PastaDeliverRequest {
    pub request_id: [u8; 32],
    pub sensor_count: usize,
    pub collapsed_sum_only: bool,
    pub ciphertext: PastaBfvCiphertext,
}

/// Hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 signed Track 2 PASTA-3 settlement ACK!
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PastaSettlementAck {
    pub request_id: [u8; 32],
    pub sensor_count: usize,
    pub decrypted_sum: u64,
    pub pasta_cumulative_sum: u64,
    pub transcipher_ms: f64,
    pub galois_collapse_ms: f64,
    pub individual_slots_zeroed: bool,
    pub recipient_vk: [u8; 32],
    pub signature: Vec<u8>,
    #[serde(default)]
    pub pq_vk: Vec<u8>,
    #[serde(default)]
    pub pq_signature: Vec<u8>,
}

impl PastaSettlementAck {
    fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(96);
        out.extend_from_slice(b"SMESH-PASTA-ACK-V2\0");
        out.extend_from_slice(&self.request_id);
        out.extend_from_slice(&(self.sensor_count as u32).to_le_bytes());
        out.extend_from_slice(&self.decrypted_sum.to_le_bytes());
        out.extend_from_slice(&self.pasta_cumulative_sum.to_le_bytes());
        out.push(self.individual_slots_zeroed as u8);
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

#[derive(Serialize, Deserialize)]
pub struct SubmitCohortRequest {
    pub base_reading: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitCohortResponse {
    pub counter: u32,
    pub expected_sum: u64,
    pub real_ingested_count: usize,
    pub fhe_key_id: [u8; 32],
    pub prove_ms: f64,
    pub cell_count: usize,
    pub receipt: CommitReceipt,
}

#[derive(Serialize, Deserialize)]
pub struct SubmitPastaRequest {
    pub base_reading: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitPastaResponse {
    pub expected_sum: u64,
    pub ack: PastaSettlementAck,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotateCertRequest {
    pub new_serial: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayStatus {
    pub commits_total: usize,
    pub outbox_pending: usize,
    pub active_fhe_key_id: String,
    pub fhe_keys_count: usize,
    pub manifest_version: u64,
    pub active_devices: usize,
    pub active_cert_serial: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecipientStatus {
    pub grant_consumptions: u64,
    pub cumulative_sum: u64,
    pub pasta_settlements: u64,
    pub pasta_cumulative_sum: u64,
    pub threshold_t: usize,
    pub threshold_n: usize,
    pub zero_local_fhe_keys: bool,
    pub active_cert_serial: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceStatus {
    pub highest_counter: u32,
    pub total_ops: usize,
    pub committed_or_settled: usize,
    pub failed_closed: usize,
    pub buffered_external_packets: usize,
    pub active_devices: usize,
    pub active_fhe_key_id: String,
    pub active_cert_serial: u64,
}

// ---------------------------------------------------------------------------
// 1. Gateway Role Server + Automatic Background Outbox Drainer
// ---------------------------------------------------------------------------

pub struct GatewayServerDeps {
    pub bind: String,
    pub data_dir: PathBuf,
    pub deployment_tag: u64,
    pub ca_cert_der: Vec<u8>,
    pub ca_for_rotation: Option<OrgCa>,
    pub resolver: Arc<RotatingCertResolver>,
    pub roster: Arc<Mutex<SourceRoster>>,
    pub device_registry: Arc<Mutex<BTreeMap<u32, DeviceStatus>>>,
    pub fhe_keyring: Arc<Mutex<PublicFheKeyring>>,
    pub manifest: Arc<Mutex<ReleaseManifest>>,
    pub pasta_public: Arc<PastaPublicEnrollment>,
    pub pasta_ctx: Arc<PastaBfvContext>,
    pub gw_store: Arc<Mutex<GatewayStore>>,
    pub fencing: FencingClient,
    pub gateway_secrets: GatewaySecrets,
    pub recipient_addr: String,
    pub gw_client_tls: Arc<ClientConfig>,
    pub backend: Arc<Plonky3AsconGrecoBackend>,
    pub telemetry: Telemetry,
    pub rpc_timeout: Duration,
    pub max_concurrent: usize,
    pub cert_ttl_secs: u64,
    pub shutdown: Arc<AtomicBool>,
}

pub fn drain_gateway_outbox(
    gw_store: &Arc<Mutex<GatewayStore>>,
    recipient_addr: &str,
    client_cfg: Arc<ClientConfig>,
    timeout: Duration,
    telemetry: &Telemetry,
) -> Result<Vec<(u32, SettlementAck)>> {
    let pending = gw_store.lock().unwrap().pending_outbox();
    telemetry.set_outbox_pending(pending.len() as u64);
    let mut acks = Vec::new();
    for item in pending {
        gw_store.lock().unwrap().record_attempt(item.request_id)?;
        let ct: Ciphertext = bincode::deserialize(&item.ciphertext_bytes)?;
        let req = DeliverRpcRequest {
            request_id: item.request_id,
            package_digest: item.package_digest,
            fhe_key_id: item.fhe_key_id,
            ciphertext: ct,
        };
        let resp = call_mtls_rpc_timeout(
            recipient_addr,
            client_cfg.clone(),
            "/v1/deliver",
            &bincode::serialize(&req)?,
            timeout,
        )?;
        let ack: SettlementAck = bincode::deserialize(&resp)?;
        anyhow::ensure!(
            ack.verify(),
            "invalid hybrid Ed25519+ML-DSA-65 recipient SettlementAck signature"
        );
        gw_store
            .lock()
            .unwrap()
            .mark_delivered(item.request_id, ack.clone())?;
        let remaining = gw_store.lock().unwrap().pending_outbox().len();
        telemetry.set_outbox_pending(remaining as u64);
        let ms = ack.settled_ms.saturating_sub(item.receipt.committed_ms) as f64;
        telemetry.record_settlement(ms);
        acks.push((item.counter, ack));
    }
    Ok(acks)
}

pub fn spawn_outbox_drainer(
    gw_store: Arc<Mutex<GatewayStore>>,
    recipient_addr: String,
    client_cfg: Arc<ClientConfig>,
    base_interval_ms: u64,
    timeout: Duration,
    telemetry: Telemetry,
    shutdown: Arc<AtomicBool>,
) {
    thread::spawn(move || {
        let mut backoff_ms = base_interval_ms.max(100);
        let max_backoff_ms = 15_000u64;
        while !shutdown.load(Ordering::Relaxed) {
            let pending_count = gw_store.lock().unwrap().pending_outbox().len();
            telemetry.set_outbox_pending(pending_count as u64);
            if pending_count > 0 {
                match drain_gateway_outbox(
                    &gw_store,
                    &recipient_addr,
                    client_cfg.clone(),
                    timeout,
                    &telemetry,
                ) {
                    Ok(drained) if !drained.is_empty() => {
                        tracing::info!(
                            count = drained.len(),
                            "gateway outbox drained pending deliveries to zero-key recipient"
                        );
                        backoff_ms = base_interval_ms.max(100);
                    }
                    Ok(_) => backoff_ms = base_interval_ms.max(100),
                    Err(e) => {
                        tracing::warn!(
                            pending = pending_count,
                            backoff_ms,
                            error = %e,
                            "recipient/custodians unreachable during outbox drain; retrying"
                        );
                        backoff_ms = (backoff_ms * 2).min(max_backoff_ms);
                    }
                }
            } else {
                backoff_ms = base_interval_ms.max(100);
            }
            let mut slept = 0u64;
            while slept < backoff_ms && !shutdown.load(Ordering::Relaxed) {
                let step = (backoff_ms - slept).min(200);
                thread::sleep(Duration::from_millis(step));
                slept += step;
            }
        }
    });
}

fn run_gateway_pasta_pipeline(
    pasta_ctx: &PastaBfvContext,
    pasta_public: &PastaPublicEnrollment,
    request_id: [u8; 32],
    nonce: &[u8; 16],
    sensor_count: usize,
    sym_cts_ordered: &[u64],
    deliver_to_recipient: bool,
    recipient_addr: &str,
    gw_client_tls: &Arc<ClientConfig>,
    timeout: Duration,
    telemetry: &Telemetry,
) -> Result<Vec<u8>> {
    anyhow::ensure!(
        sensor_count > 0 && sensor_count <= PASTA_HALF_SLOTS,
        "invalid PASTA sensor_count {sensor_count}"
    );
    anyhow::ensure!(
        sym_cts_ordered.len() == sensor_count,
        "symmetric_cts length mismatch"
    );
    let slots = PastaBfvContext::pack_cyclic_slots(sym_cts_ordered);
    let enc_kl: [PastaBfvCiphertext; PASTA_BRANCH] = pasta_public
        .enc_key_l
        .clone()
        .try_into()
        .map_err(|_| anyhow::anyhow!("bad enc_key_l len"))?;
    let enc_kr: [PastaBfvCiphertext; PASTA_BRANCH] = pasta_public
        .enc_key_r
        .clone()
        .try_into()
        .map_err(|_| anyhow::anyhow!("bad enc_key_r len"))?;

    // 1. Homomorphic full 4-round PASTA-3 transciphering (ZERO gateway plaintext or keys!)
    let tp0 = Instant::now();
    let enc_readings = transcipher_cohort_homomorphic(
        pasta_ctx,
        &pasta_public.pk,
        &enc_kl,
        &enc_kr,
        nonce,
        &slots,
    );
    let transcipher_ms = tp0.elapsed().as_secs_f64() * 1000.0;

    // 2. Homomorphic BFV Galois slot-sum collapse + slot-0 zero-masking (destroys individual readings!)
    let tg0 = Instant::now();
    let enc_sum_only =
        pasta_ctx.collapse_cohort_sum_only(&pasta_public.pk, &enc_readings, sensor_count)?;
    let galois_collapse_ms = tg0.elapsed().as_secs_f64() * 1000.0;
    telemetry.record_pasta_transcipher(transcipher_ms + galois_collapse_ms);

    if deliver_to_recipient {
        let del = PastaDeliverRequest {
            request_id,
            sensor_count,
            collapsed_sum_only: true,
            ciphertext: enc_sum_only,
        };
        let raw_ack = call_mtls_rpc_timeout(
            recipient_addr,
            gw_client_tls.clone(),
            "/v1/deliver-pasta",
            &bincode::serialize(&del)?,
            timeout,
        )?;
        let mut ack: PastaSettlementAck = bincode::deserialize(&raw_ack)?;
        anyhow::ensure!(
            ack.verify(),
            "invalid hybrid Ed25519+ML-DSA-65 recipient PastaSettlementAck signature"
        );
        ack.transcipher_ms = transcipher_ms;
        ack.galois_collapse_ms = galois_collapse_ms;
        Ok(bincode::serialize(&ack)?)
    } else {
        Ok(bincode::serialize(&enc_sum_only)?)
    }
}

pub fn spawn_gateway_server(deps: GatewayServerDeps) -> Result<String> {
    let listener = TcpListener::bind(&deps.bind)?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?.to_string();
    let server_cfg = build_mtls_server_config_from_der(&deps.ca_cert_der, deps.resolver.clone())?;
    let gate = ConcurrencyGate::new(deps.max_concurrent);

    thread::spawn(move || {
        while !deps.shutdown.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((tcp, _)) => {
                    let Some(permit) = gate.try_acquire() else {
                        drop(tcp);
                        continue;
                    };
                    let _ = tcp.set_nonblocking(false);
                    let scfg = server_cfg.clone();
                    let data_dir = deps.data_dir.clone();
                    let deployment_tag = deps.deployment_tag;
                    let roster = deps.roster.clone();
                    let device_registry = deps.device_registry.clone();
                    let fhe_keyring = deps.fhe_keyring.clone();
                    let manifest = deps.manifest.clone();
                    let pasta_public = deps.pasta_public.clone();
                    let pasta_ctx = deps.pasta_ctx.clone();
                    let gw_store = deps.gw_store.clone();
                    let fencing = deps.fencing.clone();
                    let gw_secrets = deps.gateway_secrets.clone();
                    let gateway_sk = SigningKey::from_bytes(&gw_secrets.gateway_sk_seed);
                    let recipient_addr = deps.recipient_addr.clone();
                    let gw_client_tls = deps.gw_client_tls.clone();
                    let backend = deps.backend.clone();
                    let telemetry = deps.telemetry.clone();
                    let timeout = deps.rpc_timeout;
                    let resolver = deps.resolver.clone();
                    let ca_for_rotation = deps.ca_for_rotation.clone();
                    let cert_ttl_secs = deps.cert_ttl_secs;

                    thread::spawn(move || {
                        let _permit = permit;
                        let _ = serve_one_mtls_rpc_timeout(tcp, scfg, timeout, move |path, body| {
                            match path {
                                "/v1/commit" => {
                                    let req: CommitRpcRequest = bincode::deserialize(&body)?;
                                    let raw_pkg = reassemble_cells(&req.frames)?;
                                    let pkg: VerifiedCohortPackage =
                                        bincode::deserialize(&raw_pkg)?;
                                    let pk = {
                                        let map = fhe_keyring.lock().unwrap();
                                        map.keys.get(&pkg.fhe_key_id).cloned().ok_or_else(|| {
                                            anyhow::anyhow!(
                                                "unknown FHE public key_id {}",
                                                hex::encode(pkg.fhe_key_id)
                                            )
                                        })?
                                    };
                                    let roster_snap = roster.lock().unwrap().clone();
                                    let tv = Instant::now();
                                    if let Err(e) = backend.verify_cohort(&roster_snap, &pk, &pkg) {
                                        telemetry.record_refusal();
                                        return Err(e);
                                    }
                                    let verify_ms = tv.elapsed().as_secs_f64() * 1000.0;
                                    let pkg_digest = pkg.digest();
                                    let now = now_unix_ms();
                                    let receipt = CommitReceipt {
                                        request_id: pkg.request_id,
                                        package_digest: pkg_digest,
                                        fhe_key_id: pkg.fhe_key_id,
                                        fencing_token: req.fencing_token,
                                        committed_ms: now,
                                        ..Default::default()
                                    }
                                    .sign(&gateway_sk);
                                    let ct_bytes = bincode::serialize(&pkg.ciphertext)?;
                                    let rec = GatewayCommitRecord {
                                        request_id: pkg.request_id,
                                        package_digest: pkg_digest,
                                        fhe_key_id: pkg.fhe_key_id,
                                        counter: pkg.batch.counter,
                                        receipt,
                                        outbox_status: OutboxStatus::Pending,
                                        delivery_attempts: 0,
                                        settlement_ack: None,
                                        ciphertext_bytes: ct_bytes,
                                    };
                                    let mut store = gw_store.lock().unwrap();
                                    let committed = match store.commit_and_enqueue_with_fence(
                                        rec,
                                        || fencing.check_fence(req.fencing_token),
                                    ) {
                                        Ok(r) => r,
                                        Err(e) => {
                                            telemetry.record_refusal();
                                            return Err(e);
                                        }
                                    };
                                    telemetry.set_outbox_pending(store.pending_outbox().len() as u64);
                                    let offer_to_reply_ms =
                                        now.saturating_sub(pkg.batch.intended_offer_ms) as f64;
                                    telemetry.record_commit(verify_ms, offer_to_reply_ms);
                                    Ok(bincode::serialize(&committed)?)
                                }
                                "/v1/pasta-transcipher" => {
                                    let req: PastaTranscipherRequest =
                                        bincode::deserialize(&body)?;
                                    run_gateway_pasta_pipeline(
                                        &pasta_ctx,
                                        &pasta_public,
                                        req.request_id,
                                        &req.nonce,
                                        req.sensor_count,
                                        &req.symmetric_cts,
                                        req.deliver_to_recipient,
                                        &recipient_addr,
                                        &gw_client_tls,
                                        timeout,
                                        &telemetry,
                                    )
                                }
                                "/v1/ingest-pasta" => {
                                    // Real external Track 2 48-byte PastaEdgePacket ingestion!
                                    // Verifies BLAKE3 MAC + Active registry status (refuses revoked devices!),
                                    // then evaluates full 4-round PASTA-3 + Galois slot-sum collapse!
                                    let req: IngestPastaPacketsRequest =
                                        bincode::deserialize(&body)?;
                                    anyhow::ensure!(!req.packets.is_empty(), "empty PASTA packet batch");
                                    let reg = device_registry.lock().unwrap().clone();
                                    let mut sym_by_slot = vec![0u64; COHORT_SIZE];
                                    let mut active_slots = [false; COHORT_SIZE];
                                    for pkt in &req.packets {
                                        let sid = pkt.source_id as usize;
                                        anyhow::ensure!(sid < COHORT_SIZE, "invalid PASTA source_id {sid}");
                                        anyhow::ensure!(
                                            reg.get(&pkt.source_id) == Some(&DeviceStatus::Active),
                                            "refused PASTA packet from revoked/unregistered device {sid}"
                                        );
                                        anyhow::ensure!(
                                            pkt.nonce == req.nonce,
                                            "PASTA packet nonce mismatch at device {sid}"
                                        );
                                        let expected_mac = PastaEdgePacket::compute_mac(
                                            &gw_secrets.pasta_auth_keys[sid],
                                            deployment_tag,
                                            pkt.source_id,
                                            pkt.epoch,
                                            pkt.counter,
                                            &pkt.nonce,
                                            pkt.sym_ct,
                                        );
                                        anyhow::ensure!(
                                            pkt.mac == expected_mac,
                                            "PASTA edge MAC authentication failed for device {sid}"
                                        );
                                        sym_by_slot[sid] = (pkt.sym_ct as u64) % PASTA_T;
                                        active_slots[sid] = true;
                                    }
                                    // Zero out any non-participating slots AFTER transciphering by masking only active_slots!
                                    let slots = PastaBfvContext::pack_cyclic_slots(&sym_by_slot);
                                    let enc_kl: [PastaBfvCiphertext; PASTA_BRANCH] = pasta_public
                                        .enc_key_l
                                        .clone()
                                        .try_into()
                                        .map_err(|_| anyhow::anyhow!("bad enc_key_l len"))?;
                                    let enc_kr: [PastaBfvCiphertext; PASTA_BRANCH] = pasta_public
                                        .enc_key_r
                                        .clone()
                                        .try_into()
                                        .map_err(|_| anyhow::anyhow!("bad enc_key_r len"))?;
                                    let tp0 = Instant::now();
                                    let enc_all = transcipher_cohort_homomorphic(
                                        &pasta_ctx,
                                        &pasta_public.pk,
                                        &enc_kl,
                                        &enc_kr,
                                        &req.nonce,
                                        &slots,
                                    );
                                    let transcipher_ms = tp0.elapsed().as_secs_f64() * 1000.0;
                                    let tg0 = Instant::now();
                                    // Mask ONLY active submitted slots (or apply public weights for encrypted
                                    // weighted dot-product `sum(w_s * v_s) mod PASTA_T`!) before Galois collapse!
                                    let enc_sum_only = if let Some(weights) = &req.weights {
                                        let mut weight_vals = vec![0u64; COHORT_SIZE];
                                        if weights.len() == req.packets.len() {
                                            for (idx, pkt) in req.packets.iter().enumerate() {
                                                let sid = pkt.source_id as usize;
                                                weight_vals[sid] = weights[idx] % PASTA_T;
                                            }
                                        } else if weights.len() == COHORT_SIZE {
                                            for s in 0..COHORT_SIZE {
                                                if active_slots[s] {
                                                    weight_vals[s] = weights[s] % PASTA_T;
                                                }
                                            }
                                        } else {
                                            anyhow::bail!(
                                                "PASTA weights length {} must match packets ({}) or COHORT_SIZE ({})",
                                                weights.len(),
                                                req.packets.len(),
                                                COHORT_SIZE
                                            );
                                        }
                                        pasta_ctx.weighted_dot_product_collapse(
                                            &pasta_public.pk,
                                            &enc_all,
                                            &weight_vals,
                                        )?
                                    } else {
                                        let mut mask_vals = vec![0u64; COHORT_SIZE];
                                        for s in 0..COHORT_SIZE {
                                            if active_slots[s] {
                                                mask_vals[s] = 1;
                                            }
                                        }
                                        let mask_packed = PastaBfvContext::pack_cyclic_slots(&mask_vals);
                                        let masked = pasta_ctx.mul_plain(&enc_all, &mask_packed);
                                        pasta_ctx.collapse_cohort_sum_only(
                                            &pasta_public.pk,
                                            &masked,
                                            COHORT_SIZE,
                                        )?
                                    };
                                    let galois_collapse_ms = tg0.elapsed().as_secs_f64() * 1000.0;
                                    telemetry.record_pasta_transcipher(transcipher_ms + galois_collapse_ms);

                                    let del = PastaDeliverRequest {
                                        request_id: req.request_id,
                                        sensor_count: req.packets.len(),
                                        collapsed_sum_only: true,
                                        ciphertext: enc_sum_only,
                                    };
                                    let raw_ack = call_mtls_rpc_timeout(
                                        &recipient_addr,
                                        gw_client_tls.clone(),
                                        "/v1/deliver-pasta",
                                        &bincode::serialize(&del)?,
                                        timeout,
                                    )?;
                                    let mut ack: PastaSettlementAck = bincode::deserialize(&raw_ack)?;
                                    anyhow::ensure!(ack.verify(), "invalid recipient PastaSettlementAck");
                                    ack.transcipher_ms = transcipher_ms;
                                    ack.galois_collapse_ms = galois_collapse_ms;
                                    Ok(bincode::serialize(&ack)?)
                                }
                                "/v1/admin/reload-fhe-pk" => {
                                    let req: ReloadFhePkRequest = bincode::deserialize(&body)?;
                                    anyhow::ensure!(req.new_pk.validate(), "invalid rotated FHE pk");
                                    anyhow::ensure!(
                                        req.manifest.verify(now_unix_ms()),
                                        "invalid hybrid ReleaseManifest signature"
                                    );
                                    anyhow::ensure!(
                                        req.manifest.active_fhe_key_id == req.new_pk.key_id
                                    );
                                    {
                                        let mut kr = fhe_keyring.lock().unwrap();
                                        kr.keys.insert(req.new_pk.key_id, req.new_pk);
                                        kr.active_key_id = req.manifest.active_fhe_key_id;
                                    }
                                    *manifest.lock().unwrap() = req.manifest;
                                    telemetry.record_fhe_rotation();
                                    Ok(b"OK".to_vec())
                                }
                                "/v1/admin/reload-public" => {
                                    let fresh = load_public_bundle(&data_dir)?;
                                    *roster.lock().unwrap() = fresh.roster;
                                    *device_registry.lock().unwrap() = fresh.device_registry;
                                    *fhe_keyring.lock().unwrap() = fresh.fhe_keyring;
                                    *manifest.lock().unwrap() = fresh.manifest;
                                    Ok(b"OK".to_vec())
                                }
                                "/v1/admin/rotate-cert" => {
                                    let req: RotateCertRequest = bincode::deserialize(&body)?;
                                    let ca = ca_for_rotation.as_ref().ok_or_else(|| {
                                        anyhow::anyhow!("CA not loaded on gateway")
                                    })?;
                                    let next = ca.issue_workload_cert(
                                        "gateway",
                                        req.new_serial,
                                        cert_ttl_secs,
                                    )?;
                                    resolver.rotate(&next);
                                    telemetry.record_cert_rotation(req.new_serial);
                                    Ok(bincode::serialize(&req.new_serial)?)
                                }
                                "/v1/admin/drain-outbox" => {
                                    let acks = drain_gateway_outbox(
                                        &gw_store,
                                        &recipient_addr,
                                        gw_client_tls.clone(),
                                        timeout,
                                        &telemetry,
                                    )?;
                                    Ok(bincode::serialize(&acks)?)
                                }
                                "/v1/status" => {
                                    let store = gw_store.lock().unwrap();
                                    let kr = fhe_keyring.lock().unwrap();
                                    let man = manifest.lock().unwrap();
                                    let active_devices = device_registry
                                        .lock()
                                        .unwrap()
                                        .values()
                                        .filter(|&&s| s == DeviceStatus::Active)
                                        .count();
                                    let st = GatewayStatus {
                                        commits_total: store.state().commits.len(),
                                        outbox_pending: store.pending_outbox().len(),
                                        active_fhe_key_id: hex::encode(kr.active_key_id),
                                        fhe_keys_count: kr.keys.len(),
                                        manifest_version: man.version,
                                        active_devices,
                                        active_cert_serial: resolver.active_serial(),
                                    };
                                    Ok(serde_json::to_vec(&st)?)
                                }
                                "/v1/health" => Ok(b"OK".to_vec()),
                                other => anyhow::bail!("unknown gateway path {other}"),
                            }
                        });
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    Ok(addr)
}

// ---------------------------------------------------------------------------
// 2. Zero-Key Recipient Server (Delegates ALL Decryption to Distributed 2-of-3 Custodians!)
// ---------------------------------------------------------------------------

pub struct RecipientServerDeps {
    pub bind: String,
    pub data_dir: PathBuf,
    pub ca_cert_der: Vec<u8>,
    pub ca_for_rotation: Option<OrgCa>,
    pub resolver: Arc<RotatingCertResolver>,
    pub secrets: RecipientSecrets,
    pub custodians: CustodianQuorumClient,
    pub pasta_ctx: Arc<PastaBfvContext>,
    pub rec_store: Arc<Mutex<RecipientStore>>,
    pub threshold_t: usize,
    pub threshold_n: usize,
    pub telemetry: Telemetry,
    pub rpc_timeout: Duration,
    pub max_concurrent: usize,
    pub cert_ttl_secs: u64,
    pub shutdown: Arc<AtomicBool>,
}

pub fn spawn_recipient_server(deps: RecipientServerDeps) -> Result<String> {
    let listener = TcpListener::bind(&deps.bind)?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?.to_string();
    let server_cfg = build_mtls_server_config_from_der(&deps.ca_cert_der, deps.resolver.clone())?;
    let gate = ConcurrencyGate::new(deps.max_concurrent);

    thread::spawn(move || {
        while !deps.shutdown.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((tcp, _)) => {
                    let Some(permit) = gate.try_acquire() else {
                        drop(tcp);
                        continue;
                    };
                    let _ = tcp.set_nonblocking(false);
                    let scfg = server_cfg.clone();
                    let data_dir = deps.data_dir.clone();
                    let recipient_sk = SigningKey::from_bytes(&deps.secrets.recipient_sk_seed);
                    let custodians = deps.custodians.clone();
                    let pasta_ctx = deps.pasta_ctx.clone();
                    let rec_store = deps.rec_store.clone();
                    let threshold_t = deps.threshold_t;
                    let threshold_n = deps.threshold_n;
                    let telemetry = deps.telemetry.clone();
                    let timeout = deps.rpc_timeout;
                    let resolver = deps.resolver.clone();
                    let ca_for_rotation = deps.ca_for_rotation.clone();
                    let cert_ttl_secs = deps.cert_ttl_secs;

                    thread::spawn(move || {
                        let _permit = permit;
                        let _ = serve_one_mtls_rpc_timeout(tcp, scfg, timeout, move |path, body| {
                            match path {
                                "/v1/deliver" => {
                                    let req: DeliverRpcRequest = bincode::deserialize(&body)?;
                                    let mut store = rec_store.lock().unwrap();
                                    if let Some(existing) =
                                        store.state().effects.get(&req.request_id)
                                    {
                                        anyhow::ensure!(
                                            existing.package_digest == req.package_digest,
                                            "conflicting package_digest for existing effect"
                                        );
                                        return Ok(bincode::serialize(&existing.ack)?);
                                    }

                                    let updated_ct = if let Some(prev_bytes) =
                                        store.state().homomorphic_accumulators.get(&req.fhe_key_id)
                                    {
                                        let prev_ct: Ciphertext =
                                            bincode::deserialize(prev_bytes)?;
                                        prev_ct.add(&req.ciphertext)?
                                    } else {
                                        req.ciphertext.clone()
                                    };

                                    // ZERO FHE keys on Recipient! Request 2-of-3 distributed custodian partials!
                                    let decrypted_cohort = custodians.decrypt_track1(&req.ciphertext)?;
                                    let cohort_sum = decrypted_cohort[SUM_SLOT];
                                    let decrypted_acc = custodians.decrypt_track1(&updated_ct)?;
                                    let new_cumulative = store.state().cumulative_sum + cohort_sum;
                                    if updated_ct.cohort_count
                                        == store.state().grant_consumptions as u32 + 1
                                    {
                                        anyhow::ensure!(
                                            decrypted_acc[SUM_SLOT] == new_cumulative,
                                            "homomorphic BFV accumulator sum mismatch"
                                        );
                                    }

                                    let mut eh = blake3::Hasher::new();
                                    eh.update(b"SMESH-EFFECT-V1\0");
                                    eh.update(&req.request_id);
                                    eh.update(&req.package_digest);
                                    let effect_id = *eh.finalize().as_bytes();

                                    let ack = SettlementAck {
                                        request_id: req.request_id,
                                        package_digest: req.package_digest,
                                        effect_id,
                                        decrypted_sum: cohort_sum,
                                        cumulative_sum: new_cumulative,
                                        settled_ms: now_unix_ms(),
                                        ..Default::default()
                                    }
                                    .sign(&recipient_sk);

                                    let record = RecipientEffectRecord {
                                        request_id: req.request_id,
                                        package_digest: req.package_digest,
                                        fhe_key_id: req.fhe_key_id,
                                        decrypted_sum: cohort_sum,
                                        ack,
                                    };
                                    let acc_bytes = bincode::serialize(&updated_ct)?;
                                    let settled_ack = store.apply_effect(record, acc_bytes)?;
                                    Ok(bincode::serialize(&settled_ack)?)
                                }
                                "/v1/deliver-pasta" => {
                                    let req: PastaDeliverRequest = bincode::deserialize(&body)?;
                                    // ZERO FHE keys on Recipient! 2-of-3 distributed Shamir custodians decrypt!
                                    let dec_slots =
                                        custodians.decrypt_track2(&pasta_ctx, &req.ciphertext)?;
                                    let (cohort_sum, individual_slots_zeroed) =
                                        if req.collapsed_sum_only {
                                            let sum = PastaBfvContext::read_cyclic_slot(&dec_slots, 0);
                                            let zeroed = (1..req.sensor_count.min(COHORT_SIZE))
                                                .all(|s| {
                                                    PastaBfvContext::read_cyclic_slot(&dec_slots, s)
                                                        == 0
                                                });
                                            anyhow::ensure!(
                                                zeroed,
                                                "collapsed PASTA ciphertext leaked non-zero individual slots"
                                            );
                                            (sum, true)
                                        } else {
                                            let s: u64 = (0..req.sensor_count)
                                                .map(|i| PastaBfvContext::read_cyclic_slot(&dec_slots, i))
                                                .sum();
                                            (s % PASTA_T, false)
                                        };
                                    let mut store = rec_store.lock().unwrap();
                                    let cum = store.apply_pasta_effect(req.request_id, cohort_sum)?;
                                    let ack = PastaSettlementAck {
                                        request_id: req.request_id,
                                        sensor_count: req.sensor_count,
                                        decrypted_sum: cohort_sum,
                                        pasta_cumulative_sum: cum,
                                        transcipher_ms: 0.0,
                                        galois_collapse_ms: 0.0,
                                        individual_slots_zeroed,
                                        recipient_vk: [0u8; 32],
                                        signature: Vec::new(),
                                        pq_vk: Vec::new(),
                                        pq_signature: Vec::new(),
                                    }
                                    .sign(&recipient_sk);
                                    Ok(bincode::serialize(&ack)?)
                                }
                                "/v1/decrypt-federated-vector" => {
                                    // ZERO FHE keys on Recipient! Delegates BFV vectorized FedAvg
                                    // ciphertext decryption to 2-of-3 PQ-STARK-verified Custodians!
                                    let req: DecryptFederatedVectorReq =
                                        bincode::deserialize(&body)?;
                                    let dec_slots = custodians.decrypt_track1(&req.ciphertext)?;
                                    let res = decode_federated_vector_bfv(&req.cfg, &dec_slots)?;
                                    Ok(bincode::serialize(&res)?)
                                }
                                "/v1/admin/reload-custodian-commits" => {
                                    let fresh = load_public_bundle(&data_dir)?;
                                    *custodians.share_commits.lock().unwrap() =
                                        fresh.custodian_share_commits;
                                    Ok(b"OK".to_vec())
                                }
                                "/v1/admin/rotate-cert" => {
                                    let req: RotateCertRequest = bincode::deserialize(&body)?;
                                    let ca = ca_for_rotation.as_ref().ok_or_else(|| {
                                        anyhow::anyhow!("CA not loaded on recipient")
                                    })?;
                                    let next = ca.issue_workload_cert(
                                        "recipient",
                                        req.new_serial,
                                        cert_ttl_secs,
                                    )?;
                                    resolver.rotate(&next);
                                    telemetry.record_cert_rotation(req.new_serial);
                                    Ok(bincode::serialize(&req.new_serial)?)
                                }
                                "/v1/status" => {
                                    let store = rec_store.lock().unwrap();
                                    let st = RecipientStatus {
                                        grant_consumptions: store.state().grant_consumptions,
                                        cumulative_sum: store.state().cumulative_sum,
                                        pasta_settlements: store.state().pasta_settlements,
                                        pasta_cumulative_sum: store.state().pasta_cumulative_sum,
                                        threshold_t,
                                        threshold_n,
                                        zero_local_fhe_keys: true,
                                        active_cert_serial: resolver.active_serial(),
                                    };
                                    Ok(serde_json::to_vec(&st)?)
                                }
                                "/v1/health" => Ok(b"OK".to_vec()),
                                other => anyhow::bail!("unknown recipient path {other}"),
                            }
                        });
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    Ok(addr)
}

// ---------------------------------------------------------------------------
// 3. Source Compositor Server (External Ingestion + Partial Padding + Watchdog)
// ---------------------------------------------------------------------------

pub struct SourceServerDeps {
    pub bind: String,
    pub data_dir: PathBuf,
    pub cfg: MeshConfig,
    pub ca_cert_der: Vec<u8>,
    pub ca_for_rotation: Option<OrgCa>,
    pub resolver: Arc<RotatingCertResolver>,
    pub roster: Arc<Mutex<SourceRoster>>,
    pub device_registry: Arc<Mutex<BTreeMap<u32, DeviceStatus>>>,
    pub fhe_keyring: Arc<Mutex<PublicFheKeyring>>,
    pub secrets: Arc<Mutex<SourceSecrets>>,
    pub src_store: Arc<Mutex<SourceStore>>,
    pub fencing: FencingClient,
    pub gateway_addr: String,
    pub src_client_tls: Arc<ClientConfig>,
    pub backend: Arc<Plonky3AsconGrecoBackend>,
    pub telemetry: Telemetry,
    pub shutdown: Arc<AtomicBool>,
}

pub fn emit_cohort_from_secrets(
    cfg: &MeshConfig,
    sec: &SourceSecrets,
    counter: u32,
    base_reading: u64,
) -> (CohortBatch, u64) {
    let mut rng = rand::rng();
    let mut packets = Vec::with_capacity(COHORT_SIZE);
    let mut expected_sum = 0u64;
    for s in 0..COHORT_SIZE {
        let mut nonce = [0u8; 16];
        rng.fill_bytes(&mut nonce);
        let reading = base_reading + (s as u64) * 19 + (counter as u64) * 7;
        expected_sum += reading;
        packets.push(sec.enrolled_sources[s].emit_packet(
            cfg.deployment_tag,
            cfg.epoch,
            counter,
            reading,
            nonce,
        ));
    }
    let now = now_unix_ms();
    let batch = CohortBatch {
        deployment_tag: cfg.deployment_tag,
        epoch: cfg.epoch,
        counter,
        intended_offer_ms: now,
        admitted_ms: now,
        deadline_ms: now + cfg.request_lifetime_ms,
        packets,
    };
    (batch, expected_sum)
}

fn prove_and_commit_batch(
    cfg: &MeshConfig,
    roster: &SourceRoster,
    secrets: &SourceSecrets,
    fhe_keyring: &Arc<Mutex<PublicFheKeyring>>,
    src_store: &Arc<Mutex<SourceStore>>,
    fencing: &FencingClient,
    gateway_addr: &str,
    src_client_tls: &Arc<ClientConfig>,
    backend: &Plonky3AsconGrecoBackend,
    telemetry: &Telemetry,
    batch: CohortBatch,
    expected_sum: u64,
    real_ingested_count: usize,
) -> Result<SubmitCohortResponse> {
    let ftok = fencing.read()?.active_generation;
    let counter = batch.counter;
    let source_sk = SigningKey::from_bytes(&secrets.source_sk_seed);
    let t_adm = Instant::now();
    let pending = PendingReceipt {
        request_id: batch.request_id(),
        batch_digest: batch.batch_digest(),
        deployment_tag: cfg.deployment_tag,
        epoch: cfg.epoch,
        counter,
        fencing_token: ftok,
        intended_offer_ms: batch.intended_offer_ms,
        admitted_ms: batch.admitted_ms,
        deadline_ms: batch.deadline_ms,
        ..Default::default()
    }
    .sign(&source_sk);
    {
        let mut store = src_store.lock().unwrap();
        store.admit_raw_with_fence(batch.clone(), pending, |c, d| {
            fencing.reserve_counter(ftok, c, d)
        })?;
        telemetry.record_admission(t_adm.elapsed().as_secs_f64() * 1000.0);
        store.begin_proof_intent(counter)?;
    }

    let active_pk = {
        let kr = fhe_keyring.lock().unwrap();
        kr.keys
            .get(&kr.active_key_id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("missing active FHE pk"))?
    };
    let (pkg, pm) = match backend.prove_cohort(roster, &secrets.enrolled_sources, &batch, &active_pk) {
        Ok(v) => v,
        Err(e) => {
            let _ = src_store
                .lock()
                .unwrap()
                .close_failed_attempt(counter, format!("PROVE_ERR: {e}"));
            telemetry.record_failed_closure();
            return Err(e);
        }
    };
    telemetry.record_prove(pm.total_prove_ms);

    // Apply configured traffic-shaping delay (`BatchCrowd` = 0 ms; `LoopixPaced` = Poisson delay)
    let shape_delay = cfg.shaping_profile.sample_delay(&mut rand::rng());
    if !shape_delay.is_zero() {
        thread::sleep(shape_delay);
    }

    let frames = split_into_cells(&bincode::serialize(&pkg)?)?;
    let cell_count = frames.len();
    let timeout = Duration::from_secs(cfg.rpc_timeout_secs);
    let resp_bytes = match call_mtls_rpc_timeout(
        gateway_addr,
        src_client_tls.clone(),
        "/v1/commit",
        &bincode::serialize(&CommitRpcRequest {
            fencing_token: ftok,
            frames,
        })?,
        timeout,
    ) {
        Ok(b) => b,
        Err(e) => {
            let _ = src_store
                .lock()
                .unwrap()
                .close_failed_attempt(counter, format!("COMMIT_ERR: {e}"));
            telemetry.record_failed_closure();
            return Err(e);
        }
    };
    let receipt: CommitReceipt = bincode::deserialize(&resp_bytes)?;
    anyhow::ensure!(
        receipt.verify(),
        "gateway returned invalid hybrid Ed25519+ML-DSA-65 CommitReceipt signature"
    );
    src_store
        .lock()
        .unwrap()
        .mark_remote_committed(counter, receipt.clone())?;
    Ok(SubmitCohortResponse {
        counter,
        expected_sum,
        real_ingested_count,
        fhe_key_id: active_pk.key_id,
        prove_ms: pm.total_prove_ms,
        cell_count,
        receipt,
    })
}

pub fn spawn_source_server(deps: SourceServerDeps) -> Result<String> {
    // Boot crash recovery: fail-close any interrupted `ProofIntent` from a prior abrupt kill!
    {
        let mut store = deps.src_store.lock().unwrap();
        let recovered = store.reconcile_stale_attempts(now_unix_ms(), true)?;
        for _ in recovered {
            deps.telemetry.record_failed_closure();
        }
    }

    // Background watchdog thread
    {
        let wd_store = deps.src_store.clone();
        let wd_tel = deps.telemetry.clone();
        let wd_shut = deps.shutdown.clone();
        let wd_ms = deps.cfg.watchdog_interval_ms.max(500);
        thread::spawn(move || {
            while !wd_shut.load(Ordering::Relaxed) {
                if let Ok(closed) = wd_store
                    .lock()
                    .unwrap()
                    .reconcile_stale_attempts(now_unix_ms(), false)
                {
                    for _ in closed {
                        wd_tel.record_failed_closure();
                    }
                }
                let mut slept = 0u64;
                while slept < wd_ms && !wd_shut.load(Ordering::Relaxed) {
                    let step = (wd_ms - slept).min(200);
                    thread::sleep(Duration::from_millis(step));
                    slept += step;
                }
            }
        });
    }

    let listener = TcpListener::bind(&deps.bind)?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?.to_string();
    let server_cfg = build_mtls_server_config_from_der(&deps.ca_cert_der, deps.resolver.clone())?;
    let gate = ConcurrencyGate::new(deps.cfg.max_concurrent_rpcs);
    let prover_lock = Arc::new(Mutex::new(()));
    let intake_buffer: Arc<Mutex<BTreeMap<u32, SourcePacket>>> = Arc::new(Mutex::new(BTreeMap::new()));

    thread::spawn(move || {
        while !deps.shutdown.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((tcp, _)) => {
                    let Some(permit) = gate.try_acquire() else {
                        drop(tcp);
                        continue;
                    };
                    let _ = tcp.set_nonblocking(false);
                    let scfg = server_cfg.clone();
                    let data_dir = deps.data_dir.clone();
                    let cfg = deps.cfg.clone();
                    let roster = deps.roster.clone();
                    let device_registry = deps.device_registry.clone();
                    let fhe_keyring = deps.fhe_keyring.clone();
                    let secrets = deps.secrets.clone();
                    let src_store = deps.src_store.clone();
                    let fencing = deps.fencing.clone();
                    let gateway_addr = deps.gateway_addr.clone();
                    let src_client_tls = deps.src_client_tls.clone();
                    let backend = deps.backend.clone();
                    let telemetry = deps.telemetry.clone();
                    let resolver = deps.resolver.clone();
                    let ca_for_rotation = deps.ca_for_rotation.clone();
                    let prover_lock = prover_lock.clone();
                    let intake_buffer = intake_buffer.clone();
                    let timeout = Duration::from_secs(cfg.rpc_timeout_secs);

                    thread::spawn(move || {
                        let _permit = permit;
                        let _ = serve_one_mtls_rpc_timeout(tcp, scfg, timeout, move |path, body| {
                            match path {
                                "/v1/ingest-packet" => {
                                    // Real external Tier-0 `124 B` Ascon-AEAD128 packet ingestion!
                                    let pkt: SourcePacket = bincode::deserialize(&body)?;
                                    let sid = pkt.source_id;
                                    anyhow::ensure!(
                                        (sid as usize) < COHORT_SIZE,
                                        "source_id {sid} out of range"
                                    );
                                    let reg = device_registry.lock().unwrap();
                                    anyhow::ensure!(
                                        reg.get(&sid) == Some(&DeviceStatus::Active),
                                        "refused packet from revoked or unregistered device {sid}"
                                    );
                                    let r = roster.lock().unwrap();
                                    anyhow::ensure!(
                                        pkt.verify_signature(
                                            cfg.deployment_tag,
                                            &r.sources[sid as usize].verifying_key
                                        ),
                                        "invalid Ed25519 signature on external packet from device {sid}"
                                    );
                                    let mut buf = intake_buffer.lock().unwrap();
                                    buf.insert(sid, pkt);
                                    Ok(bincode::serialize(&(buf.len() as u32))?)
                                }
                                "/v1/flush-ingested" => {
                                    // Assemble a valid 200-slot CohortBatch from externally ingested
                                    // packets, cleanly padding missing slots with verified 0-value dummies!
                                    let _prover_guard = prover_lock.lock().unwrap();
                                    let ingested: BTreeMap<u32, SourcePacket> = {
                                        let mut buf = intake_buffer.lock().unwrap();
                                        anyhow::ensure!(!buf.is_empty(), "no ingested packets to flush");
                                        std::mem::take(&mut *buf)
                                    };
                                    let next_counter =
                                        src_store.lock().unwrap().state().highest_counter + 1;
                                    let sec = secrets.lock().unwrap().clone();
                                    let roster_snap = roster.lock().unwrap().clone();
                                    let mut rng = rand::rng();
                                    let mut packets = Vec::with_capacity(COHORT_SIZE);
                                    let mut real_sum = 0u64;
                                    let real_count = ingested.len();

                                    for s in 0..COHORT_SIZE {
                                        let sid = s as u32;
                                        if let Some(pkt) = ingested.get(&sid) {
                                            anyhow::ensure!(
                                                pkt.counter == next_counter,
                                                "ingested packet counter {} != expected {}",
                                                pkt.counter,
                                                next_counter
                                            );
                                            let ad = mesh_proto::encode_telemetry_ad(
                                                cfg.deployment_tag,
                                                cfg.epoch,
                                                sid,
                                                next_counter,
                                            );
                                            let reading = mesh_proto::decrypt_telemetry_reading(
                                                &sec.enrolled_sources[s].aead_key,
                                                &pkt.nonce,
                                                &ad,
                                                pkt.ct_word,
                                                &pkt.tag,
                                            )
                                            .ok_or_else(|| {
                                                anyhow::anyhow!(
                                                    "Ascon-AEAD128 decryption failed for ingested device {sid}"
                                                )
                                            })?;
                                            real_sum += reading;
                                            packets.push(pkt.clone());
                                        } else {
                                            let mut nonce = [0u8; 16];
                                            rng.fill_bytes(&mut nonce);
                                            packets.push(sec.enrolled_sources[s].emit_packet(
                                                cfg.deployment_tag,
                                                cfg.epoch,
                                                next_counter,
                                                0,
                                                nonce,
                                            ));
                                        }
                                    }
                                    let now = now_unix_ms();
                                    let batch = CohortBatch {
                                        deployment_tag: cfg.deployment_tag,
                                        epoch: cfg.epoch,
                                        counter: next_counter,
                                        intended_offer_ms: now,
                                        admitted_ms: now,
                                        deadline_ms: now + cfg.request_lifetime_ms,
                                        packets,
                                    };
                                    let resp = prove_and_commit_batch(
                                        &cfg,
                                        &roster_snap,
                                        &sec,
                                        &fhe_keyring,
                                        &src_store,
                                        &fencing,
                                        &gateway_addr,
                                        &src_client_tls,
                                        &backend,
                                        &telemetry,
                                        batch,
                                        real_sum,
                                        real_count,
                                    )?;
                                    Ok(bincode::serialize(&resp)?)
                                }
                                "/v1/submit-cohort" => {
                                    let req: SubmitCohortRequest = bincode::deserialize(&body)?;
                                    let _prover_guard = prover_lock.lock().unwrap();
                                    let next_counter =
                                        src_store.lock().unwrap().state().highest_counter + 1;
                                    let sec = secrets.lock().unwrap().clone();
                                    let roster_snap = roster.lock().unwrap().clone();
                                    let (batch, expected_sum) = emit_cohort_from_secrets(
                                        &cfg,
                                        &sec,
                                        next_counter,
                                        req.base_reading,
                                    );
                                    let resp = prove_and_commit_batch(
                                        &cfg,
                                        &roster_snap,
                                        &sec,
                                        &fhe_keyring,
                                        &src_store,
                                        &fencing,
                                        &gateway_addr,
                                        &src_client_tls,
                                        &backend,
                                        &telemetry,
                                        batch,
                                        expected_sum,
                                        COHORT_SIZE,
                                    )?;
                                    Ok(bincode::serialize(&resp)?)
                                }
                                "/v1/submit-pasta" => {
                                    // Track 2: Emit 200 pure-symmetric full 4-round PASTA-3 ciphertexts
                                    // with readings bounded so exact aggregate sum < PASTA_T (65,537)!
                                    let req: SubmitPastaRequest = bincode::deserialize(&body)?;
                                    let sec = secrets.lock().unwrap().clone();
                                    let mut rng = rand::rng();
                                    let mut nonce = [0u8; 16];
                                    rng.fill_bytes(&mut nonce);
                                    let mut sym_cts = Vec::with_capacity(COHORT_SIZE);
                                    let mut expected_sum = 0u64;
                                    for s in 0..COHORT_SIZE {
                                        let v = (req.base_reading + (s as u64)) % 250;
                                        expected_sum = (expected_sum + v) % PASTA_T;
                                        let ks = pasta3_keystream_plain(
                                            &sec.pasta_keys_l[s],
                                            &sec.pasta_keys_r[s],
                                            &nonce,
                                        );
                                        sym_cts.push((v + ks[0]) % PASTA_T);
                                    }
                                    let mut req_id = [0u8; 32];
                                    rng.fill_bytes(&mut req_id);
                                    let gw_req = PastaTranscipherRequest {
                                        request_id: req_id,
                                        nonce,
                                        sensor_count: COHORT_SIZE,
                                        symmetric_cts: sym_cts,
                                        deliver_to_recipient: true,
                                    };
                                    let raw = call_mtls_rpc_timeout(
                                        &gateway_addr,
                                        src_client_tls.clone(),
                                        "/v1/pasta-transcipher",
                                        &bincode::serialize(&gw_req)?,
                                        timeout,
                                    )?;
                                    let ack: PastaSettlementAck = bincode::deserialize(&raw)?;
                                    anyhow::ensure!(ack.verify(), "invalid hybrid PastaSettlementAck");
                                    anyhow::ensure!(
                                        ack.individual_slots_zeroed,
                                        "expected gateway Galois slot-sum collapse with zeroed slots"
                                    );
                                    anyhow::ensure!(
                                        ack.decrypted_sum == expected_sum,
                                        "PASTA-3 Galois-collapsed sum mismatch: got {} expected {}",
                                        ack.decrypted_sum,
                                        expected_sum
                                    );
                                    Ok(bincode::serialize(&SubmitPastaResponse {
                                        expected_sum,
                                        ack,
                                    })?)
                                }
                                "/v1/admin/reload-public" => {
                                    let fresh = load_public_bundle(&data_dir)?;
                                    let fresh_sec = load_source_secrets(&data_dir)?;
                                    *roster.lock().unwrap() = fresh.roster;
                                    *device_registry.lock().unwrap() = fresh.device_registry;
                                    *fhe_keyring.lock().unwrap() = fresh.fhe_keyring;
                                    *secrets.lock().unwrap() = fresh_sec;
                                    telemetry.record_fhe_rotation();
                                    Ok(b"OK".to_vec())
                                }
                                "/v1/admin/rotate-cert" => {
                                    let req: RotateCertRequest = bincode::deserialize(&body)?;
                                    let ca = ca_for_rotation.as_ref().ok_or_else(|| {
                                        anyhow::anyhow!("CA not loaded on source")
                                    })?;
                                    let next = ca.issue_workload_cert(
                                        "source",
                                        req.new_serial,
                                        cfg.cert_ttl_secs,
                                    )?;
                                    resolver.rotate(&next);
                                    telemetry.record_cert_rotation(req.new_serial);
                                    Ok(bincode::serialize(&req.new_serial)?)
                                }
                                "/v1/status" => {
                                    let store = src_store.lock().unwrap();
                                    let kr = fhe_keyring.lock().unwrap();
                                    let mut committed = 0usize;
                                    let mut failed = 0usize;
                                    for op in store.state().ops.values() {
                                        match op.stage {
                                            SourceStage::RemoteCommitted
                                            | SourceStage::Acknowledged => committed += 1,
                                            SourceStage::FailedClosed { .. } => failed += 1,
                                            _ => {}
                                        }
                                    }
                                    let active_devices = device_registry
                                        .lock()
                                        .unwrap()
                                        .values()
                                        .filter(|&&s| s == DeviceStatus::Active)
                                        .count();
                                    let st = SourceStatus {
                                        highest_counter: store.state().highest_counter,
                                        total_ops: store.state().ops.len(),
                                        committed_or_settled: committed,
                                        failed_closed: failed,
                                        buffered_external_packets: intake_buffer.lock().unwrap().len(),
                                        active_devices,
                                        active_fhe_key_id: hex::encode(kr.active_key_id),
                                        active_cert_serial: resolver.active_serial(),
                                    };
                                    Ok(serde_json::to_vec(&st)?)
                                }
                                "/v1/health" => Ok(b"OK".to_vec()),
                                other => anyhow::bail!("unknown source path {other}"),
                            }
                        });
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    Ok(addr)
}

// ---------------------------------------------------------------------------
// 4. Observability HTTP Server (`/metrics`, `/healthz`, `/readyz`)
// ---------------------------------------------------------------------------

pub fn spawn_observability_server(
    bind: &str,
    role_name: String,
    telemetry: Telemetry,
    shutdown: Arc<AtomicBool>,
) -> Result<String> {
    let listener = TcpListener::bind(bind)?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?.to_string();
    thread::spawn(move || {
        while !shutdown.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut tcp, _)) => {
                    let _ = tcp.set_nonblocking(false);
                    let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                    let tel = telemetry.clone();
                    let role = role_name.clone();
                    thread::spawn(move || {
                        let mut buf = [0u8; 1024];
                        let n = tcp.read(&mut buf).unwrap_or(0);
                        let req_line = String::from_utf8_lossy(&buf[..n]);
                        let (status, ctype, body) = if req_line.starts_with("GET /healthz")
                            || req_line.starts_with("GET /readyz")
                        {
                            ("200 OK", "application/json", tel.to_health_json(&role))
                        } else if req_line.starts_with("GET /metrics") {
                            ("200 OK", "text/plain; version=0.0.4", tel.to_prometheus())
                        } else {
                            (
                                "404 Not Found",
                                "text/plain",
                                "Available endpoints: /metrics, /healthz, /readyz\n".to_string(),
                            )
                        };
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = tcp.write_all(resp.as_bytes());
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    Ok(addr)
}

pub fn build_role_client_tls(
    ca: &OrgCa,
    role_cn: &str,
    serial: u64,
    ttl_secs: u64,
) -> Result<(Arc<RotatingCertResolver>, Arc<ClientConfig>)> {
    let id = ca.issue_workload_cert(role_cn, serial, ttl_secs)?;
    let res = Arc::new(RotatingCertResolver::new(&id));
    let tls = build_mtls_client_config_from_der(&ca.ca_cert_der, res.clone())?;
    Ok((res, tls))
}
