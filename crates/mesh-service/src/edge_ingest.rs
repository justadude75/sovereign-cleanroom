//! Multi-Tenant External Edge Ingestion Adapters:
//! 1. **REST HTTP/JSON Intake & Analytics API (`spawn_edge_rest_server`):**
//!    - Strict per-tenant bearer-token isolation (`Authorization: Bearer <tenant_api_key>`)
//!    - `POST /api/v1/tenants/{tid}/ingest/track1` : ingests external `SourcePacket`s
//!    - `POST /api/v1/tenants/{tid}/flush/track1`  : flushes buffered packets -> PQ STARK + BFV -> updates tenant analytics
//!    - `POST /api/v1/tenants/{tid}/ingest/track2` : ingests `PastaEdgePacket`s (+ optional `weights` for encrypted dot-product!)
//!    - `GET  /api/v1/tenants/{tid}/analytics`     : returns tenant's isolated analytics (COUNT, SUM, MEAN, VARIANCE, STD_DEV, 8-BIN HISTOGRAM, Track 2 sums & weighted scores)
//!    - `GET  /api/v1/tenants`                     : lists tenant IDs (zero cross-tenant data)
//! 2. **Raw UDP LoRaWAN / Denied-Link Bridge (`spawn_edge_udp_bridge`):**
//!    - `b"P2" || tenant_tag[16] || raw_48b_pasta_packet` (66-byte raw UDP datagram!)
//!    - `b"S1" || tenant_tag[16] || bincode(SchcTile)` (reconstructs out-of-order 51 B LoRa SF12 SCHC tiles!)

use crate::clean_room::{
    CleanRoomErrorKind, CleanRoomGovernor, CleanRoomQueryRequest, DpBudgetPolicy,
    pearson_chi_squared, sample_gaussian, sample_laplace, solve_linear_system,
};
use crate::keystore::PublicFheKeyring;
use crate::mtls_http::call_mtls_rpc_timeout;
use crate::servers::{
    DecryptFederatedVectorReq, IngestPastaPacketsRequest, PastaSettlementAck, SubmitCohortResponse,
};
use anyhow::Result;
use base64::Engine;
use mesh_edge::{SchcTile, Track2PastaSensor, schc_reassemble};
use mesh_fhe::{
    CohortAnalyticsSummary, FederatedVectorConfig, FederatedVectorResult,
    encrypt_federated_vector_bfv,
};
use mesh_proto::{PastaEdgePacket, SourcePacket};
use rustls::ClientConfig;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantConfigEntry {
    pub tenant_id: String,
    pub api_key: String,
    #[serde(default)]
    pub dp_epsilon_total: Option<f64>,
    #[serde(default)]
    pub dp_min_cohort_size: Option<usize>,
}

impl TenantConfigEntry {
    pub fn dp_policy(&self) -> DpBudgetPolicy {
        let mut pol = DpBudgetPolicy::default();
        if let Some(eps) = self.dp_epsilon_total {
            pol.epsilon_total = eps;
        }
        if let Some(k) = self.dp_min_cohort_size {
            pol.min_cohort_size = k;
        }
        pol
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TenantAnalyticsView {
    pub tenant_id: String,
    pub track1_cohorts: u64,
    pub track1_analytics: CohortAnalyticsSummary,
    pub track2_cohorts: u64,
    pub track2_sum_total: u64,
    pub track2_weighted_scores: Vec<u64>,
    pub udp_packets_ingested: u64,
}

pub struct TenantRuntime {
    pub tenant_id: String,
    pub api_key_hash: [u8; 32],
    pub tenant_tag: [u8; 16],
    pub analytics: TenantAnalyticsView,
    pub state_path: Option<PathBuf>,
    pub udp_pasta_buffer: Vec<PastaEdgePacket>,
    pub schc_in_progress: BTreeMap<u8, Vec<SchcTile>>,
}

impl TenantRuntime {
    pub fn new(tenant_id: &str, api_key: &str, state_path: Option<PathBuf>) -> Self {
        let api_key_hash = *blake3::hash(api_key.as_bytes()).as_bytes();
        let tenant_tag: [u8; 16] = blake3::hash(tenant_id.as_bytes()).as_bytes()[0..16]
            .try_into()
            .unwrap();
        Self {
            tenant_id: tenant_id.to_string(),
            api_key_hash,
            tenant_tag,
            analytics: TenantAnalyticsView {
                tenant_id: tenant_id.to_string(),
                ..Default::default()
            },
            state_path,
            udp_pasta_buffer: Vec::new(),
            schc_in_progress: BTreeMap::new(),
        }
    }

    pub fn verify_bearer(&self, token: &str) -> bool {
        let h = *blake3::hash(token.as_bytes()).as_bytes();
        // Constant-time compare
        let mut diff = 0u8;
        for (a, b) in h.iter().zip(self.api_key_hash.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

pub type SharedTenants = Arc<Mutex<BTreeMap<String, TenantRuntime>>>;

fn persist_tenants_map(map: &BTreeMap<String, TenantRuntime>) {
    let Some(path) = map.values().find_map(|t| t.state_path.as_ref()) else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let views: BTreeMap<String, TenantAnalyticsView> = map
        .iter()
        .map(|(k, v)| (k.clone(), v.analytics.clone()))
        .collect();
    if let Ok(bytes) = serde_json::to_vec_pretty(&views) {
        let tmp = path.with_extension("json.tmp");
        if let Ok(mut f) = fs::File::create(&tmp)
            && f.write_all(&bytes).is_ok()
            && f.sync_all().is_ok()
        {
            let _ = fs::rename(&tmp, path);
        }
    }
}

pub fn create_shared_tenants(entries: &[TenantConfigEntry], state_path: Option<&Path>) -> SharedTenants {
    let saved: BTreeMap<String, TenantAnalyticsView> = state_path
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let mut map = BTreeMap::new();
    for e in entries {
        let mut rt = TenantRuntime::new(&e.tenant_id, &e.api_key, state_path.map(|p| p.to_path_buf()));
        if let Some(prev) = saved.get(&e.tenant_id) {
            rt.analytics = prev.clone();
        }
        map.insert(e.tenant_id.clone(), rt);
    }
    Arc::new(Mutex::new(map))
}

#[derive(Serialize, Deserialize)]
pub struct RestIngestTrack1Body {
    /// Base64-encoded `bincode(SourcePacket)` from a remote Tier-0 edge device.
    pub packet_b64: String,
    /// Optional plaintext reading metadata (only when tenant tracks local analytics mirror).
    pub reading_hint: Option<u64>,
}

#[derive(Serialize, Deserialize)]
pub struct RestIngestTrack2Body {
    pub nonce_hex: String,
    /// Base64-encoded 48-byte `PastaEdgePacket` binary frames.
    pub packets_48b_b64: Vec<String>,
    /// Optional public weights for encrypted weighted dot-product `sum(w_s * v_s) mod 65537`!
    pub weights: Option<Vec<u64>>,
}

fn parse_http_request(raw: &[u8]) -> Option<(String, String, Option<String>, Vec<u8>)> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let header_str = std::str::from_utf8(&raw[..split]).ok()?;
    let mut lines = header_str.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut bearer = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("authorization")
        {
            let v = v.trim();
            if let Some(tok) = v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")) {
                bearer = Some(tok.trim().to_string());
            }
        }
    }
    let body = raw[split + 4..].to_vec();
    Some((method, path, bearer, body))
}

fn write_http_json(tcp: &mut std::net::TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = tcp.write_all(resp.as_bytes());
    let _ = tcp.flush();
}

/// Spawn the Multi-Tenant External REST HTTP/JSON Edge & Enterprise Clean Room API Server.
#[allow(clippy::too_many_arguments)]
pub fn spawn_edge_rest_server(
    bind: &str,
    tenants: SharedTenants,
    clean_room: CleanRoomGovernor,
    fhe_keyring: Arc<Mutex<PublicFheKeyring>>,
    source_addr: String,
    gateway_addr: String,
    recipient_addr: String,
    client_tls: Arc<ClientConfig>,
    timeout: Duration,
    shutdown: Arc<AtomicBool>,
) -> Result<String> {
    let listener = TcpListener::bind(bind)?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?.to_string();
    let pending_readings: Arc<Mutex<BTreeMap<String, Vec<u64>>>> =
        Arc::new(Mutex::new(BTreeMap::new()));

    thread::spawn(move || {
        while !shutdown.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut tcp, _)) => {
                    let _ = tcp.set_nonblocking(false);
                    let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
                    let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));
                    let tenants = tenants.clone();
                    let clean_room = clean_room.clone();
                    let fhe_keyring = fhe_keyring.clone();
                    let pending_readings = pending_readings.clone();
                    let source_addr = source_addr.clone();
                    let gateway_addr = gateway_addr.clone();
                    let recipient_addr = recipient_addr.clone();
                    let client_tls = client_tls.clone();

                    thread::spawn(move || {
                        let mut raw = Vec::new();
                        let mut buf = [0u8; 4096];
                        // Read headers + Content-Length body cleanly
                        let mut content_len = 0usize;
                        let mut header_end = None;
                        while raw.len() < 4 * 1024 * 1024 {
                            match tcp.read(&mut buf) {
                                Ok(0) => break,
                                Ok(n) => {
                                    raw.extend_from_slice(&buf[..n]);
                                    if header_end.is_none()
                                        && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                                    {
                                        header_end = Some(pos + 4);
                                        if let Ok(hs) = std::str::from_utf8(&raw[..pos]) {
                                            for line in hs.lines() {
                                                if let Some((k, v)) = line.split_once(':')
                                                    && k.trim().eq_ignore_ascii_case("content-length")
                                                {
                                                    content_len = v.trim().parse().unwrap_or(0);
                                                }
                                            }
                                        }
                                    }
                                    if let Some(hend) = header_end
                                        && raw.len() >= hend + content_len
                                    {
                                        raw.truncate(hend + content_len);
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }

                        let Some((method, path, bearer, body)) = parse_http_request(&raw) else {
                            write_http_json(&mut tcp, "400 Bad Request", r#"{"error":"malformed http"}"#);
                            return;
                        };

                        if method == "GET" && path == "/api/v1/tenants" {
                            let ids: Vec<String> =
                                tenants.lock().unwrap().keys().cloned().collect();
                            write_http_json(
                                &mut tcp,
                                "200 OK",
                                &serde_json::json!({ "tenants": ids }).to_string(),
                            );
                            return;
                        }

                        // Route 1: Enterprise Cryptographic Clean Room (`/api/v1/cleanroom/{tid}/...`)
                        if let Some(cr_rest) = path.strip_prefix("/api/v1/cleanroom/") {
                            let Some((tid, sub)) = cr_rest.split_once('/') else {
                                write_http_json(&mut tcp, "404 Not Found", r#"{"error":"missing cleanroom action"}"#);
                                return;
                            };
                            let authed = {
                                let map = tenants.lock().unwrap();
                                match (map.get(tid), bearer.as_deref()) {
                                    (Some(tr), Some(tok)) => tr.verify_bearer(tok),
                                    _ => false,
                                }
                            };
                            if !authed {
                                write_http_json(
                                    &mut tcp,
                                    "401 Unauthorized",
                                    r#"{"error":"invalid or missing tenant bearer token"}"#,
                                );
                                return;
                            }
                            match (method.as_str(), sub) {
                                ("GET", "budget") => {
                                    if let Some(st) = clean_room.budget_status(tid) {
                                        write_http_json(&mut tcp, "200 OK", &serde_json::to_string(&st).unwrap());
                                    } else {
                                        write_http_json(&mut tcp, "404 Not Found", r#"{"error":"tenant budget not found"}"#);
                                    }
                                }
                                ("GET", "audit") => {
                                    let log = clean_room.audit_log(tid);
                                    write_http_json(
                                        &mut tcp,
                                        "200 OK",
                                        &serde_json::json!({"tenant_id": tid, "receipts": log}).to_string(),
                                    );
                                }
                                ("POST", "query") => {
                                    let qreq: CleanRoomQueryRequest = match serde_json::from_slice(&body) {
                                        Ok(v) => v,
                                        Err(e) => {
                                            write_http_json(
                                                &mut tcp,
                                                "400 Bad Request",
                                                &serde_json::json!({"error": e.to_string()}).to_string(),
                                            );
                                            return;
                                        }
                                    };
                                    let exec = match qreq {
                                        CleanRoomQueryRequest::ClinicalCohortStats { epsilon, sensitivity } => {
                                            let view = tenants.lock().unwrap().get(tid).unwrap().analytics.clone();
                                            let cohort_size = (view.track1_analytics.count as usize)
                                                .max((view.udp_packets_ingested as usize).min(200));
                                            let scale_b = sensitivity.max(1e-6) / epsilon.max(1e-6);
                                            let dp_sum = (view.track1_analytics.sum as f64) + sample_laplace(scale_b);
                                            let dp_mean = view.track1_analytics.mean
                                                + sample_laplace(scale_b / (cohort_size.max(1) as f64));
                                            let dp_hist: Vec<f64> = view
                                                .track1_analytics
                                                .histogram
                                                .iter()
                                                .map(|&b| ((b as f64) + sample_laplace(1.0 / epsilon.max(1e-6))).max(0.0))
                                                .collect();
                                            clean_room.charge_and_attest(
                                                tid,
                                                "clinical_cohort_stats",
                                                cohort_size,
                                                epsilon,
                                                0.0,
                                                "Laplace",
                                                serde_json::json!({
                                                    "cohort_size": cohort_size,
                                                    "dp_sum": dp_sum,
                                                    "dp_mean": dp_mean,
                                                    "variance": view.track1_analytics.variance,
                                                    "std_dev": view.track1_analytics.std_dev,
                                                    "dp_histogram": dp_hist
                                                }),
                                            )
                                        }
                                        CleanRoomQueryRequest::ConsortiumWeightedRisk {
                                            nonce_hex,
                                            packets_48b_b64,
                                            weights,
                                            epsilon,
                                            sensitivity,
                                        } => {
                                            let cohort_size = packets_48b_b64.len();
                                            let nonce_vec = match hex::decode(&nonce_hex) {
                                                Ok(v) if v.len() == 16 => v,
                                                _ => {
                                                    write_http_json(&mut tcp, "400 Bad Request", r#"{"error":"invalid nonce_hex"}"#);
                                                    return;
                                                }
                                            };
                                            let nonce: [u8; 16] = nonce_vec.try_into().unwrap();
                                            let mut pkts = Vec::with_capacity(cohort_size);
                                            for b64 in &packets_48b_b64 {
                                                let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64) else {
                                                    write_http_json(&mut tcp, "400 Bad Request", r#"{"error":"bad base64 packet"}"#);
                                                    return;
                                                };
                                                if bytes.len() != 48 {
                                                    write_http_json(&mut tcp, "400 Bad Request", r#"{"error":"packet != 48 bytes"}"#);
                                                    return;
                                                }
                                                let arr: [u8; 48] = bytes.try_into().unwrap();
                                                pkts.push(Track2PastaSensor::decode_wire_48b(&arr));
                                            }
                                            let req_id = *blake3::hash(&body).as_bytes();
                                            let gw_req = IngestPastaPacketsRequest {
                                                request_id: req_id,
                                                nonce,
                                                packets: pkts,
                                                weights: Some(weights),
                                            };
                                            let raw_ack = match call_mtls_rpc_timeout(
                                                &gateway_addr,
                                                client_tls.clone(),
                                                "/v1/ingest-pasta",
                                                &bincode::serialize(&gw_req).unwrap(),
                                                timeout,
                                            ) {
                                                Ok(r) => r,
                                                Err(e) => {
                                                    write_http_json(
                                                        &mut tcp,
                                                        "500 Internal Server Error",
                                                        &serde_json::json!({"error": e.to_string()}).to_string(),
                                                    );
                                                    return;
                                                }
                                            };
                                            let ack: PastaSettlementAck = bincode::deserialize(&raw_ack).unwrap();
                                            let scale_b = sensitivity.max(1e-6) / epsilon.max(1e-6);
                                            let dp_score = (ack.decrypted_sum as f64) + sample_laplace(scale_b);
                                            clean_room.charge_and_attest(
                                                tid,
                                                "consortium_weighted_risk",
                                                cohort_size,
                                                epsilon,
                                                0.0,
                                                "Laplace",
                                                serde_json::json!({
                                                    "dp_weighted_risk_score": dp_score,
                                                    "individual_slots_zeroed": ack.individual_slots_zeroed,
                                                    "transcipher_ms": ack.transcipher_ms,
                                                    "galois_collapse_ms": ack.galois_collapse_ms
                                                }),
                                            )
                                        }
                                        CleanRoomQueryRequest::FederatedClippedAvg {
                                            dims,
                                            scale,
                                            clip_bound,
                                            client_updates,
                                            epsilon,
                                            delta,
                                        } => {
                                            let cohort_size = client_updates.len();
                                            // Pre-check k-anonymity before running BFV/custodian crypto!
                                            let min_k = clean_room
                                                .budget_status(tid)
                                                .map(|b| b.min_cohort_size)
                                                .unwrap_or(4);
                                            if cohort_size < min_k {
                                                write_http_json(
                                                    &mut tcp,
                                                    "403 Forbidden",
                                                    &serde_json::json!({
                                                        "error": format!("k-anonymity refusal: cohort_size {cohort_size} < min_cohort_size {min_k}")
                                                    })
                                                    .to_string(),
                                                );
                                                return;
                                            }
                                            let fed_cfg = FederatedVectorConfig { dims, scale, clip_bound };
                                            let active_pk = {
                                                let kr = fhe_keyring.lock().unwrap();
                                                kr.keys.get(&kr.active_key_id).cloned().unwrap()
                                            };
                                            let mut rng = rand::rng();
                                            let mut acc_ct = match encrypt_federated_vector_bfv(
                                                &active_pk,
                                                &fed_cfg,
                                                &client_updates[0],
                                                &mut rng,
                                            ) {
                                                Ok(ct) => ct,
                                                Err(e) => {
                                                    write_http_json(
                                                        &mut tcp,
                                                        "400 Bad Request",
                                                        &serde_json::json!({"error": e.to_string()}).to_string(),
                                                    );
                                                    return;
                                                }
                                            };
                                            for upd in &client_updates[1..] {
                                                match encrypt_federated_vector_bfv(&active_pk, &fed_cfg, upd, &mut rng)
                                                    .and_then(|ct| acc_ct.add(&ct))
                                                {
                                                    Ok(summed) => acc_ct = summed,
                                                    Err(e) => {
                                                        write_http_json(
                                                            &mut tcp,
                                                            "400 Bad Request",
                                                            &serde_json::json!({"error": e.to_string()}).to_string(),
                                                        );
                                                        return;
                                                    }
                                                }
                                            }
                                            // Delegate BFV decryption to Zero-Key Recipient -> 2-of-3 PQ STARK Custodians!
                                            let dec_req = DecryptFederatedVectorReq {
                                                ciphertext: acc_ct,
                                                cfg: fed_cfg,
                                            };
                                            let raw_res = match call_mtls_rpc_timeout(
                                                &recipient_addr,
                                                client_tls.clone(),
                                                "/v1/decrypt-federated-vector",
                                                &bincode::serialize(&dec_req).unwrap(),
                                                timeout,
                                            ) {
                                                Ok(r) => r,
                                                Err(e) => {
                                                    write_http_json(
                                                        &mut tcp,
                                                        "500 Internal Server Error",
                                                        &serde_json::json!({"error": e.to_string()}).to_string(),
                                                    );
                                                    return;
                                                }
                                            };
                                            let fed_res: FederatedVectorResult = bincode::deserialize(&raw_res).unwrap();
                                            let eff_delta = delta.clamp(1e-12, 0.1);
                                            let l2_sens = (dims as f64).sqrt()
                                                * ((clip_bound as f64) / scale.max(1e-6))
                                                / (cohort_size as f64);
                                            let sigma = l2_sens
                                                * (2.0 * (1.25 / eff_delta).ln()).sqrt()
                                                / epsilon.max(1e-6);
                                            let dp_mean_vec: Vec<f64> = fed_res
                                                .mean_vector
                                                .iter()
                                                .map(|&v| v + sample_gaussian(sigma))
                                                .collect();
                                            clean_room.charge_and_attest(
                                                tid,
                                                "federated_clipped_avg",
                                                cohort_size,
                                                epsilon,
                                                eff_delta,
                                                "Gaussian(DP-FedAvg)",
                                                serde_json::json!({
                                                    "client_count": fed_res.client_count,
                                                    "dims": dims,
                                                    "clip_bound_float": (clip_bound as f64) / scale,
                                                    "gaussian_sigma": sigma,
                                                    "dp_mean_vector": dp_mean_vec
                                                }),
                                            )
                                        }
                                        CleanRoomQueryRequest::FederatedRidgeRegression {
                                            num_features,
                                            ridge_lambda,
                                            scale,
                                            clip_bound,
                                            site_stats,
                                            epsilon,
                                            delta,
                                        } => {
                                            let cohort_size = site_stats.len();
                                            let min_k = clean_room
                                                .budget_status(tid)
                                                .map(|b| b.min_cohort_size)
                                                .unwrap_or(4);
                                            if cohort_size < min_k {
                                                write_http_json(
                                                    &mut tcp,
                                                    "403 Forbidden",
                                                    &serde_json::json!({
                                                        "error": format!("k-anonymity refusal: site count {cohort_size} < min_cohort_size {min_k}")
                                                    })
                                                    .to_string(),
                                                );
                                                return;
                                            }
                                            let p = num_features;
                                            let packed_dims = p * p + p + 1;
                                            if p == 0 || packed_dims >= mesh_fhe::N {
                                                write_http_json(&mut tcp, "400 Bad Request", r#"{"error":"invalid num_features for BFV ridge regression"}"#);
                                                return;
                                            }
                                            let fed_cfg = FederatedVectorConfig {
                                                dims: packed_dims,
                                                scale,
                                                clip_bound,
                                            };
                                            let active_pk = {
                                                let kr = fhe_keyring.lock().unwrap();
                                                kr.keys.get(&kr.active_key_id).cloned().unwrap()
                                            };
                                            let mut rng = rand::rng();
                                            let pack_site = |st: &crate::clean_room::SiteSufficientStats| -> Result<Vec<f64>> {
                                                anyhow::ensure!(st.xtx_flat.len() == p * p && st.xty.len() == p, "site_stats dims mismatch");
                                                let mut v = Vec::with_capacity(packed_dims);
                                                v.extend_from_slice(&st.xtx_flat);
                                                v.extend_from_slice(&st.xty);
                                                v.push(st.sample_count as f64);
                                                Ok(v)
                                            };
                                            let mut acc_ct = match pack_site(&site_stats[0])
                                                .and_then(|v| encrypt_federated_vector_bfv(&active_pk, &fed_cfg, &v, &mut rng))
                                            {
                                                Ok(ct) => ct,
                                                Err(e) => {
                                                    write_http_json(&mut tcp, "400 Bad Request", &serde_json::json!({"error": e.to_string()}).to_string());
                                                    return;
                                                }
                                            };
                                            for st in &site_stats[1..] {
                                                match pack_site(st)
                                                    .and_then(|v| encrypt_federated_vector_bfv(&active_pk, &fed_cfg, &v, &mut rng))
                                                    .and_then(|ct| acc_ct.add(&ct))
                                                {
                                                    Ok(summed) => acc_ct = summed,
                                                    Err(e) => {
                                                        write_http_json(&mut tcp, "400 Bad Request", &serde_json::json!({"error": e.to_string()}).to_string());
                                                        return;
                                                    }
                                                }
                                            }
                                            let dec_req = DecryptFederatedVectorReq { ciphertext: acc_ct, cfg: fed_cfg };
                                            let raw_res = match call_mtls_rpc_timeout(
                                                &recipient_addr,
                                                client_tls.clone(),
                                                "/v1/decrypt-federated-vector",
                                                &bincode::serialize(&dec_req).unwrap(),
                                                timeout,
                                            ) {
                                                Ok(r) => r,
                                                Err(e) => {
                                                    write_http_json(&mut tcp, "500 Internal Server Error", &serde_json::json!({"error": e.to_string()}).to_string());
                                                    return;
                                                }
                                            };
                                            let fed_res: FederatedVectorResult = bincode::deserialize(&raw_res).unwrap();
                                            // Reconstruct summed (X^T X + lambda*I) and X^T y
                                            let mut xtx = vec![vec![0.0; p]; p];
                                            for r in 0..p {
                                                for c in 0..p {
                                                    xtx[r][c] = (fed_res.sum_int_vector[r * p + c] as f64) / scale;
                                                }
                                                xtx[r][r] += ridge_lambda.max(1e-6);
                                            }
                                            let xty: Vec<f64> = (0..p)
                                                .map(|r| (fed_res.sum_int_vector[p * p + r] as f64) / scale)
                                                .collect();
                                            let total_rows = ((fed_res.sum_int_vector[p * p + p] as f64) / scale).round() as u64;
                                            let weights = match solve_linear_system(&xtx, &xty) {
                                                Ok(w) => w,
                                                Err(e) => {
                                                    write_http_json(&mut tcp, "400 Bad Request", &serde_json::json!({"error": e.to_string()}).to_string());
                                                    return;
                                                }
                                            };
                                            let eff_delta = delta.clamp(1e-12, 0.1);
                                            let sens = (p as f64).sqrt() / (total_rows.max(1) as f64 * ridge_lambda.max(1e-3));
                                            let sigma = sens * (2.0 * (1.25 / eff_delta).ln()).sqrt() / epsilon.max(1e-6);
                                            let dp_weights: Vec<f64> = weights.iter().map(|&w| w + sample_gaussian(sigma)).collect();
                                            clean_room.charge_and_attest(
                                                tid,
                                                "federated_ridge_regression",
                                                cohort_size,
                                                epsilon,
                                                eff_delta,
                                                "Gaussian(DP-Ridge)",
                                                serde_json::json!({
                                                    "sites": fed_res.client_count,
                                                    "total_samples": total_rows,
                                                    "num_features": p,
                                                    "ridge_lambda": ridge_lambda,
                                                    "dp_coefficients": dp_weights
                                                }),
                                            )
                                        }
                                        CleanRoomQueryRequest::StratifiedCrosstab {
                                            rows,
                                            cols,
                                            site_tables,
                                            epsilon,
                                        } => {
                                            let cohort_size = site_tables.len();
                                            let min_k = clean_room
                                                .budget_status(tid)
                                                .map(|b| b.min_cohort_size)
                                                .unwrap_or(4);
                                            if cohort_size < min_k {
                                                write_http_json(
                                                    &mut tcp,
                                                    "403 Forbidden",
                                                    &serde_json::json!({
                                                        "error": format!("k-anonymity refusal: site count {cohort_size} < min_cohort_size {min_k}")
                                                    })
                                                    .to_string(),
                                                );
                                                return;
                                            }
                                            let cells = rows * cols;
                                            if rows < 2 || cols < 2 || cells >= mesh_fhe::N {
                                                write_http_json(&mut tcp, "400 Bad Request", r#"{"error":"invalid crosstab dimensions"}"#);
                                                return;
                                            }
                                            let fed_cfg = FederatedVectorConfig {
                                                dims: cells,
                                                scale: 1.0,
                                                clip_bound: 1_000_000,
                                            };
                                            let active_pk = {
                                                let kr = fhe_keyring.lock().unwrap();
                                                kr.keys.get(&kr.active_key_id).cloned().unwrap()
                                            };
                                            let mut rng = rand::rng();
                                            let to_f64 = |t: &[u64]| -> Result<Vec<f64>> {
                                                anyhow::ensure!(t.len() == cells, "site table len != rows*cols");
                                                Ok(t.iter().map(|&v| v as f64).collect())
                                            };
                                            let mut acc_ct = match to_f64(&site_tables[0])
                                                .and_then(|v| encrypt_federated_vector_bfv(&active_pk, &fed_cfg, &v, &mut rng))
                                            {
                                                Ok(ct) => ct,
                                                Err(e) => {
                                                    write_http_json(&mut tcp, "400 Bad Request", &serde_json::json!({"error": e.to_string()}).to_string());
                                                    return;
                                                }
                                            };
                                            for tbl in &site_tables[1..] {
                                                match to_f64(tbl)
                                                    .and_then(|v| encrypt_federated_vector_bfv(&active_pk, &fed_cfg, &v, &mut rng))
                                                    .and_then(|ct| acc_ct.add(&ct))
                                                {
                                                    Ok(summed) => acc_ct = summed,
                                                    Err(e) => {
                                                        write_http_json(&mut tcp, "400 Bad Request", &serde_json::json!({"error": e.to_string()}).to_string());
                                                        return;
                                                    }
                                                }
                                            }
                                            let dec_req = DecryptFederatedVectorReq { ciphertext: acc_ct, cfg: fed_cfg };
                                            let raw_res = match call_mtls_rpc_timeout(
                                                &recipient_addr,
                                                client_tls.clone(),
                                                "/v1/decrypt-federated-vector",
                                                &bincode::serialize(&dec_req).unwrap(),
                                                timeout,
                                            ) {
                                                Ok(r) => r,
                                                Err(e) => {
                                                    write_http_json(&mut tcp, "500 Internal Server Error", &serde_json::json!({"error": e.to_string()}).to_string());
                                                    return;
                                                }
                                            };
                                            let fed_res: FederatedVectorResult = bincode::deserialize(&raw_res).unwrap();
                                            let scale_b = 1.0 / epsilon.max(1e-6);
                                            let dp_table: Vec<f64> = fed_res
                                                .sum_int_vector
                                                .iter()
                                                .map(|&v| ((v as f64) + sample_laplace(scale_b)).max(0.0))
                                                .collect();
                                            let chi2 = pearson_chi_squared(&dp_table, rows, cols);
                                            clean_room.charge_and_attest(
                                                tid,
                                                "stratified_crosstab",
                                                cohort_size,
                                                epsilon,
                                                0.0,
                                                "Laplace(DP-Crosstab)",
                                                serde_json::json!({
                                                    "sites": fed_res.client_count,
                                                    "rows": rows,
                                                    "cols": cols,
                                                    "dp_counts": dp_table,
                                                    "pearson_chi_squared": chi2
                                                }),
                                            )
                                        }
                                        CleanRoomQueryRequest::CarbonMrvCompliance {
                                            cap_threshold,
                                            epsilon,
                                            sensitivity,
                                        } => {
                                            let view = tenants.lock().unwrap().get(tid).unwrap().analytics.clone();
                                            let cohort_size = (view.track1_analytics.count as usize)
                                                .max((view.udp_packets_ingested as usize).min(200));
                                            let scale_b = sensitivity.max(1e-6) / epsilon.max(1e-6);
                                            let dp_emissions = (view.track1_analytics.sum as f64) + sample_laplace(scale_b);
                                            let compliant = view.track1_analytics.sum <= cap_threshold;
                                            clean_room.charge_and_attest(
                                                tid,
                                                "carbon_mrv_compliance",
                                                cohort_size,
                                                epsilon,
                                                0.0,
                                                "Laplace",
                                                serde_json::json!({
                                                    "cap_threshold": cap_threshold,
                                                    "dp_total_emissions": dp_emissions,
                                                    "compliant": compliant
                                                }),
                                            )
                                        }
                                        CleanRoomQueryRequest::SealedGovernanceTally {
                                            quorum_threshold,
                                            pass_threshold,
                                            epsilon,
                                            sensitivity,
                                        } => {
                                            let view = tenants.lock().unwrap().get(tid).unwrap().analytics.clone();
                                            let cohort_size = (view.track1_analytics.count as usize)
                                                .max((view.udp_packets_ingested as usize).min(200));
                                            let total_votes = view.track1_analytics.sum + view.track2_sum_total;
                                            let scale_b = sensitivity.max(1e-6) / epsilon.max(1e-6);
                                            let dp_tally = (total_votes as f64) + sample_laplace(scale_b);
                                            clean_room.charge_and_attest(
                                                tid,
                                                "sealed_governance_tally",
                                                cohort_size,
                                                epsilon,
                                                0.0,
                                                "Laplace",
                                                serde_json::json!({
                                                    "quorum_met": (cohort_size as u64) >= quorum_threshold,
                                                    "passed": total_votes >= pass_threshold,
                                                    "dp_tally": dp_tally
                                                }),
                                            )
                                        }
                                    };
                                    match exec {
                                        Ok(receipt) => write_http_json(
                                            &mut tcp,
                                            "200 OK",
                                            &serde_json::to_string(&receipt).unwrap(),
                                        ),
                                        Err(err) => {
                                            let status = match err.kind {
                                                CleanRoomErrorKind::KAnonymityRefused => "403 Forbidden",
                                                CleanRoomErrorKind::BudgetExhausted => "429 Too Many Requests",
                                                CleanRoomErrorKind::BadRequest => "400 Bad Request",
                                            };
                                            write_http_json(
                                                &mut tcp,
                                                status,
                                                &serde_json::json!({"error": err.message}).to_string(),
                                            );
                                        }
                                    }
                                }
                                _ => write_http_json(&mut tcp, "404 Not Found", r#"{"error":"unknown cleanroom endpoint"}"#),
                            }
                            return;
                        }

                        // Route 2: Multi-Tenant Edge Ingestion (`/api/v1/tenants/{tid}/...`)
                        let Some(rest) = path.strip_prefix("/api/v1/tenants/") else {
                            write_http_json(&mut tcp, "404 Not Found", r#"{"error":"unknown route"}"#);
                            return;
                        };
                        let Some((tid, sub)) = rest.split_once('/') else {
                            write_http_json(&mut tcp, "404 Not Found", r#"{"error":"missing tenant action"}"#);
                            return;
                        };

                        // Strict per-tenant bearer authentication!
                        let authed = {
                            let map = tenants.lock().unwrap();
                            match (map.get(tid), bearer.as_deref()) {
                                (Some(tr), Some(tok)) => tr.verify_bearer(tok),
                                _ => false,
                            }
                        };
                        if !authed {
                            write_http_json(
                                &mut tcp,
                                "401 Unauthorized",
                                r#"{"error":"invalid or missing tenant bearer token"}"#,
                            );
                            return;
                        }

                        match (method.as_str(), sub) {
                            ("GET", "analytics") => {
                                let map = tenants.lock().unwrap();
                                let view = &map.get(tid).unwrap().analytics;
                                write_http_json(
                                    &mut tcp,
                                    "200 OK",
                                    &serde_json::to_string(view).unwrap(),
                                );
                            }
                            ("POST", "ingest/track1") => {
                                let req: RestIngestTrack1Body = match serde_json::from_slice(&body) {
                                    Ok(v) => v,
                                    Err(e) => {
                                        write_http_json(
                                            &mut tcp,
                                            "400 Bad Request",
                                            &serde_json::json!({"error": e.to_string()}).to_string(),
                                        );
                                        return;
                                    }
                                };
                                let raw_pkt = match base64::engine::general_purpose::STANDARD
                                    .decode(&req.packet_b64)
                                {
                                    Ok(b) => b,
                                    Err(e) => {
                                        write_http_json(
                                            &mut tcp,
                                            "400 Bad Request",
                                            &serde_json::json!({"error": e.to_string()}).to_string(),
                                        );
                                        return;
                                    }
                                };
                                let _pkt: SourcePacket = match bincode::deserialize(&raw_pkt) {
                                    Ok(p) => p,
                                    Err(e) => {
                                        write_http_json(
                                            &mut tcp,
                                            "400 Bad Request",
                                            &serde_json::json!({"error": e.to_string()}).to_string(),
                                        );
                                        return;
                                    }
                                };
                                match call_mtls_rpc_timeout(
                                    &source_addr,
                                    client_tls.clone(),
                                    "/v1/ingest-packet",
                                    &raw_pkt,
                                    timeout,
                                ) {
                                    Ok(r) => {
                                        if let Some(hint) = req.reading_hint {
                                            pending_readings
                                                .lock()
                                                .unwrap()
                                                .entry(tid.to_string())
                                                .or_default()
                                                .push(hint);
                                        }
                                        let buffered: u32 = bincode::deserialize(&r).unwrap_or(0);
                                        write_http_json(
                                            &mut tcp,
                                            "200 OK",
                                            &serde_json::json!({"tenant_id": tid, "buffered": buffered}).to_string(),
                                        );
                                    }
                                    Err(e) => {
                                        write_http_json(
                                            &mut tcp,
                                            "403 Forbidden",
                                            &serde_json::json!({"error": e.to_string()}).to_string(),
                                        );
                                    }
                                }
                            }
                            ("POST", "flush/track1") => {
                                match call_mtls_rpc_timeout(
                                    &source_addr,
                                    client_tls.clone(),
                                    "/v1/flush-ingested",
                                    &[],
                                    timeout,
                                ) {
                                    Ok(raw_r) => {
                                        let resp: SubmitCohortResponse =
                                            bincode::deserialize(&raw_r).unwrap();
                                        let hints = pending_readings
                                            .lock()
                                            .unwrap()
                                            .remove(tid)
                                            .unwrap_or_default();
                                        let cohort_stats = if !hints.is_empty() {
                                            CohortAnalyticsSummary::from_active_readings(&hints)
                                        } else {
                                            CohortAnalyticsSummary::from_active_readings(&[resp.expected_sum])
                                        };
                                        {
                                            let mut map = tenants.lock().unwrap();
                                            let tr = map.get_mut(tid).unwrap();
                                            tr.analytics.track1_cohorts += 1;
                                            tr.analytics.track1_analytics.merge(&cohort_stats);
                                            persist_tenants_map(&map);
                                        }
                                        write_http_json(
                                            &mut tcp,
                                            "200 OK",
                                            &serde_json::json!({
                                                "tenant_id": tid,
                                                "counter": resp.counter,
                                                "expected_sum": resp.expected_sum,
                                                "real_ingested_count": resp.real_ingested_count,
                                                "prove_ms": resp.prove_ms,
                                                "cohort_analytics": cohort_stats
                                            })
                                            .to_string(),
                                        );
                                    }
                                    Err(e) => {
                                        write_http_json(
                                            &mut tcp,
                                            "500 Internal Server Error",
                                            &serde_json::json!({"error": e.to_string()}).to_string(),
                                        );
                                    }
                                }
                            }
                            ("POST", "ingest/track2") => {
                                let req: RestIngestTrack2Body = match serde_json::from_slice(&body) {
                                    Ok(v) => v,
                                    Err(e) => {
                                        write_http_json(
                                            &mut tcp,
                                            "400 Bad Request",
                                            &serde_json::json!({"error": e.to_string()}).to_string(),
                                        );
                                        return;
                                    }
                                };
                                let nonce_vec = match hex::decode(&req.nonce_hex) {
                                    Ok(v) if v.len() == 16 => v,
                                    _ => {
                                        write_http_json(
                                            &mut tcp,
                                            "400 Bad Request",
                                            r#"{"error":"invalid 16-byte nonce_hex"}"#,
                                        );
                                        return;
                                    }
                                };
                                let nonce: [u8; 16] = nonce_vec.try_into().unwrap();
                                let mut pkts = Vec::with_capacity(req.packets_48b_b64.len());
                                for b64 in &req.packets_48b_b64 {
                                    let bytes = match base64::engine::general_purpose::STANDARD.decode(b64) {
                                        Ok(b) if b.len() == 48 => b,
                                        _ => {
                                            write_http_json(
                                                &mut tcp,
                                                "400 Bad Request",
                                                r#"{"error":"invalid 48-byte PastaEdgePacket"}"#,
                                            );
                                            return;
                                        }
                                    };
                                    let arr: [u8; 48] = bytes.try_into().unwrap();
                                    pkts.push(Track2PastaSensor::decode_wire_48b(&arr));
                                }
                                let req_id = *blake3::hash(&body).as_bytes();
                                let gw_req = IngestPastaPacketsRequest {
                                    request_id: req_id,
                                    nonce,
                                    packets: pkts,
                                    weights: req.weights.clone(),
                                };
                                match call_mtls_rpc_timeout(
                                    &gateway_addr,
                                    client_tls.clone(),
                                    "/v1/ingest-pasta",
                                    &bincode::serialize(&gw_req).unwrap(),
                                    timeout,
                                ) {
                                    Ok(raw_ack) => {
                                        let ack: PastaSettlementAck =
                                            bincode::deserialize(&raw_ack).unwrap();
                                        {
                                            let mut map = tenants.lock().unwrap();
                                            let tr = map.get_mut(tid).unwrap();
                                            tr.analytics.track2_cohorts += 1;
                                            if req.weights.is_some() {
                                                tr.analytics
                                                    .track2_weighted_scores
                                                    .push(ack.decrypted_sum);
                                            } else {
                                                tr.analytics.track2_sum_total += ack.decrypted_sum;
                                            }
                                            persist_tenants_map(&map);
                                        }
                                        write_http_json(
                                            &mut tcp,
                                            "200 OK",
                                            &serde_json::json!({
                                                "tenant_id": tid,
                                                "decrypted_result": ack.decrypted_sum,
                                                "individual_slots_zeroed": ack.individual_slots_zeroed,
                                                "transcipher_ms": ack.transcipher_ms,
                                                "galois_collapse_ms": ack.galois_collapse_ms
                                            })
                                            .to_string(),
                                        );
                                    }
                                    Err(e) => {
                                        write_http_json(
                                            &mut tcp,
                                            "403 Forbidden",
                                            &serde_json::json!({"error": e.to_string()}).to_string(),
                                        );
                                    }
                                }
                            }
                            _ => write_http_json(&mut tcp, "404 Not Found", r#"{"error":"unknown endpoint"}"#),
                        }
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

/// Spawn the Raw UDP Edge / LoRaWAN Bridge (`b"S1"` 51 B SCHC tiles + `b"P2"` 48 B PASTA-3 packets).
pub fn spawn_edge_udp_bridge(
    bind: &str,
    tenants: SharedTenants,
    source_addr: String,
    client_tls: Arc<ClientConfig>,
    timeout: Duration,
    shutdown: Arc<AtomicBool>,
) -> Result<String> {
    let sock = UdpSocket::bind(bind)?;
    sock.set_read_timeout(Some(Duration::from_millis(100)))?;
    let addr = sock.local_addr()?.to_string();

    thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while !shutdown.load(Ordering::Relaxed) {
            let Ok((n, _peer)) = sock.recv_from(&mut buf) else {
                continue;
            };
            if n < 18 {
                continue;
            }
            let magic = &buf[0..2];
            let tag: [u8; 16] = buf[2..18].try_into().unwrap();
            let payload = &buf[18..n];

            // Match tenant by 16-byte tag
            let matched_tid = {
                let map = tenants.lock().unwrap();
                map.values()
                    .find(|t| t.tenant_tag == tag)
                    .map(|t| t.tenant_id.clone())
            };
            let Some(tid) = matched_tid else {
                continue;
            };

            if magic == b"P2" && payload.len() == 48 {
                let arr: [u8; 48] = payload.try_into().unwrap();
                let pkt = Track2PastaSensor::decode_wire_48b(&arr);
                let mut map = tenants.lock().unwrap();
                if let Some(tr) = map.get_mut(&tid) {
                    tr.udp_pasta_buffer.push(pkt);
                    tr.analytics.udp_packets_ingested += 1;
                }
            } else if magic == b"S1"
                && let Ok(tile) = bincode::deserialize::<SchcTile>(payload)
            {
                let dtag = tile.dtag;
                let total = tile.total_tiles as usize;
                let maybe_complete = {
                    let mut map = tenants.lock().unwrap();
                    if let Some(tr) = map.get_mut(&tid) {
                        tr.analytics.udp_packets_ingested += 1;
                        let entry = tr.schc_in_progress.entry(dtag).or_default();
                        entry.push(tile);
                        if entry.len() == total {
                            let done = tr.schc_in_progress.remove(&dtag);
                            persist_tenants_map(&map);
                            done
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };
                if let Some(tiles) = maybe_complete
                    && let Ok(raw_pkt) = schc_reassemble(&tiles)
                {
                    let _ = call_mtls_rpc_timeout(
                        &source_addr,
                        client_tls.clone(),
                        "/v1/ingest-packet",
                        &raw_pkt,
                        timeout,
                    );
                }
            }
        }
    });
    Ok(addr)
}
