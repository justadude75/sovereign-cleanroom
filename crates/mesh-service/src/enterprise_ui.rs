//! Embedded Enterprise Operator & Analyst Workbench (`sovereign-mesh ui`).
//!
//! Directly depends on and communicates with the live held 9-role `sovereign-mesh` cluster
//! (Hybrid PQ mTLS Gateway REST API, Prometheus `/metrics`, and `ctl` plane):
//! - Auto-boots and holds an isolated 9-role `sovereign-mesh serve --role all` cluster if no
//!   `--gateway-url` is supplied, OR attaches to an existing production cluster.
//! - Provides real-time interactive workflows for:
//!   1. Confidential Envoy / OTel Firewall (OTLP/JSON -> `mesh-edge` Ascon/PASTA-3 sealing +
//!      live 4-round PASTA-3 & BFV Galois slot-collapse `individual_slots_zeroed == true`)
//!   2. Zero-Trust Consortium Bus (Cross-Border Bank CSV `DP-FedAvg` with poisoner toggle,
//!      Federated Ridge Regression, EPA eGRID Stratified Crosstab, live `401`/`403`/`429` gates)
//!   3. Regulator Hybrid `Ed25519 + NIST FIPS 204 ML-DSA-65` Compliance Audit Ledger & Prometheus `/metrics`

use crate::config::MeshConfig;
use crate::keystore::load_ca_secrets;
use crate::mtls_http::call_mtls_rpc_timeout;
use crate::pki::OrgCa;
use crate::servers::{SubmitPastaRequest, SubmitPastaResponse, build_role_client_tls};
use anyhow::Result;
use mesh_edge::{LORA_SF12_MTU, Track1EdgeSensor, Track2PastaSensor, schc_fragment};
use mesh_proto::EnrolledSourceSecret;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command as OsCommand, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const ENTERPRISE_UI_HTML: &str = include_str!("../ui/cleanroom_enterprise.html");

const DEFAULT_OTLP_SAMPLE: &str = include_str!("../../../examples/datasets/otel_astronomy_shop_otlp.json");
const DEFAULT_BANKS_CSV: &str = include_str!("../../../examples/datasets/consortium_cross_border_banks.csv");
const DEFAULT_EGRID_CSV: &str = include_str!("../../../examples/datasets/epa_egrid_carbon_mrv.csv");

pub struct EnterpriseUiConfig {
    pub gateway_host_port: String,
    pub metrics_host_port: String,
    pub cluster_config_path: Option<PathBuf>,
    pub bank_token: String,
    pub otel_token: String,
    pub held_cluster_pid: Option<u32>,
}

fn write_http(mut stream: TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nPermissions-Policy: camera=(), microphone=(), geolocation=()\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(hdr.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

/// Optional production OIDC/JWT RBAC gate activated when `SMESH_AUTH_REQUIRED=1`,
/// `SMESH_OIDC_HS256_SECRET`, or `SMESH_OIDC_ED25519_VK_HEX` is configured in the environment.
fn enforce_prod_rbac_if_enabled(
    auth_header: Option<&str>,
    action: crate::rbac::ControlPlaneAction,
) -> std::result::Result<(), (u16, String)> {
    let hs = std::env::var("SMESH_OIDC_HS256_SECRET").ok().filter(|s| !s.trim().is_empty());
    let ed = std::env::var("SMESH_OIDC_ED25519_VK_HEX").ok().filter(|s| !s.trim().is_empty());
    let req = std::env::var("SMESH_AUTH_REQUIRED").ok().as_deref() == Some("1");
    if hs.is_none() && ed.is_none() && !req {
        return Ok(());
    }
    let issuer = std::env::var("SMESH_OIDC_ISSUER")
        .unwrap_or_else(|_| "https://idp.sovereign.internal".into());
    let audience = std::env::var("SMESH_OIDC_AUDIENCE")
        .unwrap_or_else(|_| "sovereign-cleanroom".into());
    let mut authz = crate::rbac::OidcRbacAuthorizer::new(&issuer, &audience);
    if let Some(secret) = hs {
        authz.add_hs256_key("default", secret.as_bytes());
    }
    if let Some(vk_hex) = ed
        && let Ok(raw) = hex::decode(vk_hex.trim())
        && raw.len() == 32
    {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        authz.add_ed25519_jwk("default", arr);
    }
    let hdr = auth_header.unwrap_or("");
    authz.authorize(hdr, action).map(|_| ())
}

fn write_json(stream: TcpStream, status: &str, val: &serde_json::Value) {
    let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    write_http(stream, status, "application/json; charset=utf-8", &body);
}

/// Minimal zero-dependency HTTP/1.1 client for talking directly to the held `sovereign-mesh`
/// gateway (`127.0.0.1:28080`) and Prometheus (`/metrics`) without OS proxy interference.
fn http_call(
    host_port: &str,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<&[u8]>,
    timeout_secs: u64,
) -> Result<(u16, String)> {
    let mut tcp = TcpStream::connect(host_port)?;
    tcp.set_read_timeout(Some(Duration::from_secs(timeout_secs)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(timeout_secs)))?;

    let payload = body.unwrap_or(&[]);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\nContent-Length: {}\r\n",
        payload.len()
    );
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
    }
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");
    tcp.write_all(req.as_bytes())?;
    if !payload.is_empty() {
        tcp.write_all(payload)?;
    }
    tcp.flush()?;

    let mut raw = Vec::new();
    let _ = tcp.read_to_end(&mut raw);
    let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        anyhow::bail!("malformed upstream HTTP response from {host_port}");
    };
    let head = std::str::from_utf8(&raw[..pos]).unwrap_or("");
    let status_code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(502);
    let body_str = String::from_utf8_lossy(&raw[pos + 4..]).to_string();
    Ok((status_code, body_str))
}

fn status_text(code: u16) -> &'static str {
    match code {
        200 => "200 OK",
        400 => "400 Bad Request",
        401 => "401 Unauthorized",
        403 => "403 Forbidden",
        404 => "404 Not Found",
        429 => "429 Too Many Requests",
        _ => "500 Internal Server Error",
    }
}

fn handle_otel_seal(body: &[u8]) -> serde_json::Value {
    let t0 = Instant::now();
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) else {
        return serde_json::json!({ "error": "Invalid OTLP/JSON payload" });
    };
    let mut points = Vec::new();
    let mut pii_attrs_detected = Vec::new();
    let mut sealed_records = Vec::new();
    let mut total_pii_leaked_bytes = 0usize;

    let aead_key = [0x42u8; 16];
    let sign_seed = [0x77u8; 32];
    let key_l = [3u64; 16];
    let key_r = [5u64; 16];
    let auth_key = [0x33u8; 32];

    if let Some(rms) = val.get("resourceMetrics").and_then(|v| v.as_array()) {
        for rm in rms {
            let mut service_name = "unknown-service".to_string();
            if let Some(attrs) = rm.pointer("/resource/attributes").and_then(|v| v.as_array()) {
                for a in attrs {
                    let k = a.get("key").and_then(|x| x.as_str()).unwrap_or("");
                    let sv = a.pointer("/value/stringValue").and_then(|x| x.as_str()).unwrap_or("");
                    if k == "service.name" {
                        service_name = sv.to_string();
                    }
                    if k.contains("enduser") || k.contains("client.address") || sv.contains("PII") {
                        pii_attrs_detected.push(format!("{k}={sv}"));
                    }
                }
            }
            if let Some(sms) = rm.get("scopeMetrics").and_then(|v| v.as_array()) {
                for sm in sms {
                    if let Some(metrics) = sm.get("metrics").and_then(|v| v.as_array()) {
                        for m in metrics {
                            let mname = m.get("name").and_then(|x| x.as_str()).unwrap_or("metric");
                            let dps = m
                                .pointer("/gauge/dataPoints")
                                .or_else(|| m.pointer("/sum/dataPoints"))
                                .and_then(|v| v.as_array());
                            if let Some(dps) = dps {
                                for dp in dps {
                                    let raw_v = dp
                                        .get("asInt")
                                        .and_then(|x| x.as_str().and_then(|s| s.parse::<u64>().ok()).or_else(|| x.as_u64()))
                                        .or_else(|| dp.get("asDouble").and_then(|x| x.as_f64()).map(|f| f.round().max(0.0) as u64))
                                        .unwrap_or(0);
                                    let sid = points.len() as u32;
                                    points.push(raw_v);

                                    let mut nonce = [0u8; 16];
                                    nonce[0..4].copy_from_slice(&(sid + 1).to_le_bytes());
                                    nonce[4..8].copy_from_slice(&0xC0FFEE42u32.to_le_bytes());

                                    let sensor1 = Track1EdgeSensor {
                                        deployment_tag: 6003116107728144711,
                                        epoch: 1,
                                        secret: EnrolledSourceSecret {
                                            source_id: sid,
                                            aead_key,
                                            signing_seed: sign_seed,
                                        },
                                    };
                                    let Ok(pkt1) = sensor1.emit(sid + 1, raw_v.min(16_777_215)) else {
                                        continue;
                                    };
                                    let t1_bytes = bincode::serialize(&pkt1).unwrap_or_default();
                                    let schc_tiles = schc_fragment(1, 1, &t1_bytes, LORA_SF12_MTU).unwrap_or_default();

                                    let sensor2 = Track2PastaSensor {
                                        deployment_tag: 6003116107728144711,
                                        epoch: 1,
                                        source_id: sid,
                                        key_l,
                                        key_r,
                                        auth_key,
                                    };
                                    let Ok(pkt2) = sensor2.emit(sid + 1, raw_v % 65537, nonce) else {
                                        continue;
                                    };
                                    let t2_wire = Track2PastaSensor::encode_wire_48b(&pkt2);

                                    // Check that zero PII markers appear in wire frames
                                    if t1_bytes.windows(3).any(|w| w == b"PII") || t2_wire.windows(3).any(|w| w == b"PII") {
                                        total_pii_leaked_bytes += 1;
                                    }
                                    sealed_records.push(serde_json::json!({
                                        "source_id": sid,
                                        "service": service_name,
                                        "metric": mname,
                                        "reading_ms": raw_v,
                                        "ascon_bytes": t1_bytes.len(),
                                        "schc_tiles": schc_tiles.len(),
                                        "pasta_bytes": t2_wire.len(),
                                        "pasta_wire_hex_preview": hex::encode(&t2_wire[..20]),
                                        "ascon_tag_hex": hex::encode(pkt1.tag),
                                    }));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let sum: u64 = points.iter().sum();
    let mean = if points.is_empty() { 0.0 } else { sum as f64 / points.len() as f64 };
    serde_json::json!({
        "ok": true,
        "points_sealed": points.len(),
        "ground_truth_sum": sum,
        "ground_truth_mean": mean,
        "pii_attributes_stripped": pii_attrs_detected,
        "pii_leaked_on_wire_bytes": total_pii_leaked_bytes,
        "seal_ms": t0.elapsed().as_secs_f64() * 1000.0,
        "records": sealed_records,
    })
}

fn run_self_cli(args: &[String]) -> serde_json::Value {
    let t0 = Instant::now();
    let Ok(exe) = std::env::current_exe() else {
        return serde_json::json!({ "ok": false, "error": "cannot locate sovereign-mesh binary" });
    };
    match OsCommand::new(&exe).args(args).output() {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            serde_json::json!({
                "ok": out.status.success(),
                "exit_code": out.status.code().unwrap_or(-1),
                "duration_ms": t0.elapsed().as_secs_f64() * 1000.0,
                "stdout": stdout,
                "stderr": stderr,
            })
        }
        Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }),
    }
}

fn handle_processes_status(cfg_path: &Option<PathBuf>, held_pid: Option<u32>, gateway_hp: &str, metrics_hp: &str) -> serde_json::Value {
    let Some(path) = cfg_path else {
        return serde_json::json!({
            "ok": true,
            "mode": "external-attached",
            "held_pid": held_pid,
            "gateway_rest": gateway_hp,
            "metrics_endpoint": metrics_hp,
            "processes": [],
        });
    };
    let Ok(cfg) = MeshConfig::load(path) else {
        return serde_json::json!({ "ok": false, "error": "failed to load cluster config" });
    };
    let Ok(ca_sec) = load_ca_secrets(&cfg.data_dir) else {
        return serde_json::json!({ "ok": false, "error": "failed to load CA secrets" });
    };
    let ca = OrgCa::from_bundle(&ca_sec.org_ca);
    let Ok((_, tls)) = build_role_client_tls(&ca, "enterprise-ui-ops", 910_050, 300) else {
        return serde_json::json!({ "ok": false, "error": "failed to build mTLS client" });
    };
    let timeout = Duration::from_secs(2);
    let mut procs = Vec::new();

    // 3x Quorum Anchors
    for (i, addr) in cfg.anchor_addrs.iter().enumerate() {
        let healthy = call_mtls_rpc_timeout(addr, tls.clone(), "/v1/health", &[], timeout).is_ok();
        procs.push(serde_json::json!({
            "role": format!("anchor-{}", i + 1),
            "category": "Quorum Anchor",
            "endpoint": addr,
            "protocol": "Hybrid PQ mTLS",
            "healthy": healthy,
            "secrets_held": "Anchor Ed25519 Key",
            "detail": "2-of-3 monotonic rollback & replay fencing",
        }));
    }
    // 3x Dealerless Custodians
    for (i, addr) in cfg.custodian_addrs.iter().enumerate() {
        let status_json = call_mtls_rpc_timeout(addr, tls.clone(), "/v1/status", &[], timeout)
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
        let healthy = status_json.is_some();
        let key_id = status_json.as_ref().and_then(|v| v.get("active_fhe_key_id")).and_then(|v| v.as_str()).unwrap_or("—");
        let partials = status_json.as_ref().and_then(|v| v.get("partials_served")).and_then(|v| v.as_u64()).unwrap_or(0);
        procs.push(serde_json::json!({
            "role": format!("custodian-{}", i + 1),
            "category": "Threshold MHE Custodian",
            "endpoint": addr,
            "protocol": "Hybrid PQ mTLS",
            "healthy": healthy,
            "secrets_held": "1-of-3 RLWE Shamir Share",
            "fhe_key_id": key_id,
            "detail": format!("2-of-3 Plonky3 STARK custodian · partials_served={partials}"),
        }));
    }
    // Gateway
    let gw_json = call_mtls_rpc_timeout(&cfg.gateway_addr, tls.clone(), "/v1/status", &[], timeout)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
    let gw_key = gw_json.as_ref().and_then(|v| v.get("active_fhe_key_id")).and_then(|v| v.as_str()).unwrap_or("—").to_string();
    let gw_active_devs = gw_json.as_ref().and_then(|v| v.get("active_devices")).and_then(|v| v.as_u64()).unwrap_or(200);
    let gw_revoked = 200u64.saturating_sub(gw_active_devs);
    let gw_manifest_v = gw_json.as_ref().and_then(|v| v.get("manifest_version")).and_then(|v| v.as_u64()).unwrap_or(1);
    let gw_cert_serial = gw_json.as_ref().and_then(|v| v.get("active_cert_serial")).and_then(|v| v.as_u64()).unwrap_or(0);
    procs.push(serde_json::json!({
        "role": "gateway",
        "category": "Untrusted Cloud Gateway",
        "endpoint": format!("{} (REST {})", cfg.gateway_addr, gateway_hp),
        "protocol": "Hybrid PQ mTLS + HTTPS REST",
        "healthy": gw_json.is_some(),
        "secrets_held": "0 FHE Secret Keys",
        "fhe_key_id": gw_key,
        "detail": format!("PASTA-3 + DP Governor · manifest_v={gw_manifest_v} · active_devices={gw_active_devs}/200 (revoked={gw_revoked})"),
    }));
    // Recipient
    let rec_json = call_mtls_rpc_timeout(&cfg.recipient_addr, tls.clone(), "/v1/status", &[], timeout)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
    let settled = rec_json.as_ref().and_then(|v| v.get("pasta_settlements")).and_then(|v| v.as_u64()).unwrap_or(0);
    let grants = rec_json.as_ref().and_then(|v| v.get("grant_consumptions")).and_then(|v| v.as_u64()).unwrap_or(0);
    procs.push(serde_json::json!({
        "role": "recipient",
        "category": "Zero-Key Settlement Core",
        "endpoint": cfg.recipient_addr,
        "protocol": "Hybrid PQ mTLS",
        "healthy": rec_json.is_some(),
        "secrets_held": "0 FHE Secret Keys",
        "fhe_key_id": gw_key,
        "detail": format!("Verifies custodian STARKs & Hybrid PQ WAL · grants={grants} · pasta_settlements={settled}"),
    }));
    // Source
    let src_json = call_mtls_rpc_timeout(&cfg.source_addr, tls.clone(), "/v1/status", &[], timeout)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
    procs.push(serde_json::json!({
        "role": "source",
        "category": "Edge Ingestion & Prover",
        "endpoint": cfg.source_addr,
        "protocol": "Hybrid PQ mTLS",
        "healthy": src_json.is_some(),
        "secrets_held": "Enrolled Edge Keys",
        "fhe_key_id": gw_key,
        "detail": "Ascon-AEAD128 opening + AsconBatchAir/GrecoRlweAir STARK prover",
    }));

    // Live fencing generation & cert serial from ctl status
    let ctl_status = run_self_cli(&["ctl".into(), "status".into(), "--config".into(), path.to_string_lossy().to_string()]);
    let parsed_ctl: serde_json::Value = ctl_status
        .get("stdout")
        .and_then(|s| s.as_str())
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or(serde_json::Value::Null);

    serde_json::json!({
        "ok": true,
        "mode": "managed-held-cluster",
        "held_pid": held_pid,
        "config_path": path.to_string_lossy(),
        "data_dir": cfg.data_dir.to_string_lossy(),
        "gateway_rest": gateway_hp,
        "metrics_endpoint": metrics_hp,
        "active_fhe_key_id": gw_key,
        "active_cert_serial": gw_cert_serial,
        "manifest_version": gw_manifest_v,
        "active_devices_count": gw_active_devs,
        "revoked_devices_count": gw_revoked,
        "anchor_quorum": parsed_ctl.get("anchor_quorum").cloned().unwrap_or(serde_json::Value::Null),
        "processes": procs,
    })
}

fn handle_live_pasta_collapse(cfg_path: &Option<PathBuf>, base_reading: u64) -> serde_json::Value {
    let Some(path) = cfg_path else {
        return serde_json::json!({
            "error": "Live mTLS PASTA-3 control call requires local cluster config (start with `sovereign-mesh ui`)"
        });
    };
    let Ok(cfg) = MeshConfig::load(path) else {
        return serde_json::json!({ "error": "Failed to load cluster config" });
    };
    let Ok(ca_sec) = load_ca_secrets(&cfg.data_dir) else {
        return serde_json::json!({ "error": "Failed to load CA secrets for live mTLS control call" });
    };
    let ca = OrgCa::from_bundle(&ca_sec.org_ca);
    let Ok((_, tls)) = build_role_client_tls(&ca, "enterprise-ui", 910_001, 600) else {
        return serde_json::json!({ "error": "Failed to build Hybrid PQ mTLS client credentials" });
    };
    let t0 = Instant::now();
    let payload = bincode::serialize(&SubmitPastaRequest { base_reading }).unwrap_or_default();
    match call_mtls_rpc_timeout(
        &cfg.source_addr,
        tls,
        "/v1/submit-pasta",
        &payload,
        Duration::from_secs(30),
    ) {
        Ok(raw) => match bincode::deserialize::<SubmitPastaResponse>(&raw) {
            Ok(resp) => {
                let verified = resp.ack.verify();
                serde_json::json!({
                    "ok": true,
                    "base_reading": base_reading,
                    "expected_sum": resp.expected_sum,
                    "decrypted_sum": resp.ack.decrypted_sum,
                    "exact_match": resp.expected_sum == resp.ack.decrypted_sum,
                    "individual_slots_zeroed": resp.ack.individual_slots_zeroed,
                    "transcipher_ms": resp.ack.transcipher_ms,
                    "galois_collapse_ms": resp.ack.galois_collapse_ms,
                    "hybrid_pq_ack_verified": verified,
                    "total_rpc_ms": t0.elapsed().as_secs_f64() * 1000.0,
                })
            }
            Err(e) => serde_json::json!({ "error": format!("decode ack failed: {e}") }),
        },
        Err(e) => serde_json::json!({ "error": format!("mTLS /v1/submit-pasta failed: {e}") }),
    }
}

fn handle_ui_conn(stream: TcpStream, cfg: Arc<EnterpriseUiConfig>) {
    let Ok(cloned) = stream.try_clone() else { return };
    let mut reader = BufReader::new(cloned);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = req_line.trim().split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0];
    let path = parts[1].split('?').next().unwrap_or("/");

    let mut content_len = 0usize;
    let mut auth_header: Option<String> = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let t = line.trim();
        if t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("authorization") {
                auth_header = Some(v.trim().to_string());
            }
        }
    }
    let mut body = vec![0u8; content_len.min(2 * 1024 * 1024)];
    if !body.is_empty() && reader.read_exact(&mut body).is_err() {
        write_json(stream, "400 Bad Request", &serde_json::json!({ "error": "truncated body" }));
        return;
    }

    // Fail-closed live OIDC/RBAC middleware when production auth env vars are configured
    let required_action = if path.starts_with("/ui-api/ops/") {
        Some(crate::rbac::ControlPlaneAction::OperateInfrastructure)
    } else if path == "/ui-api/query" || path == "/ui-api/pasta-live" {
        Some(crate::rbac::ControlPlaneAction::ExecuteCleanRoomQuery)
    } else {
        None
    };
    if let Some(act) = required_action
        && let Err((code, msg)) = enforce_prod_rbac_if_enabled(auth_header.as_deref(), act)
    {
        write_json(
            stream,
            status_text(code),
            &serde_json::json!({ "error": msg, "http_status": code }),
        );
        return;
    }

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            write_http(stream, "200 OK", "text/html; charset=utf-8", ENTERPRISE_UI_HTML.as_bytes());
        }
        ("GET", "/healthz") => {
            let up = http_call(&cfg.gateway_host_port, "GET", "/api/v1/tenants", Some(&cfg.bank_token), None, 5).is_ok();
            write_json(
                stream,
                "200 OK",
                &serde_json::json!({
                    "status": if up { "ok" } else { "degraded" },
                    "version": env!("CARGO_PKG_VERSION"),
                    "gateway_connected": up,
                    "gateway_host": cfg.gateway_host_port,
                    "metrics_host": cfg.metrics_host_port,
                    "held_cluster_pid": cfg.held_cluster_pid,
                }),
            );
        }
        ("GET", "/readyz") => {
            let up = http_call(&cfg.gateway_host_port, "GET", "/api/v1/tenants", Some(&cfg.bank_token), None, 3).is_ok();
            write_json(
                stream,
                if up { "200 OK" } else { "503 Service Unavailable" },
                &serde_json::json!({ "ready": up, "version": env!("CARGO_PKG_VERSION") }),
            );
        }
        ("GET", "/ui-api/samples") => {
            write_json(
                stream,
                "200 OK",
                &serde_json::json!({
                    "otel_json": DEFAULT_OTLP_SAMPLE,
                    "banks_csv": DEFAULT_BANKS_CSV,
                    "egrid_csv": DEFAULT_EGRID_CSV,
                }),
            );
        }
        ("GET", "/ui-api/cluster-status") => {
            let tenants_res = http_call(&cfg.gateway_host_port, "GET", "/api/v1/tenants", Some(&cfg.bank_token), None, 5);
            let bank_b = http_call(&cfg.gateway_host_port, "GET", "/api/v1/cleanroom/consortium-bank-eu/budget", Some(&cfg.bank_token), None, 5);
            let otel_b = http_call(&cfg.gateway_host_port, "GET", "/api/v1/cleanroom/otel-firewall-prod/budget", Some(&cfg.otel_token), None, 5);
            let bank_a = http_call(&cfg.gateway_host_port, "GET", "/api/v1/cleanroom/consortium-bank-eu/audit", Some(&cfg.bank_token), None, 5);
            let metrics_res = http_call(&cfg.metrics_host_port, "GET", "/metrics", None, None, 5);

            let parse = |r: Result<(u16, String)>| -> serde_json::Value {
                match r {
                    Ok((_, s)) => serde_json::from_str(&s).unwrap_or(serde_json::Value::Null),
                    Err(_) => serde_json::Value::Null,
                }
            };
            let connected = tenants_res.is_ok();
            let metrics_preview = metrics_res
                .map(|(_, s)| s.lines().filter(|l| l.starts_with("smesh_")).take(28).collect::<Vec<_>>().join("\n"))
                .unwrap_or_default();

            write_json(
                stream,
                "200 OK",
                &serde_json::json!({
                    "connected": connected,
                    "gateway_host": cfg.gateway_host_port,
                    "metrics_host": cfg.metrics_host_port,
                    "held_cluster_pid": cfg.held_cluster_pid,
                    "tenants": parse(tenants_res),
                    "budgets": {
                        "consortium-bank-eu": parse(bank_b),
                        "otel-firewall-prod": parse(otel_b),
                    },
                    "audit_bank": parse(bank_a),
                    "metrics_preview": metrics_preview,
                }),
            );
        }
        ("GET", "/ui-api/processes") => {
            let res = handle_processes_status(
                &cfg.cluster_config_path,
                cfg.held_cluster_pid,
                &cfg.gateway_host_port,
                &cfg.metrics_host_port,
            );
            write_json(stream, "200 OK", &res);
        }
        ("POST", "/ui-api/ops/rotate-fhe") => {
            let Some(ref path) = cfg.cluster_config_path else {
                write_json(stream, "400 Bad Request", &serde_json::json!({ "ok": false, "error": "Requires local managed cluster config" }));
                return;
            };
            let res = run_self_cli(&["ctl".into(), "rotate-fhe".into(), "--config".into(), path.to_string_lossy().to_string()]);
            write_json(stream, "200 OK", &res);
        }
        ("POST", "/ui-api/ops/rotate-certs") => {
            let Some(ref path) = cfg.cluster_config_path else {
                write_json(stream, "400 Bad Request", &serde_json::json!({ "ok": false, "error": "Requires local managed cluster config" }));
                return;
            };
            let res = run_self_cli(&["ctl".into(), "rotate-certs".into(), "--config".into(), path.to_string_lossy().to_string()]);
            write_json(stream, "200 OK", &res);
        }
        ("POST", "/ui-api/ops/fence-advance") => {
            let Some(ref path) = cfg.cluster_config_path else {
                write_json(stream, "400 Bad Request", &serde_json::json!({ "ok": false, "error": "Requires local managed cluster config" }));
                return;
            };
            let res = run_self_cli(&["ctl".into(), "fence-advance".into(), "--config".into(), path.to_string_lossy().to_string()]);
            write_json(stream, "200 OK", &res);
        }
        ("POST", "/ui-api/ops/device") => {
            let Some(ref path) = cfg.cluster_config_path else {
                write_json(stream, "400 Bad Request", &serde_json::json!({ "ok": false, "error": "Requires local managed cluster config" }));
                return;
            };
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            let action = v.get("action").and_then(|x| x.as_str()).unwrap_or("revoke");
            let sid = v.get("source_id").and_then(|x| x.as_u64()).unwrap_or(0);
            let subcmd = if action == "enroll" { "enroll-device" } else { "revoke-device" };
            let res = run_self_cli(&[
                "ctl".into(),
                subcmd.into(),
                "--config".into(),
                path.to_string_lossy().to_string(),
                "--source-id".into(),
                sid.to_string(),
            ]);
            write_json(stream, "200 OK", &res);
        }
        ("POST", "/ui-api/ops/backup") => {
            let Some(ref path) = cfg.cluster_config_path else {
                write_json(stream, "400 Bad Request", &serde_json::json!({ "ok": false, "error": "Requires local managed cluster config" }));
                return;
            };
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let snap_dir = path.parent().unwrap_or_else(|| std::path::Path::new(".")).join(format!("backups/snap-{ts}"));
            let _ = std::fs::create_dir_all(&snap_dir);
            let mut res = run_self_cli(&[
                "backup".into(),
                "--config".into(),
                path.to_string_lossy().to_string(),
                "--out".into(),
                snap_dir.to_string_lossy().to_string(),
            ]);
            if let Some(obj) = res.as_object_mut() {
                obj.insert("backup_path".into(), serde_json::json!(snap_dir.to_string_lossy()));
            }
            write_json(stream, "200 OK", &res);
        }
        ("POST", "/ui-api/otel-seal-inspect") => {
            let res = handle_otel_seal(&body);
            write_json(stream, "200 OK", &res);
        }
        ("POST", "/ui-api/pasta-live") => {
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            let base = v.get("base_reading").and_then(|x| x.as_u64()).unwrap_or(42);
            let res = handle_live_pasta_collapse(&cfg.cluster_config_path, base);
            write_json(stream, "200 OK", &res);
        }
        ("POST", "/ui-api/verify-enterprise") => {
            let res = run_self_cli(&["verify-enterprise".to_string()]);
            write_json(stream, "200 OK", &res);
        }
        ("POST", "/ui-api/attestation-export") => {
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            let org = v.get("organization").and_then(|x| x.as_str()).unwrap_or("Enterprise Consortium");
            let env_name = v.get("environment").and_then(|x| x.as_str()).unwrap_or("production");
            let mut seed = [0u8; 32];
            rand::Rng::fill_bytes(&mut rand::rng(), &mut seed);
            let sk = mesh_proto::HybridSigningKey::from_seed(&seed);
            let lock = std::path::Path::new("Cargo.lock");
            match crate::compliance_pack::build_signed_compliance_package(
                org,
                env_name,
                if lock.exists() { Some(lock) } else { None },
                &sk,
            ) {
                Ok(pkg) => {
                    let verified = crate::compliance_pack::verify_signed_compliance_package(&pkg).is_ok();
                    let report_md = crate::compliance_pack::render_auditor_markdown_report(&pkg);
                    write_json(
                        stream,
                        "200 OK",
                        &serde_json::json!({
                            "ok": true,
                            "offline_verified": verified,
                            "package": pkg,
                            "auditor_report_md": report_md,
                        }),
                    );
                }
                Err(e) => write_json(stream, "500 Internal Server Error", &serde_json::json!({ "error": e.to_string() })),
            }
        }
        ("GET", "/ui-api/sbom") => {
            let lock = std::path::Path::new("Cargo.lock");
            match crate::sbom::generate_cyclonedx_sbom(
                "sovereign-cleanroom",
                env!("CARGO_PKG_VERSION"),
                if lock.exists() { Some(lock) } else { None },
            ) {
                Ok(doc) => write_json(stream, "200 OK", &doc),
                Err(e) => write_json(stream, "500 Internal Server Error", &serde_json::json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/ui-api/otlp-firewall-probe") => {
            let mut pol = crate::otlp_firewall::OtlpFirewallPolicy::default();
            pol.min_cohort_size = 4;
            let mut fw = crate::otlp_firewall::OtlpFirewallEngine::new(pol);
            let pts: Vec<crate::otlp_firewall::OtlpMetricPoint> = (0..4)
                .map(|i| crate::otlp_firewall::OtlpMetricPoint {
                    metric_name: "checkout.payment.latency_ms".into(),
                    value: 110.0 + (i as f64) * 45.0,
                    attributes: vec![
                        ("user.email".into(), format!("customer{i}@enterprise.com")),
                        ("patient.ssn".into(), format!("000-11-220{i}")),
                        ("session.id".into(), format!("sess-live-{i}")),
                        ("service.name".into(), "checkout-api".into()),
                    ],
                })
                .collect();
            let wire = crate::otlp_firewall::encode_otlp_metrics_protobuf(&pts);
            match crate::otlp_firewall::decode_otlp_metrics_protobuf(&wire)
                .and_then(|dec| fw.process_points(&dec))
            {
                Ok(rep) => write_json(
                    stream,
                    "200 OK",
                    &serde_json::json!({
                        "ok": true,
                        "protobuf_wire_bytes": wire.len(),
                        "report": rep,
                    }),
                ),
                Err(e) => write_json(stream, "500 Internal Server Error", &serde_json::json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/ui-api/rbac-check") => {
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            let role_str = v.get("role").and_then(|x| x.as_str()).unwrap_or("Operator");
            let action_str = v.get("action").and_then(|x| x.as_str()).unwrap_or("OperateInfrastructure");
            let action = match action_str {
                "ExecuteCleanRoomQuery" => crate::rbac::ControlPlaneAction::ExecuteCleanRoomQuery,
                "ConfigurePrivacyPolicy" => crate::rbac::ControlPlaneAction::ConfigurePrivacyPolicy,
                "ReadAuditAndHealth" => crate::rbac::ControlPlaneAction::ReadAuditAndHealth,
                _ => crate::rbac::ControlPlaneAction::OperateInfrastructure,
            };
            let mut authz = crate::rbac::OidcRbacAuthorizer::new("https://idp.sovereign.internal", "sovereign-cleanroom");
            let idp_sk = ed25519_dalek::SigningKey::from_bytes(&[0x42u8; 32]);
            authz.add_ed25519_jwk("idp-2026", idp_sk.verifying_key().to_bytes());
            let exp = (mesh_proto::now_unix_ms() / 1000) + 3600;
            let claims = crate::rbac::OidcClaims {
                sub: format!("{}@enterprise.internal", role_str.to_ascii_lowercase()),
                iss: "https://idp.sovereign.internal".into(),
                aud: "sovereign-cleanroom".into(),
                exp,
                nbf: 0,
                iat: exp - 3600,
                smesh_role: role_str.into(),
                tenant_id: Some("consortium-bank-eu".into()),
            };
            let jwt = crate::rbac::OidcRbacAuthorizer::issue_ed25519_jwt("idp-2026", &idp_sk, &claims)
                .unwrap_or_default();
            match authz.authorize(&format!("Bearer {jwt}"), action) {
                Ok(principal) => write_json(
                    stream,
                    "200 OK",
                    &serde_json::json!({
                        "allowed": true,
                        "http_status": 200,
                        "principal": principal,
                        "action": action_str,
                        "jwt_preview": format!("{}...", &jwt[..jwt.len().min(42)]),
                    }),
                ),
                Err((code, msg)) => write_json(
                    stream,
                    if code == 403 { "403 Forbidden" } else { "401 Unauthorized" },
                    &serde_json::json!({
                        "allowed": false,
                        "http_status": code,
                        "error": msg,
                        "role": role_str,
                        "action": action_str,
                    }),
                ),
            }
        }
        ("POST", "/ui-api/query") => {
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) else {
                write_json(stream, "400 Bad Request", &serde_json::json!({ "error": "invalid JSON" }));
                return;
            };
            let tenant = v.get("tenant_id").and_then(|x| x.as_str()).unwrap_or("consortium-bank-eu");
            let use_wrong_token = v.get("use_wrong_token").and_then(|x| x.as_bool()).unwrap_or(false);
            let token = if use_wrong_token {
                "invalid-cross-tenant-bearer-token"
            } else if tenant == "otel-firewall-prod" {
                &cfg.otel_token
            } else {
                &cfg.bank_token
            };
            let payload = v.get("payload").cloned().unwrap_or(serde_json::json!({}));
            let payload_bytes = serde_json::to_vec(&payload).unwrap_or_default();
            let t0 = Instant::now();
            match http_call(
                &cfg.gateway_host_port,
                "POST",
                &format!("/api/v1/cleanroom/{tenant}/query"),
                Some(token),
                Some(&payload_bytes),
                45,
            ) {
                Ok((code, resp_body)) => {
                    let parsed = serde_json::from_str::<serde_json::Value>(&resp_body)
                        .unwrap_or_else(|_| serde_json::json!({ "raw": resp_body }));
                    write_json(
                        stream,
                        status_text(code),
                        &serde_json::json!({
                            "http_status": code,
                            "latency_ms": t0.elapsed().as_secs_f64() * 1000.0,
                            "gateway_host": cfg.gateway_host_port,
                            "response": parsed,
                        }),
                    );
                }
                Err(e) => {
                    write_json(
                        stream,
                        "502 Bad Gateway",
                        &serde_json::json!({ "error": format!("Held gateway unreachable: {e}") }),
                    );
                }
            }
        }
        _ => write_json(stream, "404 Not Found", &serde_json::json!({ "error": "not found" })),
    }
}

/// Boot (and hold) an isolated 9-role `sovereign-mesh` cluster if no external `--gateway-url`
/// was supplied, then serve the Enterprise Workbench UI bound to that live held process.
pub fn cmd_ui(
    bind: String,
    port: u16,
    gateway_host_port: Option<String>,
    metrics_host_port: Option<String>,
    dir: Option<PathBuf>,
) -> Result<()> {
    let mut held_child: Option<Child> = None;
    let mut cluster_cfg_path: Option<PathBuf> = None;
    let bank_token = "smesh-bank-eu-enterprise-token".to_string();
    let otel_token = "smesh-otel-prod-enterprise-token".to_string();

    let (gw_hp, met_hp) = if let Some(gw) = gateway_host_port {
        let met = metrics_host_port.unwrap_or_else(|| "127.0.0.1:28090".to_string());
        (gw, met)
    } else {
        let base_dir = dir.unwrap_or_else(|| PathBuf::from("data/cleanroom-enterprise-ui"));
        std::fs::create_dir_all(&base_dir)?;
        let cfg_file = base_dir.join("enterprise-cluster.toml");
        let cluster_data = base_dir.join("cluster-state");
        let cluster_data_str = cluster_data.to_string_lossy().replace('\\', "/");

        let toml_text = format!(
            r#"data_dir = "{cluster_data_str}"
deployment_tag = 6003116107728144711
epoch = 1
security_level = "Prod128"
threshold_t = 2
threshold_n = 3
verify_partial_decrypt_starks = true
shaping_profile = "BatchCrowd"

anchor_bind = "127.0.0.1:28542"
gateway_bind = "127.0.0.1:28543"
recipient_bind = "127.0.0.1:28544"
source_bind = "127.0.0.1:28545"
custodian_bind = "127.0.0.1:28551"
metrics_bind = "127.0.0.1:28190"
rest_ingest_bind = "127.0.0.1:28180"
udp_ingest_bind = "127.0.0.1:28181"

anchor_addrs = ["127.0.0.1:28542", "127.0.0.1:28562", "127.0.0.1:28572"]
custodian_addrs = ["127.0.0.1:28551", "127.0.0.1:28552", "127.0.0.1:28553"]
gateway_addr = "127.0.0.1:28543"
recipient_addr = "127.0.0.1:28544"
source_addr = "127.0.0.1:28545"

outbox_drain_interval_ms = 1500
watchdog_interval_ms = 5000
cert_ttl_secs = 3600
cert_rotate_every_secs = 1800
rpc_timeout_secs = 30
max_concurrent_rpcs = 64
raw_admission_slo_ms = 2000
e4_verified_reply_slo_ms = 5000
request_lifetime_ms = 900000

[[tenants]]
tenant_id = "consortium-bank-eu"
api_key = "{bank_token}"
dp_epsilon_total = 12.0
dp_min_cohort_size = 4

[[tenants]]
tenant_id = "otel-firewall-prod"
api_key = "{otel_token}"
dp_epsilon_total = 10.0
dp_min_cohort_size = 4
"#
        );
        std::fs::write(&cfg_file, toml_text)?;

        let exe = std::env::current_exe()?;
        if !cluster_data.join("public_bundle.bin").exists() {
            println!("Initializing 9-role Sovereign Clean Room keystore (Dealerless 2-of-3 DKG + Hybrid PQ CA)...");
            let status = OsCommand::new(&exe)
                .args(["init", "--config"])
                .arg(&cfg_file)
                .status()?;
            anyhow::ensure!(status.success(), "sovereign-mesh init failed");
        }

        println!("Starting held 9-role Sovereign Clean Room cluster (Hybrid PQ mTLS + REST 127.0.0.1:28180)...");
        let child = OsCommand::new(&exe)
            .args(["serve", "--role", "all", "--config"])
            .arg(&cfg_file)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        held_child = Some(child);
        cluster_cfg_path = Some(cfg_file);

        // Wait for live held gateway REST server to accept connections
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut ready = false;
        while Instant::now() < deadline {
            if http_call("127.0.0.1:28180", "GET", "/api/v1/tenants", Some(&bank_token), None, 2).is_ok() {
                ready = true;
                break;
            }
            thread::sleep(Duration::from_millis(250));
        }
        anyhow::ensure!(ready, "Held 9-role Clean Room gateway did not start on 127.0.0.1:28180");
        ("127.0.0.1:28180".to_string(), "127.0.0.1:28190".to_string())
    };

    let held_pid = held_child.as_ref().map(|c| c.id());
    let _child_guard = Arc::new(Mutex::new(held_child));
    let ui_cfg = Arc::new(EnterpriseUiConfig {
        gateway_host_port: gw_hp.clone(),
        metrics_host_port: met_hp.clone(),
        cluster_config_path: cluster_cfg_path,
        bank_token,
        otel_token,
        held_cluster_pid: held_pid,
    });

    let listen_addr = format!("{bind}:{port}");
    let listener = TcpListener::bind(&listen_addr)?;
    println!("=========================================================================");
    println!("  Sovereign Clean Room v1.1.0 — Enterprise Operator & Analyst Workbench");
    println!("  Enterprise UI  : http://{listen_addr}/");
    println!("  Held Gateway   : http://{gw_hp} (PID={:?})", held_pid);
    println!("  Prometheus     : http://{met_hp}/metrics");
    println!("  Security Core  : Hybrid PQ mTLS · 2-of-3 Plonky3 STARKs · PASTA-3 · DP");
    println!("=========================================================================");

    for stream in listener.incoming().flatten() {
        let c = Arc::clone(&ui_cfg);
        let _ = thread::Builder::new()
            .name("cleanroom-ui".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(move || handle_ui_conn(stream, c));
    }
    Ok(())
}
