//! Quorum-Replicated External Monotonic Fencing Authority (`2-of-3` HA Anchor Quorum).
//!
//! Survives loss of any minority of anchor replicas (e.g. 1 of 3 crashed/partitioned) while
//! strictly enforcing monotonic `(active_generation, highest_counter, last_reserved_digest)`
//! across majority quorums — preventing stale-writer split-brain and coherent-DB rollback (`B6`).

use crate::mtls_http::{ConcurrencyGate, call_mtls_rpc_timeout, serve_one_mtls_rpc_timeout};
use crate::pki::{RotatingCertResolver, build_mtls_server_config_from_der};
use anyhow::Result;
use mesh_store::{AnchorRecord, MonotonicAnchor};
use rustls::ClientConfig;
use serde::{Deserialize, Serialize};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

#[derive(Serialize, Deserialize)]
struct ReserveCounterReq {
    fencing_token: u64,
    counter: u32,
    batch_digest: [u8; 32],
}

#[derive(Clone)]
pub enum FencingClient {
    Local(PathBuf),
    QuorumMtls {
        addrs: Vec<String>,
        quorum: usize,
        client_cfg: Arc<ClientConfig>,
        timeout: Duration,
    },
}

impl FencingClient {
    pub fn quorum_from_addrs(
        addrs: Vec<String>,
        client_cfg: Arc<ClientConfig>,
        timeout: Duration,
    ) -> Self {
        let quorum = (addrs.len() / 2) + 1;
        Self::QuorumMtls {
            addrs,
            quorum,
            client_cfg,
            timeout,
        }
    }

    /// Read authoritative highest `(active_generation, highest_counter)` across a majority quorum,
    /// AND automatically perform read-repair on any lagging/rebuilt reachable anchor replica!
    pub fn read(&self) -> Result<AnchorRecord> {
        match self {
            Self::Local(p) => MonotonicAnchor::open(p)?.read(),
            Self::QuorumMtls {
                addrs,
                quorum,
                client_cfg,
                timeout,
            } => {
                let mut ok_recs: Vec<(String, AnchorRecord)> = Vec::new();
                for addr in addrs {
                    if let Ok(raw) =
                        call_mtls_rpc_timeout(addr, client_cfg.clone(), "/v1/anchor/read", &[], *timeout)
                        && let Ok(rec) = bincode::deserialize::<AnchorRecord>(&raw)
                    {
                        ok_recs.push((addr.clone(), rec));
                    }
                }
                anyhow::ensure!(
                    ok_recs.len() >= *quorum,
                    "anchor quorum unavailable on read: got {}/{} (need {})",
                    ok_recs.len(),
                    addrs.len(),
                    quorum
                );
                let mut best = ok_recs[0].1.clone();
                for (_, r) in &ok_recs[1..] {
                    if r.active_generation > best.active_generation {
                        best.active_generation = r.active_generation;
                    }
                    if r.highest_counter > best.highest_counter {
                        best.highest_counter = r.highest_counter;
                        best.last_reserved_digest = r.last_reserved_digest;
                    }
                }
                // Automatic read-repair for any lagging/wiped-and-rebuilt anchor replica!
                if let Ok(sync_bytes) = bincode::serialize(&best) {
                    for (addr, r) in &ok_recs {
                        if r.active_generation < best.active_generation
                            || r.highest_counter < best.highest_counter
                        {
                            let _ = call_mtls_rpc_timeout(
                                addr,
                                client_cfg.clone(),
                                "/v1/anchor/sync-state",
                                &sync_bytes,
                                *timeout,
                            );
                        }
                    }
                }
                Ok(best)
            }
        }
    }

    /// Monotonically advance active generation across a majority quorum.
    pub fn advance_generation(&self) -> Result<u64> {
        match self {
            Self::Local(p) => MonotonicAnchor::open(p)?.advance_generation(),
            Self::QuorumMtls {
                addrs,
                quorum,
                client_cfg,
                timeout,
            } => {
                let target = self.read()?.active_generation + 1;
                let payload = bincode::serialize(&target)?;
                let mut committed = 0usize;
                for addr in addrs {
                    if call_mtls_rpc_timeout(
                        addr,
                        client_cfg.clone(),
                        "/v1/anchor/set-generation",
                        &payload,
                        *timeout,
                    )
                    .is_ok()
                    {
                        committed += 1;
                    }
                }
                anyhow::ensure!(
                    committed >= *quorum,
                    "anchor quorum failed on advance_generation: {committed}/{} (need {quorum})",
                    addrs.len()
                );
                Ok(target)
            }
        }
    }

    /// Enforce active generation fence: fails closed if ANY reachable anchor fences `fencing_token`
    /// OR if fewer than `quorum` anchors confirm!
    pub fn check_fence(&self, fencing_token: u64) -> Result<()> {
        match self {
            Self::Local(p) => MonotonicAnchor::open(p)?.check_fence(fencing_token),
            Self::QuorumMtls {
                addrs,
                quorum,
                client_cfg,
                timeout,
            } => {
                let payload = bincode::serialize(&fencing_token)?;
                let mut approved = 0usize;
                for addr in addrs {
                    match call_mtls_rpc_timeout(
                        addr,
                        client_cfg.clone(),
                        "/v1/anchor/check-fence",
                        &payload,
                        *timeout,
                    ) {
                        Ok(_) => approved += 1,
                        Err(e) if e.to_string().contains("stale writer fenced") => {
                            return Err(e);
                        }
                        Err(_) => {}
                    }
                }
                anyhow::ensure!(
                    approved >= *quorum,
                    "anchor quorum failed on check_fence({fencing_token}): {approved}/{} (need {quorum})",
                    addrs.len()
                );
                Ok(())
            }
        }
    }

    /// Verify local DB counter has not rolled back relative to a majority anchor quorum.
    pub fn verify_not_rolled_back(&self, local_highest_counter: u32) -> Result<()> {
        match self {
            Self::Local(p) => MonotonicAnchor::open(p)?.verify_not_rolled_back(local_highest_counter),
            Self::QuorumMtls {
                addrs,
                quorum,
                client_cfg,
                timeout,
            } => {
                let payload = bincode::serialize(&local_highest_counter)?;
                let mut approved = 0usize;
                for addr in addrs {
                    match call_mtls_rpc_timeout(
                        addr,
                        client_cfg.clone(),
                        "/v1/anchor/verify-not-rolled-back",
                        &payload,
                        *timeout,
                    ) {
                        Ok(_) => approved += 1,
                        Err(e) if e.to_string().contains("rollback detected") => {
                            return Err(e);
                        }
                        Err(_) => {}
                    }
                }
                anyhow::ensure!(
                    approved >= *quorum,
                    "anchor quorum unavailable on rollback check: {approved}/{} (need {quorum})",
                    addrs.len()
                );
                Ok(())
            }
        }
    }

    /// Atomically reserve `(fencing_token, counter, batch_digest)` across a majority anchor quorum.
    pub fn reserve_counter(
        &self,
        fencing_token: u64,
        counter: u32,
        batch_digest: [u8; 32],
    ) -> Result<()> {
        match self {
            Self::Local(p) => {
                MonotonicAnchor::open(p)?.reserve_counter(fencing_token, counter, batch_digest)
            }
            Self::QuorumMtls {
                addrs,
                quorum,
                client_cfg,
                timeout,
            } => {
                let req = ReserveCounterReq {
                    fencing_token,
                    counter,
                    batch_digest,
                };
                let payload = bincode::serialize(&req)?;
                let mut committed = 0usize;
                for addr in addrs {
                    match call_mtls_rpc_timeout(
                        addr,
                        client_cfg.clone(),
                        "/v1/anchor/reserve-counter",
                        &payload,
                        *timeout,
                    ) {
                        Ok(_) => committed += 1,
                        Err(e)
                            if e.to_string().contains("stale writer fenced")
                                || e.to_string().contains("rollback detected")
                                || e.to_string().contains("counter conflict") =>
                        {
                            return Err(e);
                        }
                        Err(_) => {}
                    }
                }
                anyhow::ensure!(
                    committed >= *quorum,
                    "anchor quorum failed on reserve_counter({counter}): {committed}/{} (need {quorum})",
                    addrs.len()
                );
                Ok(())
            }
        }
    }
}

/// Spawn one dedicated external Hybrid-PQ mTLS Monotonic Fencing Authority replica (`--role anchor`).
pub fn spawn_anchor_server(
    bind: &str,
    ca_cert_der: &[u8],
    resolver: Arc<RotatingCertResolver>,
    anchor_path: PathBuf,
    timeout: Duration,
    max_concurrent: usize,
    shutdown: Arc<AtomicBool>,
) -> Result<String> {
    let anchor = Arc::new(Mutex::new(MonotonicAnchor::open(&anchor_path)?));
    let listener = TcpListener::bind(bind)?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?.to_string();
    let server_cfg = build_mtls_server_config_from_der(ca_cert_der, resolver)?;
    let gate = ConcurrencyGate::new(max_concurrent);

    thread::spawn(move || {
        while !shutdown.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((tcp, _)) => {
                    let Some(permit) = gate.try_acquire() else {
                        drop(tcp);
                        continue;
                    };
                    let _ = tcp.set_nonblocking(false);
                    let scfg = server_cfg.clone();
                    let anchor = anchor.clone();
                    thread::spawn(move || {
                        let _permit = permit;
                        let _ = serve_one_mtls_rpc_timeout(tcp, scfg, timeout, move |path, body| {
                            let guard = anchor.lock().unwrap();
                            match path {
                                "/v1/anchor/read" => {
                                    let rec = guard.read()?;
                                    Ok(bincode::serialize(&rec)?)
                                }
                                "/v1/anchor/advance-generation" => {
                                    let new_gen = guard.advance_generation()?;
                                    Ok(bincode::serialize(&new_gen)?)
                                }
                                "/v1/anchor/set-generation" => {
                                    let target: u64 = bincode::deserialize(&body)?;
                                    while guard.read()?.active_generation < target {
                                        let _ = guard.advance_generation()?;
                                    }
                                    Ok(bincode::serialize(&guard.read()?.active_generation)?)
                                }
                                "/v1/anchor/check-fence" => {
                                    let tok: u64 = bincode::deserialize(&body)?;
                                    guard.check_fence(tok)?;
                                    Ok(Vec::new())
                                }
                                "/v1/anchor/verify-not-rolled-back" => {
                                    let local_c: u32 = bincode::deserialize(&body)?;
                                    guard.verify_not_rolled_back(local_c)?;
                                    Ok(Vec::new())
                                }
                                "/v1/anchor/reserve-counter" => {
                                    let req: ReserveCounterReq = bincode::deserialize(&body)?;
                                    guard.reserve_counter(
                                        req.fencing_token,
                                        req.counter,
                                        req.batch_digest,
                                    )?;
                                    Ok(Vec::new())
                                }
                                "/v1/anchor/sync-state" => {
                                    let incoming: AnchorRecord = bincode::deserialize(&body)?;
                                    let updated = guard.sync_high_water(&incoming)?;
                                    Ok(bincode::serialize(&updated)?)
                                }
                                "/v1/health" => Ok(b"OK".to_vec()),
                                other => anyhow::bail!("unknown anchor path {other}"),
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
