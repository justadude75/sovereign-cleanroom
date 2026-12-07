//! Single unified declarative operational configuration (`sovereign-mesh.toml`).
//! Supports single-host consolidated mode (`--role all`) AND full 8-process / multi-container
//! production topology (3x quorum anchor + 3x Shamir threshold custodian + gateway + recipient + source).

use crate::edge_ingest::TenantConfigEntry;
use anyhow::Result;
use mesh_proto::ShapingProfile;
use mesh_zk::SecurityLevel;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MeshConfig {
    pub data_dir: PathBuf,
    pub deployment_tag: u64,
    pub epoch: u32,
    pub security_level: SecurityLevel,
    /// Shamir threshold MHE quorum `threshold_t` of `threshold_n` distributed custodians (default `2` of `3`).
    pub threshold_t: usize,
    pub threshold_n: usize,
    /// Traffic-shaping profile (`BatchCrowd` default or empirically grounded `LoopixPaced`).
    pub shaping_profile: ShapingProfile,
    /// Require 128-bit PQ Zero-Knowledge `PartialDecryptProof` STARKs on every custodian partial decryption.
    pub verify_partial_decrypt_starks: bool,

    /// Local bind addresses for each service role.
    pub anchor_bind: String,
    pub gateway_bind: String,
    pub recipient_bind: String,
    pub source_bind: String,
    pub custodian_bind: String,
    pub metrics_bind: String,
    pub rest_ingest_bind: String,
    pub udp_ingest_bind: String,
    /// Multi-tenant API credentials for isolated REST & UDP edge ingestion.
    pub tenants: Vec<TenantConfigEntry>,

    /// External mTLS Monotonic Fencing Anchor quorum endpoints (1 or 3 endpoints -> majority quorum).
    /// When empty, roles fall back to local external anchor file `<data_dir>/external_anchor/monotonic.json`.
    pub anchor_addrs: Vec<String>,
    /// Distributed Shamir Threshold MHE Custodian mTLS endpoints (ordered for party IDs `1..=threshold_n`).
    pub custodian_addrs: Vec<String>,

    /// Target peer mTLS addresses for Gateway, Recipient, and Source.
    pub gateway_addr: String,
    pub recipient_addr: String,
    pub source_addr: String,

    /// Operational intervals, rotation cadences, and hardened RPC limits.
    pub outbox_drain_interval_ms: u64,
    pub watchdog_interval_ms: u64,
    pub cert_ttl_secs: u64,
    pub cert_rotate_every_secs: u64,
    pub rpc_timeout_secs: u64,
    pub max_concurrent_rpcs: usize,
    pub raw_admission_slo_ms: u64,
    pub e4_verified_reply_slo_ms: u64,
    pub request_lifetime_ms: u64,
}

impl Default for MeshConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("data/production"),
            deployment_tag: 0x534f_5645_5245_4947,
            epoch: 1,
            security_level: SecurityLevel::Prod128,
            threshold_t: 2,
            threshold_n: 3,
            shaping_profile: ShapingProfile::BatchCrowd,
            verify_partial_decrypt_starks: true,
            anchor_bind: "127.0.0.1:28442".to_string(),
            gateway_bind: "127.0.0.1:28443".to_string(),
            recipient_bind: "127.0.0.1:28444".to_string(),
            source_bind: "127.0.0.1:28445".to_string(),
            custodian_bind: "127.0.0.1:28451".to_string(),
            metrics_bind: "127.0.0.1:28090".to_string(),
            rest_ingest_bind: "disabled".to_string(),
            udp_ingest_bind: "disabled".to_string(),
            tenants: vec![
                TenantConfigEntry {
                    tenant_id: "clinical-trial-a".to_string(),
                    api_key: "sk-clinical-a-demo".to_string(),
                    dp_epsilon_total: Some(4.0),
                    dp_min_cohort_size: Some(4),
                },
                TenantConfigEntry {
                    tenant_id: "consortium-bank-eu".to_string(),
                    api_key: "sk-consortium-eu-demo".to_string(),
                    dp_epsilon_total: Some(6.0),
                    dp_min_cohort_size: Some(4),
                },
            ],
            anchor_addrs: vec![
                "127.0.0.1:28442".to_string(),
                "127.0.0.1:28462".to_string(),
                "127.0.0.1:28472".to_string(),
            ],
            custodian_addrs: vec![
                "127.0.0.1:28451".to_string(),
                "127.0.0.1:28452".to_string(),
                "127.0.0.1:28453".to_string(),
            ],
            gateway_addr: "127.0.0.1:28443".to_string(),
            recipient_addr: "127.0.0.1:28444".to_string(),
            source_addr: "127.0.0.1:28445".to_string(),
            outbox_drain_interval_ms: 1_500,
            watchdog_interval_ms: 5_000,
            cert_ttl_secs: 3600,
            cert_rotate_every_secs: 1800,
            rpc_timeout_secs: 30,
            max_concurrent_rpcs: 64,
            raw_admission_slo_ms: 2_000,
            e4_verified_reply_slo_ms: 5_000,
            request_lifetime_ms: 900_000,
        }
    }
}

impl MeshConfig {
    pub fn validate(&self) -> Result<()> {
        anyhow::ensure!(self.epoch >= 1, "epoch must be >= 1");
        anyhow::ensure!(
            self.threshold_t >= 2 && self.threshold_t <= self.threshold_n && self.threshold_n <= 16,
            "Shamir threshold_t ({}) and threshold_n ({}) must satisfy 2 <= t <= n <= 16",
            self.threshold_t,
            self.threshold_n
        );
        self.shaping_profile.validate()?;
        anyhow::ensure!(self.cert_ttl_secs >= 60, "cert_ttl_secs must be >= 60");
        anyhow::ensure!(
            self.cert_rotate_every_secs >= 10,
            "cert_rotate_every_secs must be >= 10"
        );
        anyhow::ensure!(
            self.outbox_drain_interval_ms >= 50,
            "outbox_drain_interval_ms must be >= 50"
        );
        anyhow::ensure!(
            self.max_concurrent_rpcs >= 1 && self.max_concurrent_rpcs <= 4096,
            "max_concurrent_rpcs must be in 1..=4096"
        );
        Ok(())
    }

    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        self.validate()?;
        if let Some(parent) = path.as_ref().parent() {
            std::fs::create_dir_all(parent)?;
        }
        let s = toml::to_string_pretty(self)?;
        std::fs::write(path, s)?;
        Ok(())
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let s = std::fs::read_to_string(path)?;
        let cfg: Self = toml::from_str(&s)?;
        cfg.validate()?;
        Ok(cfg)
    }
}
