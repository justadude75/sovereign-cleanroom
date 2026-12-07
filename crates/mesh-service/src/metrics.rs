//! 24/7 Bounded-Memory `wrk2`-style Intended-Offer-Time SLO Telemetry & Prometheus `/metrics`.
//!
//! Uses fixed-capacity sliding ring buffers (`MAX_SAMPLES = 4096`) to guarantee constant
//! memory usage over continuous long-running production operation while recording exact
//! p50 / p95 / p99 latencies without coordinated omission.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Instant;

const MAX_SAMPLES: usize = 4096;

fn push_bounded(buf: &mut VecDeque<f64>, val: f64) {
    if buf.len() >= MAX_SAMPLES {
        buf.pop_front();
    }
    buf.push_back(val);
}

fn percentile(vals: &VecDeque<f64>, p: f64) -> f64 {
    if vals.is_empty() {
        return 0.0;
    }
    let mut s: Vec<f64> = vals.iter().copied().collect();
    s.sort_by(|a, b| a.total_cmp(b));
    let idx = ((s.len() as f64 - 1.0) * p).round() as usize;
    s[idx.min(s.len() - 1)]
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TelemetrySnapshot {
    pub offers_total: u64,
    pub commits_total: u64,
    pub settlements_total: u64,
    pub pasta_transciphers_total: u64,
    pub refusals_total: u64,
    pub failed_attempts_closed: u64,
    pub fhe_key_rotations: u64,
    pub mtls_cert_rotations: u64,
    pub outbox_pending: u64,
    pub active_fencing_generation: u64,
    pub active_cert_serial: u64,
    pub threshold_mhe_parties: u64,
    pub raw_admission_ms: VecDeque<f64>,
    pub prove_ms: VecDeque<f64>,
    pub gateway_verify_ms: VecDeque<f64>,
    pub offer_to_verified_reply_ms: VecDeque<f64>,
    pub offer_to_recipient_ack_ms: VecDeque<f64>,
    pub pasta_transcipher_ms: VecDeque<f64>,
}

#[derive(Clone)]
pub struct Telemetry {
    inner: Arc<Mutex<TelemetrySnapshot>>,
    started: Instant,
}

impl Default for Telemetry {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(TelemetrySnapshot::default())),
            started: Instant::now(),
        }
    }
}

impl Telemetry {
    pub fn record_admission(&self, ms: f64) {
        let mut g = self.inner.lock().unwrap();
        g.offers_total += 1;
        push_bounded(&mut g.raw_admission_ms, ms);
    }

    pub fn record_prove(&self, ms: f64) {
        let mut g = self.inner.lock().unwrap();
        push_bounded(&mut g.prove_ms, ms);
    }

    pub fn record_commit(&self, verify_ms: f64, offer_to_reply_ms: f64) {
        let mut g = self.inner.lock().unwrap();
        g.commits_total += 1;
        push_bounded(&mut g.gateway_verify_ms, verify_ms);
        push_bounded(&mut g.offer_to_verified_reply_ms, offer_to_reply_ms);
    }

    pub fn record_settlement(&self, offer_to_ack_ms: f64) {
        let mut g = self.inner.lock().unwrap();
        g.settlements_total += 1;
        push_bounded(&mut g.offer_to_recipient_ack_ms, offer_to_ack_ms);
    }

    pub fn record_pasta_transcipher(&self, ms: f64) {
        let mut g = self.inner.lock().unwrap();
        g.pasta_transciphers_total += 1;
        push_bounded(&mut g.pasta_transcipher_ms, ms);
    }

    pub fn record_refusal(&self) {
        self.inner.lock().unwrap().refusals_total += 1;
    }

    pub fn record_failed_closure(&self) {
        self.inner.lock().unwrap().failed_attempts_closed += 1;
    }

    pub fn record_fhe_rotation(&self) {
        self.inner.lock().unwrap().fhe_key_rotations += 1;
    }

    pub fn record_cert_rotation(&self, serial: u64) {
        let mut g = self.inner.lock().unwrap();
        g.mtls_cert_rotations += 1;
        g.active_cert_serial = serial;
    }

    pub fn set_gauges(
        &self,
        outbox_pending: u64,
        fencing_gen: u64,
        cert_serial: u64,
        threshold_parties: u64,
    ) {
        let mut g = self.inner.lock().unwrap();
        g.outbox_pending = outbox_pending;
        g.active_fencing_generation = fencing_gen;
        if cert_serial > 0 {
            g.active_cert_serial = cert_serial;
        }
        g.threshold_mhe_parties = threshold_parties;
    }

    pub fn set_outbox_pending(&self, n: u64) {
        self.inner.lock().unwrap().outbox_pending = n;
    }

    pub fn snapshot(&self) -> TelemetrySnapshot {
        self.inner.lock().unwrap().clone()
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    pub fn to_health_json(&self, role: &str) -> String {
        let s = self.snapshot();
        serde_json::json!({
            "status": "ok",
            "role": role,
            "uptime_secs": self.uptime_secs(),
            "offers_total": s.offers_total,
            "commits_total": s.commits_total,
            "settlements_total": s.settlements_total,
            "pasta_transciphers_total": s.pasta_transciphers_total,
            "outbox_pending": s.outbox_pending,
            "active_fencing_generation": s.active_fencing_generation,
            "active_cert_serial": s.active_cert_serial,
            "threshold_mhe_parties": s.threshold_mhe_parties,
            "prove_p95_ms": percentile(&s.prove_ms, 0.95),
            "verify_p95_ms": percentile(&s.gateway_verify_ms, 0.95),
            "pasta_p95_ms": percentile(&s.pasta_transcipher_ms, 0.95),
            "simd_isa": crate::kms::detected_simd_isa(),
            "rayon_threads": crate::kms::active_rayon_threads(),
            "kms_provider": crate::kms::active_kms_provider().provider_name()
        })
        .to_string()
    }

    pub fn to_prometheus(&self) -> String {
        let s = self.snapshot();
        format!(
            "# HELP smesh_uptime_seconds Process uptime in seconds\n\
             # TYPE smesh_uptime_seconds gauge\n\
             smesh_uptime_seconds {}\n\
             # HELP smesh_offers_total Total cohort offers admitted\n\
             # TYPE smesh_offers_total counter\n\
             smesh_offers_total {}\n\
             # HELP smesh_commits_total Total verified gateway commits\n\
             # TYPE smesh_commits_total counter\n\
             smesh_commits_total {}\n\
             # HELP smesh_settlements_total Total idempotent recipient settlements\n\
             # TYPE smesh_settlements_total counter\n\
             smesh_settlements_total {}\n\
             # HELP smesh_pasta_transciphers_total Total Track 2 PASTA-3 untrusted-gateway transciphers\n\
             # TYPE smesh_pasta_transciphers_total counter\n\
             smesh_pasta_transciphers_total {}\n\
             # HELP smesh_refusals_total Total fail-closed refusals\n\
             # TYPE smesh_refusals_total counter\n\
             smesh_refusals_total {}\n\
             # HELP smesh_failed_attempts_closed_total Failed attempts closed without wedging\n\
             # TYPE smesh_failed_attempts_closed_total counter\n\
             smesh_failed_attempts_closed_total {}\n\
             # HELP smesh_fhe_key_rotations_total Zero-setup FHE key rotations\n\
             # TYPE smesh_fhe_key_rotations_total counter\n\
             smesh_fhe_key_rotations_total {}\n\
             # HELP smesh_mtls_cert_rotations_total Live mTLS certificate rotations\n\
             # TYPE smesh_mtls_cert_rotations_total counter\n\
             smesh_mtls_cert_rotations_total {}\n\
             # HELP smesh_outbox_pending Pending gateway outbox deliveries\n\
             # TYPE smesh_outbox_pending gauge\n\
             smesh_outbox_pending {}\n\
             # HELP smesh_active_fencing_generation Active monotonic fencing generation\n\
             # TYPE smesh_active_fencing_generation gauge\n\
             smesh_active_fencing_generation {}\n\
             # HELP smesh_active_cert_serial Active mTLS workload certificate serial\n\
             # TYPE smesh_active_cert_serial gauge\n\
             smesh_active_cert_serial {}\n\
             # HELP smesh_threshold_mhe_parties Active threshold MHE decryption parties\n\
             # TYPE smesh_threshold_mhe_parties gauge\n\
             smesh_threshold_mhe_parties {}\n\
             # HELP smesh_raw_admission_p95_ms 95th percentile raw durable admission latency (ms)\n\
             # TYPE smesh_raw_admission_p95_ms gauge\n\
             smesh_raw_admission_p95_ms {:.3}\n\
             # HELP smesh_prove_p50_ms 50th percentile 200-source PQ ZK prove latency (ms)\n\
             # TYPE smesh_prove_p50_ms gauge\n\
             smesh_prove_p50_ms {:.3}\n\
             # HELP smesh_prove_p95_ms 95th percentile 200-source PQ ZK prove latency (ms)\n\
             # TYPE smesh_prove_p95_ms gauge\n\
             smesh_prove_p95_ms {:.3}\n\
             # HELP smesh_prove_p99_ms 99th percentile 200-source PQ ZK prove latency (ms)\n\
             # TYPE smesh_prove_p99_ms gauge\n\
             smesh_prove_p99_ms {:.3}\n\
             # HELP smesh_gateway_verify_p95_ms 95th percentile stateless public verify latency (ms)\n\
             # TYPE smesh_gateway_verify_p95_ms gauge\n\
             smesh_gateway_verify_p95_ms {:.3}\n\
             # HELP smesh_offer_to_verified_reply_p95_ms 95th percentile offer-to-verified-reply latency (ms)\n\
             # TYPE smesh_offer_to_verified_reply_p95_ms gauge\n\
             smesh_offer_to_verified_reply_p95_ms {:.3}\n\
             # HELP smesh_pasta_transcipher_p95_ms 95th percentile Track 2 PASTA-3 transcipher latency (ms)\n\
             # TYPE smesh_pasta_transcipher_p95_ms gauge\n\
             smesh_pasta_transcipher_p95_ms {:.3}\n\
             # HELP smesh_hardware_rayon_threads Active parallel prover/FHE worker threads\n\
             # TYPE smesh_hardware_rayon_threads gauge\n\
             smesh_hardware_rayon_threads {}\n\
             # HELP smesh_hardware_info Active CPU SIMD acceleration and KMS provider\n\
             # TYPE smesh_hardware_info gauge\n\
             smesh_hardware_info{{isa=\"{}\",kms_provider=\"{}\"}} 1\n",
            self.uptime_secs(),
            s.offers_total,
            s.commits_total,
            s.settlements_total,
            s.pasta_transciphers_total,
            s.refusals_total,
            s.failed_attempts_closed,
            s.fhe_key_rotations,
            s.mtls_cert_rotations,
            s.outbox_pending,
            s.active_fencing_generation,
            s.active_cert_serial,
            s.threshold_mhe_parties,
            percentile(&s.raw_admission_ms, 0.95),
            percentile(&s.prove_ms, 0.50),
            percentile(&s.prove_ms, 0.95),
            percentile(&s.prove_ms, 0.99),
            percentile(&s.gateway_verify_ms, 0.95),
            percentile(&s.offer_to_verified_reply_ms, 0.95),
            percentile(&s.pasta_transcipher_ms, 0.95),
            crate::kms::active_rayon_threads(),
            crate::kms::detected_simd_isa(),
            crate::kms::active_kms_provider().provider_name(),
        )
    }
}
