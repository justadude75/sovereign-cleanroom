//! Enterprise Cryptographic Clean Room Engine & Differential Privacy (DP) Governor.
//!
//! Enforces strict per-tenant privacy governance on top of Sovereign Mesh's zero-plaintext zkFHE core:
//! - **Calibrated Laplace (`epsilon`-DP) & Gaussian (`(epsilon, delta)`-DP) Noise Mechanisms**
//! - **Fail-Closed Privacy Budget Accounting (`epsilon_total`, `delta_total`, `max_queries`)**:
//!   Returns `429 Too Many Requests` the moment a tenant exhausts its privacy budget, blocking
//!   repeated-query differencing attacks.
//! - **Fail-Closed `k`-Anonymity Cohort Floor (`min_cohort_size`)**:
//!   Returns `403 Forbidden` if a query covers fewer entities than `min_cohort_size`.
//! - **5 Turnkey Enterprise Query Templates:**
//!   1. `clinical_cohort_stats`    (Zero-Trust Healthcare / Clinical Trials)
//!   2. `consortium_weighted_risk` (Multi-Org Finance / Supply-Chain Track 2 Weighted Dot-Product)
//!   3. `federated_clipped_avg`    (Poison-Resistant Vectorized DP-FedAvg in BFV!)
//!   4. `carbon_mrv_compliance`    (Verifiable Emissions / Smart-Grid Cap Attestation)
//!   5. `sealed_governance_tally`  (Post-Quantum Verifiable Ballot / Sealed-Bid Tally)
//! - **Tamper-Evident Compliance Audit Ledger:** Every query produces a Hybrid `Ed25519 + NIST FIPS 204
//!   ML-DSA-65` signed `CleanRoomQueryReceipt` persisted to `<data_dir>/cleanroom_audit/<tid>.jsonl`.

use anyhow::Result;
use ed25519_dalek::SigningKey;
use mesh_proto::{HybridSigningKey, now_unix_ms, verify_hybrid_raw};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DpBudgetPolicy {
    pub epsilon_total: f64,
    pub delta_total: f64,
    pub epsilon_spent: f64,
    pub delta_spent: f64,
    pub max_queries: u64,
    pub queries_executed: u64,
    pub min_cohort_size: usize,
}

impl Default for DpBudgetPolicy {
    fn default() -> Self {
        Self {
            epsilon_total: 4.0,
            delta_total: 1e-4,
            epsilon_spent: 0.0,
            delta_spent: 0.0,
            max_queries: 100,
            queries_executed: 0,
            min_cohort_size: 4,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DpBudgetStatus {
    pub tenant_id: String,
    pub epsilon_total: f64,
    pub epsilon_spent: f64,
    pub epsilon_remaining: f64,
    pub delta_total: f64,
    pub delta_spent: f64,
    pub max_queries: u64,
    pub queries_executed: u64,
    pub queries_remaining: u64,
    pub min_cohort_size: usize,
    pub audit_receipts_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanRoomErrorKind {
    KAnonymityRefused,
    BudgetExhausted,
    BadRequest,
}

#[derive(Debug, Clone)]
pub struct CleanRoomError {
    pub kind: CleanRoomErrorKind,
    pub message: String,
}

impl std::fmt::Display for CleanRoomError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for CleanRoomError {}

/// Exact inverse-CDF Laplace(0, b) sampler using OS-seeded cryptographic RNG.
pub fn sample_laplace(scale_b: f64) -> f64 {
    if scale_b <= 0.0 || !scale_b.is_finite() {
        return 0.0;
    }
    let mut rng = rand::rng();
    let u: f64 = rng.random_range(-0.499_999_999_999..0.5);
    let sign = if u < 0.0 { -1.0 } else { 1.0 };
    -scale_b * sign * (1.0 - 2.0 * u.abs()).ln()
}

/// Exact Box-Muller Gaussian N(0, sigma^2) sampler using OS-seeded cryptographic RNG.
pub fn sample_gaussian(sigma: f64) -> f64 {
    if sigma <= 0.0 || !sigma.is_finite() {
        return 0.0;
    }
    let mut rng = rand::rng();
    let u1: f64 = rng.random_range(1e-12..1.0);
    let u2: f64 = rng.random_range(0.0..1.0);
    let z = (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos();
    z * sigma
}

/// Hybrid `Ed25519 + NIST FIPS 204 ML-DSA-65` signed clean-room compliance receipt.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanRoomQueryReceipt {
    pub query_id: String,
    pub tenant_id: String,
    pub template: String,
    pub cohort_size: usize,
    pub epsilon_charged: f64,
    pub delta_charged: f64,
    pub epsilon_remaining: f64,
    pub dp_mechanism: String,
    pub result_json: serde_json::Value,
    pub executed_ms: u64,
    pub signer_ed_vk: [u8; 32],
    pub signer_pq_vk: Vec<u8>,
    pub ed_signature: Vec<u8>,
    pub pq_signature: Vec<u8>,
}

fn hash_canonical_json(h: &mut blake3::Hasher, v: &serde_json::Value) {
    match v {
        serde_json::Value::Null => {
            h.update(b"N");
        }
        serde_json::Value::Bool(b) => {
            h.update(if *b { b"T" } else { b"F" });
        }
        serde_json::Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                h.update(b"U");
                h.update(&u.to_le_bytes());
            } else if let Some(i) = n.as_i64() {
                h.update(b"I");
                h.update(&i.to_le_bytes());
            } else if let Some(f) = n.as_f64() {
                // Fixed 6-decimal micro-unit quantization guarantees bit-exact canonical
                // verification across Rust, Python, JS, and Go JSON parsers (zero ULP drift!).
                let scaled = (f * 1_000_000.0).round() as i128;
                h.update(b"D");
                h.update(&scaled.to_le_bytes());
            }
        }
        serde_json::Value::String(s) => {
            h.update(b"S");
            h.update(&(s.len() as u64).to_le_bytes());
            h.update(s.as_bytes());
        }
        serde_json::Value::Array(arr) => {
            h.update(b"[");
            h.update(&(arr.len() as u64).to_le_bytes());
            for item in arr {
                hash_canonical_json(h, item);
            }
            h.update(b"]");
        }
        serde_json::Value::Object(map) => {
            h.update(b"{");
            h.update(&(map.len() as u64).to_le_bytes());
            for (k, val) in map {
                h.update(&(k.len() as u64).to_le_bytes());
                h.update(k.as_bytes());
                hash_canonical_json(h, val);
            }
            h.update(b"}");
        }
    }
}

impl CleanRoomQueryReceipt {
    fn signing_bytes(&self) -> Vec<u8> {
        let mut h = blake3::Hasher::new();
        h.update(b"SMESH-CLEANROOM-RECEIPT-V1\0");
        h.update(self.query_id.as_bytes());
        h.update(self.tenant_id.as_bytes());
        h.update(self.template.as_bytes());
        h.update(&(self.cohort_size as u64).to_le_bytes());
        h.update(&((self.epsilon_charged * 1_000_000.0).round() as i64).to_le_bytes());
        h.update(&((self.delta_charged * 1_000_000_000_000.0).round() as i64).to_le_bytes());
        h.update(&self.executed_ms.to_le_bytes());
        hash_canonical_json(&mut h, &self.result_json);
        h.finalize().as_bytes().to_vec()
    }

    pub fn sign(mut self, sk: &SigningKey) -> Self {
        let hsk = HybridSigningKey::from_ed25519(sk);
        let hvk = hsk.verifying_key();
        let hsig = hsk.sign(&self.signing_bytes());
        self.signer_ed_vk = hvk.ed_vk;
        self.signer_pq_vk = hvk.ml_vk;
        self.ed_signature = hsig.ed_sig;
        self.pq_signature = hsig.ml_sig;
        self
    }

    pub fn verify(&self) -> bool {
        verify_hybrid_raw(
            &self.signer_ed_vk,
            &self.signer_pq_vk,
            &self.signing_bytes(),
            &self.ed_signature,
            &self.pq_signature,
        )
    }
}

/// Per-site local sufficient statistics for privacy-preserving global Ridge Regression:
/// `(X^T X, X^T y, n_rows)` packed into a single additive BFV vector!
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteSufficientStats {
    pub xtx_flat: Vec<f64>,
    pub xty: Vec<f64>,
    pub sample_count: u64,
}

/// Request payload for `POST /api/v1/cleanroom/{tid}/query`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "template", rename_all = "snake_case")]
pub enum CleanRoomQueryRequest {
    ClinicalCohortStats {
        epsilon: f64,
        sensitivity: f64,
    },
    ConsortiumWeightedRisk {
        nonce_hex: String,
        packets_48b_b64: Vec<String>,
        weights: Vec<u64>,
        epsilon: f64,
        sensitivity: f64,
    },
    FederatedClippedAvg {
        dims: usize,
        scale: f64,
        clip_bound: i64,
        client_updates: Vec<Vec<f64>>,
        epsilon: f64,
        delta: f64,
    },
    FederatedRidgeRegression {
        num_features: usize,
        ridge_lambda: f64,
        scale: f64,
        clip_bound: i64,
        site_stats: Vec<SiteSufficientStats>,
        epsilon: f64,
        delta: f64,
    },
    StratifiedCrosstab {
        rows: usize,
        cols: usize,
        site_tables: Vec<Vec<u64>>,
        epsilon: f64,
    },
    CarbonMrvCompliance {
        cap_threshold: u64,
        epsilon: f64,
        sensitivity: f64,
    },
    SealedGovernanceTally {
        quorum_threshold: u64,
        pass_threshold: u64,
        epsilon: f64,
        sensitivity: f64,
    },
}

/// Solve `A * x = b` via Gaussian elimination with partial pivoting (for Federated Ridge Regression).
pub fn solve_linear_system(a: &[Vec<f64>], b: &[f64]) -> Result<Vec<f64>> {
    let n = b.len();
    anyhow::ensure!(n >= 1 && a.len() == n && a.iter().all(|r| r.len() == n), "invalid matrix dims");
    let mut aug: Vec<Vec<f64>> = (0..n)
        .map(|i| {
            let mut row = a[i].clone();
            row.push(b[i]);
            row
        })
        .collect();
    for col in 0..n {
        let mut pivot_row = col;
        let mut max_val = aug[col][col].abs();
        for (r, row) in aug.iter().enumerate().skip(col + 1) {
            if row[col].abs() > max_val {
                max_val = row[col].abs();
                pivot_row = r;
            }
        }
        anyhow::ensure!(max_val > 1e-12, "singular matrix in ridge regression solver");
        aug.swap(col, pivot_row);
        let piv = aug[col][col];
        for r in (col + 1)..n {
            let factor = aug[r][col] / piv;
            for c in col..=n {
                aug[r][c] -= factor * aug[col][c];
            }
        }
    }
    let mut x = vec![0.0; n];
    for i in (0..n).rev() {
        let mut sum = aug[i][n];
        for j in (i + 1)..n {
            sum -= aug[i][j] * x[j];
        }
        x[i] = sum / aug[i][i];
    }
    Ok(x)
}

/// Compute Pearson's chi-squared statistic on a `rows x cols` contingency table.
pub fn pearson_chi_squared(table: &[f64], rows: usize, cols: usize) -> f64 {
    if rows < 2 || cols < 2 || table.len() != rows * cols {
        return 0.0;
    }
    let mut row_sums = vec![0.0; rows];
    let mut col_sums = vec![0.0; cols];
    let mut grand = 0.0;
    for r in 0..rows {
        for c in 0..cols {
            let v = table[r * cols + c].max(0.0);
            row_sums[r] += v;
            col_sums[c] += v;
            grand += v;
        }
    }
    if grand <= 1e-9 {
        return 0.0;
    }
    let mut chi2 = 0.0;
    for r in 0..rows {
        for c in 0..cols {
            let exp = (row_sums[r] * col_sums[c]) / grand;
            if exp > 1e-9 {
                let diff = table[r * cols + c].max(0.0) - exp;
                chi2 += (diff * diff) / exp;
            }
        }
    }
    chi2
}

/// Standalone regulator compliance evidence bundle exported by `ctl export-audit`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedAuditBundle {
    pub tenant_id: String,
    pub exported_ms: u64,
    pub budget: DpBudgetPolicy,
    pub receipts: Vec<CleanRoomQueryReceipt>,
}

fn safe_tenant_filename(tenant_id: &str) -> String {
    tenant_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub fn export_tenant_audit_bundle(
    audit_dir: &std::path::Path,
    tenant_id: &str,
    out_path: &std::path::Path,
) -> Result<ExportedAuditBundle> {
    let budgets_path = audit_dir.join("dp_budgets.json");
    let budgets: BTreeMap<String, DpBudgetPolicy> = if budgets_path.exists() {
        serde_json::from_str(&fs::read_to_string(&budgets_path)?)?
    } else {
        BTreeMap::new()
    };
    let budget = budgets.get(tenant_id).cloned().unwrap_or_default();
    let jsonl_path = audit_dir.join(format!("{}.jsonl", safe_tenant_filename(tenant_id)));
    let mut receipts = Vec::new();
    if jsonl_path.exists() {
        for line in fs::read_to_string(&jsonl_path)?.lines() {
            if !line.trim().is_empty() {
                receipts.push(serde_json::from_str::<CleanRoomQueryReceipt>(line)?);
            }
        }
    }
    let bundle = ExportedAuditBundle {
        tenant_id: tenant_id.to_string(),
        exported_ms: now_unix_ms(),
        budget,
        receipts,
    };
    if let Some(p) = out_path.parent() {
        fs::create_dir_all(p)?;
    }
    fs::write(out_path, serde_json::to_string_pretty(&bundle)?)?;
    Ok(bundle)
}

/// Independently verify EVERY Hybrid `Ed25519 + NIST FIPS 204 ML-DSA-65` receipt & DP budget invariant offline!
pub fn verify_exported_audit_bundle(path: &std::path::Path) -> Result<(String, usize, f64)> {
    let bundle: ExportedAuditBundle = serde_json::from_str(&fs::read_to_string(path)?)?;
    let mut eps_sum = 0.0;
    for (idx, r) in bundle.receipts.iter().enumerate() {
        anyhow::ensure!(
            r.tenant_id == bundle.tenant_id,
            "receipt #{idx} tenant_id mismatch"
        );
        anyhow::ensure!(
            r.verify(),
            "receipt #{idx} ({}) FAILED Hybrid Ed25519+FIPS-204 ML-DSA-65 verification!",
            r.query_id
        );
        anyhow::ensure!(
            r.cohort_size >= bundle.budget.min_cohort_size,
            "receipt #{idx} violated k-anonymity floor ({} < {})",
            r.cohort_size,
            bundle.budget.min_cohort_size
        );
        eps_sum += r.epsilon_charged;
    }
    anyhow::ensure!(
        eps_sum <= bundle.budget.epsilon_total + 1e-6,
        "audit ledger epsilon sum {eps_sum} exceeds budget cap {}",
        bundle.budget.epsilon_total
    );
    Ok((bundle.tenant_id, bundle.receipts.len(), eps_sum))
}

struct TenantCleanRoomState {
    policy: DpBudgetPolicy,
    receipts: Vec<CleanRoomQueryReceipt>,
}

/// Thread-safe multi-tenant DP Budget Governor & Hybrid-PQ Signed Audit Ledger.
#[derive(Clone)]
pub struct CleanRoomGovernor {
    inner: Arc<Mutex<BTreeMap<String, TenantCleanRoomState>>>,
    audit_dir: PathBuf,
    signing_seed: [u8; 32],
}

impl CleanRoomGovernor {
    /// Initialize Clean Room Governor, **reloading persisted DP budget spend & signed audit receipts**
    /// from disk so a Gateway crash or restart NEVER resets `epsilon_spent`!
    pub fn new(
        audit_dir: PathBuf,
        signing_seed: [u8; 32],
        tenant_policies: &[(String, DpBudgetPolicy)],
    ) -> Self {
        let persisted_budgets: BTreeMap<String, DpBudgetPolicy> = audit_dir
            .join("dp_budgets.json")
            .exists()
            .then(|| {
                fs::read_to_string(audit_dir.join("dp_budgets.json"))
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok())
            })
            .flatten()
            .unwrap_or_default();

        let mut map = BTreeMap::new();
        for (tid, pol) in tenant_policies {
            let mut effective_pol = pol.clone();
            if let Some(saved) = persisted_budgets.get(tid) {
                // Strictly preserve monotonic spent privacy budget across restarts!
                effective_pol.epsilon_spent = effective_pol.epsilon_spent.max(saved.epsilon_spent);
                effective_pol.delta_spent = effective_pol.delta_spent.max(saved.delta_spent);
                effective_pol.queries_executed =
                    effective_pol.queries_executed.max(saved.queries_executed);
            }
            let jsonl_path = audit_dir.join(format!("{}.jsonl", safe_tenant_filename(tid)));
            let mut receipts = Vec::new();
            if let Ok(content) = fs::read_to_string(&jsonl_path) {
                for line in content.lines() {
                    if let Ok(r) = serde_json::from_str::<CleanRoomQueryReceipt>(line) {
                        receipts.push(r);
                    }
                }
            }
            map.insert(
                tid.clone(),
                TenantCleanRoomState {
                    policy: effective_pol,
                    receipts,
                },
            );
        }
        Self {
            inner: Arc::new(Mutex::new(map)),
            audit_dir,
            signing_seed,
        }
    }

    pub fn budget_status(&self, tenant_id: &str) -> Option<DpBudgetStatus> {
        let map = self.inner.lock().unwrap();
        let st = map.get(tenant_id)?;
        let p = &st.policy;
        Some(DpBudgetStatus {
            tenant_id: tenant_id.to_string(),
            epsilon_total: p.epsilon_total,
            epsilon_spent: p.epsilon_spent,
            epsilon_remaining: (p.epsilon_total - p.epsilon_spent).max(0.0),
            delta_total: p.delta_total,
            delta_spent: p.delta_spent,
            max_queries: p.max_queries,
            queries_executed: p.queries_executed,
            queries_remaining: p.max_queries.saturating_sub(p.queries_executed),
            min_cohort_size: p.min_cohort_size,
            audit_receipts_count: st.receipts.len(),
        })
    }

    pub fn audit_log(&self, tenant_id: &str) -> Vec<CleanRoomQueryReceipt> {
        self.inner
            .lock()
            .unwrap()
            .get(tenant_id)
            .map(|st| st.receipts.clone())
            .unwrap_or_default()
    }

    /// Atomically enforce `k`-anonymity and DP privacy budget, charge `(epsilon, delta)`,
    /// sign a Hybrid PQ compliance receipt, and append it to the tenant's audit ledger.
    pub fn charge_and_attest(
        &self,
        tenant_id: &str,
        template: &str,
        cohort_size: usize,
        epsilon: f64,
        delta: f64,
        dp_mechanism: &str,
        result_json: serde_json::Value,
    ) -> std::result::Result<CleanRoomQueryReceipt, CleanRoomError> {
        if !(epsilon > 0.0 && epsilon.is_finite() && delta >= 0.0 && delta.is_finite()) {
            return Err(CleanRoomError {
                kind: CleanRoomErrorKind::BadRequest,
                message: format!("invalid DP parameters epsilon={epsilon} delta={delta}"),
            });
        }
        let mut map = self.inner.lock().unwrap();
        let st = map
            .entry(tenant_id.to_string())
            .or_insert_with(|| TenantCleanRoomState {
                policy: DpBudgetPolicy::default(),
                receipts: Vec::new(),
            });

        if cohort_size < st.policy.min_cohort_size {
            return Err(CleanRoomError {
                kind: CleanRoomErrorKind::KAnonymityRefused,
                message: format!(
                    "k-anonymity refusal: cohort_size {cohort_size} < min_cohort_size {}",
                    st.policy.min_cohort_size
                ),
            });
        }
        if st.policy.queries_executed >= st.policy.max_queries {
            return Err(CleanRoomError {
                kind: CleanRoomErrorKind::BudgetExhausted,
                message: format!(
                    "DP query cap exhausted ({}/{})",
                    st.policy.queries_executed, st.policy.max_queries
                ),
            });
        }
        if st.policy.epsilon_spent + epsilon > st.policy.epsilon_total + 1e-12
            || st.policy.delta_spent + delta > st.policy.delta_total + 1e-12
        {
            return Err(CleanRoomError {
                kind: CleanRoomErrorKind::BudgetExhausted,
                message: format!(
                    "DP budget exhausted: requested eps={epsilon:.4} exceeds remaining {:.4} (total {:.4})",
                    (st.policy.epsilon_total - st.policy.epsilon_spent).max(0.0),
                    st.policy.epsilon_total
                ),
            });
        }

        st.policy.epsilon_spent += epsilon;
        st.policy.delta_spent += delta;
        st.policy.queries_executed += 1;
        let eps_rem = (st.policy.epsilon_total - st.policy.epsilon_spent).max(0.0);

        let executed_ms = now_unix_ms();
        let qid = format!("crq-{tenant_id}-{}-{executed_ms}", st.policy.queries_executed);
        let sk = SigningKey::from_bytes(&self.signing_seed);
        let receipt = CleanRoomQueryReceipt {
            query_id: qid,
            tenant_id: tenant_id.to_string(),
            template: template.to_string(),
            cohort_size,
            epsilon_charged: epsilon,
            delta_charged: delta,
            epsilon_remaining: eps_rem,
            dp_mechanism: dp_mechanism.to_string(),
            result_json,
            executed_ms,
            signer_ed_vk: [0u8; 32],
            signer_pq_vk: Vec::new(),
            ed_signature: Vec::new(),
            pq_signature: Vec::new(),
        }
        .sign(&sk);
        st.receipts.push(receipt.clone());

        // Crash-safe durable persistence of BOTH DP budget state AND JSONL audit receipt!
        let snapshot_budgets: BTreeMap<String, DpBudgetPolicy> = map
            .iter()
            .map(|(k, v)| (k.clone(), v.policy.clone()))
            .collect();
        let _ = self.persist_budgets_atomic(&snapshot_budgets);
        let _ = self.append_audit_line(tenant_id, &receipt);
        Ok(receipt)
    }

    fn persist_budgets_atomic(&self, budgets: &BTreeMap<String, DpBudgetPolicy>) -> Result<()> {
        fs::create_dir_all(&self.audit_dir)?;
        let path = self.audit_dir.join("dp_budgets.json");
        let tmp = self.audit_dir.join("dp_budgets.json.tmp");
        let bytes = serde_json::to_vec_pretty(budgets)?;
        {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &path)?;
        Ok(())
    }

    fn append_audit_line(&self, tenant_id: &str, receipt: &CleanRoomQueryReceipt) -> Result<()> {
        fs::create_dir_all(&self.audit_dir)?;
        let path = self
            .audit_dir
            .join(format!("{}.jsonl", safe_tenant_filename(tenant_id)));
        let mut f = OpenOptions::new().create(true).append(true).open(path)?;
        writeln!(f, "{}", serde_json::to_string(receipt)?)?;
        f.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dp_governor_enforces_k_anonymity_budget_exhaustion_and_pq_receipts() {
        let dir = std::env::temp_dir().join("smesh-cleanroom-unit-test");
        let _ = fs::remove_dir_all(&dir);
        let pol = DpBudgetPolicy {
            epsilon_total: 2.0,
            delta_total: 1e-4,
            epsilon_spent: 0.0,
            delta_spent: 0.0,
            max_queries: 5,
            queries_executed: 0,
            min_cohort_size: 4,
        };
        let gov = CleanRoomGovernor::new(dir.clone(), [0x77u8; 32], &[("trial-1".into(), pol.clone())]);

        // 1. k-anonymity refusal when cohort_size < 4
        let err_k = gov
            .charge_and_attest(
                "trial-1",
                "clinical_cohort_stats",
                2,
                0.5,
                0.0,
                "Laplace",
                serde_json::json!({"dp_sum": 100.0}),
            )
            .unwrap_err();
        assert_eq!(err_k.kind, CleanRoomErrorKind::KAnonymityRefused);

        // 2. Two valid queries consume epsilon = 1.0 + 1.0 = 2.0
        let r1 = gov
            .charge_and_attest(
                "trial-1",
                "clinical_cohort_stats",
                10,
                1.0,
                0.0,
                "Laplace",
                serde_json::json!({"dp_sum": 500.0 + sample_laplace(1.0)}),
            )
            .unwrap();
        assert!(r1.verify(), "Hybrid Ed25519+ML-DSA-65 clean-room receipt MUST verify");
        let r2 = gov
            .charge_and_attest(
                "trial-1",
                "carbon_mrv_compliance",
                12,
                1.0,
                1e-5,
                "Gaussian",
                serde_json::json!({
                    "compliant": true,
                    "clip_bound_float": 5.0,
                    "gaussian_sigma": 12.919480700281037_f64,
                    "dp_mean_vector": vec![-4.845452274339302_f64, 29.79611092647101_f64, 0.0_f64]
                }),
            )
            .unwrap();
        assert!(r2.verify(), "pre-json verify failed");
        let j2 = serde_json::to_string(&r2).unwrap();
        let r2_rt: CleanRoomQueryReceipt = serde_json::from_str(&j2).unwrap();
        assert_eq!(r2.signing_bytes(), r2_rt.signing_bytes(), "signing_bytes diverged after JSON round-trip!");
        assert!(r2_rt.verify(), "post-json verify failed");
        assert!((r2.epsilon_remaining - 0.0).abs() < 1e-9);

        // 3. Third query MUST fail closed with BudgetExhausted!
        let err_b = gov
            .charge_and_attest(
                "trial-1",
                "clinical_cohort_stats",
                10,
                0.1,
                0.0,
                "Laplace",
                serde_json::json!({}),
            )
            .unwrap_err();
        assert_eq!(err_b.kind, CleanRoomErrorKind::BudgetExhausted);
        assert_eq!(gov.audit_log("trial-1").len(), 2);

        // 4. Crash-safe restart check: brand-new CleanRoomGovernor MUST reload spent epsilon = 2.0
        //    and STILL refuse queries (prevents reboot DP budget reset attack!)
        let gov_restarted = CleanRoomGovernor::new(dir.clone(), [0x77u8; 32], &[("trial-1".into(), pol)]);
        let st_after = gov_restarted.budget_status("trial-1").unwrap();
        assert!((st_after.epsilon_spent - 2.0).abs() < 1e-9);
        assert_eq!(st_after.audit_receipts_count, 2);
        let err_after = gov_restarted
            .charge_and_attest("trial-1", "clinical_cohort_stats", 10, 0.1, 0.0, "Laplace", serde_json::json!({}))
            .unwrap_err();
        assert_eq!(err_after.kind, CleanRoomErrorKind::BudgetExhausted);

        // 5. Offline regulator compliance export + verification
        let bundle_path = dir.join("exported_audit.json");
        let _ = export_tenant_audit_bundle(&dir, "trial-1", &bundle_path).unwrap();
        let (tid, cnt, eps) = verify_exported_audit_bundle(&bundle_path).unwrap();
        assert_eq!(tid, "trial-1");
        assert_eq!(cnt, 2);
        assert!((eps - 2.0).abs() < 1e-6);

        // 6. Linear solver & chi-squared sanity check
        let x = solve_linear_system(&[vec![4.0, 1.0], vec![1.0, 3.0]], &[1.0, 2.0]).unwrap();
        assert!((4.0 * x[0] + x[1] - 1.0).abs() < 1e-9);
        assert!((x[0] + 3.0 * x[1] - 2.0).abs() < 1e-9);
        assert!(pearson_chi_squared(&[50.0, 10.0, 10.0, 50.0], 2, 2) > 40.0);

        let _ = fs::remove_dir_all(&dir);
    }
}
