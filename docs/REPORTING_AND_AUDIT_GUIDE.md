# Reporting, Compliance Evidence & Security Disclosure Guide — Sovereign Clean Room

This guide provides standardized procedures for **regulatory compliance reporting**, **operational SRE reporting**, and **security/cryptographic vulnerability reporting**.

---

## 1. Regulator & Compliance Reporting (GDPR / HIPAA / OCC / SOC 2)

Every analytical query executed by `sovereign-mesh` generates an immutable `CleanRoomQueryReceipt` persisted to `<data_dir>/cleanroom_audit/<tenant_id>.jsonl` and signed with **Hybrid `Ed25519 (64 B) + NIST FIPS 204 ML-DSA-65 (3,309 B)`**.

### Step 1: Export a Standalone Compliance Audit Bundle
- **Via Operations Console:** Navigate to **Audit & Telemetry** (`http://127.0.0.1:8791/`) and click **Export Regulator JSON Bundle**.
- **Via CLI (Production / Automated Cron):**
  ```bash
  sovereign-mesh ctl export-audit \
    --config deploy/sovereign-mesh.toml \
    --tenant consortium-bank-eu \
    --out ./reports/audit-consortium-bank-eu-$(date +%Y%m%d).json
  ```

### Step 2: Air-Gapped / Third-Party Verification
Regulators, external auditors, or internal risk teams verify the bundle offline without cluster credentials or secret keys:

```bash
sovereign-mesh ctl verify-audit --file ./reports/audit-consortium-bank-eu-20261207.json
```

Verification checks:
1. Both `Ed25519` and `NIST FIPS 204 ML-DSA-65` signatures validate over the canonicalized receipt payload (fixed 6-decimal micro-unit float encoding prevents cross-language JSON drift).
2. Cumulative Differential Privacy spend (`epsilon_charged` / `epsilon_remaining`) never exceeds the tenant's configured `dp_epsilon_total`.
3. Every executed query satisfied `cohort_size >= dp_min_cohort_size`.

### Regulatory Control Mapping

| Receipt / Cluster Artifact | Regulatory Control Evidence |
| --- | --- |
| `ed_signature` (64 B) + `pq_signature` (3,309 B) | Non-repudiation & CNSA 2.0 quantum-resistant audit trail |
| `epsilon_charged`, `epsilon_remaining`, `dp_mechanism` | Mathematical bound on re-identification risk (GDPR Art. 25 / HIPAA Expert Determination) |
| `cohort_size` + `403` refusal logs | $k$-anonymity small-group suppression proof |
| `individual_slots_zeroed == true` (PASTA-3 ACK) | Proof of in-flight row destruction before downstream storage |
| Live `/ui-api/processes` snapshot (`0 FHE Secret Keys` on Gateway) | Proof of zero cloud-operator plaintext access (Schrems II supplementary measure) |

---

## 2. Operational & SRE Reporting

### Metrics Collection
Scrape Prometheus metrics from `GET http://<gateway>:28090/metrics` and import [`deploy/grafana-dashboard.json`](../deploy/grafana-dashboard.json) + [`deploy/prometheus-alerts.yml`](../deploy/prometheus-alerts.yml).

### Monthly / Quarterly Maintenance Report Checklist
Record the following evidence from **Processes & Maintenance** (`http://127.0.0.1:8791/`) or `sovereign-mesh ctl status`:
- Cluster role availability (`9/9` roles online across anchors, custodians, gateway, recipient, source).
- Active FHE key rotation log (`Rotate FHE Key (Live DKG)` manifest version & new `key_id`).
- Hybrid PQ mTLS certificate serial rotation history (`active_cert_serial`).
- Quorum anchor monotonic fencing generation (`active_generation`).
- Online WAL snapshot backup verification (`sovereign-mesh backup` + restore drill hash check).
- Edge device revocation log (`active_devices` vs. revoked devices).

---

## 3. Security Vulnerability & Cryptographic Bug Reporting

If you discover a soundness bug in an AIR constraint (`mesh-zk`), an RLWE/BFV/PASTA-3 flaw (`mesh-fhe`), a DP budget bypass, or an authentication/isolation bug:

1. **Do NOT open a public GitHub issue** for unpatched security vulnerabilities.
2. Submit a private report via GitHub Security Advisories: `https://github.com/justadude75/sovereign-cleanroom/security/advisories/new`.
3. Include:
   - Affected crate, file path, and commit SHA (`git rev-parse HEAD`).
   - Exact reproduction steps or minimal failing Rust/Python test case.
   - Impact classification:
     - **Critical:** Key recovery, plaintext disclosure on gateway, forged STARK acceptance, DP budget bypass.
     - **High:** Cross-tenant `401` bypass, $k$-anonymity `403` bypass, revocation bypass.
     - **Medium:** DoS / resource exhaustion, metadata side-channel, misconfigured default.
4. **Target Response SLA:** Acknowledgment within 48 hours; coordinated fix and advisory publication upon verification.
