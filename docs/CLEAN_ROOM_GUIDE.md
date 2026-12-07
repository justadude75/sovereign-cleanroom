# Sovereign Mesh — Enterprise Cryptographic Clean Room Guide

Sovereign Mesh operates as a **zero-hardware-trust, post-quantum Cryptographic Clean Room** where an untrusted cloud operator runs `--role gateway`, participating organizations run isolated `--role custodian` and `--role anchor` containers, and analysts query differentially private, hybrid-PQ-attested aggregates over standard HTTPS/REST.

---

## 1. Multi-Party Deployment Topology

| Party / Organization | Service Role(s) | Secrets Held |
| --- | --- | --- |
| **Cloud Clean-Room Operator** | `--role gateway` | **ZERO** FHE secret keys, **ZERO** sensor encryption keys; verifies public PQ STARKs, evaluates Track 2 PASTA-3 + Galois collapse, enforces DP budgets & bearer tokens. |
| **Data Custodians (Org A, B, C)** | `--role custodian --custodian-id 1..3` + `--role anchor --anchor-id 1..3` | Only their own `2-of-3` dealerless DKG RLWE share (no party ever sees joint `s`). Generates 128-bit PQ `PartialDecryptProof` STARKs (`17.4 ms` verify). |
| **Analytics Portal** | `--role recipient` | **ZERO** FHE secret keys; verifies custodian PQ STARKs & automatically fails over around Byzantine custodians. |
| **Data Contributors / Edge Fleets** | `--role source` or `mesh-edge` C-FFI / LoRaWAN SDK | Only their own `Ascon-AEAD128` (`124 B`) or `PASTA-3` (`48 B`) device keys. |

### Master Key Custody (`kms.rs`)
Production deployments resolve the 256-bit at-rest KEK in priority order:
1. `SMESH_MASTER_KEY_HEX` — Kubernetes Secret / Vault Agent / Cloud KMS init-container injection
2. `SMESH_KMS_EXEC_CMD` — Pluggable external KMS/HSM CLI envelope bridge (`aws kms`, `az keyvault`, `gcloud kms`, `vault transit`, or PKCS#11 HSM wrapper using JSON `{"action":"wrap"|"unwrap","payload_hex":"..."}`)
3. `SMESH_MASTER_KEY_FILE` — Dedicated HSM-mounted tmpfs key file
4. **Windows DPAPI** (`.master.dpapi`) on Windows hosts

---

## 2. Clean Room REST API Reference (`rest_ingest_bind`)

All tenant & clean-room routes require `Authorization: Bearer <tenant_api_key>` verified in constant time against BLAKE3 hashes. Cross-tenant requests return **`401 Unauthorized`**.

### Budget & Compliance Audit Endpoints
- `GET /api/v1/cleanroom/{tid}/budget` — Returns `epsilon_total`, `epsilon_spent`, `epsilon_remaining`, `delta_total`, `queries_remaining`, `min_cohort_size`, and `audit_receipts_count`.
- `GET /api/v1/cleanroom/{tid}/audit` — Returns the tenant's full tamper-evident audit ledger of Hybrid `Ed25519 + NIST FIPS 204 ML-DSA-65` signed `CleanRoomQueryReceipt` objects (also persisted to `<data_dir>/cleanroom_audit/<tid>.jsonl`).

### Query Execution (`POST /api/v1/cleanroom/{tid}/query`)

Fail-closed privacy guarantees enforced on every query:
- **`403 Forbidden`:** `k`-anonymity refusal if `cohort_size < min_cohort_size`.
- **`429 Too Many Requests`:** DP privacy budget exhausted (`epsilon_spent + epsilon > epsilon_total` or `queries_executed >= max_queries`), blocking repeated-query differencing attacks.

#### Supported Query Templates

1. **Clinical Trial & Healthcare Cohort Stats (`clinical_cohort_stats`)**
```json
{
  "template": "clinical_cohort_stats",
  "epsilon": 1.0,
  "sensitivity": 100.0
}
```
Returns Laplace-calibrated `dp_sum`, `dp_mean`, `variance`, `std_dev`, and `dp_histogram` (8 log-scale buckets) + Hybrid PQ signed receipt.

2. **Multi-Org Financial / Supply-Chain Risk Scoring (`consortium_weighted_risk`)**
```json
{
  "template": "consortium_weighted_risk",
  "nonce_hex": "<32-hex-chars>",
  "packets_48b_b64": ["<base64-48B-frame>", "..."],
  "weights": [3, 5, 2, 7, 1, 4],
  "epsilon": 1.0,
  "sensitivity": 50.0
}
```
Executes full 4-round PASTA-3 transciphering + BFV Galois encrypted weighted dot-product (`sum(w_s * v_s) mod 65537`) with `individual_slots_zeroed == true`, plus Laplace DP calibration.

3. **Poison-Resistant Vectorized Federated Learning (`federated_clipped_avg`)**
```json
{
  "template": "federated_clipped_avg",
  "dims": 16,
  "scale": 1000.0,
  "clip_bound": 5000,
  "client_updates": [[1.0, ...], [0.5, ...], ...],
  "epsilon": 1.5,
  "delta": 1e-5
}
```
Enforces $L_\infty$ coordinate clipping (`[-clip_bound/scale, +clip_bound/scale]`) to block gradient-poisoning clients, encrypts each client's vector under the active dealerless DKG public key, sums homomorphically, decrypts via 2-of-3 PQ-STARK-verified custodians, and applies calibrated $(\varepsilon, \delta)$-DP Gaussian noise (`DP-FedAvg`).

4. **Verifiable Carbon / Energy MRV Compliance (`carbon_mrv_compliance`)**
```json
{
  "template": "carbon_mrv_compliance",
  "cap_threshold": 500000,
  "epsilon": 1.0,
  "sensitivity": 50.0
}
```
Returns DP-protected aggregate emissions/generation + boolean `compliant` threshold attestation signed with Hybrid Ed25519 + FIPS 204 ML-DSA-65.

5. **Post-Quantum Verifiable Governance / Sealed-Bid Tally (`sealed_governance_tally`)**
```json
{
  "template": "sealed_governance_tally",
  "quorum_threshold": 4,
  "pass_threshold": 10000,
  "epsilon": 1.0,
  "sensitivity": 10.0
}
```
Evaluates quorum and pass thresholds over encrypted ballots/bids with zero individual disclosure.
