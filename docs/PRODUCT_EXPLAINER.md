# Product Explainer — Sovereign Clean Room

## Executive Summary

**Sovereign Clean Room** is a post-quantum, zero-plaintext data collaboration and confidential telemetry platform. It enables multiple independent organizations—banks, hospitals, cloud operators, energy grids, and public-sector agencies—to run joint analytics, federated machine learning, and observability pipelines **without pooling raw records in a central database and without trusting cloud hardware enclaves** (Intel SGX, AWS Nitro, AMD SEV-SNP).

Instead of relying on legal promises or silicon trust boundaries, Sovereign Clean Room enforces data sovereignty mathematically:
- **Zero FHE secret keys on the cloud gateway** (`--role gateway`).
- **Dealerless 2-of-3 multi-organization threshold custody** so no single party can decrypt unilaterally.
- **128-bit post-quantum zero-knowledge STARK proofs** (`Plonky3`) verifying input validity and rejecting compromised or Byzantine custodians automatically.
- **In-flight row destruction (`individual_slots_zeroed == true`)** via 4-round `PASTA-3` transciphering and BFV Galois slot-collapse.
- **Fail-closed Differential Privacy governance** (`HTTP 429` budget exhaustion, `HTTP 403` $k$-anonymity floor) and **regulator-verifiable Hybrid `Ed25519 + NIST FIPS 204 ML-DSA-65` compliance receipts**.

---

## Two Core Deployment Patterns

### 1. Zero-Trust Consortium Data Bus (Cross-Border Exchange Rail)
Regulated institutions need cross-border risk scoring, fraud/AML modeling, clinical trial aggregation, and compliance reporting without violating GDPR Schrems II, HIPAA, or national data residency rules.

- **How it deploys:** 3 participating organizations each operate an isolated `--role custodian` and `--role anchor` node in their own VPC or Kubernetes cluster; an untrusted cloud operator runs `--role gateway`.
- **What it delivers:** Poison-resistant `DP-FedAvg`, encrypted multi-bank Federated Ridge Regression, stratified contingency tables, carbon MRV compliance checks, and sealed governance tallies—all audited by Hybrid PQ signed receipts.

### 2. Confidential Envoy / OpenTelemetry Firewall (Zero-Plaintext Observability Proxy)
Modern observability stacks (OpenTelemetry, Datadog, Splunk, Snowflake) funnel raw telemetry and embedded PII into centralized collectors that become catastrophic breach targets.

- **How it deploys:** `--role gateway` sits inline behind Envoy and OpenTelemetry Collector. Edge services embed the permissively licensed `mesh-edge` SDK (`MIT OR Apache-2.0`, C11/Python/Rust/JS) to seal metrics into `48 B` PASTA-3 or `124 B` Ascon-AEAD128 frames before leaving the originating host.
- **What it delivers:** PII attributes are stripped at the edge (`0 B` PII on the wire), individual record slots are destroyed homomorphically in flight (`individual_slots_zeroed == true`), and only DP-protected cohort aggregates reach downstream warehouses.

---

## How It Works in Four Steps

```mermaid
flowchart LR
  S1["1. Edge / Org Sealing<br/>mesh-edge (48B PASTA-3 / 124B Ascon)<br/>0 B PII leaves premise"] --> S2["2. Untrusted Gateway Proxy<br/>0 FHE Keys · PASTA-3 + BFV Collapse<br/>individual_slots_zeroed == true"]
  S2 --> S3["3. 2-of-3 Dealerless Custodians<br/>Plonky3 PartialDecryptAir STARKs<br/>Byzantine failover in ~17ms"]
  S3 --> S4["4. DP Governor & PQ Audit<br/>Fail-closed 401/403/429<br/>Ed25519 + FIPS 204 Receipt"]
```

---

## Proven Performance & Verified Ground-Truth Accuracy

All figures below are reproducible directly from this repository (`cargo test --release --workspace`, `sovereign-mesh verify-ops`, and `python examples/validate_public_datasets.py`):

| Capability | Public Structured Dataset | Measured Outcome |
| --- | --- | --- |
| **Confidential OTel Firewall** | CNCF OpenTelemetry Astronomy Shop (`otel_astronomy_shop_otlp.json`) | `0.49 ms` edge sealing (`124 B` Ascon / `48 B` PASTA-3), **`0 B` PII leaked**, live 4-round PASTA-3 + Galois collapse exact sum (`28300 / 28300`), `individual_slots_zeroed == true` |
| **Federated Ridge Regression** | 4 Regional Banks ($n = 1,000$) | Encrypted $\hat{\beta} = [1.957, 1.467]$ vs. analytical ground truth $[1.958, 1.467]$ (`0.0009` drift, `962 ms`) |
| **Poison-Resistant DP-FedAvg** | 4 Regional Banks + `+99,999.0` Rogue Node (`consortium_cross_border_banks.csv`) | Neutralizes `+20,000.4` unclipped poisoned mean via $L_\infty$ clipping + 2-of-3 STARK decryption (`991 ms`) |
| **Stratified Compliance Crosstab** | EPA eGRID Emissions (`epa_egrid_carbon_mrv.csv`) | Encrypted $\chi^2 = 174.44$ vs. plaintext $172.51$ (`945 ms`) |
| **Day-2 Live Maintenance** | Held 9-role Hybrid PQ mTLS cluster | Interactive FIPS-203 dealerless FHE key rotation (`644 ms`), fencing advance (`58 ms`), online WAL backup (`21 ms`), device revoke/re-enroll (`~585 ms`) |

---

## Incremental Adoption Funnel

| Stage | Audience | Recommended Resource | Time to Value |
| --- | --- | --- | --- |
| **1. Evaluate Concept** | CTO, CISO, Product Lead | This Product Explainer + [`wiki/Home.md`](../wiki/Home.md) | 5 min |
| **2. Verify Locally** | Security Auditor, Staff Engineer | `sovereign-mesh ui --port 8791` + `python examples/validate_public_datasets.py` | 10 min |
| **3. Integrate & Pilot** | Platform / OTel Engineer | [`docs/ONBOARDING.md`](ONBOARDING.md) + **Deploy & Connect** Config Builder | 30 min |
| **4. Operate & Report** | SRE, Compliance Officer | [`docs/OPERATOR_RUNBOOK.md`](OPERATOR_RUNBOOK.md) + [`docs/REPORTING_AND_AUDIT_GUIDE.md`](REPORTING_AND_AUDIT_GUIDE.md) | Day-2 Ready |
| **5. Commercial / OEM** | Enterprise Procurement | [`COMMERCIAL_LICENSING.md`](../COMMERCIAL_LICENSING.md) | Custom SLA |
