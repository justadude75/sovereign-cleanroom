<div align="center">

# Sovereign Clean Room

**Post-Quantum Zero-Plaintext Consortium Data Bus & Confidential Envoy / OTel Firewall — powered by dealerless 2-of-3 RLWE FHE, Plonky3 FRI STARKs, 4-round PASTA-3 transciphering, and fail-closed Differential Privacy.**

[![CI](https://github.com/justadude75/sovereign-cleanroom/actions/workflows/ci.yml/badge.svg)](https://github.com/justadude75/sovereign-cleanroom/actions/workflows/ci.yml)
[![Independent Audit Witness](https://github.com/justadude75/sovereign-audit-toolkit/actions/workflows/ci.yml/badge.svg?label=independent%20audit%20witness)](https://github.com/justadude75/sovereign-audit-toolkit)
[![Try to Forge Sandbox](https://img.shields.io/badge/try%20to%20forge-Live%20Audit%20Sandbox-1d4ed8.svg)](https://justadude75.github.io/sovereign-audit-toolkit/)
[![License: BSL 1.1](https://img.shields.io/badge/core%20license-BSL%201.1%20(Apache--2.0%20in%202030)-2563eb.svg)](LICENSE)
[![Edge SDK: MIT OR Apache-2.0](https://img.shields.io/badge/edge%20sdk-MIT%20OR%20Apache--2.0-059669.svg)](LICENSE-MIT)
[![Rust](https://img.shields.io/badge/rust-edition%202024-111827.svg)](Cargo.toml)

[Product Explainer](docs/PRODUCT_EXPLAINER.md) · [Regulator Walkthrough](docs/REGULATORY_APPROVAL_WALKTHROUGH.md) · [External Audit Toolkit](https://github.com/justadude75/sovereign-audit-toolkit) · [Wiki Knowledge Base](wiki/Home.md) · [Onboarding Guide](docs/ONBOARDING.md) · [Operator Runbook](docs/OPERATOR_RUNBOOK.md) · [Reporting & Audit](docs/REPORTING_AND_AUDIT_GUIDE.md) · [OTel Firewall](docs/OTEL_FIREWALL_GUIDE.md) · [Architecture](docs/ARCHITECTURE.md) · [Threat Model](docs/THREAT_MODEL.md) · [Licensing](COMMERCIAL_LICENSING.md)

</div>

---

## Why Sovereign Clean Room Exists

Regulated organizations face two structural privacy deadlocks that cloud hardware enclaves (AWS Nitro, Intel SGX, AMD SEV-SNP) cannot solve without keeping the cloud vendor inside the trust boundary:

1. **Sovereign Cross-Border Data Exchange Rail (*"Zero-Trust Consortium Bus"*):** Multinational banks, hospitals, energy operators, and allied defense networks need joint risk scoring, federated ML, and compliance reporting without moving raw regulated rows across national borders or trusting a single central operator. Sovereign Clean Room deploys a 9-role cluster over Kubernetes ([`deploy/k8s/sovereign-mesh-cleanroom.yaml`](deploy/k8s/sovereign-mesh-cleanroom.yaml)) or multi-VPC Docker ([`deploy/docker-compose.yml`](deploy/docker-compose.yml)) where three independent organizations hold dealerless 2-of-3 RLWE key shares, every inter-role hop runs Hybrid Post-Quantum mTLS (`Ed25519 + NIST FIPS 204 ML-DSA-65`), a fail-closed Differential Privacy governor blocks differencing attacks (`429`) and small-cohort isolation (`403`), and every query emits a regulator-verifiable Hybrid PQ compliance receipt.
2. **Zero-Plaintext Telemetry & Observability Proxy (*"Confidential Envoy / OTel Firewall"*):** Production observability pipelines (OpenTelemetry, Datadog, Splunk, Snowflake ingest) funnel plaintext metrics and logs into central collectors that become high-value breach targets and GDPR/HIPAA liabilities. Placing `sovereign-mesh --role gateway` inline behind Envoy ([`deploy/envoy-otel-firewall.yaml`](deploy/envoy-otel-firewall.yaml)) and OpenTelemetry Collector ([`deploy/otel-collector-confidential.yaml`](deploy/otel-collector-confidential.yaml)) lets edge services encrypt records locally with `mesh-edge` (`48 B` PASTA-3 / `124 B` Ascon-AEAD128), while the gateway proves validity (`GrecoRlweAir`) or evaluates 4-round `PASTA-3` into BFV and **destroys individual row-level slots in flight (`individual_slots_zeroed == true`)** via BFV Galois slot-collapse before anything reaches storage.

<p align="center">
  <img src="docs/assets/enterprise-workbench.png" alt="Sovereign Clean Room Enterprise Workbench — Live Held 9-Role Cluster" width="900" />
  <br />
  <em>Embedded Rust Enterprise Workbench (<code>sovereign-mesh ui</code>) attached live to a held 9-role Hybrid PQ mTLS cluster: CNCF OpenTelemetry OTLP/JSON 0-PII wire sealing via <code>mesh-edge</code>, live 4-round PASTA-3 + BFV Galois slot-collapse (<code>individual_slots_zeroed == true</code>), restart-safe DP budget governance, and signed Hybrid PQ receipts.</em>
</p>

---

## System Architecture & Live Process Dependency

The Enterprise Workbench (`sovereign-mesh ui`) contains **zero** FHE secret keys and performs **no** client-side mocks; every operation routes live to the held 9-role `sovereign-mesh` cluster over REST, Hybrid PQ mTLS, and Prometheus `/metrics`:

```mermaid
flowchart LR
  UI["Enterprise Workbench UI<br/>(sovereign-mesh ui :8791)"] -->|"Bearer Auth REST & mTLS"| GW["Held Gateway Proxy<br/>(--role gateway :28180 / :28443)<br/>0 FHE Keys · DP Governor · PASTA-3"]
  Edge["OTel / Edge Agents<br/>(mesh-edge: 48B PASTA-3 / 124B Ascon)"] -->|"Zero-PII Wire Frames"| GW
  GW -->|"BFV Galois Collapse<br/>individual_slots_zeroed == true"| Cust["3x Dealerless Custodians<br/>(--role custodian 1..3)<br/>2-of-3 Plonky3 STARKs"]
  Cust -->|"128-bit PQ PartialDecryptAir<br/>Byzantine Failover"| Rec["Zero-Key Recipient<br/>(--role recipient)<br/>Hybrid PQ WAL & Audit Ledger"]
  GW -->|"Zero-PII /metrics"| Prom["Prometheus & Grafana<br/>(:28190/metrics)"]
```

---

## Quick Start: Enterprise Control Plane & Held 9-Role Cluster

For role-specific walkthroughs (Security Auditor, Platform Operator, Consortium Analyst, Edge Engineer) and a plain-English explanation of the open-source and security boundaries, see [`docs/ONBOARDING.md`](docs/ONBOARDING.md).

### 1. Build & Run the Full Rust Test & Qualification Suite

```bash
RUSTFLAGS="-D warnings" cargo build --release --workspace
cargo test --release --workspace

# Run the full 17-gate 9-process operational suite & 5-gate v1.2.0 Enterprise Infrastructure suite
./target/release/sovereign-mesh verify-ops
./target/release/sovereign-mesh verify-enterprise

# Generate a deterministic CycloneDX 1.5 JSON SBOM
./target/release/sovereign-mesh sbom --lockfile Cargo.lock --out deploy/sbom-cyclonedx.json

# Launch the 1-line drop-in Native Rust OTLP gRPC (:4317) & HTTP (:4318) Confidential Firewall
./target/release/sovereign-mesh otlp-firewall --grpc-bind 127.0.0.1:4317 --http-bind 127.0.0.1:4318

# Run a Zero-Shared-Disk Cross-CA Dealerless 2-of-3 DKG Ceremony across independent orgs
./target/release/sovereign-mesh ceremony serve --bind 0.0.0.0:28900 --consortium "Global Bank Ring"
```

### What's New in v1.2.0
- **Zero-Shared-Disk Cross-CA DKG Join (`ceremony serve|join`):** Independent org Root CAs + out-of-band SAS fingerprint + `ML-KEM-768` encrypted sub-shares over a blind rendezvous.
- **Native Rust OTLP gRPC (`:4317`) & HTTP (`:4318`) Firewall + Envoy `ext_proc`:** Direct Protobuf wire decoding, PII attribute drop/BLAKE3-pseudonymization, and BFV Galois slot-collapse (`0 B` PII leaked).
- **OIDC JWT + 4-Role Separation-of-Duties RBAC, Helm Chart & Multi-VPC Terraform:** `Operator`, `PrivacyOfficer`, `Analyst`, `ReadOnlyAuditor` + [`deploy/helm/sovereign-cleanroom/`](deploy/helm/sovereign-cleanroom/Chart.yaml) + [`deploy/terraform/multi-vpc/`](deploy/terraform/multi-vpc/main.tf) + CycloneDX 1.5 SBOM.
- **32× Algebraic Batched STARK Proving (`mesh-zk`):** Folds `32` BFV partial decryptions into `1` Plonky3 FRI STARK (`422.7 ms` / `13.2 ms/ct` prove, `27.1 ms` / `0.85 ms/ct` verify).
- **Hardware Root of Trust:** Native OASIS PKCS#11 HSM (`SMESH_PKCS11_MODULE`) + 3-node Raft & TPM 2.0 NV monotonic anchors with Hybrid PQ Commit Certificates.

### 2. Launch the Embedded Enterprise Workbench (Auto-Boots & Holds the 9-Role Cluster)

```bash
./target/release/sovereign-mesh ui --bind 127.0.0.1 --port 8791
```

Open **http://127.0.0.1:8791/** in your browser. On startup, `sovereign-mesh ui` initializes the least-privilege keystores (`init`), spawns and holds the live 9-role cluster (`serve --role all` on REST `127.0.0.1:28180` and Prometheus `127.0.0.1:28190`), and connects automatically:
- **Consortium Bus Tab:** Load or edit the 4-bank CSV (`examples/datasets/consortium_cross_border_banks.csv`), toggle the rogue `+99999` poisoner, execute encrypted **DP-FedAvg**, **4-Bank Federated Ridge Regression**, and **EPA eGRID Stratified Crosstab**, and trigger live **`403` $k$-anonymity** and **`401` cross-tenant** refusals directly against the held gateway.
- **Confidential OTel Firewall Tab:** Paste or edit the CNCF Astronomy Shop OTLP/JSON payload, seal every point via `mesh-edge` (`0 B` PII leaked), and trigger a **live 4-round PASTA-3 + BFV Galois Slot-Collapse** (`individual_slots_zeroed == true`) on the held gateway.
- **Compliance Ledger & Health Tab:** Inspect and download the restart-safe `Ed25519 (64 B) + NIST FIPS 204 ML-DSA-65 (3,309 B)` audit bundle and live Prometheus `smesh_*` counters.

To attach the Workbench to an **already running** Docker or Kubernetes cluster instead of auto-booting locally:

```bash
./target/release/sovereign-mesh ui \
  --bind 127.0.0.1 --port 8791 \
  --gateway 127.0.0.1:28080 \
  --metrics 127.0.0.1:28090
```

### 3. Deploy to Production Kubernetes or Multi-VPC Docker

```bash
# Multi-VPC Docker Compose
export SMESH_MASTER_KEY_HEX=$(openssl rand -hex 32)
docker compose -f deploy/docker-compose.yml up -d

# Production 9-Workload Kubernetes Manifest
kubectl create namespace sovereign-mesh
kubectl -n sovereign-mesh create secret generic smesh-kek \
  --from-literal=SMESH_MASTER_KEY_HEX=$(openssl rand -hex 32)
kubectl apply -f deploy/k8s/sovereign-mesh-cleanroom.yaml
```

See [`docs/OPERATOR_RUNBOOK.md`](docs/OPERATOR_RUNBOOK.md) for Day-0 KMS/HSM key ceremonies, online FHE & mTLS certificate rotation, device revocation, backup/restore, and Prometheus alerting.

---

## Incremental Adoption Funnel & Documentation

Start at the stage that matches your role:

| Funnel Stage | Audience | Resource |
| --- | --- | --- |
| **1. Discover** | CISOs, Data Officers, Architects | [`docs/PRODUCT_EXPLAINER.md`](docs/PRODUCT_EXPLAINER.md) · [`wiki/Home.md`](wiki/Home.md) |
| **2. Evaluate Trust Model** | Security Engineers, Cryptographers | [`wiki/01-Architecture-and-Trust-Boundaries.md`](wiki/01-Architecture-and-Trust-Boundaries.md) · [`docs/CRYPTOGRAPHY.md`](docs/CRYPTOGRAPHY.md) · [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) |
| **3. Deploy & Maintain** | Platform SREs, DevOps Engineers | [`docs/ONBOARDING.md`](docs/ONBOARDING.md) · [`wiki/02-Deployment-and-Maintenance-Guide.md`](wiki/02-Deployment-and-Maintenance-Guide.md) · [`docs/OPERATOR_RUNBOOK.md`](docs/OPERATOR_RUNBOOK.md) |
| **4. Audit & Report** | Regulators, Compliance & Security Teams | [`docs/REGULATORY_APPROVAL_WALKTHROUGH.md`](docs/REGULATORY_APPROVAL_WALKTHROUGH.md) · [`docs/REPORTING_AND_AUDIT_GUIDE.md`](docs/REPORTING_AND_AUDIT_GUIDE.md) · [`wiki/03-Security-Audit-and-Reporting.md`](wiki/03-Security-Audit-and-Reporting.md) · [`SECURITY.md`](SECURITY.md) |
| **5. Resolve Questions** | Legal, Procurement, Engineering Leads | [`wiki/04-FAQ-and-Glossary.md`](wiki/04-FAQ-and-Glossary.md) · [`COMMERCIAL_LICENSING.md`](COMMERCIAL_LICENSING.md) |

---

## Reproducible Public Dataset Validation & Measured Benchmarks

Run the end-to-end validation harness against a live ephemeral 9-role cluster:

```bash
python examples/validate_public_datasets.py
```

| End-Use-Case Public Dataset | Cryptographic Pipeline Exercised | Plaintext Ground Truth | Measured Encrypted Output | Security Proof |
| --- | --- | --- | --- | --- |
| **CNCF OTel Astronomy Shop** (`otel_astronomy_shop_otlp.json`) | `mesh-edge` C-FFI (`124 B` Ascon + `51 B` SCHC + `48 B` PASTA-3) + Live 4-Round PASTA-3 Galois Collapse | Sum `1,320 ms` (Mean `220.0 ms`); PASTA cohort sum `28,300` | **Exact `28,300`** (`transcipher 2,268 ms`, `galois 937.8 ms`) | **`0 B` PII leaked** · `individual_slots_zeroed == true` · Hybrid PQ ACK verified |
| **Cross-Border Bank Consortium** (`consortium_cross_border_banks.csv`) | BFV SIMD + $L_\infty$ Clipping + 2-of-3 Plonky3 STARK `DP-FedAvg` | Unclipped poisoned mean `+20,000.4` vs. honest `0.800` | Clipped encrypted DP mean bounded (`991 ms`) | `+99999.0` poisoner neutralized · Hybrid PQ receipt |
| **4-Bank Federated Ridge** ($n = 1,000$) | Encrypted normal equations $(X^T X + \lambda I)^{-1} X^T y$ | $\beta = [1.958, 1.467]$ | **$\hat{\beta} = [1.961, 1.466]$** (`937 ms`) | `0.003` max error · Hybrid PQ receipt |
| **EPA eGRID Emissions Crosstab** (`epa_egrid_carbon_mrv.csv`) | Stratified $2 \times 2$ encrypted contingency table | $\chi^2 = 172.51$ | **$\chi^2 = 174.44$** (`945 ms`) | `HTTP 403` on `< 4` sites · `HTTP 401` cross-tenant · `HTTP 429` DP exhaustion |

---

## Workspace Crates & Dual-License Split

| Crate | License | Role |
| --- | --- | --- |
| [`crates/mesh-proto`](crates/mesh-proto) | `MIT OR Apache-2.0` | Wire codecs, NIST SP 800-232 Ascon-AEAD128, FIPS 203 ML-KEM-768, FIPS 204 ML-DSA-65, RFC 9011 SCHC, Loopix cover shaping |
| [`crates/mesh-edge`](crates/mesh-edge) | `MIT OR Apache-2.0` | Zero-allocation edge SDK + C11 FFI (`sovereign_mesh_edge.h`) + Python/JS bindings (`48 B` PASTA-3 / `124 B` Ascon) |
| [`crates/mesh-fhe`](crates/mesh-fhe) | **BSL 1.1** (`Apache-2.0` in 2030) | Dealerless 2-of-3 RLWE DKG, BFV SIMD, 4-round PASTA-3 transciphering + Galois slot collapse, vectorized `DP-FedAvg` |
| [`crates/mesh-zk`](crates/mesh-zk) | **BSL 1.1** (`Apache-2.0` in 2030) | Plonky3 0.7.0 128-bit PQ FRI STARK AIRs: `GrecoRlweAir`, `PartialDecryptAir`, `AsconBatchAir` |
| [`crates/mesh-store`](crates/mesh-store) | **BSL 1.1** (`Apache-2.0` in 2030) | Crash-safe append-only WAL, epoch key rotation, encrypted keystore & replay-protected state |
| [`crates/mesh-sdk`](crates/mesh-sdk) | **BSL 1.1** (`Apache-2.0` in 2030) | Standalone embeddable zkFHE & threshold decryption SDK facade |
| [`crates/mesh-service`](crates/mesh-service) | **BSL 1.1** (`Apache-2.0` in 2030) | Multi-role daemon (`gateway`, `custodian`, `anchor`, `recipient`, `source`, `ui`), Enterprise Workbench, DP Governor, KMS/HSM bridge, Prometheus `/metrics` |

See [`COMMERCIAL_LICENSING.md`](COMMERCIAL_LICENSING.md) for hosted SaaS / OEM licensing terms.

---

## Related Repositories

- **Post-Quantum Consumer Messenger & Blind Relay (`MIT OR Apache-2.0`):** [`sovereign-comms`](https://github.com/justadude75/sovereign-comms)
- **Multi-Biobank Genomic GWAS Clean Room (`BSL 1.1`):** [`sovereign-gwas`](https://github.com/justadude75/sovereign-gwas)
