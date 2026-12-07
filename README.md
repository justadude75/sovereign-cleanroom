<div align="center">

# Sovereign Clean Room

**Post-Quantum Zero-Plaintext Consortium Data Bus & Confidential OTel / Observability Firewall — powered by dealerless 2-of-3 RLWE FHE, Plonky3 FRI STARKs, PASTA-3 transciphering, and Differential Privacy.**

[![CI](https://github.com/justadude75/sovereign-cleanroom/actions/workflows/ci.yml/badge.svg)](https://github.com/justadude75/sovereign-cleanroom/actions/workflows/ci.yml)
[![License: BSL 1.1](https://img.shields.io/badge/core%20license-BSL%201.1%20(Apache--2.0%20in%202030)-2563eb.svg)](LICENSE)
[![Edge SDK: MIT OR Apache-2.0](https://img.shields.io/badge/edge%20sdk-MIT%20OR%20Apache--2.0-059669.svg)](LICENSE-MIT)
[![Rust](https://img.shields.io/badge/rust-edition%202024-111827.svg)](Cargo.toml)

[Quick Start](#quick-start) · [OTel Firewall Guide](docs/OTEL_FIREWALL_GUIDE.md) · [Clean Room API](docs/CLEAN_ROOM_GUIDE.md) · [Architecture](docs/ARCHITECTURE.md) · [Cryptography](docs/CRYPTOGRAPHY.md) · [Threat Model](docs/THREAT_MODEL.md) · [Licensing](COMMERCIAL_LICENSING.md)

</div>

---

## Two Flagship Infrastructure Deployments, One Cryptographic Core

### 1. Sovereign Cross-Border Data Exchange Rail (*"Zero-Trust Consortium Bus"*)
Multinational enterprises, banks, hospitals, and allied defense networks need cross-border analytics, risk pooling, federated learning, and compliance reporting **without moving raw regulated data outside national borders** and **without trusting cloud hardware TEEs** (SGX / Nitro / SEV-SNP).
- Deployed over Kubernetes ([`deploy/k8s/sovereign-mesh-cleanroom.yaml`](deploy/k8s/sovereign-mesh-cleanroom.yaml)) or multi-VPC Docker ([`deploy/docker-compose.yml`](deploy/docker-compose.yml)).
- **Hybrid Post-Quantum mTLS** (`Ed25519 + NIST FIPS 204 ML-DSA-65`) across 3-of-3 quorum anchors, 2-of-3 dealerless RLWE custodians, and untrusted cloud gateways.
- **Fail-Closed Differential Privacy (DP) Budget Governor** enforcing per-tenant $\varepsilon/\delta$ accounting (`429 Too Many Requests` on exhaustion) and $k$-anonymity cohort floors (`403 Forbidden` below `min_cohort_size`).
- **Regulator-Verifiable Compliance Receipts:** Every clean-room query emits a tamper-evident `Ed25519 + FIPS 204 ML-DSA-65` signed `CleanRoomQueryReceipt` backed by 128-bit PQ Plonky3 `PartialDecryptAir` STARKs.

### 2. Zero-Plaintext Telemetry & Observability Proxy (*"Confidential Envoy / OTel Firewall"*)
Modern telemetry pipelines (OpenTelemetry, Datadog, Splunk, IoT hubs, Snowflake ingest) funnel plaintext into central collectors that become high-value breach targets and GDPR/HIPAA liabilities.
- `--role gateway` sits inline behind Envoy ([`deploy/envoy-otel-firewall.yaml`](deploy/envoy-otel-firewall.yaml)) and OpenTelemetry Collector ([`deploy/otel-collector-confidential.yaml`](deploy/otel-collector-confidential.yaml)) in front of existing SIEMs and data warehouses.
- Edge agents embed `mesh-edge` (`mesh_edge.dll` / `libmesh_edge.so` / Rust / Python / C11 — permissively licensed `MIT OR Apache-2.0`).
- The proxy verifies encrypted input validity (**`GrecoRlweAir`**) or homomorphically transciphers **`PASTA-3`** `48 B` edge packets into BFV and **destroys individual row-level slots in flight (`individual_slots_zeroed == true`)** via BFV Galois slot-collapse before anything reaches downstream storage.

<p align="center">
  <img src="docs/assets/cleanroom-console.png" alt="Sovereign Clean Room Glassbox Console" width="900" />
  <br />
  <em>Interactive Glassbox Clean Room & OTel Firewall Console (<code>showcase/server.py</code>): live dealerless 2-of-3 RLWE DKG, PASTA-3 transciphering, Plonky3 STARK verification, DP budget governance, and Hybrid PQ audit receipts.</em>
</p>

---

## System Architecture

```mermaid
flowchart LR
  E["Edge Agents / OTel / Hospitals<br/>(mesh-edge: 48B PASTA-3 / 124B Ascon)"] -->|"TLS 1.3 + Encrypted Ciphertexts"| F["Confidential Envoy / OTel Firewall<br/>(sovereign-mesh --role gateway)"]
  F -->|"GrecoRlweAir / PASTA-3 -> BFV Galois Collapse<br/>individual_slots_zeroed == true"| C["Dealerless 2-of-3 Custodians<br/>(Org A / Org B / Org C)"]
  C -->|"Plonky3 PartialDecryptAir STARK (17ms verify)<br/>Byzantine Failover"| R["Zero-Key Recipient / Warehouse<br/>(Snowflake / Datadog / Analytics)"]
  F -->|"DP Budget Governor + Hybrid PQ Receipts"| A["Tamper-Evident Audit Ledger<br/>(Ed25519 + FIPS 204 ML-DSA-65)"]
  F -->|"Zero-PII /metrics"| P["Prometheus & Grafana"]
```

---

## Quick Start

### 1. Build & Verify the Entire Cryptographic Pipeline (CPU-Only, Zero Hardware TEE)

```bash
cargo build --release --workspace
cargo test --release --workspace

# Run full 17-gate 9-process operational & clean-room qualification (Dealerless DKG,
# PASTA-3, GrecoRlweAir, PartialDecryptAir, Byzantine failover, DP budget & Hybrid PQ audit)
./target/release/sovereign-mesh verify-ops
```

### 2. Launch the 9-Workload Consortium Bus Locally (Docker Compose)

```bash
export SMESH_MASTER_KEY_HEX=$(openssl rand -hex 32)
docker compose -f deploy/docker-compose.yml up -d
```

### 3. Deploy to Production Kubernetes (`sovereign-mesh-cleanroom.yaml`)

```bash
kubectl create namespace sovereign-mesh
kubectl -n sovereign-mesh create secret generic smesh-kek \
  --from-literal=SMESH_MASTER_KEY_HEX=$(openssl rand -hex 32)
kubectl apply -f deploy/k8s/sovereign-mesh-cleanroom.yaml
```

### 4. Inspect Live via the Glassbox Console

```bash
python showcase/server.py --port 8787
# Open http://127.0.0.1:8787/
```

### 5. Reproducible Public Dataset Validation (OTLP/JSON + Cross-Border Banks + EPA eGRID)

```bash
python examples/validate_public_datasets.py
```

Boots a live 9-role Hybrid PQ mTLS cluster and cross-validates encrypted outputs against independent analytical ground truth across three structured end-use-case datasets (`examples/datasets/`):
- **CNCF OpenTelemetry Astronomy Shop (`otel_astronomy_shop_otlp.json`):** Seals OTLP/JSON latency points via `mesh_edge` C-FFI into `124 B` Ascon-AEAD128 (`51 B` SCHC) and `48 B` PASTA-3 frames (`0 B` PII leaked).
- **Cross-Border Bank Consortium (`consortium_cross_border_banks.csv`):** Clips a `+99999.0` poisoned bank contributor (preventing `+20,000.4` poisoning collapse) and solves 4-bank **Federated Ridge Regression** ($\hat{\beta} = [1.960, 1.466]$ vs. analytical ground truth $[1.958, 1.467]$).
- **EPA eGRID Emissions (`epa_egrid_carbon_mrv.csv`) & Fail-Closed Governance:** Encrypted stratified crosstab ($\chi^2 = 165.96$ vs. plaintext $172.51$), `401` cross-tenant isolation, `403` $k$-anonymity floor, `429` DP budget exhaustion, and Hybrid `Ed25519 + NIST FIPS 204 ML-DSA-65` audit receipts.

---

## Workspace Crates & Dual-License Split

| Crate | License | Role |
| --- | --- | --- |
| [`crates/mesh-proto`](crates/mesh-proto) | `MIT OR Apache-2.0` | Wire codecs, NIST SP 800-232 Ascon-AEAD128, FIPS 203 ML-KEM-768, FIPS 204 ML-DSA-65, RFC 9011 SCHC, Loopix cover shaping |
| [`crates/mesh-edge`](crates/mesh-edge) | `MIT OR Apache-2.0` | Zero-allocation edge SDK + C11 FFI (`sovereign_mesh_edge.h`) + Python bindings for OTel/IoT agents (`48 B` PASTA-3 / `124 B` Ascon) |
| [`crates/mesh-fhe`](crates/mesh-fhe) | **BSL 1.1** (`Apache-2.0` in 2030) | Dealerless 2-of-3 RLWE DKG, BFV SIMD evaluation, 4-round PASTA-3 transciphering + Galois slot collapse, vectorized `DP-FedAvg` |
| [`crates/mesh-zk`](crates/mesh-zk) | **BSL 1.1** (`Apache-2.0` in 2030) | Plonky3 0.7.0 128-bit PQ FRI STARK AIRs: `GrecoRlweAir`, `PartialDecryptAir`, `AsconBatchAir` |
| [`crates/mesh-store`](crates/mesh-store) | **BSL 1.1** (`Apache-2.0` in 2030) | Append-only WAL, epoch key rotation, encrypted keystore & replay-protected state |
| [`crates/mesh-sdk`](crates/mesh-sdk) | **BSL 1.1** (`Apache-2.0` in 2030) | Embeddable zkFHE & threshold decryption SDK facade |
| [`crates/mesh-service`](crates/mesh-service) | **BSL 1.1** (`Apache-2.0` in 2030) | Multi-role daemon (`gateway`, `custodian`, `anchor`, `recipient`, `source`), 5 Clean Room templates, DP Governor, KMS/HSM bridge, Prometheus `/metrics` |

See [`COMMERCIAL_LICENSING.md`](COMMERCIAL_LICENSING.md) for commercial hosted SaaS / OEM licensing terms.

---

## Related Repositories

- **Post-Quantum Consumer Messenger & Blind Relay (`MIT OR Apache-2.0`):** [`sovereign-comms`](https://github.com/justadude75/sovereign-comms)
- **Multi-Biobank Genomic GWAS Clean Room (`BSL 1.1`):** [`sovereign-gwas`](https://github.com/justadude75/sovereign-gwas)
