# Onboarding Guide — Sovereign Clean Room

This guide provides role-specific onboarding paths for evaluating, auditing, integrating, and operating Sovereign Clean Room.

---

## 1. Open-Source & Security Transparency Model

Cryptographic infrastructure requires full public auditability. Every line of lattice arithmetic (`mesh-fhe`), zero-knowledge STARK constraint logic (`mesh-zk`), wire serialization (`mesh-proto`), edge encryption (`mesh-edge`), and gateway orchestration (`mesh-service`) is published in this repository without obfuscated binaries or closed-source cryptographic blobs.

We use a two-layer licensing model:
- **Permissive Edge & Protocol Layer (`MIT OR Apache-2.0`):** `crates/mesh-proto`, `crates/mesh-edge`, `bindings/` (C11, Python, JS), and `vendor/plonky3/` may be embedded freely in commercial sensors, OpenTelemetry agents, mobile apps, and third-party gateways without restriction.
- **Source-Available Core & Clean Room Engine (`BSL 1.1`, converting automatically to `Apache-2.0` on 2030-12-07):** `crates/mesh-fhe`, `crates/mesh-zk`, `crates/mesh-store`, `crates/mesh-sdk`, and `crates/mesh-service` are free to inspect, audit, benchmark, evaluate in non-production environments, and self-host internally within your own organization. A commercial license is only required to operate a hosted or managed third-party Clean Room / Confidential OTel SaaS offering.

### What Is Protected — and What Is Not

| Guarantee | Enforced By | Explicit Boundary / Out of Scope |
| --- | --- | --- |
| Gateway operator cannot read individual records | 0 FHE private keys on `--role gateway`; 4-round PASTA-3 + BFV Galois slot zeroing (`individual_slots_zeroed == true`) | Does not protect plaintext on an edge host *before* `mesh-edge` seals it |
| No single custodian can decrypt or forge results | Dealerless 2-of-3 RLWE DKG + 128-bit PQ Plonky3 `PartialDecryptAir` STARKs | Collusion of 2 or more independent custodian organizations simultaneously |
| Analyst cannot isolate individuals via repeated queries | Fail-closed per-tenant DP budget (`HTTP 429`) + $k$-anonymity cohort floor (`HTTP 403`) | Auxiliary external datasets outside the Differential Privacy trust model |
| Harvest-now, decrypt-later quantum interception | RLWE BFV, transparent FRI STARKs, `Ascon-AEAD128`, `ML-KEM-768`, `ML-DSA-65` | Side-channel leakage on physically compromised custodian hardware |

---

## 2. Role-Based Onboarding Paths

### Path A: Security Auditor & Cryptographer (15 minutes)

1. Build with warnings denied and run all 18 unit & cryptographic tests:
   ```bash
   RUSTFLAGS="-D warnings" cargo build --release --workspace
   cargo test --release --workspace
   ```
2. Run the 17-gate 9-process distributed operational qualification (verifies dealerless DKG, `AsconBatchAir`, `GrecoRlweAir`, `PartialDecryptAir` targeted `+1·Δ` Byzantine rejection, mTLS rotation, WAL crash recovery, and DP budget enforcement):
   ```bash
   ./target/release/sovereign-mesh verify-ops
   ```
3. Audit the constraint definitions directly in:
   - `crates/mesh-zk/src/greco_air.rs` (key-parameterized RLWE encryption proof)
   - `crates/mesh-zk/src/partial_decrypt_air.rs` (verifiable threshold decryption proof)
   - `crates/mesh-fhe/src/pasta.rs` (4-round PASTA-3 transciphering + BFV Galois collapse)

### Path B: Platform / DevOps Operator (20 minutes)

1. Launch the Enterprise Control Plane locally (automatically initializes keystores and holds the 9-role Hybrid PQ mTLS cluster):
   ```bash
   ./target/release/sovereign-mesh ui --bind 127.0.0.1 --port 8791
   ```
2. Open `http://127.0.0.1:8791/` and walk through the 4-item **Enterprise Onboarding Checklist** on the Overview screen.
3. Review [`docs/OPERATOR_RUNBOOK.md`](OPERATOR_RUNBOOK.md) for Kubernetes (`deploy/k8s/sovereign-mesh-cleanroom.yaml`), external KMS/HSM wrapping (`SMESH_KMS_EXEC_CMD`), and Envoy / OpenTelemetry Collector inline deployment (`deploy/envoy-otel-firewall.yaml`, `deploy/otel-collector-confidential.yaml`).

### Path C: Data Scientist / Consortium Analyst (10 minutes)

1. Execute the reproducible public dataset validation harness (CNCF OTLP/JSON, 4-bank CSV DP-FedAvg + Federated Ridge Regression, EPA eGRID stratified crosstab):
   ```bash
   python examples/validate_public_datasets.py
   ```
2. Open **Consortium Analytics** in the Enterprise Control Plane (`http://127.0.0.1:8791/`) to upload institutional CSVs, compare encrypted DP results against ground truth, and export signed Hybrid PQ compliance receipts for internal audit teams.

### Path D: Edge / Telemetry Engineer (10 minutes)

1. Link `mesh_edge` via C11 (`crates/mesh-edge/include/sovereign_mesh_edge.h`), Python (`bindings/python/sovereign_mesh/`), or Rust (`crates/mesh-edge`).
2. Follow [`docs/OTEL_FIREWALL_GUIDE.md`](OTEL_FIREWALL_GUIDE.md) to seal OTLP metric points into `48 B` PASTA-3 or `124 B` Ascon-AEAD128 frames before leaving the originating service host.
