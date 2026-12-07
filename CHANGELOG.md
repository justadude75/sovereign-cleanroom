# Changelog

## [1.1.0] - 2026-12-07

### Added
- **Sovereign Cross-Border Data Exchange Rail ("Zero-Trust Consortium Bus"):** Full 9-workload Kubernetes manifest (`deploy/k8s/sovereign-mesh-cleanroom.yaml`), multi-VPC Docker Compose stack, Hybrid PQ mTLS (`Ed25519 + NIST FIPS 204 ML-DSA-65`), dealerless 2-of-3 RLWE DKG + Byzantine custodian failover, fail-closed DP budget governor, and regulator-verifiable Hybrid PQ compliance audit receipts.
- **Zero-Plaintext Telemetry & Observability Proxy ("Confidential Envoy / OTel Firewall"):** Inline `--role gateway` proxy with `deploy/otel-collector-confidential.yaml` and `deploy/envoy-otel-firewall.yaml`, `mesh-edge` C11/Python/Rust edge SDK, `GrecoRlweAir` validity verification, 4-round `PASTA-3` transciphering, and BFV Galois slot zeroing (`individual_slots_zeroed == true`).
- **Dual-Layer Open/Source-Available Governance:** `MIT OR Apache-2.0` for `mesh-proto`, `mesh-edge`, `bindings/`, and `vendor/plonky3/`; `BSL 1.1` (converting to `Apache-2.0` on `2030-12-07`) for zkFHE & Clean Room engine crates.
