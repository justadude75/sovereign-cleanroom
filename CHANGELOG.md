# Changelog

## [1.2.0] - 2026-12-07

### Added
- **Zero-Shared-Disk Cross-CA DKG Ceremony (`sovereign-mesh ceremony serve|join|status`):** Independent organizations generate their own X.509 Root CAs, verify a deterministic out-of-band Short Authentication String (`SAS`), exchange `ML-KEM-768 + Ascon-AEAD128` encrypted Shamir sub-shares over a blind rendezvous server, and seal strictly their own local custodian keystores.
- **Native Rust OTLP gRPC (`:4317`) & OTLP/HTTP (`:4318`) Confidential Firewall (`sovereign-mesh otlp-firewall`) + Envoy `ext_proc`:** Zero-dependency Protobuf wire decoder (`ExportMetricsServiceRequest`), HTTP/2 gRPC + OTLP/JSON intake, declarative PII attribute drop + keyed-BLAKE3 pseudonymization, and BFV Galois slot-collapse (`individual_slots_zeroed == true`, `0 B` PII leaked).
- **Enterprise Control-Plane IAM & GitOps Packaging:** RFC 7519 OIDC JWT verifier (`EdDSA` / `HS256`) + 4-role Separation-of-Duties RBAC (`Operator`, `PrivacyOfficer`, `Analyst`, `ReadOnlyAuditor`), production Helm chart (`deploy/helm/sovereign-cleanroom/`), Multi-VPC Terraform module (`deploy/terraform/multi-vpc/`), and CycloneDX 1.5 JSON SBOM generator (`sovereign-mesh sbom`).
- **Algebraic Random-Linear STARK Batching (`mesh-zk`):** Folds up to 64 BFV partial decryptions into 1 Plonky3 FRI STARK (**32× proof reduction**: `422.7 ms` / `13.2 ms/ct` prove, `27.1 ms` / `0.85 ms/ct` verify) while deterministically catching single-ciphertext `+1·Δ` forgeries.
- **Hardware Root of Trust:** Native OASIS PKCS#11 HSM provider (`SMESH_PKCS11_MODULE`) + 3-node Raft/Quorum Monotonic Anchor with TCG TPM 2.0 NV monotonic counters and Hybrid PQ Commit Certificates defeating VM snapshot rollbacks.
- **Upgraded Enterprise Operations Console (`sovereign-mesh ui`) & 5-Gate Self-Qualification (`sovereign-mesh verify-enterprise`):** Live interactive OIDC 4-role RBAC tester, live OTLP Protobuf firewall probe, 1-click 5-gate enterprise qualification, CycloneDX SBOM download, and Cross-CA ceremony config generator.

## [1.1.0] - 2026-12-07

### Added
- **Sovereign Cross-Border Data Exchange Rail ("Zero-Trust Consortium Bus"):** Full 9-workload Kubernetes manifest (`deploy/k8s/sovereign-mesh-cleanroom.yaml`), multi-VPC Docker Compose stack, Hybrid PQ mTLS (`Ed25519 + NIST FIPS 204 ML-DSA-65`), dealerless 2-of-3 RLWE DKG + Byzantine custodian failover, fail-closed DP budget governor, and regulator-verifiable Hybrid PQ compliance audit receipts.
- **Zero-Plaintext Telemetry & Observability Proxy ("Confidential Envoy / OTel Firewall"):** Inline `--role gateway` proxy with `deploy/otel-collector-confidential.yaml` and `deploy/envoy-otel-firewall.yaml`, `mesh-edge` C11/Python/Rust edge SDK, `GrecoRlweAir` validity verification, 4-round `PASTA-3` transciphering, and BFV Galois slot zeroing (`individual_slots_zeroed == true`).
- **Dual-Layer Open/Source-Available Governance:** `MIT OR Apache-2.0` for `mesh-proto`, `mesh-edge`, `bindings/`, and `vendor/plonky3/`; `BSL 1.1` (converting to `Apache-2.0` on `2030-12-07`) for zkFHE & Clean Room engine crates.
