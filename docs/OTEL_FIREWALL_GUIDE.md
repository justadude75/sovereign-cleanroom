# Confidential Envoy / OTel Firewall Deployment Guide

`sovereign-mesh --role gateway` operates as a **Zero-Plaintext Telemetry & Observability Proxy** placed inline in front of OpenTelemetry collectors, Datadog, Splunk, Snowflake, or SIEM ingest pipelines.

## Why an Inline Cryptographic Firewall?

Traditional observability pipelines decrypt TLS at the edge collector and forward raw row-level events (patient vitals, customer transactions, device telemetry, user session metrics) into central data lakes. Any breach of the collector or warehouse exposes every individual record.

With Sovereign Clean Room inline:
1. **Edge agents encrypt locally** using the permissively licensed `mesh-edge` C11/Rust/Python library (`48 B` PASTA-3 stream ciphertexts or `124 B` Ascon-AEAD128 frames).
2. **Envoy terminates public TLS 1.3** ([`deploy/envoy-otel-firewall.yaml`](../deploy/envoy-otel-firewall.yaml)) and routes encrypted batches to `sovereign-mesh --role gateway`.
3. **Zero-Plaintext In-Flight Destruction:** The gateway verifies `GrecoRlweAir` input bounds (or evaluates the 4-round `PASTA-3` homomorphic decryption circuit directly into BFV) and applies **BFV Galois automorphism slot-collapse** so **individual record slots are mathematically zeroed (`individual_slots_zeroed == true`)** before threshold decryption or downstream export.
4. **Calibrated DP + Hybrid PQ Audit:** Only the differentially private cohort aggregate (e.g., weighted risk sum, mean, histogram, or threshold compliance flag) and its `Ed25519 + NIST FIPS 204 ML-DSA-65` signed receipt reach downstream storage.

## Pipeline Topology

```mermaid
flowchart LR
  App["Service / IoT Agent<br/>(mesh-edge C11/Python/Rust)"] -->|"48B PASTA-3 / 124B Ascon"| OTel["OTel Collector<br/>(otel-collector-confidential.yaml)"]
  OTel -->|"TLS 1.3"| Envoy["Confidential Envoy<br/>(envoy-otel-firewall.yaml)"]
  Envoy -->|"POST /api/v1/cleanroom/{tid}/query"| GW["sovereign-mesh --role gateway<br/>(individual_slots_zeroed == true)"]
  GW -->|"2-of-3 Plonky3 STARK Decrypt"| DW["Snowflake / Datadog / Splunk<br/>(DP Aggregates Only)"]
```

## Quick Integration

1. Start the Clean Room cluster (`deploy/docker-compose.yml` or `deploy/k8s/sovereign-mesh-cleanroom.yaml`).
2. Mount `deploy/envoy-otel-firewall.yaml` on your ingress Envoy proxy pointing at `gateway:28080`.
3. Configure your OpenTelemetry Collector with `deploy/otel-collector-confidential.yaml` setting `SMESH_TENANT_ID` and `SMESH_TENANT_API_KEY`.
4. Embed `mesh-edge` (`bindings/python/` or `crates/mesh-edge/include/sovereign_mesh_edge.h`) in edge emitters to seal metrics into `48 B` PASTA-3 frames before leaving the host.
5. Verify Prometheus `/metrics` (`smesh_gateway_slots_zeroed_total`, `smesh_dp_budget_rejected_total`, `smesh_stark_verify_ms`) via `deploy/grafana-dashboard.json` and `deploy/prometheus-alerts.yml`.
