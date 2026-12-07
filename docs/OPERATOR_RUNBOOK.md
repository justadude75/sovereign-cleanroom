# Sovereign Clean Room — Production Operator Runbook

This runbook documents Day-0 key ceremony, Day-1 cluster launch and UI attachment, and Day-2 operational procedures for running **Sovereign Clean Room** (`sovereign-mesh`) in production as a **Zero-Trust Consortium Data Bus** and **Confidential Envoy / OTel Firewall**.

---

## 1. Architecture & Held-Process Dependency

The Enterprise Workbench UI (`sovereign-mesh ui`) does **not** hold FHE private keys or evaluate standalone simulations; it is a thin operator and analyst console directly dependent on a live held `sovereign-mesh` cluster:

| Process / Role | Default Port | Secrets Held | Responsibility |
| --- | --- | --- | --- |
| `--role anchor --anchor-id 1..3` | `28442 / 28462 / 28472` | Anchor signing key | 2-of-3 quorum monotonic fencing against rollback/replay |
| `--role custodian --custodian-id 1..3` | `28451..28453` | Only 1 of 3 dealerless RLWE Shamir shares | Threshold MHE partial decryptions + 128-bit PQ Plonky3 `PartialDecryptAir` STARKs |
| `--role gateway` | `28443` (mTLS) / `28080` (REST) / `28090` (metrics) | **ZERO FHE keys** | Public PQ STARK verifier, 4-round PASTA-3 + BFV Galois slot-zeroing, DP budget governor, Hybrid PQ receipts |
| `--role recipient` | `28444` | **ZERO FHE keys** | Verifies custodian STARKs, handles Byzantine failover, settles WAL |
| `--role source` | `28445` | Enrolled edge keys | Ascon-AEAD128 opening + `AsconBatchAir`/`GrecoRlweAir` proving |
| `sovereign-mesh ui` | `8791` | **ZERO FHE keys** | Operator/analyst console attached to held `--role gateway` & `/metrics` |

---

## 2. Day-0 Initialization & KMS/HSM Master Key Custody

Set an external 256-bit Key Encryption Key (KEK) before running `init`. In production, inject via Kubernetes Secret, HashiCorp Vault Agent, or `SMESH_KMS_EXEC_CMD` (`deploy/kms/`):

```bash
export SMESH_MASTER_KEY_HEX=$(openssl rand -hex 32)
sovereign-mesh init --config deploy/sovereign-mesh.toml --threshold-t 2 --threshold-n 3
```

What `init` creates inside `data_dir`:
- `public_bundle.bin` — Public BFV joint key, Hybrid `Ed25519 + NIST FIPS 204 ML-DSA-65` manifest, and Galois rotation keys.
- Least-privilege encrypted keystores per role (sealed with Ascon-AEAD128 under the KMS KEK or Windows DPAPI).

---

## 3. Day-1 Launching the Held Cluster & Enterprise Workbench

### Option A: Single-Command Local Evaluation (Auto-Boots & Holds 9-Role Cluster)

```bash
./target/release/sovereign-mesh ui --bind 127.0.0.1 --port 8791
```

Open **http://127.0.0.1:8791/**. Verify the top-right status pill reads `● Held Gateway Live (127.0.0.1:28180 · PID <pid>)` and KPI card 1 shows `9 Roles Online`.

### Option B: Attach Enterprise Workbench to an Existing Production Cluster

```bash
# Start your production cluster (Kubernetes `deploy/k8s/sovereign-mesh-cleanroom.yaml` or Docker Compose)
docker compose -f deploy/docker-compose.yml up -d

# Attach the Workbench UI to the held gateway & Prometheus endpoints
./target/release/sovereign-mesh ui \
  --bind 127.0.0.1 --port 8791 \
  --gateway 127.0.0.1:28080 \
  --metrics 127.0.0.1:28090
```

### Option C: Inline Confidential Envoy / OTel Firewall

1. Deploy `deploy/envoy-otel-firewall.yaml` on your ingress Envoy proxy targeting `gateway:28080`.
2. Deploy `deploy/otel-collector-confidential.yaml` on your OpenTelemetry Collector with `SMESH_TENANT_ID` and `SMESH_TENANT_API_KEY`.
3. Embed `mesh-edge` (`crates/mesh-edge/include/sovereign_mesh_edge.h` or `bindings/python/sovereign_mesh/telemetry_proxy.py`) inside service emitters so metrics are sealed into `48 B` PASTA-3 or `124 B` Ascon-AEAD128 frames before leaving the host.

---

## 4. Day-2 Operations: Rotation, Audit Export, Backup & Recovery

| Operation | Exact Command |
| --- | --- |
| Live cluster health check | `sovereign-mesh ctl status --config deploy/sovereign-mesh.toml` |
| Online FHE key rotation (zero downtime) | `sovereign-mesh ctl rotate-fhe --config deploy/sovereign-mesh.toml` |
| Online Hybrid PQ mTLS cert rotation | `sovereign-mesh ctl rotate-certs --config deploy/sovereign-mesh.toml` |
| Revoke compromised edge sensor | `sovereign-mesh ctl revoke-device --config deploy/sovereign-mesh.toml --source-id 7` |
| Export regulator Hybrid PQ audit bundle | `sovereign-mesh ctl export-audit --config deploy/sovereign-mesh.toml --tenant consortium-bank-eu --out audit.json` |
| Verify audit bundle offline (air-gapped) | `sovereign-mesh ctl verify-audit --file audit.json` |
| Non-blocking online WAL backup | `sovereign-mesh backup --config deploy/sovereign-mesh.toml --out ./backups/snap-01` |
| Monotonic-anchor-checked restore | `sovereign-mesh restore --backup ./backups/snap-01 --config deploy/sovereign-mesh.toml` |
| Full 17-gate distributed qualification | `sovereign-mesh verify-ops` |

---

## 5. Observability & Incident Response

- **Prometheus Scrape:** `GET http://<gateway>:28090/metrics` (import `deploy/grafana-dashboard.json` and `deploy/prometheus-alerts.yml`).
- **Key Alert Signals:**
  - `smesh_pasta_transcipher_p95_ms > 5000`: Gateway CPU saturation; scale gateway replicas horizontally (stateless).
  - Sudden HTTP `429` spike on `/api/v1/cleanroom/{tid}/query`: Tenant exhausted its $\varepsilon$-DP privacy budget — **do not blindly reset** without IRB/privacy-officer sign-off (guards against repeated-query differencing attacks).
  - Byzantine custodian alert (`PartialDecryptAir` failure): Remaining 2 of 3 custodians continue serving automatically; quarantine and re-key the flagged custodian organization via dealerless DKG rotation.
