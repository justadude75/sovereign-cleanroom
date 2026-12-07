# 02 — Deployment & Day-2 Maintenance Guide

Sovereign Clean Room is built to be deployed and maintained by platform teams using standard GitOps, Docker, Kubernetes, and Prometheus tooling.

---

## 1. Deployment Modes

### Local Evaluation & Operations Console
```bash
./target/release/sovereign-mesh ui --bind 127.0.0.1 --port 8791
```
Automatically initializes least-privilege keystores, launches and holds the 9-role cluster on `127.0.0.1:28180` (REST) and `127.0.0.1:28190` (Prometheus), and exposes the Operations Console at `http://127.0.0.1:8791/`.

### Production Multi-Org Kubernetes (`deploy/k8s/sovereign-mesh-cleanroom.yaml`)
1. Open **Deploy & Connect** in the Operations Console (`http://127.0.0.1:8791/`) to generate customized `sovereign-mesh.toml`, Kubernetes commands (with AWS KMS, Vault Transit, Azure Key Vault, or K8s Secret KEK options), and `otel-collector-confidential.yaml`.
2. Deploy anchors and custodians across separate failure domains or legal jurisdictions:
   ```bash
   kubectl create namespace sovereign-mesh
   kubectl -n sovereign-mesh create secret generic smesh-kek \
     --from-literal=SMESH_MASTER_KEY_HEX=$(openssl rand -hex 32)
   kubectl apply -f deploy/k8s/sovereign-mesh-cleanroom.yaml
   ```
3. Attach the Operations Console to any running cluster:
   ```bash
   sovereign-mesh ui --port 8791 --gateway <gw-host>:28080 --metrics <gw-host>:28090
   ```

---

## 2. Zero-Downtime Day-2 Maintenance Operations

All Day-2 actions are executable both from **Processes & Maintenance** in the UI and via `sovereign-mesh ctl`:

| Maintenance Action | UI Control | CLI Equivalent | Verified Live Behavior |
| --- | --- | --- | --- |
| **FHE Key Rotation (Live DKG)** | `Rotate FHE Key (Live DKG)` | `sovereign-mesh ctl rotate-fhe --config <cfg>` | Interactive FIPS-203 KEM dealerless 2-of-3 DKG (~644 ms); increments `manifest_v` & hot-reloads all roles |
| **mTLS Certificate Rotation** | `Rotate mTLS Certs` | `sovereign-mesh ctl rotate-certs --config <cfg>` | Hot-rotates Hybrid PQ X.509 certs; increments `active_cert_serial` without dropping connections |
| **Fencing Generation Advance** | `Advance Fencing Gen` | `sovereign-mesh ctl fence-advance --config <cfg>` | Advances 2-of-3 anchor quorum `active_generation` (~58 ms) to invalidate stale backups |
| **Online WAL Backup** | `Create Online Backup` | `sovereign-mesh backup --config <cfg> --out <dir>` | Non-blocking consistent snapshot of Gateway, Recipient, and Source WALs (~21 ms) |
| **Edge Device Revocation** | **Tenants & Devices** → `Revoke` | `sovereign-mesh ctl revoke-device --source-id <id>` | Immediately blocks compromised sensor at Gateway & Source (`active_devices` decrements live) |

*Next in funnel →* [03 — Security Audit & Compliance Reporting](03-Security-Audit-and-Reporting.md)
