# 03 — Security Audit & Compliance Reporting

This page summarizes how security auditors, compliance teams, and SREs verify cryptographic claims and generate regulator-ready evidence. For full templates and control mappings, see [`docs/REPORTING_AND_AUDIT_GUIDE.md`](../docs/REPORTING_AND_AUDIT_GUIDE.md).

---

## 1. Automated Cryptographic & Operational Audits

| Audit Suite | Command | What It Verifies |
| --- | --- | --- |
| **Workspace Unit & Crypto Suite** | `cargo test --release --workspace` | 18/18 tests: NIST Ascon KAT, FIPS 203 ML-KEM-768, Hybrid Ed25519+FIPS 204, 4-round PASTA-3 + Galois collapse, dealerless DKG, DP-FedAvg, Plonky3 `AsconBatchAir`/`GrecoRlweAir`/`PartialDecryptAir` Byzantine rejection, WAL crash recovery, mTLS rotation |
| **17-Gate 9-Process Ops Suite** | `./target/release/sovereign-mesh verify-ops` | Full multi-process distributed cluster qualification, quorum fencing, online backup/restore, key/cert rotation, Byzantine failover |
| **Structured Public Data Validation** | `python examples/validate_public_datasets.py` | Live 9-role cluster cross-checked against analytical ground truth on CNCF OTLP/JSON, 4-bank CSV DP-FedAvg & Ridge Regression, EPA eGRID crosstab, and `401`/`403`/`429` gates |

---

## 2. Exporting & Verifying Regulator Audit Bundles

```bash
# Export signed Hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 compliance ledger
sovereign-mesh ctl export-audit \
  --config deploy/sovereign-mesh.toml \
  --tenant consortium-bank-eu \
  --out audit-bundle.json

# Verify offline on an air-gapped auditor workstation (zero cluster access required)
sovereign-mesh ctl verify-audit --file audit-bundle.json
```

---

## 3. Responsible Vulnerability Reporting

Report cryptographic soundness issues, DP bypasses, or access-control bugs privately via GitHub Security Advisories (`https://github.com/justadude75/sovereign-cleanroom/security/advisories/new`). Never disclose unpatched exploits in public issues.

*Next in funnel →* [04 — FAQ & Cryptographic Glossary](04-FAQ-and-Glossary.md)
