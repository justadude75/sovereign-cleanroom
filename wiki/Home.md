# Sovereign Clean Room Wiki

Welcome to the **Sovereign Clean Room** knowledge base. This wiki is organized as a progressive technical funnel—start with the product concept and work step-by-step through architecture, deployment, Day-2 maintenance, and compliance reporting.

---

## Incremental Reading Funnel

| Step | Wiki Page | Target Reader | What You Will Accomplish |
| --- | --- | --- | --- |
| **0** | [Product Explainer](../docs/PRODUCT_EXPLAINER.md) | CTO, CISO, Product Lead | Understand the business problem, 4-step pipeline, and verified ground-truth benchmarks |
| **1** | [01 — Architecture & Trust Boundaries](01-Architecture-and-Trust-Boundaries.md) | Security Architect, Cryptographer | Inspect the 9-role process model, least-privilege key custody, and explicit out-of-scope boundaries |
| **2** | [02 — Deployment & Day-2 Maintenance](02-Deployment-and-Maintenance-Guide.md) | Platform Engineer, SRE | Boot the Operations Console, generate production TOML/K8s/OTel configs, and execute live rotations & backups |
| **3** | [03 — Security Audit & Compliance Reporting](03-Security-Audit-and-Reporting.md) | Compliance Officer, Auditor | Export and offline-verify Hybrid PQ audit bundles, monitor Prometheus SLOs, and report vulnerabilities |
| **4** | [04 — FAQ & Cryptographic Glossary](04-FAQ-and-Glossary.md) | All Technical Stakeholders | Clear answers on TEEs vs. zkFHE, BSL 1.1 licensing, DP budgets, and cryptographic terms |

---

## Live Quick Verification (5 Minutes)

```bash
RUSTFLAGS="-D warnings" cargo build --release --workspace
./target/release/sovereign-mesh ui --bind 127.0.0.1 --port 8791
# Open http://127.0.0.1:8791/ -> Processes & Maintenance (9/9 roles live)
```

For role-specific onboarding paths (Auditor, Operator, Analyst, Edge Engineer), see [`docs/ONBOARDING.md`](../docs/ONBOARDING.md).
