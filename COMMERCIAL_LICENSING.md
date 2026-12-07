# Commercial & Dual-Licensing Guide — Sovereign Clean Room

Sovereign Clean Room uses a clear two-layer licensing model designed so security auditors, infrastructure engineers, and edge developers can inspect and integrate the entire stack freely, while sustaining long-term cryptographic R&D.

## 1. Component License Breakdown

| Component | Path | License | Commercial SaaS / Hosted Use |
| --- | --- | --- | --- |
| **Edge SDK & Wire Standard** | `crates/mesh-proto`, `crates/mesh-edge`, `bindings/`, `vendor/plonky3/` | **MIT OR Apache-2.0** | Freely permitted everywhere (embed in IoT, OTel agents, C/Python/Rust apps) |
| **zkFHE Core & Clean Room Engine** | `crates/mesh-fhe`, `crates/mesh-zk`, `crates/mesh-store`, `crates/mesh-sdk`, `crates/mesh-service`, `deploy/` | **BSL 1.1** (converts to **Apache-2.0** on `2030-12-07`) | Requires Commercial License for hosted/managed SaaS or OEM resale |

## 2. What Is Always Free Under BSL 1.1

- **Full public cryptographic inspection & security auditing** of all Rust RLWE/BFV, PASTA-3, Plonky3 STARK AIRs (`GrecoRlweAir`, `PartialDecryptAir`, `AsconBatchAir`), and DP budget code.
- **Non-production evaluation, staging, benchmarking, and academic research.**
- **Internal self-hosted use** inside your own organization's private infrastructure (not offered as a managed service or SaaS to external third parties).

## 3. When You Need a Commercial License

Contact the maintainers for a Commercial / Enterprise OEM License if you intend to:
- Operate a **multi-tenant hosted Clean Room, Confidential OTel Proxy, or zkFHE-as-a-Service** offered to third-party customers;
- Embed `mesh-fhe`, `mesh-zk`, or `mesh-sdk` inside a commercial software product or cloud service;
- Require formal **CNSA 2.0 / HIPAA / GDPR compliance attestation packages**, custom Plonky3 AIR circuits, hardware HSM/PKCS#11 integration support, or 24/7 enterprise SLA.
