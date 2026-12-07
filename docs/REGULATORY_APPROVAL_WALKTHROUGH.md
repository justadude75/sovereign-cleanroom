# Sovereign Clean Room — Regulator & Customer Approval Walkthrough
## Plain-English Security Rationale, Operational Application & Outcome-Based Audit Guide

> **Audience:** Regulatory Examiners (OCC, Fed, ECB, PRA, FINMA, HHS OCR, EU DPAs), External SOC 2 / ISO 27001 / FedRAMP 3PAO Auditors, Customer CISOs, DPOs, and Risk Committees.
>
> **Core Principle:** Approvers should **never** have to inspect lattice equations or zero-knowledge polynomial proofs to grant authorization. Every regulatory control below is explained by **(1) statutory obligation**, **(2) what physically and structurally causes it to be secure**, **(3) how it works and is applied**, and **(4) how a non-cryptographer independently verifies the end-result**—including live negative tests that force failures on demand.

---

## Executive Overview: Five Structural Guarantees (Not Policy Promises)

Traditional clean rooms and observability pipelines rely on **promise-based security**: sensitive customer records are decrypted inside a central cloud server or data warehouse, and compliance rests on contracts, ACLs, and vendor assurances.

Sovereign Clean Room (`v1.2.0`) replaces promise-based security with **structural impossibility**:

| Structural Guarantee | Institutional Mental Model | Auditable Regulatory Outcome |
| :--- | :--- | :--- |
| **1. Zero-Central-Key Custody** | A 3-bank vault requiring any **2 of 3** institutions to turn their keys together—and the vault builder never possessed a master key. | No cloud vendor, central gateway, or single institution can decrypt data unilaterally. |
| **2. Sealed-Envelope Computation** | Tallying locked ballots and erasing individual envelopes before opening *only* the grand total. | **0 bytes** of individual PII/PHI ever exist in plaintext at the central compute layer or upstream observability collectors. |
| **3. Mandatory Mathematical Receipts** | Every participant attaches an automated notary proof verifying honest math; any tampered share is rejected automatically. | Compromised or buggy insiders cannot poison analytics or skew risk outputs. |
| **4. Fail-Closed Privacy Governors + Anti-Rollback** | A turnstile that locks shut on small groups (`k-anonymity`) or exhausted query budgets (`Differential Privacy`), anchored to hardware TPM 2.0 odometers that cannot be rewound by VM snapshots. | Analysts cannot single out individuals or defeat privacy limits by restoring old VM snapshots. |
| **5. Silicon-to-Report Hardware Attestation** | A tamper-evident wax seal fused to the host CPU silicon, hardware TPM 2.0 chip, and executing binary hash (`PCR[10]`), verified offline in one command. | Auditors verify *which exact software binary ran on which physical hardware* and that all 9 controls passed live—without trusting the operator. |

```mermaid
flowchart LR
    subgraph OrgA["Participant Org A (Own VPC & CA)"]
        A1["Raw PII / Financial / PHI<br/>(Never Leaves Perimeter)"] --> A2["Local Edge Seal &<br/>OTLP PII Drop"]
    end
    subgraph OrgB["Participant Org B (Own VPC & CA)"]
        B1["Raw PII / Financial / PHI<br/>(Never Leaves Perimeter)"] --> B2["Local Edge Seal &<br/>OTLP PII Drop"]
    end
    subgraph OrgC["Participant Org C (Own VPC & CA)"]
        C1["Raw PII / Financial / PHI<br/>(Never Leaves Perimeter)"] --> C2["Local Edge Seal &<br/>OTLP PII Drop"]
    end

    A2 -->|"Encrypted Ciphertexts Only<br/>(0 B PII)"| GW["Untrusted Central Gateway<br/>(Holds 0 Decryption Keys)"]
    B2 -->|"Encrypted Ciphertexts Only<br/>(0 B PII)"| GW
    C2 -->|"Encrypted Ciphertexts Only<br/>(0 B PII)"| GW

    GW -->|"Aggregate Ciphertext<br/>(Individual Slots Zeroed)"| QUORUM["2-of-3 Custodian Quorum<br/>+ Plonky3 STARK Checks"]
    QUORUM -->|"Fail-Closed k-Floor +<br/>DP Budget + Raft/TPM2"| OUT["Aggregate Output +<br/>Hybrid PQ Audit Receipt"]
    OUT --> VER["Auditor Offline Verifier<br/>(sovereign-mesh attest verify)"]
```

---

## Hardware Root of Trust: How Auditors Know the Binary & Report Weren't Altered

Every compliance export (`sovereign-mesh attest export` or **Audit & Telemetry → Generate & Verify Attestation Pack** in the Enterprise UI) binds four unmocked hardware and cryptographic anchors inside an in-toto DSSE envelope:
1. **CPU Silicon Measurement (`CPUID`):** Reads live processor vendor, brand string, stepping, core count, and hardware crypto ISA flags (`AES-NI`, `SHA`, `RDRAND`, `AVX2`).
2. **Executing Binary Measurement (`PCR[10]`):** Computes `SHA-256` and `BLAKE3` digests of the running `sovereign-mesh` binary on disk—any 1-byte code change alters `PCR[10]`.
3. **Host TPM 2.0 `TPMS_ATTEST` Quote:** Probes real host TPM 2.0 (`windows-tbs-tpm2` via `tbs.dll` / Linux `/dev/tpmrm0`), folds `PCR[0, 7, 10, 14]` into a standard big-endian TCG `TPMS_ATTEST` quote (`0xFF544347` / `0x8018`) bound to a fresh 32-byte nonce.
4. **Hybrid Post-Quantum Seal + CycloneDX 1.5 SBOM:** Signs the exact canonical JSON payload with **both** `Ed25519 (64 B)` and **NIST FIPS 204 `ML-DSA-65 (3,309 B)`**, bound to the CycloneDX 1.5 SBOM SHA-256 digest.

Auditors verify both the outer compliance package and inner hardware `TPMS_ATTEST` quote on any offline machine:

```bash
sovereign-mesh attest verify --file deploy/attestation-sample/attestation_package.json
```

Editing a single character anywhere in the JSON forces an immediate fail-closed refusal (`exit 1`).

---

## Control-by-Control Regulatory Walkthrough (9/9 Controls)

### 1. SOC 2 Type II — `CC6.1` (Logical Access & Separation of Duties)
* **Regulatory Requirement:** Prevent unchecked single-person "god-mode" privilege over both infrastructure operations and confidential analytical extraction or privacy policy changes.
* **What Causes It to Be Secure (*Four Separate Keys on a Submarine*):** Authority is split at the cryptographic authentication layer into four mutually exclusive roles verified via signed RFC 7519 OIDC JWTs (`EdDSA` / `HS256`): `Operator` (infrastructure only), `PrivacyOfficer` (cohort floors & DP budgets only), `Analyst` (aggregate queries only), and `ReadOnlyAuditor` (read-only evidence inspection).
* **How It Works & Is Applied:** Every control-plane and query endpoint validates JWT signature, `iss`, `aud`, `exp`, and `smesh_role` before executing logic. An `Operator` attempting a clean-room query receives an immediate `HTTP 403 Forbidden`.
* **How a Non-Cryptographer Audits the Outcome:** Verify `live_crypto_evidence.oidc_four_role_rbac_enforced = true` in the signed attestation package (tested live during export), or submit an `Operator` bearer token to `POST /ui-api/run-query` and observe `HTTP 403`.

### 2. SOC 2 Type II — `CC6.7` (Data Confidentiality in Transit & Computation)
* **Regulatory Requirement:** Protect confidential records both while crossing networks ("in transit") and while being aggregated ("in use") so no intermediary can read individual records.
* **What Causes It to Be Secure (*Armored Car + Sealed Ballot Box*):** Network hops enforce mutual TLS 1.3 paired with **NIST FIPS 203 `ML-KEM-768`** post-quantum key exchange. Analytical records are encrypted locally under `BFV RLWE` homomorphic encryption (128-bit PQ security); the central gateway aggregates encrypted cohorts and applies **Galois slot-zeroing** to irreversibly erase every individual record slot before the 2-of-3 quorum decrypts only the grand total.
* **How It Works & Is Applied:** Data owners seal records locally via `mesh-edge` or the OTLP Firewall; the untrusted gateway holds zero decryption keys.
* **How a Non-Cryptographer Audits the Outcome:** Confirm `otlp_galois_individual_slots_zeroed = true` and `otlp_pii_bytes_leaked_upstream = 0` in the signed report; verify network captures contain only fixed-size encrypted ciphertexts.

### 3. SOC 2 Type II — `CC8.1` (Change Management & Binary Supply-Chain Integrity)
* **Regulatory Requirement:** Prove production binaries match audited releases and maintain a complete third-party dependency inventory for vulnerability management.
* **What Causes It to Be Secure (*Pharmaceutical Lot Seal + Full Ingredient List*):** Release pipelines build offline against locked/vendored dependencies under `-D warnings`, emit `SHA256SUMS.txt` and a **CycloneDX 1.5 SBOM**, and bind the live executing binary's `SHA-256` into `PCR[10]` inside every attestation package.
* **How It Works & Is Applied:** `GET /ui-api/sbom` serves the live CycloneDX 1.5 JSON; `PCR[10]` pins the running binary hash in every `AUDITOR_EXECUTIVE_REPORT.md`.
* **How a Non-Cryptographer Audits the Outcome:** Match `hardware_attestation.binary_measurement.sha256_hex` against the release `SHA256SUMS.txt` manifest and scan the CycloneDX 1.5 SBOM with any standard SCA tool.

### 4. ISO/IEC 27001:2022 — `A.8.24` (Use of Post-Quantum & Threshold Cryptography)
* **Regulatory Requirement:** Deploy standardized, future-proof cryptography with transparent key management suited for long-lived regulated data.
* **What Causes It to Be Secure (*Federal-Grade Dual Locks Requiring Multi-Party Consent*):** Combines **NIST FIPS 203 (`ML-KEM-768`)**, **NIST FIPS 204 (`ML-DSA-65`)**, **NIST SP 800-232 (`Ascon-AEAD128`)**, classical `Ed25519` (hybrid security), dealerless 2-of-3 threshold RLWE encryption, and transparent **Plonky3 FRI STARKs** (zero trusted setup).
* **How It Works & Is Applied:** All receipts, manifests, and partial decryptions are hybrid-signed; 16×/32× algebraic batched STARKs prove honest custodian decryption in `~24–27 ms` verify time.
* **How a Non-Cryptographer Audits the Outcome:** Verify `supply_chain_slsa.pq_algorithm_suite` and `batched_stark_16_to_1_passed = true` with measured live prove/verify timings in the signed report.

### 5. ISO/IEC 27001:2022 — `A.8.11` (Data Masking & Telemetry PII Elimination)
* **Regulatory Requirement:** Prevent application metrics, traces, and operational telemetry from leaking customer PII to third-party observability SaaS vendors.
* **What Causes It to Be Secure (*Wire-Level Border X-Ray That Incinerates Names*):** The native Rust OTLP Firewall (`:4317` gRPC / `:4318` HTTP + Envoy `ext_proc`) parses OpenTelemetry Protobuf frames inside your perimeter, hard-drops PII attributes (`user.email`, `session.id`, IPs, SSNs), pseudonymizes cohort keys via keyed `BLAKE3`, and folds metrics into BFV Galois-collapsed aggregates.
* **How It Works & Is Applied:** Run `sovereign-mesh otlp-firewall` as a drop-in egress sidecar ahead of Datadog, Grafana Cloud, or Splunk.
* **How a Non-Cryptographer Audits the Outcome:** Check `otlp_protobuf_pii_dropped >= 4` and `otlp_pii_bytes_leaked_upstream = 0` in the signed report, or inject a synthetic `user.email="audit-canary@bank.com"` metric and confirm `0` bytes of the canary appear upstream.

### 6. NIST SP 800-53 Rev. 5 / CNSA 2.0 — `SC-12 / SC-13` (Cryptographic Key Custody & Hardware Protection)
* **Regulatory Requirement:** Generate and store private keys inside hardware-backed custody without plaintext exposure or single-point key assembly.
* **What Causes It to Be Secure (*Keys Born Inside Separate Vaults That Never Meet*):** Cross-CA 2-of-3 DKG (`ceremony serve|join`) creates custodian shares over independent organizational CAs so the full decryption key **never exists anywhere**. Each local Key Encryption Key (KEK) is wrapped via native **OASIS PKCS#11 HSM** (`SMESH_PKCS11_MODULE`) or platform KMS (`windows-dpapi`, AWS KMS, Azure Key Vault, GCP KMS).
* **How It Works & Is Applied:** Operators point each custodian node at its hardware HSM or cloud KMS; plaintext key files are refused.
* **How a Non-Cryptographer Audits the Outcome:** Verify `pkcs11_hsm_wrap_roundtrip_passed = true` and inspect `hardware_attestation.tee_and_hsm.active_kms_hsm_provider` in the signed report.

### 7. NIST SP 800-53 Rev. 5 / FedRAMP High — `SI-7 / AU-9` (Platform Integrity & Anti-Rollback Fencing)
* **Regulatory Requirement:** Detect software tampering and prevent a privileged cloud admin from rewinding VM disk snapshots to reset Differential Privacy budgets or resurrect revoked keys.
* **What Causes It to Be Secure (*Three Witnessed Hardware Odometers*):** A **3-node Raft quorum anchored to hardware TPM 2.0 Non-Volatile (NV) monotonic counters** witnesses every epoch and budget transition. Because hardware TPM counters only count forward and 2-of-3 replicas sign each generation certificate, any restored VM snapshot presents a stale generation and is rejected automatically.
* **How It Works & Is Applied:** Deployed across 3 physically distinct anchor replicas; every attestation package executes a live simulated VM snapshot rollback against replica #2 and verifies automatic defeat.
* **How a Non-Cryptographer Audits the Outcome:** Confirm `raft_tpm2_vm_rollback_defeated = true` and `hardware_attestation.tpm2_quote` in the signed report.

### 8. HIPAA Security Rule (`45 CFR §164.312(e)(1)`) / GDPR (`Art. 25 & 32`) — Zero-Plaintext Technical Safeguards & Privacy by Design
* **Regulatory Requirement:** Protect PHI/personal data technically during transmission and analysis, and prevent statistical singling-out or re-identification by default.
* **What Causes It to Be Secure (*Minimum Crowd Size + Lifetime Query Cap*):** Two fail-closed runtime governors block statistical inference before decryption occurs: **`k-anonymity` (`HTTP 403`)** blocks cohorts below the Privacy Officer's threshold, and **Differential Privacy (`HTTP 429`)** injects calibrated Laplace noise and locks queries once $\varepsilon_{\text{total}}$ is exhausted.
* **How It Works & Is Applied:** Enforced in `clean_room.rs` inside the held Rust process; governed exclusively by `PrivacyOfficer`.
* **How a Non-Cryptographer Audits the Outcome:** Trigger the live `< k` cohort refusal (`HTTP 403`) and DP budget exhaustion (`HTTP 429`) in the Enterprise Console or `sovereign-mesh verify-enterprise`.

### 9. OCC / Basel III Cross-Border Consortium (`SR 11-7 / BCBS 239`) — Multi-Jurisdiction Data Residency & Byzantine Resilience
* **Regulatory Requirement:** Keep customer financial records inside national borders, prove risk models cannot be corrupted by a compromised counterparty (SR 11-7), and preserve verifiable end-to-end risk data lineage (BCBS 239).
* **What Causes It to Be Secure (*Cross-Border Clearinghouse With Instant Cheater Detection*):** Each bank keeps raw ledgers in its regional VPC (`deploy/terraform/multi-vpc/`), runs its own CA, and submits only encrypted ciphertexts. Every partial decryption carries a **Plonky3 STARK proof**; if one bank injects even a `+1` forged modification, its proof fails instantaneously and the honest 2-of-3 quorum completes the exact computation with a Hybrid PQ signed receipt.
* **How It Works & Is Applied:** Multi-VPC Terraform + Helm deployment across independent institutional accounts.
* **How a Non-Cryptographer Audits the Outcome:** Execute the live Byzantine forgery / `+99999` poisoner drill in the UI or `verify-enterprise` and inspect the signed receipt proving bad-share isolation and exact recovery.

---

## 15-Minute Examiner "Try to Break It" Checklist

| # | Negative Test | Action | Expected Fail-Closed Result |
| :-: | :--- | :--- | :--- |
| **1** | **Report Tamper** | Edit 1 character in `attestation_package.json` and run `sovereign-mesh attest verify`. | Exits `1` (`SHA-256 mismatch` / `signature FAILED`). |
| **2** | **Role Escalation** | Call a query route using an `Operator` OIDC JWT. | `HTTP 403 Forbidden`. |
| **3** | **Small Cohort (`k`-Floor)** | Query a slice smaller than `min_cohort_size`. | `HTTP 403 Forbidden` (blocked pre-decryption). |
| **4** | **DP Budget Exhaustion** | Submit repeated queries until $\varepsilon_{\text{spent}} = \varepsilon_{\text{total}}$. | `HTTP 429 Too Many Requests`. |
| **5** | **Byzantine Forger** | Trigger the `+1·Δ` forged custodian drill. | Forged share rejected by STARK; honest quorum succeeds. |
| **6** | **OTLP PII Canary** | Send `user.email="canary@audit.test"` through `:4317`/`:4318`. | `0 B` of canary reaches upstream collector. |

---

## Honest Out-of-Scope & Shared Responsibility Boundaries

- **2-of-3 Collusion:** If two of three independent custodians collude, threshold confidentiality is broken by mathematical definition; institutions must keep custodian VPCs and legal governance independent.
- **Pre-Encryption Endpoint Security:** Host root compromise *before* edge encryption remains an organizational endpoint control (hardening, EDR, physical security), mitigated by `PCR[10]` binary verification and PKCS#11 HSM wrapping.
- **Formal Third-Party Attestation:** Native signed attestation packages provide deterministic, continuous cryptographic evidence that **accelerates**—but does not replace—formal CPA SOC 2 Type II, ISO 27001 certification, FedRAMP 3PAO assessment, or legal counsel BAA/DPA sign-off.
