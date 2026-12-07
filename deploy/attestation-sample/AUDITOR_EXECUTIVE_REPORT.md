# Sovereign Clean Room — Hardware & Compliance Attestation Report

- **Attestation ID:** `ATT-CR-1796634298953-aae03663`
- **Organization / Environment:** `Enterprise Sovereign Consortium` / `production`
- **Product Version:** `sovereign-cleanroom v1.2.0`
- **Canonical SHA-256:** `bf73d6642ba0159486ca96da085630ed62624d61896aeabeee8bd7b2f3af67b1`
- **Signature Suite:** Hybrid `Ed25519 (64 B) + NIST FIPS 204 ML-DSA-65 (3309 B)`

---

## 1. Silicon & Hardware Attestation Evidence

| Attribute | Measured Value |
| :--- | :--- |
| **CPU Silicon** | `13th Gen Intel(R) Core(TM) i5-13600K` (`GenuineIntel` · Family 6 Model 183 Stepping 1 · 20 logical cores) |
| **Hardware Crypto / SIMD ISA** | AES-NI=`true` · SHA=`true` · RDRAND=`true` · AVX2=`true` · AVX-512=`false` |
| **Executing Binary PCR[10] (SHA-256)** | `aae0366394303b066e93da3289d121e3373bb5590a9816b29fce65773ce60435` (`9991680 B`) |
| **TPM 2.0 Device / Interface** | Present=`true` (`windows-tbs-tpm2 (tbs.dll Tbsi_Context_Create)`) |
| **TCG `TPMS_ATTEST` Composite PCR Digest** | `7660c2cb50988754d4a8c12197f1da36e6f43c234f0f51060f2cbe9d905d7759` (`PCR[0, 7, 10, 14]`) |
| **Active KMS / HSM Custody Provider** | `windows-dpapi` (PKCS#11 configured=`false`) |
| **Confidential Compute TEEs Detected** | SEV-SNP=`false` · TDX=`false` · SGX=`false` · Nitro=`false` |

---

## 2. Live Cryptographic Control Execution Proofs (1325.7 ms)

- **OIDC 4-Role Separation of Duties:** `true`
- **Native OTLP Protobuf PII Dropped / Leaked Upstream:** `4` dropped / `0` B leaked (`individual_slots_zeroed = true`)
- **PKCS#11 HSM Key Wrapping Roundtrip:** `true`
- **3-Node Raft + TPM 2.0 NV Anti-Rollback (VM Snapshot Defeated):** `true`
- **16× Algebraic Batched Plonky3 STARK:** `true` (prove `404.4 ms`, verify `24.1 ms`)

---

## 3. Regulatory Framework Control Matrix

| Framework | Control | Title | Status | Technical Mechanism |
| :--- | :--- | :--- | :--- | :--- |
| SOC 2 Type II | `CC6.1` | Logical Access & Separation of Duties | **PASS** | RFC 7519 OIDC JWT (EdDSA/HS256) enforcing 4-role RBAC (Operator / PrivacyOfficer / Analyst / ReadOnlyAuditor) |
| SOC 2 Type II | `CC6.7` | Data Confidentiality in Transit & Computation | **PASS** | Hybrid PQ mTLS (ML-KEM-768 + TLS 1.3) + 4-round PASTA-3 + BFV Galois slot-zeroing |
| SOC 2 Type II | `CC8.1` | Change Management & Binary Supply-Chain Integrity | **PASS** | Executing binary SHA-256 bound into PCR[10] (aae0366394303b06) + CycloneDX 1.5 SBOM |
| ISO/IEC 27001:2022 | `A.8.24` | Use of Post-Quantum & Threshold Cryptography | **PASS** | Dealerless 2-of-3 RLWE BFV (128-bit PQ) + NIST FIPS 203 ML-KEM-768 + FIPS 204 ML-DSA-65 + Plonky3 FRI STARKs |
| ISO/IEC 27001:2022 | `A.8.11` | Data Masking & Telemetry PII Elimination | **PASS** | Native OTLP gRPC/HTTP PII attribute drop + keyed-BLAKE3 pseudonymization + BFV Galois collapse |
| NIST SP 800-53 Rev. 5 / CNSA 2.0 | `SC-12 / SC-13` | Cryptographic Key Custody & Hardware Protection | **PASS** | Native PKCS#11 HSM C-ABI + active host KMS provider `windows-dpapi` + Zero-Shared-Disk Cross-CA DKG |
| NIST SP 800-53 Rev. 5 / FedRAMP High | `SI-7 / AU-9` | Hardware Platform Integrity & Tamper-Evident Rollback Fencing | **PASS** | TCG TPMS_ATTEST quote (hw_tpm2=true) + 3-node Raft/TPM 2.0 NV monotonic counter defeating VM snapshot rollback |
| HIPAA Security Rule (45 CFR §164.312) / GDPR Art. 25 & 32 | `§164.312(e)(1) / Art. 32` | Zero-Plaintext Technical Safeguards & Privacy by Design | **PASS** | 0 B PII/PHI exposed to untrusted gateway/collectors; fail-closed k-anonymity (HTTP 403) & Differential Privacy cap (HTTP 429) |
| OCC / Basel III Cross-Border Consortium | `SR 11-7 / BCBS 239` | Multi-Jurisdiction Data Residency & Byzantine Resilience | **PASS** | Cross-CA 2-of-3 dealerless custody across independent org VPCs + Plonky3 STARK Byzantine failover + Hybrid PQ receipts |

---

## 4. Offline Verification Command

```bash
sovereign-mesh attest verify attestation_package.json
```
