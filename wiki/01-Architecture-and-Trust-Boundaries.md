# 01 — Architecture & Trust Boundaries

Sovereign Clean Room separates **computation**, **secret custody**, **rollback prevention**, and **governance** across 9 isolated roles communicating over **Hybrid Post-Quantum mTLS** (`rustls` TLS 1.3 + `Ed25519` + `NIST FIPS 204 ML-DSA-65` + ephemeral `ML-KEM-768`).

---

## 1. The 9-Role Process Model

| Role | Count | Secrets Held | Primary Responsibility |
| --- | --- | --- | --- |
| `anchor-1..3` | 3 | Anchor Ed25519 signing key | 2-of-3 quorum monotonic fencing generation; blocks backup replay and state rollback |
| `custodian-1..3` | 3 | 1-of-3 RLWE Shamir key share | Dealerless threshold MHE decryption with 128-bit PQ Plonky3 `PartialDecryptAir` STARK proofs |
| `gateway` | 1 | **0 FHE secret keys** | Public STARK verifier, 4-round PASTA-3 + BFV Galois slot-zeroing, DP budget governor, OTel/REST API |
| `recipient` | 1 | **0 FHE secret keys** | Verifies custodian STARKs, automatically fails over around Byzantine shares, writes Hybrid PQ WAL |
| `source` | 1 | Enrolled edge device keys | Track 1 Ascon-AEAD128 opening & `AsconBatchAir`/`GrecoRlweAir` STARK proving |

---

## 2. Two Cryptographic Data Tracks

1. **Track 1 — Authenticated Telemetry & Batch STARKs (`Ascon-AEAD128` + `AsconBatchAir` + `GrecoRlweAir`):**
   - Edge devices seal readings into `124 B` NIST SP 800-232 `Ascon-AEAD128` packets (fragmentable into `3` RFC 9011 `51 B` LoRa SF12 SCHC tiles).
   - `GrecoRlweAir` proves valid key-parameterized BFV RLWE encryption under any rotated public key with zero trusted setup.
2. **Track 2 — Confidential OTel Firewall & Consortium Risk (`PASTA-3` + BFV Galois Slot Collapse):**
   - Edge agents emit `48 B` symmetric `PASTA-3` wire frames (`0 B` PII on the wire).
   - The untrusted gateway homomorphically evaluates the 4-round `PASTA-3` decryption circuit into BFV and executes **BFV Galois automorphism slot-collapse**, mathematically destroying individual record slots (`individual_slots_zeroed == true`) before threshold decryption.

---

## 3. Explicit Out-of-Scope Boundaries

- **Endpoint compromise prior to encryption:** Plaintext must be sealed by `mesh-edge` on the originating host; Sovereign Clean Room cannot protect data stolen before encryption.
- **Supermajority custodian collusion:** Security relies on at least 2 of 3 custodian organizations remaining independent (compromise of 2+ custodians allows threshold decryption).

*Next in funnel →* [02 — Deployment & Day-2 Maintenance](02-Deployment-and-Maintenance-Guide.md)
