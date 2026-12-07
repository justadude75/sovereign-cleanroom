# Threat Model — Sovereign Clean Room

## Adversaries Considered

1. **Compromised Cloud Operator / Gateway Host:**
   - *Capability:* Full root access, memory dumps, network taps, and disk snapshots on the `--role gateway` server and Envoy/OTel proxy.
   - *Mitigation:* Gateway holds zero FHE private keys and never decrypts row-level records. `PASTA-3` transciphering + BFV Galois slot collapse zeroes individual record slots (`individual_slots_zeroed == true`) before threshold decryption.
2. **Malicious / Byzantine Custodian (Up to 1 of 3 Compromised):**
   - *Capability:* Attempts to decrypt unilaterally, return forged partial decryptions, or stall the consortium.
   - *Mitigation:* 2-of-3 dealerless RLWE secret sharing prevents unilateral decryption. Every partial decryption must carry a valid 128-bit PQ Plonky3 `PartialDecryptAir` STARK; forged shares fail verification (~17 ms) and the recipient automatically fails over to the remaining 2 honest custodians.
3. **Poisoning / Out-of-Range Data Contributor:**
   - *Capability:* Submits malformed RLWE ciphertexts or extreme gradient/metric values to corrupt aggregates or induce FHE noise overflow.
   - *Mitigation:* `GrecoRlweAir` STARKs prove bounded well-formed RLWE encryption, and `federated_clipped_avg` enforces strict $L_\infty$ coordinate clipping.
4. **Differencing & Membership-Inference Analyst:**
   - *Capability:* Issues repeated overlapping queries or targets small cohorts to isolate an individual record.
   - *Mitigation:* Fail-closed per-tenant DP budget accounting (`429 Too Many Requests` when $\varepsilon$ or query quota is exhausted) and `k`-anonymity floor (`403 Forbidden` when `cohort_size < min_cohort_size`).
5. **Harvest-Now, Decrypt-Later Quantum Adversary:**
   - *Capability:* Records all inter-organization traffic and stored ciphertexts for future cryptographically relevant quantum computers.
   - *Mitigation:* RLWE BFV, Plonky3 FRI STARKs, `PASTA-3`, `Ascon-AEAD128`, `ML-KEM-768`, and `ML-DSA-65` provide end-to-end post-quantum confidentiality and authenticity.

## Out of Scope
- Compromising $\ge 2$ of 3 independent custodian organizations simultaneously.
- Compromising an edge device *before* `mesh-edge` encrypts the local reading.
