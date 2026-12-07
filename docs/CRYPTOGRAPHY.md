# Cryptography Specification — Sovereign Clean Room

Every cryptographic primitive in Sovereign Clean Room is post-quantum, transparent (zero trusted setup), and implemented in pure audited Rust without relying on hardware enclaves (SGX / Nitro / SEV-SNP).

| Primitive | Standard / Construction | Security Target | Role |
| --- | --- | --- | --- |
| **Threshold FHE** | RLWE BFV SIMD over $\mathbb{Z}_q[X]/(X^N+1)$, $t = 65537$, 2-of-3 Shamir dealerless DKG | 128-bit PQ (`Prod128`) | Homomorphic pooling, weighted dot-product, vectorized `DP-FedAvg`, Galois slot collapse |
| **Transciphering** | 4-round `PASTA-3` over $\mathbb{F}_{65537}$ | 128-bit PQ | Compresses edge uplink to `48 B` while transciphering into BFV ciphertexts on the untrusted gateway |
| **ZK Proofs** | Plonky3 0.7.0 Goldilocks / Poseidon2 FRI STARKs (`GrecoRlweAir`, `PartialDecryptAir`, `AsconBatchAir`) | 128-bit PQ, transparent | Proves RLWE input validity, verifiable threshold partial decryptions (~17 ms verify), and batch integrity |
| **Edge AEAD** | NIST SP 800-232 `Ascon-AEAD128` | 128-bit | Lightweight authenticated encryption for IoT / constrained sensors (`124 B` wire frame) |
| **Signatures & mTLS** | Hybrid `Ed25519 + NIST FIPS 204 ML-DSA-65` | CNSA 2.0 hybrid PQ | Mutual authentication between gateway/custodians/anchors and regulator-verifiable `CleanRoomQueryReceipt` ledger |
| **Key Encapsulation** | NIST FIPS 203 `ML-KEM-768` | NIST Level 3 PQ | Post-quantum session establishment |
| **Differential Privacy** | OS-seeded exact inverse-CDF Laplace ($\varepsilon$-DP) & Box-Muller Gaussian ($(\varepsilon,\delta)$-DP) | Configurable per tenant | Fail-closed budget accounting (`429`) and $k$-anonymity floor (`403`) |
