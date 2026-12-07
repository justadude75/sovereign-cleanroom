# 04 — FAQ & Cryptographic Glossary

## Frequently Asked Questions

**Why pure-math zkFHE instead of hardware TEEs (AWS Nitro, Intel SGX, AMD SEV-SNP)?**
Hardware enclaves require trusting the cloud vendor's silicon, microcode, and attestation infrastructure, and have suffered recurring side-channel breaks. Sovereign Clean Room removes the cloud vendor from the trust boundary completely using post-quantum lattice cryptography, transparent FRI STARKs, and multi-organization 2-of-3 custody.

**Why is the repository split between `MIT OR Apache-2.0` and `BSL 1.1`?**
Edge adoption requires zero friction: `mesh-proto`, `mesh-edge`, `bindings/`, and `vendor/plonky3/` are permissively licensed (`MIT OR Apache-2.0`) so any vendor can embed the wire protocol. The zkFHE and clean-room engine crates use `BSL 1.1` so security auditors, researchers, and internal enterprise teams have full source transparency and free self-hosted use, while commercial cloud hyperscalers cannot wrap the core as a managed SaaS without a commercial license. Every BSL 1.1 release converts automatically to `Apache-2.0` after 4 years (`2030-12-07`).

**What happens if a tenant runs out of Differential Privacy budget?**
The gateway fails closed with `HTTP 429 Too Many Requests` and logs the refusal. Budget state is persisted in the crash-safe WAL so restarts do not reset privacy accounting.

**What happens if one custodian organization goes offline or behaves maliciously?**
2-of-3 threshold decryption tolerates 1 offline or Byzantine custodian seamlessly. If a custodian returns a forged partial decryption share (even a targeted `+1·Δ` single-slot manipulation), Plonky3 `PartialDecryptAir` rejects it in ~17 ms and the recipient automatically fails over to the remaining 2 honest custodians.

---

## Cryptographic Glossary

- **BFV SIMD:** Brakerski-Fan-Vercauteren leveled homomorphic encryption packing integer vectors modulo $t = 65537$ into $N = 2048$ polynomial slots.
- **Dealerless RLWE DKG:** Distributed Key Generation protocol where custodians jointly create a public BFV key without any machine ever computing or holding the joint secret key $s$.
- **Galois Slot Collapse (`individual_slots_zeroed == true`):** Homomorphic rotation-and-sum circuit that accumulates all slots into an aggregate while algebraically destroying per-record slots in ciphertext space.
- **`GrecoRlweAir`:** Transparent Plonky3 FRI STARK proving a BFV ciphertext was validly formed with bounded error under any rotated public key.
- **`PartialDecryptAir`:** 128-bit post-quantum Plonky3 FRI STARK proving a custodian computed its threshold decryption share honestly against its pinned Poseidon2 share commitment.
- **`PASTA-3`:** 4-round FHE-friendly symmetric stream cipher over $\mathbb{F}_{65537}$ enabling `48 B` edge uplinks transciphered into BFV on the untrusted gateway.
