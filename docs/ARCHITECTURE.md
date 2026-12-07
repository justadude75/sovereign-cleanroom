# Sovereign Clean Room — System Architecture

Sovereign Clean Room eliminates single-operator and cloud-hardware trust from cross-organizational analytics and telemetry pipelines using four strictly isolated security domains:

## 1. Security Domains

1. **Edge Emitters (`mesh-edge` / `--role source`):**
   Hold only their own symmetric `PASTA-3` or `Ascon-AEAD128` device keys. Seal telemetry or cohort rows locally before packets leave the premise or VPC.
2. **Untrusted Cloud Gateway (`--role gateway`):**
   Holds **zero FHE secret keys** and **zero plaintext**. Verifies public Plonky3 FRI STARKs (`GrecoRlweAir`, `AsconBatchAir`), executes 4-round `PASTA-3` transciphering into BFV + Galois slot collapse (`individual_slots_zeroed == true`), enforces per-tenant bearer tokens, Differential Privacy budgets, and $k$-anonymity floors, and signs compliance receipts.
3. **Dealerless 2-of-3 Multi-Org Custodians (`--role custodian` + `--role anchor`):**
   Deployed across independent legal jurisdictions or cloud accounts. Run a dealerless RLWE Distributed Key Generation (DKG) protocol so no party ever reconstructs the joint secret key $s$. Each threshold decryption produces a 128-bit post-quantum Plonky3 `PartialDecryptAir` STARK proof; any corrupted or Byzantine custodian is automatically detected and bypassed in ~17 ms.
4. **Zero-Key Analytics Recipient (`--role recipient`):**
   Verifies custodian STARK proofs and combines valid shares to output only the calibrated DP aggregate and Hybrid PQ compliance receipt.

## 2. Production Deployment Topologies

- **Multi-Org Kubernetes:** [`deploy/k8s/sovereign-mesh-cleanroom.yaml`](../deploy/k8s/sovereign-mesh-cleanroom.yaml) deploys the complete 9-workload stack (`smesh-init`, `anchor1..3`, `custodian1..3`, `gateway`, `recipient`, `source`) with PVCs, KMS secret injection, and Prometheus scrape annotations.
- **Multi-VPC Docker Compose:** [`deploy/docker-compose.yml`](../deploy/docker-compose.yml) runs the full consortium locally or across VPN-peered hosts.
- **KMS / HSM Envelope Custody:** [`deploy/kms/`](../deploy/kms/) provides external envelope-wrapping bridges (`SMESH_KMS_EXEC_CMD`) for AWS KMS, Azure Key Vault, GCP KMS, HashiCorp Vault Transit, and PKCS#11 HSMs.
