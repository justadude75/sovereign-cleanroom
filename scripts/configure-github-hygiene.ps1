param(
  [string]$Owner = "justadude75",
  [string]$Repo = "sovereign-cleanroom"
)

$ErrorActionPreference = "Continue"
$Slug = "$Owner/$Repo"

$topics = @(
  "post-quantum-cryptography",
  "fhe",
  "zk-stark",
  "plonky3",
  "data-clean-room",
  "differential-privacy",
  "opentelemetry",
  "envoy-proxy",
  "confidential-computing",
  "rust"
)

& gh repo edit $Slug `
  --description "Post-Quantum Zero-Plaintext Consortium Data Bus & Confidential Envoy/OTel Firewall (Dealerless 2-of-3 RLWE FHE + Plonky3 STARKs + PASTA-3 + DP Governance)" `
  --enable-issues `
  --enable-discussions `
  --delete-branch-on-merge `
  --add-topic ($topics -join ",")

Write-Host "Configured hygiene & topics for https://github.com/$Slug"
