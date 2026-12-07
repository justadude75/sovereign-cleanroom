param(
  [string]$Owner = "justadude75",
  [string]$Repo = "sovereign-cleanroom",
  [string]$Version = "1.1.0"
)

$ErrorActionPreference = "Continue"
$Slug = "$Owner/$Repo"

Write-Host "==> Checking GitHub CLI auth..."
& gh auth status
if ($LASTEXITCODE -ne 0) {
  Write-Error "Run 'gh auth login' first."
  exit 1
}

Write-Host "==> Checking whether $Slug exists..."
& gh repo view $Slug *> $null
if ($LASTEXITCODE -ne 0) {
  Write-Host "==> Creating public repository $Slug..."
  & gh repo create $Slug --public `
    --description "Post-Quantum Zero-Plaintext Consortium Data Bus & Confidential Envoy/OTel Firewall (Dealerless 2-of-3 RLWE FHE + Plonky3 STARKs + PASTA-3 + DP Governance)" `
    --homepage "https://github.com/$Slug"
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host "==> Setting remote origin and pushing main..."
$remoteUrl = "https://github.com/$Slug.git"
& git remote remove origin *> $null
& git remote add origin $remoteUrl
& git branch -M main
& git push -u origin main
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "==> Applying repository topics & hygiene..."
& "$PSScriptRoot\configure-github-hygiene.ps1" -Owner $Owner -Repo $Repo

Write-Host "==> Tagging & publishing release v$Version..."
& git tag -f "v$Version"
& git push -f origin "v$Version"
& gh release view "v$Version" --repo $Slug *> $null
if ($LASTEXITCODE -ne 0) {
  & gh release create "v$Version" --repo $Slug --title "Sovereign Clean Room v$Version" --notes-file "CHANGELOG.md"
}

Write-Host "`nPublished cleanly to https://github.com/$Slug"
