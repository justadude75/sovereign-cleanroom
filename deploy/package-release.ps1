# Reproducible v1.2.0 Release Packaging Script for Sovereign Clean Room (Zero-Leak)
param(
  [string]$Version = "1.2.0"
)
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root "dist"
$stageName = "sovereign-cleanroom-v$Version-windows-x86_64"
$stage = Join-Path $dist $stageName
$zipPath = Join-Path $dist "$stageName.zip"

if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Force -Path $stage | Out-Null

$bin = Join-Path $root "target\release\sovereign-mesh.exe"
if (-not (Test-Path $bin)) {
  throw "Release binary missing at $bin. Run: cargo build --release --workspace"
}

Copy-Item $bin $stage
foreach ($f in @("README.md", "LICENSE", "LICENSE-APACHE", "LICENSE-MIT", "COMMERCIAL_LICENSING.md", "SECURITY.md", "CHANGELOG.md")) {
  $p = Join-Path $root $f
  if (Test-Path $p) { Copy-Item $p $stage }
}
Copy-Item (Join-Path $root "docs") (Join-Path $stage "docs") -Recurse -Force
Copy-Item (Join-Path $root "wiki") (Join-Path $stage "wiki") -Recurse -Force
Copy-Item (Join-Path $root "deploy") (Join-Path $stage "deploy") -Recurse -Force

if (Test-Path $zipPath) { Remove-Item -Force $zipPath }
Compress-Archive -Path "$stage\*" -DestinationPath $zipPath -CompressionLevel Optimal
Remove-Item -Recurse -Force $stage

$sbom = Join-Path $root "deploy\sbom-cyclonedx.json"
if (Test-Path $sbom) { Copy-Item $sbom (Join-Path $dist "sovereign-cleanroom-v$Version-sbom-cyclonedx.json") -Force }

$checksumLines = Get-ChildItem $dist -File | Where-Object { $_.Name -ne "SHA256SUMS.txt" } | Sort-Object Name | ForEach-Object {
  $h = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower()
  "$h  $($_.Name)"
}
Set-Content -Path (Join-Path $dist "SHA256SUMS.txt") -Value $checksumLines -Encoding ASCII

Write-Host "Packaged Sovereign Clean Room v$Version -> $zipPath"
Get-Content (Join-Path $dist "SHA256SUMS.txt")
