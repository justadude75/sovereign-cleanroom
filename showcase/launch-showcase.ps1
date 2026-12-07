<#
.SYNOPSIS
    One-command launcher for the Sovereign Mesh Live Glassbox Showcase.
.EXAMPLE
    .\showcase\launch-showcase.ps1
    .\showcase\launch-showcase.ps1 -Port 8787
    .\showcase\launch-showcase.ps1 -SelfTest
#>
param(
    [int]$Port = 8787,
    [switch]$SelfTest
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$ServerPy = Join-Path $PSScriptRoot "server.py"

Push-Location $RepoRoot
try {
    if ($SelfTest) {
        & python $ServerPy --self-test
        exit $LASTEXITCODE
    }
    Write-Host "Launching Sovereign Mesh Live Glassbox Showcase on http://127.0.0.1:$Port ..."
    & python $ServerPy --port $Port
} finally {
    Pop-Location
}
