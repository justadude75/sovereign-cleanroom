<#
.SYNOPSIS
    Consolidated Windows operational controller for sovereign-mesh.
    Replaces all legacy scripts/tasks with ONE clean service & operator control CLI.

.EXAMPLE
    .\manage-service.ps1 -Action verify-ops
    .\manage-service.ps1 -Action verify-soak
    .\manage-service.ps1 -Action init
    .\manage-service.ps1 -Action install-task
    .\manage-service.ps1 -Action health
    .\manage-service.ps1 -Action status
    .\manage-service.ps1 -Action rotate-fhe
    .\manage-service.ps1 -Action rotate-certs
    .\manage-service.ps1 -Action revoke-device -SourceId 5
    .\manage-service.ps1 -Action enroll-device -SourceId 5
    .\manage-service.ps1 -Action backup -BackupOut "backups\snapshot-$(Get-Date -Format yyyyMMdd-HHmmss)"
#>
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet(
        "init", "serve", "health", "status",
        "rotate-fhe", "rotate-certs", "fence-advance",
        "enroll-device", "revoke-device",
        "submit-cohort", "submit-pasta",
        "backup", "restore", "verify-ops", "verify-soak",
        "install-task", "uninstall-task", "service-status"
    )]
    [string]$Action,

    [string]$ConfigPath = "$PSScriptRoot\sovereign-mesh.toml",
    [ValidateSet("all", "anchor", "custodian", "gateway", "recipient", "source")]
    [string]$Role = "all",
    [int]$CustodianId = 1,
    [int]$AnchorId = 1,
    [int]$SourceId = 0,
    [int]$SoakCohorts = 6,
    [string]$BackupOut = "$PSScriptRoot\..\backups\latest",
    [string]$RestoreTarget = "$PSScriptRoot\..\data\restored",
    [string]$TaskName = "SovereignMeshService"
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path "$PSScriptRoot\..").Path
$BinPath = Join-Path $RepoRoot "target\release\sovereign-mesh.exe"

if (-not (Test-Path $BinPath)) {
    Write-Host "Release binary not found at $BinPath. Building offline..."
    Push-Location $RepoRoot
    try {
        cargo build --offline --release --bin sovereign-mesh
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
    } finally {
        Pop-Location
    }
}

Push-Location $RepoRoot
try {
    switch ($Action) {
        "init"           { & $BinPath init --config $ConfigPath }
        "serve"          { & $BinPath serve --config $ConfigPath --role $Role --custodian-id $CustodianId --anchor-id $AnchorId }
        "health"         { & $BinPath ctl health --config $ConfigPath }
        "status"         { & $BinPath ctl status --config $ConfigPath }
        "rotate-fhe"     { & $BinPath ctl rotate-fhe --config $ConfigPath }
        "rotate-certs"   { & $BinPath ctl rotate-certs --config $ConfigPath }
        "fence-advance"  { & $BinPath ctl fence-advance --config $ConfigPath }
        "enroll-device"  { & $BinPath ctl enroll-device --config $ConfigPath --source-id $SourceId }
        "revoke-device"  { & $BinPath ctl revoke-device --config $ConfigPath --source-id $SourceId }
        "submit-cohort"  { & $BinPath ctl submit-cohort --config $ConfigPath }
        "submit-pasta"   { & $BinPath ctl submit-pasta --config $ConfigPath }
        "backup"         { & $BinPath backup --config $ConfigPath --out $BackupOut }
        "restore"        { & $BinPath restore --backup $BackupOut --dir $RestoreTarget --config $ConfigPath }
        "verify-ops"     { & $BinPath verify-ops --dir (Join-Path $RepoRoot "data\ops-qualification") }
        "verify-soak"    { & $BinPath verify-soak --dir (Join-Path $RepoRoot "data\soak-qualification") --cohorts $SoakCohorts }
        "install-task" {
            $taskAction = New-ScheduledTaskAction -Execute $BinPath -Argument "serve --config `"$ConfigPath`" --role $Role" -WorkingDirectory $RepoRoot
            $trigger = New-ScheduledTaskTrigger -AtLogOn
            $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Days 365)
            Register-ScheduledTask -TaskName $TaskName -Action $taskAction -Trigger $trigger -Settings $settings -Description "Unified Sovereign Mesh Full-PQ Rust Service (Track 1 + Track 2)" -Force | Out-Null
            Write-Host "Installed single consolidated scheduled task '$TaskName'. Run 'Start-ScheduledTask -TaskName $TaskName' when ready."
        }
        "uninstall-task" {
            $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
            if ($existing) {
                Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
                Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
                Write-Host "Removed scheduled task '$TaskName'."
            } else {
                Write-Host "Scheduled task '$TaskName' is not installed."
            }
        }
        "service-status" {
            $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
            if ($task) {
                Write-Host "Task '$TaskName': State=$($task.State)"
            } else {
                Write-Host "Task '$TaskName': Not installed"
            }
            $procs = Get-Process -Name "sovereign-mesh" -ErrorAction SilentlyContinue
            if ($procs) {
                $procs | Format-Table Id, ProcessName, CPU, WorkingSet64 -AutoSize
            } else {
                Write-Host "Running sovereign-mesh processes: 0"
            }
        }
    }
} finally {
    Pop-Location
}
