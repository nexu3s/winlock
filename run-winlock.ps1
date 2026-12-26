<#
.SYNOPSIS
    Starts WinLock Version 1 locally in development/user-session mode (`winlock-service --dev` + `winlock-ui`).
#>
$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$ServiceExe = Join-Path $Root 'target\release\winlock-service.exe'
$UiExe = Join-Path $Root 'apps\winlock-ui\src-tauri\target\release\winlock-ui.exe'

if (-not (Test-Path $ServiceExe)) {
    throw "winlock-service.exe not found at $ServiceExe. Build with: cargo build --release -p winlock-service"
}
if (-not (Test-Path $UiExe)) {
    throw "winlock-ui.exe not found at $UiExe. Build with: cargo build --release --manifest-path apps\winlock-ui\src-tauri\Cargo.toml"
}

$existingService = Get-Process -Name 'winlock-service' -ErrorAction SilentlyContinue
if (-not $existingService) {
    Write-Host "Starting winlock-service (--dev)..." -ForegroundColor Cyan
    $serviceProc = Start-Process -FilePath $ServiceExe -ArgumentList '--dev' -PassThru -WindowStyle Minimized
    Start-Sleep -Milliseconds 800
} else {
    Write-Host "winlock-service is already running (PID: $($existingService.Id -join ', '))." -ForegroundColor Yellow
}

Write-Host "Launching WinLock UI..." -ForegroundColor Green
Start-Process -FilePath $UiExe
