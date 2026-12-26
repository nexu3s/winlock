<#
.SYNOPSIS
    Builds production Release binaries (frontend + winlock-service + winlock-ui)
    and compiles the standalone Windows installer `dist-installer\WinLock-Setup-1.0.0-x64.exe`.
#>
$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$UiDir = Join-Path $Root 'apps\winlock-ui'
$IssFile = Join-Path $Root 'installer\winlock.iss'
$Vcvars = 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat'
$Cargo = 'C:\Users\nexus\.cargo\bin\cargo.exe'

$IsccCandidates = @(
    'C:\Program Files (x86)\Inno Setup 6\ISCC.exe',
    'C:\Program Files\Inno Setup 6\ISCC.exe',
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
)
$Iscc = $IsccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $Iscc) {
    throw "Inno Setup 6 (ISCC.exe) not found. Install via: winget install JRSoftware.InnoSetup"
}

Write-Host "[1/4] Building WinLock React/TypeScript frontend..." -ForegroundColor Cyan
Push-Location $UiDir
try {
    npm run typecheck
    if ($LASTEXITCODE -ne 0) { throw "Frontend typecheck failed" }
    npm run build
    if ($LASTEXITCODE -ne 0) { throw "Frontend Vite build failed" }
} finally {
    Pop-Location
}

Write-Host "[2/4] Building winlock-service (Release)..." -ForegroundColor Cyan
cmd /c "call `"$Vcvars`" >nul && `"$Cargo`" build --offline --release --manifest-path `"$Root\Cargo.toml`" -p winlock-service"
if ($LASTEXITCODE -ne 0) { throw "winlock-service release build failed" }

Write-Host "[3/4] Building winlock-ui (Release, embedded assets & icon)..." -ForegroundColor Cyan
cmd /c "call `"$Vcvars`" >nul && `"$Cargo`" build --offline --release --manifest-path `"$Root\apps\winlock-ui\src-tauri\Cargo.toml`""
if ($LASTEXITCODE -ne 0) { throw "winlock-ui release build failed" }

Write-Host "[4/4] Compiling Inno Setup installer..." -ForegroundColor Cyan
& $Iscc $IssFile
if ($LASTEXITCODE -ne 0) { throw "Inno Setup compilation failed" }

$OutExe = Get-ChildItem (Join-Path $Root 'dist-installer\WinLock-Setup-*-x64.exe') | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $OutExe) { throw "Built installer not found in dist-installer" }
$SizeMb = [Math]::Round($OutExe.Length / 1MB, 2)
Write-Host "SUCCESS: Built $($OutExe.FullName) ($SizeMb MB)" -ForegroundColor Green
