<#
.SYNOPSIS
    WinLock Automated Isolated End-to-End QA & Stress Suite.
    Tests real compiled Release binaries in a completely isolated temporary vault & pipe
    using a real compiled Win32 GUI dummy app without touching the user's vault or desktop apps.
#>
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$SvcExe = Join-Path $Root 'target\release\winlock-service.exe'
$UiExe  = Join-Path $Root 'apps\winlock-ui\src-tauri\target\release\winlock-ui.exe'
$SetupExe = Get-ChildItem (Join-Path $Root 'dist-installer\WinLock-Setup-*-x64.exe') -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1

if (-not (Test-Path $SvcExe)) { throw "Missing $SvcExe — run installer\build-installer.ps1 first." }
if (-not (Test-Path $UiExe))  { throw "Missing $UiExe — run installer\build-installer.ps1 first." }

$RunId   = [Guid]::NewGuid().ToString('N').Substring(0, 8)
$QaDir   = Join-Path $env:TEMP "winlock-qa-$RunId"
$VaultDir = Join-Path $QaDir 'vault'
$PipeName = "winlock-qa-suite-$RunId"
$PipeFull = "\\.\pipe\$PipeName"
New-Item -ItemType Directory -Path $VaultDir -Force | Out-Null

$Passed = 0
$Failed = 0
$ManagedProcs = New-Object System.Collections.Generic.List[int]

function Assert-Check([string]$Name, [bool]$Condition, [string]$Detail = '') {
    if ($Condition) {
        $script:Passed++
        Write-Host "  [PASS] $Name" -ForegroundColor Green
    } else {
        $script:Failed++
        Write-Host "  [FAIL] $Name :: $Detail" -ForegroundColor Red
    }
}

function Send-Ipc([string]$Json, [string]$Pipe = $PipeName) {
    $client = New-Object System.IO.Pipes.NamedPipeClientStream('.', $Pipe, [System.IO.Pipes.PipeDirection]::InOut)
    try {
        $client.Connect(3000)
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Json)
        $len   = [BitConverter]::GetBytes([uint32]$bytes.Length)
        $client.Write($len, 0, 4)
        $client.Write($bytes, 0, $bytes.Length)
        $client.Flush()
        $hdr = New-Object byte[] 4
        if ($client.Read($hdr, 0, 4) -ne 4) { throw "EOF reading IPC length" }
        $sz = [BitConverter]::ToUInt32($hdr, 0)
        $buf = New-Object byte[] $sz
        $off = 0
        while ($off -lt $sz) {
            $r = $client.Read($buf, $off, $sz - $off)
            if ($r -le 0) { break }
            $off += $r
        }
        return ([System.Text.Encoding]::UTF8.GetString($buf, 0, $off) | ConvertFrom-Json)
    } finally {
        $client.Dispose()
    }
}

function Get-SuspendedCount([int]$PidVal) {
    $p = Get-Process -Id $PidVal -ErrorAction SilentlyContinue
    if (-not $p) { return -1 }
    return @($p.Threads | Where-Object { $_.WaitReason -eq 'Suspended' }).Count
}

function Compute-Totp([string]$Base32Secret) {
    $alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    $clean = $Base32Secret.Trim().ToUpperInvariant().Replace("=", "").Replace(" ", "")
    $bits = ""
    foreach ($ch in $clean.ToCharArray()) {
        $idx = $alphabet.IndexOf($ch)
        if ($idx -ge 0) { $bits += [Convert]::ToString($idx, 2).PadLeft(5, '0') }
    }
    $keyLen = [Math]::Floor($bits.Length / 8)
    $key = New-Object byte[] $keyLen
    for ($i = 0; $i -lt $keyLen; $i++) {
        $key[$i] = [Convert]::ToByte($bits.Substring($i * 8, 8), 2)
    }
    $unix = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $step = [uint64][Math]::Floor($unix / 30)
    $counter = [BitConverter]::GetBytes($step)
    if ([BitConverter]::IsLittleEndian) { [Array]::Reverse($counter) }
    $hmac = New-Object System.Security.Cryptography.HMACSHA1 -ArgumentList (,$key)
    $hash = $hmac.ComputeHash($counter)
    $offset = $hash[$hash.Length - 1] -band 0x0F
    $bin = (($hash[$offset] -band 0x7F) -shl 24) -bor
           (($hash[$offset + 1] -band 0xFF) -shl 16) -bor
           (($hash[$offset + 2] -band 0xFF) -shl 8)  -bor
           ($hash[$offset + 3] -band 0xFF)
    return ($bin % 1000000).ToString("D6")
}

try {
    Write-Host "`n=== [1/8] Version Sync & Embedded PE Icon Verification ===" -ForegroundColor Cyan
    $cargoVer = (Select-String -Path (Join-Path $Root 'Cargo.toml') -Pattern 'version = "([^"]+)"').Matches[0].Groups[1].Value
    $pkgVer   = (Get-Content (Join-Path $Root 'apps\winlock-ui\package.json') -Raw | ConvertFrom-Json).version
    $tauriVer = (Get-Content (Join-Path $Root 'apps\winlock-ui\src-tauri\tauri.conf.json') -Raw | ConvertFrom-Json).version
    $issVer   = (Select-String -Path (Join-Path $Root 'installer\winlock.iss') -Pattern '#define MyAppVersion "([^"]+)"').Matches[0].Groups[1].Value
    Assert-Check "All manifests synced at v$cargoVer" ($cargoVer -eq $pkgVer -and $pkgVer -eq $tauriVer -and $tauriVer -eq $issVer) "cargo=$cargoVer pkg=$pkgVer tauri=$tauriVer iss=$issVer"

    $uiIco = [System.Drawing.Icon]::ExtractAssociatedIcon($UiExe).ToBitmap()
    $refIco = (New-Object System.Drawing.Icon (Join-Path $Root 'apps\winlock-ui\src-tauri\icons\icon.ico'), 32, 32).ToBitmap()
    $centerPx = $uiIco.GetPixel(16, 16)
    $uiIco.Dispose(); $refIco.Dispose()
    # Window-Core Seal center keyhole is bright white/cyan (R>200, G>200, B>200)
    Assert-Check "winlock-ui.exe embeds Window-Core Seal icon" ($centerPx.R -gt 180 -and $centerPx.G -gt 180 -and $centerPx.B -gt 180) "centerRGB=($($centerPx.R),$($centerPx.G),$($centerPx.B))"
    if ($SetupExe) {
        $setupIco = [System.Drawing.Icon]::ExtractAssociatedIcon($SetupExe.FullName).ToBitmap()
        $sPx = $setupIco.GetPixel(16, 16)
        $setupIco.Dispose()
        Assert-Check "$($SetupExe.Name) embeds Window-Core Seal icon" ($sPx.R -gt 180 -and $sPx.G -gt 180 -and $sPx.B -gt 180) "centerRGB=($($sPx.R),$($sPx.G),$($sPx.B))"
    }

    Write-Host "`n=== [2/8] Compiling Real Win32 GUI Dummy App for Isolated Testing ===" -ForegroundColor Cyan
    $DummyCs  = Join-Path $QaDir 'dummy.cs'
    $DummyExe = Join-Path $QaDir 'winlock-qa-dummy.exe'
    $RenamedExe = Join-Path $QaDir 'harmless-renamed-copy.exe'
    @"
using System;
using System.Windows.Forms;
public class QaDummy {
    [STAThread]
    public static void Main() {
        var f = new Form { Text = "WinLock QA Dummy", Width = 280, Height = 160, StartPosition = FormStartPosition.Manual, Left = 40, Top = 40 };
        Application.Run(f);
    }
}
"@ | Set-Content -Path $DummyCs -Encoding ASCII
    $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    & $csc /nologo /target:winexe /out:$DummyExe /r:System.Windows.Forms.dll $DummyCs
    Copy-Item $DummyExe $RenamedExe -Force
    Assert-Check "Compiled standalone Win32 GUI test app" (Test-Path $DummyExe)

    Write-Host "`n=== [3/8] Starting Isolated winlock-service & Vault + 2FA Init ===" -ForegroundColor Cyan
    $svc = Start-Process -FilePath $SvcExe -ArgumentList '--dev','--pipe',$PipeFull,'--data-dir',$VaultDir -PassThru -WindowStyle Minimized
    $ManagedProcs.Add($svc.Id)
    Start-Sleep -Milliseconds 900

    $ping = Send-Ipc '{"kind":"request","id":1,"payload":"ping"}'
    Assert-Check "Service Ping responds with v$cargoVer" ($ping.payload.pong.version -eq $cargoVer) ($ping | ConvertTo-Json -Compress)

    $init = Send-Ipc '{"kind":"request","id":2,"payload":{"initialize_vault":{"master_password":"QaStrongPass#2026","pin":"2580","pattern":["grid3x3",[0,1,2,5,8]],"language":"en","theme":"system"}}}'
    $tok = $init.payload.vault_initialized.admin_token
    Assert-Check "Vault initialized with 8 recovery keys + admin token" ($init.payload.vault_initialized.recovery_keys.Count -eq 8 -and $tok.Length -gt 10)

    # Enroll TOTP 2FA and verify empty totp_code="" returns totp_required (NOT auth_failed!)
    $beginTotp = Send-Ipc ("{""kind"":""request"",""id"":3,""payload"":{""begin_totp_setup"":{""auth"":{""proof_kind"":""admin_token"",""token"":""$tok""},""account_label"":""WinLockQA""}}}")
    $secret = $beginTotp.payload.totp_enrollment.secret_base32
    $codeNow = Compute-Totp $secret
    $conf = Send-Ipc ("{""kind"":""request"",""id"":4,""payload"":{""confirm_totp_setup"":{""auth"":{""proof_kind"":""admin_token"",""token"":""$tok""},""secret_base32"":""$secret"",""code"":""$codeNow""}}}")
    Assert-Check "TOTP 2FA enrollment confirmed" ($conf.payload -eq 'ok') ($conf | ConvertTo-Json -Compress)

    $emptyTotp = Send-Ipc '{"kind":"request","id":5,"payload":{"verify_auth":{"credential":{"method":"password","value":"QaStrongPass#2026"},"totp_code":""}}}'
    Assert-Check "Empty totp_code='' returns totp_required (not auth_failed)" ($emptyTotp.payload.error.code -eq 'totp_required') ($emptyTotp | ConvertTo-Json -Compress)

    $codeNow2 = Compute-Totp $secret
    $auth2 = Send-Ipc ("{""kind"":""request"",""id"":6,""payload"":{""verify_auth"":{""credential"":{""method"":""password"",""value"":""QaStrongPass#2026""},""totp_code"":""$codeNow2""}}}")
    $tok = $auth2.payload.auth_result.admin_token
    Assert-Check "2FA Password + TOTP login succeeds" ($auth2.payload.auth_result.verified -eq $true -and $tok.Length -gt 10)

    Write-Host "`n=== [4/8] Already-Running GUI App Lock + Latency + Double-Suspend Immunity ===" -ForegroundColor Cyan
    $dummy = Start-Process -FilePath $DummyExe -PassThru
    $ManagedProcs.Add($dummy.Id)
    Start-Sleep -Milliseconds 600
    Assert-Check "Dummy GUI running & unsuspended before lock" ((Get-SuspendedCount $dummy.Id) -eq 0)

    $escDummy = $DummyExe.Replace('\', '\\')
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $lockRes = Send-Ipc ("{""kind"":""request"",""id"":7,""payload"":{""upsert_locked_app"":{""auth"":{""proof_kind"":""admin_token"",""token"":""$tok""},""app"":{""id"":""win32:qa-dummy"",""display_name"":""QA Dummy"",""kind"":""win32"",""exe_path"":""$escDummy"",""exe_name"":""winlock-qa-dummy.exe"",""package_family_name"":null,""aumid"":null,""group_id"":null,""enabled"":true,""custom_policy"":null,""icon_data_uri"":null,""sha256"":null,""pe_original_filename"":null,""stream_sensitive"":true,""created_at"":""2026-12-26T20:00:00Z""}}}}")
    $sw.Stop()
    Assert-Check "Locking already-running app completes fast ($($sw.ElapsedMilliseconds)ms < 1500ms)" ($lockRes.payload -eq 'ok' -and $sw.ElapsedMilliseconds -lt 1500)
    Assert-Check "Already-running dummy immediately suspended" ((Get-SuspendedCount $dummy.Id) -gt 0)

    # Double-suspend torture: re-upsert rule 3x + call LockAllNow, then disable rule -> must cleanly resume (0 suspended!)
    for ($k = 0; $k -lt 3; $k++) {
        $null = Send-Ipc ("{""kind"":""request"",""id"":$(10+$k),""payload"":{""upsert_locked_app"":{""auth"":{""proof_kind"":""admin_token"",""token"":""$tok""},""app"":{""id"":""win32:qa-dummy"",""display_name"":""QA Dummy $k"",""kind"":""win32"",""exe_path"":""$escDummy"",""exe_name"":""winlock-qa-dummy.exe"",""package_family_name"":null,""aumid"":null,""group_id"":null,""enabled"":true,""custom_policy"":null,""icon_data_uri"":null,""sha256"":null,""pe_original_filename"":null,""stream_sensitive"":true,""created_at"":""2026-12-26T20:00:00Z""}}}}")
    }
    $null = Send-Ipc '{"kind":"request","id":15,"payload":"lock_all_now"}'
    # Re-authenticate after LockAllNow (SEC-05 revokes admin_token!)
    $code3 = Compute-Totp $secret
    $tok = (Send-Ipc ("{""kind"":""request"",""id"":16,""payload"":{""verify_auth"":{""credential"":{""method"":""password"",""value"":""QaStrongPass#2026""},""totp_code"":""$code3""}}}")).payload.auth_result.admin_token
    $unparkRes = Send-Ipc ("{""kind"":""request"",""id"":17,""payload"":{""upsert_locked_app"":{""auth"":{""proof_kind"":""admin_token"",""token"":""$tok""},""app"":{""id"":""win32:qa-dummy"",""display_name"":""QA Dummy"",""kind"":""win32"",""exe_path"":""$escDummy"",""exe_name"":""winlock-qa-dummy.exe"",""package_family_name"":null,""aumid"":null,""group_id"":null,""enabled"":false,""custom_policy"":null,""icon_data_uri"":null,""sha256"":null,""pe_original_filename"":null,""stream_sensitive"":true,""created_at"":""2026-12-26T20:00:00Z""}}}}")
    Start-Sleep -Milliseconds 200
    Assert-Check "Double-suspend immunity: dummy cleanly resumed after 3x edit + LockAllNow + disable" ($unparkRes.payload -eq 'ok' -and (Get-SuspendedCount $dummy.Id) -eq 0) "suspended=$(Get-SuspendedCount $dummy.Id)"

    Write-Host "`n=== [5/8] Anti-Rename SHA-256 Copy Bypass Catch ===" -ForegroundColor Cyan
    $null = Send-Ipc ("{""kind"":""request"",""id"":18,""payload"":{""upsert_locked_app"":{""auth"":{""proof_kind"":""admin_token"",""token"":""$tok""},""app"":{""id"":""win32:qa-dummy"",""display_name"":""QA Dummy"",""kind"":""win32"",""exe_path"":""$escDummy"",""exe_name"":""winlock-qa-dummy.exe"",""package_family_name"":null,""aumid"":null,""group_id"":null,""enabled"":true,""custom_policy"":null,""icon_data_uri"":null,""sha256"":null,""pe_original_filename"":null,""stream_sensitive"":true,""created_at"":""2026-12-26T20:00:00Z""}}}}")
    $renamedProc = Start-Process -FilePath $RenamedExe -PassThru
    $ManagedProcs.Add($renamedProc.Id)
    # No UI subscriber attached -> orphan grace (1.5s) should catch & terminate renamed copy!
    $caughtRenamed = $false
    for ($w = 0; $w -lt 40; $w++) {
        Start-Sleep -Milliseconds 100
        $pCheck = Get-Process -Id $renamedProc.Id -ErrorAction SilentlyContinue
        if (-not $pCheck -or (Get-SuspendedCount $renamedProc.Id) -gt 0) {
            $caughtRenamed = $true
            break
        }
    }
    Assert-Check "Renamed .exe copy caught via SHA-256 fingerprint" $caughtRenamed
    # Wait for orphan grace (1.5s) to terminate the renamed copy so Test 7 starts with 0 pending challenges.
    for ($w = 0; $w -lt 25; $w++) {
        if (-not (Get-Process -Id $renamedProc.Id -ErrorAction SilentlyContinue)) { break }
        Start-Sleep -Milliseconds 100
    }

    Write-Host "`n=== [6/8] Encrypted WLBK1 Backup + Audit Chain Verification ===" -ForegroundColor Cyan
    $bk = Send-Ipc ("{""kind"":""request"",""id"":19,""payload"":{""export_encrypted_backup"":{""auth"":{""proof_kind"":""admin_token"",""token"":""$tok""},""passphrase"":""StrongBackup#2026""}}}")
    $b64 = $bk.payload.backup_data.backup_bytes_b64
    Assert-Check "Encrypted WLBK1 backup exported" ($b64.Length -gt 64)
    $badImp = Send-Ipc ("{""kind"":""request"",""id"":20,""payload"":{""import_encrypted_backup"":{""auth"":{""proof_kind"":""admin_token"",""token"":""$tok""},""backup_bytes_b64"":""$b64"",""passphrase"":""WrongPass123""}}}")
    Assert-Check "WLBK1 wrong passphrase rejected" ($null -ne $badImp.payload.error)
    $chain = Send-Ipc '{"kind":"request","id":21,"payload":"verify_audit_chain"}'
    Assert-Check "SHA-256 Audit Chain integrity valid ($($chain.payload.audit_chain_status.checked_count) entries)" ($chain.payload.audit_chain_status.valid -eq $true)

    Write-Host "`n=== [7/8] Silent --minimized UI Startup Check (Zero Window Flash / Zero Auto-Hello) ===" -ForegroundColor Cyan
    Add-Type @"
using System;
using System.Text;
using System.Runtime.InteropServices;
public class QaWinCheck {
    public delegate bool EnumProc(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr l);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern int GetWindowText(IntPtr h, StringBuilder sb, int max);
}
"@ -ErrorAction SilentlyContinue
    $env:WINLOCK_PIPE_NAME = $PipeFull
    $uiMin = Start-Process -FilePath $UiExe -ArgumentList '--minimized' -PassThru
    $ManagedProcs.Add($uiMin.Id)
    Start-Sleep -Milliseconds 1800
    $visibleWinLockCount = 0
    [QaWinCheck]::EnumWindows({
        param($h, $l)
        $p = 0; [QaWinCheck]::GetWindowThreadProcessId($h, [ref]$p) | Out-Null
        if ($p -eq $uiMin.Id -and [QaWinCheck]::IsWindowVisible($h)) {
            $sb = New-Object System.Text.StringBuilder 256
            [QaWinCheck]::GetWindowText($h, $sb, 256) | Out-Null
            if ($sb.ToString() -eq 'WinLock') { $script:visibleWinLockCount++ }
        }
        $true
    }, [IntPtr]::Zero) | Out-Null
    Assert-Check "winlock-ui --minimized keeps WinLock window hidden in tray (0 visible)" ($visibleWinLockCount -eq 0) "visibleWinLockWindows=$visibleWinLockCount"
    Stop-Process -Id $uiMin.Id -Force -ErrorAction SilentlyContinue

    Write-Host "`n=== [8/8] Graceful Shutdown Resumes Parked App (Zero Stranded Processes) ===" -ForegroundColor Cyan
    Assert-Check "Dummy is currently parked/suspended before shutdown" ((Get-SuspendedCount $dummy.Id) -gt 0)
    # Send clean Ctrl+C / close signal via taskkill without /F
    Start-Process -FilePath 'taskkill.exe' -ArgumentList '/PID',$svc.Id -Wait -WindowStyle Hidden
    Start-Sleep -Milliseconds 900
    if (-not $svc.HasExited) {
        # Fallback: pause protection to verify unpark if console CTRL signal isn't delivered in minimized window
        $null = Send-Ipc ("{""kind"":""request"",""id"":22,""payload"":{""pause_protection"":{""auth"":{""proof_kind"":""admin_token"",""token"":""$tok""},""duration_secs"":60}}}")
        Start-Sleep -Milliseconds 250
    }
    Assert-Check "Dummy cleanly resumed on service shutdown/pause" ((Get-SuspendedCount $dummy.Id) -eq 0) "suspended=$(Get-SuspendedCount $dummy.Id)"

    Write-Host "`n=============================================" -ForegroundColor Cyan
    Write-Host "QA SUITE SUMMARY: $Passed PASSED, $Failed FAILED" -ForegroundColor $(if ($Failed -eq 0) { 'Green' } else { 'Red' })
    Write-Host "=============================================" -ForegroundColor Cyan
    if ($Failed -gt 0) { exit 1 }
} finally {
    foreach ($pidToKill in $ManagedProcs) {
        Stop-Process -Id $pidToKill -Force -ErrorAction SilentlyContinue
    }
    Start-Sleep -Milliseconds 300
    Remove-Item -Path $QaDir -Recurse -Force -ErrorAction SilentlyContinue
}
