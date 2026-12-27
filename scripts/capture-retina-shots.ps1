# Capture native 2x Retina (2400x1560) lossless PNG screenshots directly from
# the live WinLock React UI in dev-only ?showcase=1 mode (never touches real vault or apps).
$ErrorActionPreference = "Stop"

$repo = Split-Path -Parent $PSScriptRoot
$uiDir = Join-Path $repo "apps\winlock-ui"
$outDir = Join-Path $repo "docs\screenshots"
$edge = "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
$profileDir = Join-Path $env:TEMP "winlock-retina-capture-profile"

if (-not (Test-Path $edge)) {
    throw "Microsoft Edge not found at $edge"
}

New-Item -ItemType Directory -Force -Path $outDir | Out-Null
New-Item -ItemType Directory -Force -Path $profileDir | Out-Null

$port = 1429
$vite = Start-Process -FilePath "cmd.exe" `
    -ArgumentList "/c", "npm run dev -- --port $port --host 127.0.0.1 --strictPort" `
    -WorkingDirectory $uiDir `
    -PassThru -WindowStyle Hidden

try {
    # Wait for Vite dev server to respond
    $ready = $false
    for ($i = 0; $i -lt 40; $i++) {
        try {
            $resp = Invoke-WebRequest -Uri "http://127.0.0.1:$port/" -UseBasicParsing -TimeoutSec 1
            if ($resp.StatusCode -eq 200) { $ready = $true; break }
        } catch {}
        Start-Sleep -Milliseconds 300
    }
    if (-not $ready) { throw "Vite dev server did not start on port $port" }

    $shots = @(
        @{ file = "home-dark.png";         query = "showcase=1&page=dashboard&theme=dark&lang=en" },
        @{ file = "apps-dark.png";         query = "showcase=1&page=apps&theme=dark&lang=en" },
        @{ file = "stream-guard-dark.png"; query = "showcase=1&page=stream_guard&theme=dark&lang=en" },
        @{ file = "repair-mode-dark.png";  query = "showcase=1&page=repair_mode&theme=dark&lang=en" },
        @{ file = "security-dark.png";     query = "showcase=1&page=security&theme=dark&lang=en" },
        @{ file = "audit-dark.png";        query = "showcase=1&page=audit&theme=dark&lang=en" },
        @{ file = "settings-light-en.png"; query = "showcase=1&page=settings&theme=light&lang=en" },
        @{ file = "home-light-fa.png";     query = "showcase=1&page=dashboard&theme=light&lang=fa" },
        @{ file = "lock-gate-dark.png";    query = "showcase=1&page=dashboard&locked=1&theme=dark&lang=en" }
    )

    foreach ($s in $shots) {
        $url = "http://127.0.0.1:$port/?$($s.query)"
        $dest = Join-Path $outDir $s.file
        $shotProfile = Join-Path $profileDir ($s.file -replace '\.png$','')
        New-Item -ItemType Directory -Force -Path $shotProfile | Out-Null
        Remove-Item -Force $dest -ErrorAction SilentlyContinue
        $argsList = @(
            "--headless=new",
            "--disable-gpu",
            "--hide-scrollbars",
            "--no-first-run",
            "--force-device-scale-factor=2",
            "--window-size=1200,780",
            "--virtual-time-budget=3500",
            "--user-data-dir=$shotProfile",
            "--screenshot=$dest",
            $url
        )
        $proc = Start-Process -FilePath $edge -ArgumentList $argsList -Wait -PassThru -WindowStyle Hidden
        if (-not (Test-Path $dest)) {
            throw "Failed to capture $dest (edge exit=$($proc.ExitCode))"
        }
        $kb = [math]::Round((Get-Item $dest).Length / 1KB)
        Write-Host "Captured $($s.file) (${kb} KB @ 2x Retina 2400x1560)"
    }
} finally {
    if ($vite -and -not $vite.HasExited) {
        & taskkill.exe /F /T /PID $vite.Id 2>$null | Out-Null
    }
    Remove-Item -Recurse -Force $profileDir -ErrorAction SilentlyContinue
}
