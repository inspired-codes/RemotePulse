<#
.SYNOPSIS
RemotePulse Worker bootstrap - downloads, verifies and launches the installer.

Windows:
    irm https://psrun.inspired.codes/get-worker.ps1 | iex
Linux (PowerShell 7 required):
    pwsh -c "irm https://psrun.inspired.codes/get-worker.ps1 | iex"

The host in that URL is detected and passed to the installer as -HubUrl, so the
Worker is configured to poll whichever Hub served this script.
- On a PC with RemotePulse Worker >= 2.1.0 already installed, the installed Worker's
  '--verify-release' verifies the signed manifest, signature and zip before running
  the installer.
- On a fresh PC (or Worker < 2.1.0), the release zip is verified against its published
  .sha256 before anything runs elevated.
#>

param(
    [string]$HubUrl = "",
    [switch]$SkipHashCheck,
    [switch]$Force,
    [switch]$NoPwshInstall,
    [switch]$NoDotnetInstall
)

$ErrorActionPreference = "Stop"

# --- OS detection (this script may run under Windows PowerShell 5.1) ------------
$onWindows = if ($null -ne $IsWindows) { $IsWindows } else { $true }
if (-not $onWindows -and $IsMacOS) {
    Write-Host "macOS is not supported by the RemotePulse Worker installer." -ForegroundColor Red
    exit 1
}
$osLabel = if ($onWindows) { "windows-x64" } else { "linux-x64" }
$installedTargetDir = if ($onWindows) { Join-Path $env:ProgramFiles "RemotePulse\Worker" } else { "/opt/remotepulse/worker" }
$installedDll = Join-Path $installedTargetDir "RemotePulse.Worker.dll"
$installedBin = Join-Path $installedTargetDir $(if ($onWindows) { "RemotePulse.Worker.exe" } else { "RemotePulse.Worker" })

# --- Detect whether an installed Worker >= 2.1.0 can verify a signed release ----
$useInstalledVerifier = $false
$installedVersionStr = $null
if ((Test-Path -LiteralPath $installedDll) -and (Test-Path -LiteralPath $installedBin)) {
    try {
        $vStr = ([Diagnostics.FileVersionInfo]::GetVersionInfo($installedDll).ProductVersion -split '\+')[0]
        if ($vStr -match '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$') {
            $installedVersionStr = $vStr
            if ([version]$vStr -ge [version]"2.1.0") {
                $useInstalledVerifier = $true
            }
        }
    } catch { }
}

# --- Resolve the Hub URL from the invocation line (or -HubUrl / fallback) ------
if ([string]::IsNullOrWhiteSpace($HubUrl)) {
    if ("$($MyInvocation.MyCommand)" -match 'https?://([^/\s]+)') {
        $HubUrl = "https://$($Matches[1])/"
    } else {
        $HubUrl = "https://psrun.inspired.codes/"
    }
}
$base = $HubUrl.TrimEnd('/')
$zipName = "RemotePulse-Worker-$osLabel.zip"
$zipUrl = "$base/downloads/$zipName"
$hashUrl = "$zipUrl.sha256"

$tempDir = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), "RemotePulse-Bootstrap")
$zipPath = [System.IO.Path]::Combine($tempDir, $zipName)
$extractDir = [System.IO.Path]::Combine($tempDir, "extracted")

if (Test-Path -LiteralPath $tempDir) {
    try { Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue } catch { }
}
New-Item -ItemType Directory -Path $extractDir -Force | Out-Null

# --- 1. Download -------------------------------------------------------------
Write-Host "[1/4] Downloading Worker release ($osLabel)..." -ForegroundColor Green
Write-Host "      From: $zipUrl" -ForegroundColor DarkGray
$ProgressPreference = 'SilentlyContinue'
Invoke-WebRequest -Uri $zipUrl -OutFile $zipPath -UseBasicParsing

# --- 2. Verify package -------------------------------------------------------
if ($useInstalledVerifier) {
    if ($SkipHashCheck) {
        Write-Host "Ignoring -SkipHashCheck: installed Worker $installedVersionStr requires signed release verification." -ForegroundColor Yellow
    }
    Write-Host "[2/4] Verifying signed release with installed Worker ($installedVersionStr)..." -ForegroundColor Green
    $manifestPath = [System.IO.Path]::Combine($tempDir, "worker-release.json")
    $sig1Path     = [System.IO.Path]::Combine($tempDir, "worker-release.json.sig")
    $sig2Path     = [System.IO.Path]::Combine($tempDir, "worker-release.json.sig2")

    Invoke-WebRequest -Uri "$base/downloads/worker-release.json" -OutFile $manifestPath -UseBasicParsing
    if ((Get-Item -LiteralPath $manifestPath).Length -gt 16384) {
        Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue
        throw "worker-release.json exceeds 16384 bytes."
    }
    Invoke-WebRequest -Uri "$base/downloads/worker-release.json.sig" -OutFile $sig1Path -UseBasicParsing
    if ((Get-Item -LiteralPath $sig1Path).Length -gt 8192) {
        Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue
        throw "worker-release.json.sig exceeds 8192 bytes."
    }

    $hasSig2 = $false
    try {
        Invoke-WebRequest -Uri "$base/downloads/worker-release.json.sig2" -OutFile $sig2Path -UseBasicParsing
        if (Test-Path -LiteralPath $sig2Path) {
            if ((Get-Item -LiteralPath $sig2Path).Length -gt 8192) {
                Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue
                throw "worker-release.json.sig2 exceeds 8192 bytes."
            }
            $hasSig2 = $true
        }
    } catch {
        $statusCode = $null
        if ($_.Exception.Response -and $_.Exception.Response.StatusCode) {
            $statusCode = [int]$_.Exception.Response.StatusCode
        }
        if ($statusCode -ne 404) {
            Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue
            throw "Failed fetching optional worker-release.json.sig2 (HTTP $statusCode): $($_.Exception.Message)"
        }
        Remove-Item -LiteralPath $sig2Path -Force -ErrorAction SilentlyContinue
    }

    $vArgs = @("--verify-release", "--manifest", $manifestPath, "--signature", $sig1Path, "--package", $zipPath, "--os", $osLabel)
    if ($hasSig2) { $vArgs += @("--signature2", $sig2Path) }
    if ($Force) { $vArgs += "--allow-same-version" }

    $vOut = & $installedBin @vArgs 2>&1
    $vExit = $LASTEXITCODE
    $vLines = @($vOut | ForEach-Object { "$_" } | Where-Object { $_.Trim().Length -gt 0 })
    if ($vExit -ne 0 -or $vLines.Count -ne 1) {
        Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue
        throw "Signed release verification failed (exit $vExit): $($vLines -join ' ')"
    }
    $verdict = $vLines[0] | ConvertFrom-Json
    if ($verdict.ok -ne $true) {
        Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue
        throw "Signed release verification rejected package: $($verdict.reason)"
    }
    if ($verdict.action -eq "up-to-date") {
        Write-Host "Worker $($verdict.version) is already installed and verified (key '$($verdict.keyId)'). Re-run with -Force to reinstall." -ForegroundColor Cyan
        return
    }
    if ($verdict.action -ne "update") {
        Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue
        throw "Unexpected verifier action '$($verdict.action)'."
    }
    $manifestObj = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    $localSha = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLower()
    if ($verdict.version -ne $manifestObj.version -or -not $verdict.sha256 -or $verdict.sha256.ToLower() -ne $localSha) {
        Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue
        throw "Verifier verdict does not match downloaded zip ($localSha)."
    }
    Write-Host "      Signed release OK: v$($verdict.version) (key '$($verdict.keyId)', SHA-256 $localSha)" -ForegroundColor DarkGray
} elseif ($SkipHashCheck) {
    Write-Host "[2/4] Skipping hash verification (-SkipHashCheck)." -ForegroundColor Yellow
} else {
    Write-Host "[2/4] Verifying package integrity..." -ForegroundColor Green
    try {
        $expected = ((Invoke-WebRequest -Uri $hashUrl -UseBasicParsing).Content -split '\s+')[0].Trim().ToLower()
    } catch {
        Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue
        throw "Could not fetch the checksum from $hashUrl - refusing to run an unverified package. Re-run with -SkipHashCheck only if you trust the source. ($($_.Exception.Message))"
    }
    if ($expected -notmatch '^[0-9a-f]{64}$') {
        Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue
        throw "Checksum file at $hashUrl is malformed ('$expected')."
    }
    $actual = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLower()
    if ($actual -ne $expected) {
        Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue
        throw "Checksum mismatch for $zipName`n  expected $expected`n  actual   $actual`nAborting - the download may be corrupt or tampered with."
    }
    Write-Host "      SHA-256 OK ($actual)" -ForegroundColor DarkGray
}

# --- 3. Extract ------------------------------------------------------------
Write-Host "[3/4] Extracting package..." -ForegroundColor Green
Expand-Archive -LiteralPath $zipPath -DestinationPath $extractDir -Force

$installerScript = Join-Path $extractDir "Installer.ps1"
if (-not (Test-Path -LiteralPath $installerScript)) {
    Write-Host "Error: Installer.ps1 not found in downloaded archive." -ForegroundColor Red
    exit 1
}
# Drop a marker so Installer.ps1 still knows the Hub even if run by hand from here.
Set-Content -LiteralPath (Join-Path $extractDir ".hub-url") -Value $HubUrl -NoNewline

# --- 4. Launch the installer elevated ------------------------------------
Write-Host "[4/4] Launching RemotePulse Installer..." -ForegroundColor Green
Write-Host ""

if ($onWindows) {
    # Start-Process -ArgumentList needs the file path quoted itself.
    $winArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$installerScript`"", "-HubUrl", "`"$HubUrl`"")
    if ($NoPwshInstall) { $winArgs += "-NoPwshInstall" }
    if ($NoDotnetInstall) { $winArgs += "-NoDotnetInstall" }
    $pwshCmd = Get-Command pwsh.exe -ErrorAction SilentlyContinue
    $exe = if ($pwshCmd) { $pwshCmd.Source } else { "powershell.exe" }
    Start-Process -FilePath $exe -Verb RunAs -WorkingDirectory $extractDir -ArgumentList $winArgs
    Write-Host "Installer launched in an elevated window. You may close this terminal." -ForegroundColor Cyan
} else {
    # Native-command splat: pass the path bare, pwsh handles arg quoting.
    $nixArgs = @("-NoProfile", "-File", $installerScript, "-HubUrl", $HubUrl)
    if ($NoPwshInstall) { $nixArgs += "-NoPwshInstall" }
    if ($NoDotnetInstall) { $nixArgs += "-NoDotnetInstall" }
    $pwshCmd = Get-Command pwsh -ErrorAction SilentlyContinue
    if (-not $pwshCmd) {
        Write-Host "PowerShell 7 (pwsh) is required to run the installer." -ForegroundColor Red
        Write-Host "Install it for your distro: https://learn.microsoft.com/powershell/scripting/install/install-other-linux" -ForegroundColor Yellow
        exit 1
    }
    Push-Location $extractDir
    try {
        if ((id -u) -eq 0) {
            & $pwshCmd.Source @nixArgs
        } else {
            Write-Host "Elevating with sudo..." -ForegroundColor Cyan
            & sudo $pwshCmd.Source @nixArgs
        }
    } finally {
        Pop-Location
    }
}
