<#
.SYNOPSIS
RemotePulse Worker self-update - a predefined command the App sends to a Worker.

.DESCRIPTION
Embedded in the App build and sent verbatim by its "Update Worker" button, with no
arguments, so the defaults below are what runs in practice.

Send with ExecutionMode RunWithHighestLocalPrivileges (SYSTEM on Windows, root on Linux).
That mode runs this script in-process, inside the Worker service itself, so the script
must NOT run the installer inline: Installer.ps1 stops the very service hosting this
runspace (on Linux systemd then kills the whole unit cgroup, installer included), and
the App would never get a result.

Instead it hands the update to a detached one-shot job owned by the OS and returns at
once, so the Worker can post this result before it is restarted:
  - Windows: on-demand scheduled task "RemotePulse Worker Self-Update", runs as SYSTEM
  - Linux:   transient unit "remotepulse-selfupdate.service" (its own cgroup)

Security boundary (Track C):
  - The decision to verify signed releases is made strictly on this PC from the installed
    RemotePulse.Worker.dll version (never from unsigned Hub headers).
  - Installed Worker >= 2.1.0 MUST verify worker-release.json + .sig (and optional .sig2)
    + zip using the installed Worker's '--verify-release' CLI before stopping the service
    or extracting anything. Missing/invalid signature or downgrade always refuses; -Force
    permits same-version repair only.
  - Installed Worker < 2.1.0 (e.g. 1.2.0, 2.0.x) uses the legacy .sha256 hop once to reach
    a signed Worker. If the installed version cannot be read, the update is refused.

Log of the last run only: <Worker data dir>/selfupdate.log
  C:\ProgramData\RemotePulse\selfupdate.log  |  /var/lib/remotepulse/selfupdate.log
#>
param(
    # Time for the Worker to post this result before the installer stops it.
    [ValidateRange(10, 300)]
    [int]$DelaySeconds = 20,

    # Reinstall the same version (repair). On Worker >= 2.1.0, never allows a downgrade.
    [switch]$Force
)

$ErrorActionPreference = "Stop"

# ------------------------------------------------------------------------------
# Platform and privilege
# ------------------------------------------------------------------------------
$onWindows = if ($null -ne $IsWindows) { $IsWindows } else { $true }
$onLinux   = [bool]$IsLinux
if (-not $onWindows -and -not $onLinux) {
    throw "Self-update supports Windows and Linux Workers only."
}

if ($onWindows) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $elevated = $identity.IsSystem -or ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} else {
    $elevated = ((& id -u) -eq 0)
}
if (-not $elevated) {
    throw "Self-update must be sent with ExecutionMode RunWithHighestLocalPrivileges (SYSTEM / root). It ran as '$([Environment]::UserName)'."
}

# Same fixed locations as Installer.ps1 / AppPaths.cs.
if ($onWindows) {
    $TargetDir = Join-Path $env:ProgramFiles "RemotePulse\Worker"
    $DataDir   = Join-Path ([Environment]::GetFolderPath("CommonApplicationData")) "RemotePulse"
    $UpdateDir = Join-Path $env:ProgramFiles "RemotePulse\SelfUpdate"
    $OsLabel   = "windows-x64"
    $WorkerBin = "RemotePulse.Worker.exe"
} else {
    $TargetDir = "/opt/remotepulse/worker"
    $DataDir   = "/var/lib/remotepulse"
    $UpdateDir = "/opt/remotepulse/selfupdate"
    $OsLabel   = "linux-x64"
    $WorkerBin = "RemotePulse.Worker"
}
$LogPath  = Join-Path $DataDir "selfupdate.log"
$Runner   = Join-Path $UpdateDir "Invoke-SelfUpdate.ps1"
$TaskName = "RemotePulse Worker Self-Update"
$UnitName = "remotepulse-selfupdate"

# ------------------------------------------------------------------------------
# Which Worker is this, and which Hub does it poll?
# ------------------------------------------------------------------------------
# In-process, AppContext.BaseDirectory is the running Worker's own folder, i.e. the
# appsettings.json it actually reads (Program.cs builds its config from there).
$installDir = [AppContext]::BaseDirectory.TrimEnd('\', '/')
if (-not (Test-Path -LiteralPath (Join-Path $installDir $WorkerBin))) {
    # Not hosted by the Worker (e.g. run by hand from a console) - assume the default.
    $installDir = $TargetDir
}
$comparison = if ($onWindows) { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }
if (-not [string]::Equals([IO.Path]::GetFullPath($installDir), [IO.Path]::GetFullPath($TargetDir), $comparison)) {
    throw "This Worker runs from '$installDir', but Installer.ps1 always deploys to '$TargetDir'. A self-update would leave a second copy behind (on Windows the service would keep starting the old one). Update this machine by hand."
}

$configPath = Join-Path $installDir "appsettings.json"
$cfg = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
$serverUrl = [string]$cfg.RemotePulse.ServerUrl
$hubUri = $null
if (-not [Uri]::TryCreate($serverUrl, [UriKind]::Absolute, [ref]$hubUri) -or
    $hubUri.Scheme -ne "https" -or $hubUri.UserInfo -or $hubUri.Query -or $hubUri.Fragment) {
    throw "Refusing to self-update: ServerUrl '$serverUrl' in $configPath is not a plain https:// URL."
}
$hubUrl  = $hubUri.AbsoluteUri
$hubBase = $hubUrl.TrimEnd('/')
if ($cfg.RemotePulse.AllowUntrustedCertificates -eq $true) {
    Write-Warning "AllowUntrustedCertificates is on, but the update download validates TLS normally and fails against an untrusted certificate."
}

# ------------------------------------------------------------------------------
# Read installed version from disk (fail closed if unreadable) and pre-check
# ------------------------------------------------------------------------------
$dll = Join-Path $installDir "RemotePulse.Worker.dll"
if (-not (Test-Path -LiteralPath $dll)) {
    throw "Refusing to self-update: installed Worker assembly not found at '$dll'."
}
$current = ([Diagnostics.FileVersionInfo]::GetVersionInfo($dll).ProductVersion -split '\+')[0]
if (-not $current -or $current -notmatch '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$') {
    throw "Refusing to self-update: could not read a valid major.minor.patch version from '$dll' (got '$current')."
}
$currentVer = [version]$current
$signedMinVer = [version]"2.1.0"
$useSigned = ($currentVer -ge $signedMinVer)

# Pre-check is for UX messaging only; the installed Worker's --verify-release makes the
# actual decision on >= 2.1.0. Never update blindly if the release manifest cannot be read.
$published = $null
if ($useSigned) {
    try {
        $published = [string](Invoke-RestMethod -Uri "$hubBase/downloads/worker-release.json" -TimeoutSec 15).version
    } catch {
        throw "Refusing to self-update: could not read signed release manifest $hubBase/downloads/worker-release.json ($($_.Exception.Message))."
    }
} else {
    # Legacy hop (< 2.1.0, e.g. 1.2.0 or 2.0.x): prefer worker-release.json, fall back to worker-version.json.
    try {
        $published = [string](Invoke-RestMethod -Uri "$hubBase/downloads/worker-release.json" -TimeoutSec 15).version
    } catch {
        try {
            $published = [string](Invoke-RestMethod -Uri "$hubBase/downloads/worker-version.json" -TimeoutSec 15).version
        } catch {
            throw "Refusing to self-update: could not read release metadata from $hubBase ($($_.Exception.Message))."
        }
    }
}

if (-not $published -or $published -notmatch '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$') {
    throw "Refusing to self-update: published release version '$published' is malformed."
}
$publishedVer = [version]$published

if ($useSigned -and $publishedVer -lt $currentVer) {
    throw "Downgrade refused: installed Worker is $current, but $hubBase publishes $published."
}
if (-not $Force -and $currentVer -ge $publishedVer) {
    "Nothing to do: this Worker runs $current and $hubBase publishes $published. Send with -Force to reinstall the same version."
    return
}

# ------------------------------------------------------------------------------
# PowerShell 7 for the detached job (Installer.ps1 needs it; the Worker itself does not)
# ------------------------------------------------------------------------------
if ($onWindows) {
    $candidates = @(
        (Join-Path $env:ProgramFiles "PowerShell\7\pwsh.exe"),
        (Get-Command pwsh.exe -CommandType Application -ErrorAction SilentlyContinue | Where-Object { $_.Source -notlike "*\WindowsApps\*" } | Select-Object -First 1 -ExpandProperty Source)
    )
} else {
    $candidates = @(
        (Get-Command pwsh -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source),
        "/usr/bin/pwsh", "/opt/microsoft/powershell/7/pwsh", "/usr/local/bin/pwsh", "/snap/bin/pwsh"
    )
}
$pwsh = $candidates | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
if (-not $pwsh) {
    throw "PowerShell 7 (pwsh) was not found in a machine-wide location; Installer.ps1 needs it. Install PowerShell 7 for all users, then retry."
}

# ------------------------------------------------------------------------------
# Admin-only SelfUpdate folder guard (no symlinks / non-admin writers)
# ------------------------------------------------------------------------------
function Assert-SecureUpdateDir([string]$Path, [bool]$IsWin) {
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.LinkTarget) {
            throw "Refusing to use '$Path': directory is a symbolic link or reparse point."
        }
    } else {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
    }

    if ($IsWin) {
        $acl = New-Object System.Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true, $false)
        $flags = [System.Security.AccessControl.InheritanceFlags]"ContainerInherit,ObjectInherit"
        $prop  = [System.Security.AccessControl.PropagationFlags]::None
        $allow = [System.Security.AccessControl.AccessControlType]::Allow
        $sysSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
        $admSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
        $acl.SetOwner($sysSid)
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sysSid, "FullControl", $flags, $prop, $allow)))
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($admSid, "FullControl", $flags, $prop, $allow)))
        Set-Acl -LiteralPath $Path -AclObject $acl
    } else {
        & chown root:root $Path
        if ($LASTEXITCODE -ne 0) { throw "chown root:root '$Path' failed." }
        & chmod 700 $Path
        if ($LASTEXITCODE -ne 0) { throw "chmod 700 '$Path' failed." }
    }
}

# ------------------------------------------------------------------------------
# Detached one-shot job - runs after this script has returned and its result is posted
# ------------------------------------------------------------------------------
$RunnerScript = @'
# Written by Update-RemotePulseWorker.ps1 - one RemotePulse Worker self-update run.
# Started by the OS (scheduled task / transient systemd unit), outside the Worker service.
param(
    [Parameter(Mandatory)] [string]$HubUrl,
    [Parameter(Mandatory)] [ValidateSet("windows-x64", "linux-x64")] [string]$OsLabel,
    [Parameter(Mandatory)] [string]$LogPath,
    [int]$DelaySeconds = 20,
    [switch]$AllowSameVersion
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$onWindows   = $OsLabel -eq "windows-x64"
$serviceName = if ($onWindows) { "RemotePulseWorker" } else { "remotepulse-worker.service" }
$targetDir   = if ($onWindows) { Join-Path $env:ProgramFiles "RemotePulse\Worker" } else { "/opt/remotepulse/worker" }
$workerBin   = Join-Path $targetDir $(if ($onWindows) { "RemotePulse.Worker.exe" } else { "RemotePulse.Worker" })
$workDir     = Join-Path $PSScriptRoot "work"
$maxManifestBytes = 16384
$maxSigBytes      = 8192

# Last run only.
Remove-Item -LiteralPath $LogPath -Force -ErrorAction SilentlyContinue
function Write-Log([string]$Message) {
    Add-Content -LiteralPath $LogPath -Value ("{0:yyyy-MM-dd HH:mm:ss} {1}" -f (Get-Date), $Message)
}

function Test-WorkerRunning {
    if ($onWindows) { return ((Get-Service -Name $serviceName -ErrorAction SilentlyContinue).Status -eq "Running") }
    return ("$(& systemctl is-active $serviceName 2>$null)".Trim() -eq "active")
}

function Assert-AdminOwnedNonLink([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.LinkTarget) {
        throw "Refusing to use '$Path': symlink or reparse point detected."
    }
    if ($onWindows) {
        $owner = (Get-Acl -LiteralPath $Path).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        if ($owner -ne "S-1-5-18" -and $owner -ne "S-1-5-32-544") {
            throw "Refusing to use '$Path': owner SID '$owner' is neither SYSTEM nor Administrators."
        }
    } else {
        $uid = "$(& stat -c '%u' $Path)".Trim()
        if ($uid -ne "0") {
            throw "Refusing to use '$Path': owner UID '$uid' is not root (0)."
        }
    }
}

$exitCode = 1
try {
    Write-Log "Self-update started: PowerShell $($PSVersionTable.PSVersion), Hub $HubUrl. Waiting $DelaySeconds s so the Worker can post its result."
    Start-Sleep -Seconds $DelaySeconds

    Assert-AdminOwnedNonLink $PSScriptRoot
    Assert-AdminOwnedNonLink $workDir

    # Re-read the installed Worker version on disk right here: never trust unsigned Hub metadata.
    $dll = Join-Path $targetDir "RemotePulse.Worker.dll"
    if (-not (Test-Path -LiteralPath $dll)) { throw "Installed Worker assembly not found at '$dll'." }
    $installedStr = ([Diagnostics.FileVersionInfo]::GetVersionInfo($dll).ProductVersion -split '\+')[0]
    if (-not $installedStr -or $installedStr -notmatch '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$') {
        throw "Cannot determine installed Worker version from '$dll' (got '$installedStr'). Refusing to update."
    }
    $installedVer = [version]$installedStr
    $useSigned = ($installedVer -ge [version]"2.1.0")

    $base    = $HubUrl.TrimEnd('/')
    $zipName = "RemotePulse-Worker-$OsLabel.zip"
    $zipUrl  = "$base/downloads/$zipName"
    if (Test-Path -LiteralPath $workDir) { Remove-Item -LiteralPath $workDir -Recurse -Force }
    $extractDir = Join-Path $workDir "extracted"
    New-Item -ItemType Directory -Path $extractDir -Force | Out-Null
    Assert-AdminOwnedNonLink $workDir
    $zipPath = Join-Path $workDir $zipName

    if ($useSigned) {
        if (-not (Test-Path -LiteralPath $workerBin)) {
            throw "Installed Worker binary not found at '$workerBin'; cannot verify signed release."
        }

        $manifestPath = Join-Path $workDir "worker-release.json"
        $sig1Path     = Join-Path $workDir "worker-release.json.sig"
        $sig2Path     = Join-Path $workDir "worker-release.json.sig2"

        Write-Log "Downloading signed release manifest and signature from $base/downloads/"
        Invoke-WebRequest -Uri "$base/downloads/worker-release.json" -OutFile $manifestPath -UseBasicParsing -TimeoutSec 30
        if ((Get-Item -LiteralPath $manifestPath).Length -gt $maxManifestBytes) {
            throw "worker-release.json exceeds $maxManifestBytes bytes."
        }
        Invoke-WebRequest -Uri "$base/downloads/worker-release.json.sig" -OutFile $sig1Path -UseBasicParsing -TimeoutSec 30
        if ((Get-Item -LiteralPath $sig1Path).Length -gt $maxSigBytes) {
            throw "worker-release.json.sig exceeds $maxSigBytes bytes."
        }

        # Optional secondary signature during key rotation (404 is normal when absent).
        $hasSig2 = $false
        $sig2Resp = Invoke-WebRequest -Uri "$base/downloads/worker-release.json.sig2" -OutFile $sig2Path -PassThru -SkipHttpErrorCheck -UseBasicParsing -TimeoutSec 30
        if ($sig2Resp.StatusCode -eq 200) {
            if ((Get-Item -LiteralPath $sig2Path).Length -gt $maxSigBytes) {
                throw "worker-release.json.sig2 exceeds $maxSigBytes bytes."
            }
            $hasSig2 = $true
        } elseif ($sig2Resp.StatusCode -eq 404) {
            Remove-Item -LiteralPath $sig2Path -Force -ErrorAction SilentlyContinue
        } else {
            throw "Fetching optional worker-release.json.sig2 returned unexpected HTTP $($sig2Resp.StatusCode)."
        }

        Write-Log "Downloading $zipUrl"
        Invoke-WebRequest -Uri $zipUrl -OutFile $zipPath -UseBasicParsing -TimeoutSec 600

        # Run the installed Worker's --verify-release BEFORE stopping the service or extracting.
        # The verifier exits before Installer.ps1 runs, so Windows releases all binary locks.
        $vpsi = [Diagnostics.ProcessStartInfo]::new($workerBin)
        $vArgs = @("--verify-release", "--manifest", $manifestPath, "--signature", $sig1Path, "--package", $zipPath, "--os", $OsLabel)
        if ($hasSig2) { $vArgs += @("--signature2", $sig2Path) }
        if ($AllowSameVersion) { $vArgs += "--allow-same-version" }
        foreach ($arg in $vArgs) { $vpsi.ArgumentList.Add($arg) }
        $vpsi.WorkingDirectory = $workDir
        $vpsi.UseShellExecute = $false
        $vpsi.RedirectStandardInput = $true
        $vpsi.RedirectStandardOutput = $true
        $vpsi.RedirectStandardError = $true

        Write-Log "Verifying signed release with installed Worker ($installedStr)..."
        $vproc = [Diagnostics.Process]::Start($vpsi)
        $vproc.StandardInput.Close()
        $vStdout = $vproc.StandardOutput.ReadToEndAsync()
        $vStderr = $vproc.StandardError.ReadToEndAsync()
        if (-not $vproc.WaitForExit(120 * 1000)) {
            $vproc.Kill($true)
            throw "Worker --verify-release timed out after 120 seconds."
        }
        $vproc.WaitForExit()
        $vOutText = $vStdout.Result.Trim()
        $vErrText = $vStderr.Result.Trim()
        if ($vErrText) { Write-Log "Verifier stderr: $vErrText" }

        # Defense in depth: never trust exit code 0 alone; require a single valid JSON verdict.
        $vLines = @($vOutText -split '\r?\n' | Where-Object { $_.Trim().Length -gt 0 })
        if ($vproc.ExitCode -ne 0 -or $vLines.Count -ne 1) {
            throw "Signed release verification failed (exit $($vproc.ExitCode)): $vOutText"
        }
        $verdict = try { $vLines[0] | ConvertFrom-Json } catch { throw "Verifier output is not valid JSON: '$($vLines[0])'" }
        if ($verdict.ok -ne $true) {
            throw "Signed release verification rejected update: $($verdict.reason)"
        }
        $shouldInstall = $true
        if ($verdict.action -eq "up-to-date") {
            Write-Log "Already up to date: Worker $($verdict.version) verified by key '$($verdict.keyId)'. Nothing to install."
            $exitCode = 0
            $shouldInstall = $false
        } elseif ($verdict.action -ne "update") {
            throw "Unexpected verifier action '$($verdict.action)'."
        } else {
            $manifestObj = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
            if (-not $verdict.version -or $verdict.version -ne $manifestObj.version) {
                throw "Verifier version '$($verdict.version)' does not match manifest version '$($manifestObj.version)'."
            }
            if ([string]::IsNullOrWhiteSpace($verdict.keyId)) {
                throw "Verifier did not report a pinned keyId."
            }
            $localSha = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
            if (-not $verdict.sha256 -or $verdict.sha256.ToLowerInvariant() -ne $localSha) {
                throw "Verifier SHA-256 '$($verdict.sha256)' does not match downloaded zip '$localSha'."
            }
            Write-Log "Signed release verified: v$($verdict.version), keyId=$($verdict.keyId), sha256=$localSha"
        }
    } else {
        # Legacy one-time hop for Workers < 2.1.0 (e.g. 1.2.0, 2.0.1, 2.0.2).
        $shouldInstall = $true
        Write-Log "Legacy update hop from Worker $installedStr (signed verification activates once Worker 2.1.0+ is installed)."
        Write-Log "Downloading $zipUrl"
        Invoke-WebRequest -Uri $zipUrl -OutFile $zipPath -UseBasicParsing -TimeoutSec 600
        $expected = ((Invoke-WebRequest -Uri "$zipUrl.sha256" -UseBasicParsing -TimeoutSec 30).Content -split '\s+')[0].Trim().ToLower()
        if ($expected -notmatch '^[0-9a-f]{64}$') { throw "Checksum file at $zipUrl.sha256 is malformed ('$expected')." }
        $actual = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLower()
        if ($actual -ne $expected) { throw "Checksum mismatch for $zipName (published $expected, downloaded $actual)." }
        Write-Log "SHA-256 OK ($actual)"
    }

    if ($shouldInstall) {
        Expand-Archive -LiteralPath $zipPath -DestinationPath $extractDir -Force
        $installer = Join-Path $extractDir "Installer.ps1"
        if (-not (Test-Path -LiteralPath $installer)) { throw "Installer.ps1 not found in $zipName." }

        # Own process, stdin redirected and closed: the installer's [Console]::KeyAvailable
        # probe then fails, so it skips every Read-Host prompt and the exit countdown, and
        # -NonInteractive turns its unguarded "Press Enter to exit" into an error instead of
        # a hang. Its output is captured into this log.
        $psi = [Diagnostics.ProcessStartInfo]::new([Environment]::ProcessPath)
        foreach ($arg in @("-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", $installer, "-HubUrl", $HubUrl, "-ExitTimeoutSeconds", "1")) {
            $psi.ArgumentList.Add($arg)
        }
        $psi.WorkingDirectory = $extractDir
        $psi.UseShellExecute = $false
        $psi.RedirectStandardInput = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true

        Write-Log "Running Installer.ps1 -HubUrl $HubUrl"
        $proc = [Diagnostics.Process]::Start($psi)
        $proc.StandardInput.Close()
        $stdout = $proc.StandardOutput.ReadToEndAsync()
        $stderr = $proc.StandardError.ReadToEndAsync()
        if (-not $proc.WaitForExit(20 * 60 * 1000)) {
            $proc.Kill($true)
            throw "Installer.ps1 did not finish within 20 minutes."
        }
        $proc.WaitForExit()
        Add-Content -LiteralPath $LogPath -Value $stdout.Result
        if ($stderr.Result) { Add-Content -LiteralPath $LogPath -Value $stderr.Result }
        $exitCode = $proc.ExitCode
        Write-Log "Installer.ps1 exit code: $exitCode"
    }
}
catch {
    Write-Log "FAILED: $($_.Exception.Message)"
}
finally {
    # Never leave the machine unreachable: if the installer stopped the Worker and then
    # failed, start whatever is installed again.
    if (-not (Test-WorkerRunning)) {
        Write-Log "Worker service is not running - starting it."
        try {
            if ($onWindows) { Start-Service -Name $serviceName } else { & systemctl start $serviceName 2>&1 | ForEach-Object { Write-Log "$_" } }
        } catch {
            Write-Log "Could not start the Worker service: $($_.Exception.Message)"
        }
    }
    $dll = Join-Path $targetDir "RemotePulse.Worker.dll"
    if (Test-Path -LiteralPath $dll) {
        Write-Log ("Installed Worker version: {0}" -f ([Diagnostics.FileVersionInfo]::GetVersionInfo($dll).ProductVersion -split '\+')[0])
    }
    Write-Log ("Worker service running: {0}" -f (Test-WorkerRunning))
    Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
}
exit $exitCode
'@

# ------------------------------------------------------------------------------
# Hand off to the OS scheduler (idempotent: fixed task / unit name)
# ------------------------------------------------------------------------------
$runnerArgs = @("-HubUrl", $hubUrl, "-OsLabel", $OsLabel, "-LogPath", $LogPath, "-DelaySeconds", "$DelaySeconds")
if ($Force) { $runnerArgs += "-AllowSameVersion" }

if ($onWindows) {
    # The Task Scheduler COM API rather than the ScheduledTasks module: no module
    # autoloading needed inside the Worker's hosted runspace, and no minute rounding.
    $scheduler = New-Object -ComObject "Schedule.Service"
    $scheduler.Connect()
    $folder = $scheduler.GetFolder("\")
    $existing = try { $folder.GetTask($TaskName) } catch { $null }
    if ($existing -and $existing.State -eq 4) {   # TASK_STATE_RUNNING
        "A self-update is already running (scheduled task '$TaskName'). Log: $LogPath"
        return
    }

    Assert-SecureUpdateDir -Path $UpdateDir -IsWin $true
    [IO.File]::WriteAllText($Runner, $RunnerScript)

    $definition = $scheduler.NewTask(0)
    $definition.RegistrationInfo.Description = "One-shot RemotePulse Worker self-update, started on demand from the App. Safe to delete."
    $definition.Principal.UserId = "SYSTEM"
    $definition.Principal.LogonType = 5             # TASK_LOGON_SERVICE_ACCOUNT
    $definition.Principal.RunLevel = 1              # TASK_RUNLEVEL_HIGHEST
    $definition.Settings.MultipleInstances = 2      # TASK_INSTANCES_IGNORE_NEW
    $definition.Settings.ExecutionTimeLimit = "PT30M"
    $definition.Settings.DisallowStartIfOnBatteries = $false
    $definition.Settings.StopIfGoingOnBatteries = $false
    $action = $definition.Actions.Create(0)         # TASK_ACTION_EXEC
    $action.Path = $pwsh
    $action.Arguments = (@("-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", $Runner) + $runnerArgs | ForEach-Object { "`"$_`"" }) -join " "
    $action.WorkingDirectory = $UpdateDir

    # TASK_CREATE_OR_UPDATE (6), TASK_LOGON_SERVICE_ACCOUNT (5). No trigger: started right
    # away by Run(); the runner itself waits DelaySeconds.
    $task = $folder.RegisterTaskDefinition($TaskName, $definition, 6, "SYSTEM", $null, 5)
    [void]$task.Run($null)
    $via = "scheduled task '$TaskName' (SYSTEM)"
} else {
    # Every native command in this part must exit 0 on the happy path: in the Worker's hosted
    # runspace a non-zero exit sets HadErrors even with 2>$null, and the App then shows a
    # scheduled update as failed. "systemctl is-active" exits 3 for an inactive unit, so ask
    # "systemctl show", which exits 0 for any state, including a unit that doesn't exist.
    $state = "$(& systemctl show -p ActiveState --value "$UnitName.service")".Trim()
    if ($state -in @("active", "activating", "deactivating", "reloading")) {
        "A self-update is already running ($UnitName.service is $state). Log: $LogPath"
        return
    }

    Assert-SecureUpdateDir -Path $UpdateDir -IsWin $false
    [IO.File]::WriteAllText($Runner, $RunnerScript)

    # A transient unit gets its own cgroup, so the installer's "systemctl stop" of the
    # Worker unit (KillMode=control-group by default) cannot take the update down with it.
    if ($state -eq "failed") {
        # A failed transient unit keeps its name until reset (exits 1 when there's nothing to reset).
        & systemctl reset-failed "$UnitName.service"
    }
    $runOutput = & systemd-run "--unit=$UnitName" "--description=RemotePulse Worker self-update" --collect --quiet `
        "--property=RuntimeMaxSec=1800" "--setenv=HOME=/root" `
        $pwsh -NoProfile -NonInteractive -File $Runner @runnerArgs 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "systemd-run failed (exit code $LASTEXITCODE): $runOutput"
    }
    $via = "transient unit $UnitName.service (root)"
}

$modeNote = if ($useSigned) { "signed release verification" } else { "legacy .sha256 hop (to 2.1.0+)" }
"Update scheduled in $DelaySeconds s via $via."
"  Hub     : $hubBase"
"  Version : $current -> $published ($modeNote)"
"  Log     : $LogPath"
"The Worker will restart and be offline for about a minute. Check its version in the App afterwards."
