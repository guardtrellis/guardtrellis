<#
.SYNOPSIS
GuardTrellis installer for Windows (Windows PowerShell 5.1 or PowerShell 7). Also runs under
PowerShell 7 on macOS and Linux.

.DESCRIPTION
Download this script, check it, then run it. Never pipe a download into a shell:

    Invoke-WebRequest -UseBasicParsing -OutFile install.ps1 `
        https://github.com/guardtrellis/guardtrellis/releases/download/v<VERSION>/install.ps1
    gh attestation verify install.ps1 --repo guardtrellis/guardtrellis
    powershell -NoProfile -ExecutionPolicy Bypass -File install.ps1

What it does:
  1. Detects the platform (windows-x64; under PowerShell 7 also darwin-*/linux-*).
  2. Fetches the pinned version's archive and SHA256SUMS, from the GitHub release or from
     a local directory (-Offline DIR), into a private temporary directory.
  3. Checks SHA256SUMS against the hash pinned in this script (release copies only), then
     the archive against SHA256SUMS.
  4. Verifies the archive's Sigstore attestation with `gh attestation verify`, or with
     `cosign verify-blob` when gh is missing. With neither, it refuses unless
     -SkipAttestation is given.
  5. Unpacks into <Prefix>\versions\<version>\, runs `guardtrellis version --json` to
     confirm the binary works and carries the pinned version, writes install-receipt.json,
     and points the stable path at it: <Prefix>\current\guardtrellis.exe on Windows (a
     directory junction), <Prefix>/bin/guardtrellis elsewhere (a symlink).
  6. Prints the absolute path to use in hook configs as the only output object.

Exit status: 0 installed, 1 refused or failed, 2 usage error.

Names below mirror packaging/targets.toml; tests/delivery/test_targets.py keeps them equal.

.PARAMETER Version
Install this version instead of the pinned one (no pinned hash then).
.PARAMETER Offline
Install from this directory: the archive and SHA256SUMS, plus for attestation
<archive>.intoto.jsonl (gh) or <archive>.sigstore.json (cosign) and optionally
trusted_root.jsonl. Same checks, no network.
.PARAMETER Prefix
Install root. Default: %LOCALAPPDATA%\Programs\GuardTrellis on Windows,
$XDG_DATA_HOME/guardtrellis (or ~/.local/share/guardtrellis) elsewhere.
.PARAMETER BaseUrl
Download from this https:// mirror of the release assets.
.PARAMETER Target
Install the build for this target instead of the detected one, for example windows-x64 on
Windows on Arm (runs under x64 emulation).
.PARAMETER SkipAttestation
Install without checking the attestation. Not recommended.
#>
[CmdletBinding()]
param(
    [string]$Version = '',
    [string]$Offline = '',
    [string]$Prefix = '',
    [string]$BaseUrl = '',
    [string]$Target = '',
    [switch]$SkipAttestation
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# --- Pinned by packaging/render.py when a release is cut. Empty in the source tree. ---
$GtVersion = '' # @rendered version
$GtSha256SumsSha256 = '' # @rendered sha256sums
# --- end of pinned values ---

$GtRepo = 'guardtrellis/guardtrellis'
$GtDownloadBase = 'https://github.com/guardtrellis/guardtrellis/releases/download/v{version}'
$GtSignerWorkflow = 'guardtrellis/guardtrellis/.github/workflows/release.yml'
$GtOidcIssuer = 'https://token.actions.githubusercontent.com'
$GtCertIdentityRegexp = '^https://github\.com/guardtrellis/guardtrellis/\.github/workflows/release\.yml@refs/tags/v'
$GtChecksums = 'SHA256SUMS'
$GtAttestationSuffix = '.intoto.jsonl'
$GtSignatureSuffix = '.sigstore.json'
$GtTrustedRoot = 'trusted_root.jsonl'
$GtReceipt = 'install-receipt.json'
$GtVersionPattern = '^[0-9]+\.[0-9]+\.[0-9]+([-.+][0-9A-Za-z][0-9A-Za-z.-]*)?$'

# Target name -> archive extension and executable, as in packaging/targets.toml.
$GtTargets = [ordered]@{
    'darwin-arm64' = @{ Ext = '.tar.gz'; Exe = 'guardtrellis' }
    'darwin-x64'   = @{ Ext = '.tar.gz'; Exe = 'guardtrellis' }
    'linux-x64'    = @{ Ext = '.tar.gz'; Exe = 'guardtrellis' }
    'linux-arm64'  = @{ Ext = '.tar.gz'; Exe = 'guardtrellis' }
    'windows-x64'  = @{ Ext = '.zip'; Exe = 'guardtrellis.exe' }
}

class GtRefusal : System.Exception {
    [int]$Code
    GtRefusal([string]$message, [int]$code) : base($message) { $this.Code = $code }
}

function Stop-Gt([string]$Message) { throw [GtRefusal]::new($Message, 1) }
function Stop-GtUsage([string]$Message) { throw [GtRefusal]::new($Message, 2) }
function Write-GtNote([string]$Message) { [Console]::Error.WriteLine($Message) }

function Test-GtWindows {
    if ($PSVersionTable.PSEdition -eq 'Desktop') { return $true }
    return [bool](Get-Variable -Name IsWindows -ValueOnly -ErrorAction SilentlyContinue)
}

function Get-GtTargetFor([string]$Os, [string]$Arch) {
    # $Os: Windows, Darwin or Linux; $Arch: the OS architecture name. Returns '' when unknown.
    switch ("$Os/$($Arch.ToUpperInvariant())") {
        'Windows/AMD64' { return 'windows-x64' }
        'Windows/X64' { return 'windows-x64' }
        'Darwin/ARM64' { return 'darwin-arm64' }
        'Darwin/X64' { return 'darwin-x64' }
        'Darwin/X86_64' { return 'darwin-x64' }
        'Linux/X64' { return 'linux-x64' }
        'Linux/X86_64' { return 'linux-x64' }
        'Linux/AMD64' { return 'linux-x64' }
        'Linux/ARM64' { return 'linux-arm64' }
        'Linux/AARCH64' { return 'linux-arm64' }
    }
    return ''
}

function Get-GtPlatform {
    if (Test-GtWindows) {
        $os = 'Windows'
        $arch = $env:PROCESSOR_ARCHITEW6432
        if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
    } else {
        $os = if ((Get-Variable -Name IsMacOS -ValueOnly -ErrorAction SilentlyContinue)) { 'Darwin' } else { 'Linux' }
        $arch = ''
    }
    try {
        $arch = [string][System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
    } catch {
        # Older .NET Framework: keep the environment's answer.
    }
    return @{ Os = $os; Arch = $arch }
}

function Get-GtSha256([string]$Path) {
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

function Read-GtSha256Sums([string]$Path, [string]$Name) {
    # Returns the listed hash for $Name. Any malformed line, a conflicting duplicate or a
    # missing entry refuses, as install.sh does.
    $found = $null
    foreach ($line in [System.IO.File]::ReadAllLines($Path)) {
        if ($line.Trim() -eq '') { continue }
        if (-not ($line -cmatch '^([0-9a-fA-F]{64}) [ *](\S+)$')) {
            Stop-Gt "$GtChecksums is malformed; refusing to install"
        }
        if ($Matches[2] -ne $Name) { continue }
        $hash = $Matches[1].ToLowerInvariant()
        if ($null -ne $found -and $found -ne $hash) {
            Stop-Gt "$GtChecksums lists $Name twice with different hashes; refusing to install"
        }
        $found = $hash
    }
    if ($null -eq $found) { Stop-Gt "$GtChecksums has no checksum for $Name; refusing to install" }
    return $found
}

function Get-GtFile([string]$Url, [string]$OutFile) {
    if (-not $Url.StartsWith('https://')) { Stop-Gt "refusing to download from a non-https URL: $Url" }
    $ProgressPreference = 'SilentlyContinue'
    Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $OutFile
}

function Invoke-GtTool([string]$Tool, [string[]]$Arguments) {
    # Windows PowerShell 5.1 turns a native command's stderr into terminating errors under
    # 'Stop'; the exit code is what decides here.
    $ErrorActionPreference = 'Continue'
    & $Tool @Arguments 2>&1 | ForEach-Object { Write-GtNote ([string]$_) }
    return $LASTEXITCODE
}

function Expand-GtArchive([string]$Archive, [string]$Destination, [string]$Ext) {
    if ($Ext -eq '.zip') {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::ExtractToDirectory($Archive, $Destination)
    } else {
        if ((Invoke-GtTool 'tar' @('-xzf', $Archive, '-C', $Destination)) -ne 0) {
            Stop-Gt "could not unpack $(Split-Path -Leaf $Archive)"
        }
    }
}

function Set-GtStablePath([string]$PrefixDir, [string]$InstalledVersion, [string]$Exe) {
    if (Test-GtWindows) {
        # A directory junction needs no special rights. Create the new one, then swap it in.
        $current = Join-Path $PrefixDir 'current'
        $next = Join-Path $PrefixDir 'current.next'
        if (Test-Path -LiteralPath $next) { [System.IO.Directory]::Delete($next, $false) }
        New-Item -ItemType Junction -Path $next -Target (Join-Path $PrefixDir "versions\$InstalledVersion") | Out-Null
        if (Test-Path -LiteralPath $current) {
            $item = Get-Item -LiteralPath $current -Force
            if (-not ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
                Stop-Gt "$current is a real directory; move it away and re-run"
            }
            [System.IO.Directory]::Delete($current, $false)  # removes the link, not the target
        }
        Rename-Item -LiteralPath $next -NewName 'current'
        return (Join-Path $current $Exe)
    }
    $binDir = Join-Path $PrefixDir 'bin'
    New-Item -ItemType Directory -Force -Path $binDir | Out-Null
    $stable = Join-Path $binDir $Exe
    if ((Test-Path -LiteralPath $stable -PathType Container) -and -not ((Get-Item -LiteralPath $stable -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        Stop-Gt "$stable is a directory; move it away and re-run"
    }
    $tmp = Join-Path $binDir ".$Exe.$PID"
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
    New-Item -ItemType SymbolicLink -Path $tmp -Target "../versions/$InstalledVersion/$Exe" | Out-Null
    [System.IO.File]::Move($tmp, $stable, $true)  # rename(2): atomic, hooks never see a gap
    return $stable
}

function Install-GuardTrellis {
    $ver = $Version
    if (-not $ver) { $ver = $GtVersion }
    if (-not $ver) { Stop-GtUsage 'this copy of the script pins no version; pass -Version X.Y.Z' }
    if ($ver -cnotmatch $GtVersionPattern) { Stop-GtUsage "not a release version: $ver" }
    if ($Offline -and $BaseUrl) { Stop-GtUsage '-Offline and -BaseUrl cannot be combined' }
    $pinnedSums = ''
    if ($ver -eq $GtVersion -and $GtSha256SumsSha256) { $pinnedSums = $GtSha256SumsSha256 }

    # --- platform ---
    $onWindows = Test-GtWindows
    if ($Target) {
        $tgt = $Target
        if (-not $GtTargets.Contains($tgt)) {
            Stop-Gt "unknown target: $tgt (known: $($GtTargets.Keys -join ', '))"
        }
    } else {
        $platform = Get-GtPlatform
        $tgt = Get-GtTargetFor $platform.Os $platform.Arch
        if (-not $tgt) {
            $hint = ''
            if ($platform.Os -eq 'Windows' -and $platform.Arch -match 'ARM64') {
                $hint = '; Windows on Arm has no native build yet: re-run with -Target windows-x64 to use the x64 build under emulation'
            }
            Stop-Gt "unsupported platform: $($platform.Os) $($platform.Arch)$hint"
        }
    }
    if ($onWindows -ne $tgt.StartsWith('windows-')) {
        Stop-Gt "target $tgt does not run on this operating system"
    }
    $ext = $GtTargets[$tgt].Ext
    $exe = $GtTargets[$tgt].Exe
    $archive = "guardtrellis-$ver-$tgt$ext"
    $root = "guardtrellis-$ver-$tgt"

    # --- install root ---
    if (-not $Prefix) {
        if ($onWindows) {
            if (-not $env:LOCALAPPDATA) { Stop-Gt 'LOCALAPPDATA is not set; pass -Prefix' }
            $Prefix = Join-Path $env:LOCALAPPDATA 'Programs\GuardTrellis'
        } else {
            $dataHome = $env:XDG_DATA_HOME
            if (-not $dataHome) {
                if (-not $env:HOME) { Stop-Gt 'HOME is not set; pass -Prefix' }
                $dataHome = Join-Path $env:HOME '.local/share'
            }
            $Prefix = Join-Path $dataHome 'guardtrellis'
        }
    }
    New-Item -ItemType Directory -Force -Path $Prefix | Out-Null
    $prefixDir = (Resolve-Path -LiteralPath $Prefix).ProviderPath

    $work = Join-Path ([System.IO.Path]::GetTempPath()) ("guardtrellis-install." + [System.Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work | Out-Null
    $staging = ''
    try {
        # --- fetch ---
        if ($Offline) {
            if (-not (Test-Path -LiteralPath $Offline -PathType Container)) { Stop-Gt "offline directory not found: $Offline" }
            $sourceKind = 'offline'
            if (-not (Test-Path -LiteralPath (Join-Path $Offline $archive) -PathType Leaf)) { Stop-Gt "offline directory has no $archive" }
            if (-not (Test-Path -LiteralPath (Join-Path $Offline $GtChecksums) -PathType Leaf)) { Stop-Gt "offline directory has no $GtChecksums" }
            # Copy first, then check the copies, so nothing can change between check and use.
            foreach ($name in @($archive, $GtChecksums, "$archive$GtAttestationSuffix", "$archive$GtSignatureSuffix", $GtTrustedRoot)) {
                $from = Join-Path $Offline $name
                if (Test-Path -LiteralPath $from -PathType Leaf) { Copy-Item -LiteralPath $from -Destination (Join-Path $work $name) }
            }
        } else {
            $sourceKind = 'download'
            $base = $BaseUrl
            if (-not $base) { $base = $GtDownloadBase.Replace('{version}', $ver) }
            $base = $base.TrimEnd('/')
            if ($PSVersionTable.PSEdition -eq 'Desktop') {
                [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            }
            Write-GtNote "Downloading GuardTrellis $ver for $tgt"
            Get-GtFile "$base/$GtChecksums" (Join-Path $work $GtChecksums)
            Get-GtFile "$base/$archive" (Join-Path $work $archive)
        }
        $archivePath = Join-Path $work $archive
        $sumsPath = Join-Path $work $GtChecksums

        # --- checksums ---
        if ($pinnedSums) {
            if ((Get-GtSha256 $sumsPath) -ne $pinnedSums) {
                Stop-Gt "$GtChecksums does not match the hash pinned in this script; refusing to install"
            }
            Write-GtNote "$GtChecksums matches the hash pinned in this script"
        } else {
            Write-GtNote "note: no $GtChecksums hash is pinned for $ver; relying on the attestation"
        }
        $expected = Read-GtSha256Sums $sumsPath $archive
        $actual = Get-GtSha256 $archivePath
        if ($actual -ne $expected) {
            Stop-Gt "checksum mismatch for ${archive}: the file is corrupt or has been tampered with; refusing to install"
        }
        Write-GtNote "SHA-256 of $archive matches $GtChecksums"

        # --- attestation ---
        $ghBundle = Join-Path $work "$archive$GtAttestationSuffix"
        $cosignBundle = Join-Path $work "$archive$GtSignatureSuffix"
        $trustedRoot = Join-Path $work $GtTrustedRoot
        $gh = Get-Command gh -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        $cosign = Get-Command cosign -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($SkipAttestation) {
            $lines = @(
                '',
                'WARNING ****************************************************************',
                'WARNING  -SkipAttestation: the Sigstore attestation was NOT checked.'
            )
            if ($pinnedSums) {
                $lines += 'WARNING  Only the SHA-256 pinned in this script protects this install.'
            } else {
                $lines += "WARNING  Only $GtChecksums protects this install, and it came from the"
                $lines += 'WARNING  same place as the archive. Anyone who could change one could'
                $lines += 'WARNING  change both.'
            }
            $lines += 'WARNING ****************************************************************'
            $lines += ''
            foreach ($line in $lines) { Write-GtNote $line }
            $attState = 'skipped'
            $attMethod = 'none'
        } else {
            if ($sourceKind -eq 'download' -and $gh) {
                # Optional: with the bundle, gh needs no GitHub API call (and no gh login).
                try { Get-GtFile "$base/$archive$GtAttestationSuffix" $ghBundle } catch { Remove-Item -LiteralPath $ghBundle -Force -ErrorAction SilentlyContinue }
            }
            if ($gh -and ($sourceKind -eq 'download' -or (Test-Path -LiteralPath $ghBundle))) {
                $ghArgs = @('attestation', 'verify', $archivePath, '--repo', $GtRepo, '--signer-workflow', $GtSignerWorkflow)
                if (Test-Path -LiteralPath $ghBundle) { $ghArgs += @('--bundle', $ghBundle) }
                if (Test-Path -LiteralPath $trustedRoot) { $ghArgs += @('--custom-trusted-root', $trustedRoot) }
                Write-GtNote 'Verifying the attestation with gh'
                if ((Invoke-GtTool $gh.Source $ghArgs) -ne 0) { Stop-Gt "gh attestation verify failed for $archive; refusing to install" }
                $attMethod = 'gh'
            } elseif ($cosign) {
                if (-not (Test-Path -LiteralPath $cosignBundle)) {
                    if ($sourceKind -eq 'download') {
                        Get-GtFile "$base/$archive$GtSignatureSuffix" $cosignBundle
                    } else {
                        Stop-Gt "offline directory has no $archive$GtSignatureSuffix (cosign) or $archive$GtAttestationSuffix (gh); cannot verify the attestation"
                    }
                }
                $cosignArgs = @('verify-blob', $archivePath, '--bundle', $cosignBundle,
                    '--certificate-identity-regexp', $GtCertIdentityRegexp,
                    '--certificate-oidc-issuer', $GtOidcIssuer)
                if ($sourceKind -eq 'offline') {
                    $cosignArgs += '--offline=true'
                    if (Test-Path -LiteralPath $trustedRoot) { $cosignArgs += @('--trusted-root', $trustedRoot) }
                }
                Write-GtNote 'Verifying the signature with cosign'
                if ((Invoke-GtTool $cosign.Source $cosignArgs) -ne 0) { Stop-Gt "cosign verify-blob failed for $archive; refusing to install" }
                $attMethod = 'cosign'
            } elseif ($gh) {
                Stop-Gt "offline directory has no $archive$GtAttestationSuffix for gh; cannot verify the attestation"
            } else {
                Stop-Gt 'neither gh nor cosign is installed, so the Sigstore attestation cannot be checked. Install gh (https://cli.github.com) or cosign, or re-run with -SkipAttestation to install without it (not recommended).'
            }
            $attState = 'verified'
        }

        # --- unpack and check ---
        $versions = Join-Path $prefixDir 'versions'
        New-Item -ItemType Directory -Force -Path $versions | Out-Null
        $staging = Join-Path $versions (".staging." + [System.Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $staging | Out-Null
        Expand-GtArchive $archivePath $staging $ext
        foreach ($entry in Get-ChildItem -LiteralPath $staging -Force) {
            if ($entry.Name -ne $root) { Stop-Gt "$archive holds unexpected top-level entry: $($entry.Name)" }
        }
        $rootDir = Join-Path $staging $root
        if (-not (Test-Path -LiteralPath $rootDir -PathType Container)) { Stop-Gt "$archive has no $root/ directory" }
        $exePath = Join-Path $rootDir $exe
        if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) { Stop-Gt "$archive has no $root/$exe" }
        if ((Get-Item -LiteralPath $exePath -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint) { Stop-Gt "$archive has no $root/$exe" }

        $reported = ''
        try {
            $ErrorActionPreference = 'Continue'
            $reported = (& $exePath version --json 2>$null) -join ''
            $ran = ($LASTEXITCODE -eq 0)
        } catch {
            $ran = $false
        } finally {
            $ErrorActionPreference = 'Stop'
        }
        if (-not $ran) { Stop-Gt "the unpacked binary does not run on this machine ($tgt); refusing to install" }
        if (($reported -replace '\s', '') -notlike "*`"version`":`"$ver`"*") {
            Stop-Gt "the unpacked binary does not report version $ver; refusing to install"
        }
        $binaryHash = Get-GtSha256 $exePath

        # --- install ---
        $dest = Join-Path $versions $ver
        if ($onWindows) {
            $stableForReceipt = Join-Path (Join-Path $prefixDir 'current') $exe
        } else {
            $stableForReceipt = Join-Path (Join-Path $prefixDir 'bin') $exe
        }
        $receipt = [ordered]@{
            schema            = 1
            tool              = 'install.ps1'
            version           = $ver
            target            = $tgt
            archive           = $archive
            archive_sha256    = $actual
            binary_sha256     = $binaryHash
            sha256sums_pinned = [bool]$pinnedSums
            attestation       = [ordered]@{ state = $attState; method = $attMethod }
            source            = $sourceKind
            stable_path       = $stableForReceipt
            installed_at      = [DateTime]::UtcNow.ToString('s') + 'Z'
        }
        [System.IO.File]::WriteAllText((Join-Path $rootDir $GtReceipt), (($receipt | ConvertTo-Json -Depth 4) + "`n"))

        $old = ''
        if (Test-Path -LiteralPath $dest) {
            $old = Join-Path $versions ".old.$PID"
            if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Recurse -Force }
            Move-Item -LiteralPath $dest -Destination $old
        }
        Move-Item -LiteralPath $rootDir -Destination $dest
        Remove-Item -LiteralPath $staging -Recurse -Force
        $staging = ''
        $stable = Set-GtStablePath $prefixDir $ver $exe
        if ($old) { Remove-Item -LiteralPath $old -Recurse -Force }

        Write-GtNote "Installed GuardTrellis $ver ($tgt) in $dest"
        if ($attState -eq 'verified') { Write-GtNote "Attestation verified with $attMethod" } else { Write-GtNote 'Attestation NOT verified (-SkipAttestation)' }
        Write-GtNote 'Use this absolute path in hook configs (it stays the same across upgrades):'
        return $stable
    } finally {
        if ($staging -and (Test-Path -LiteralPath $staging)) { Remove-Item -LiteralPath $staging -Recurse -Force }
        if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
    }
}

# Dot-sourcing (`. ./install.ps1`) loads the functions for tests without installing.
if ($MyInvocation.InvocationName -ne '.') {
    try {
        Write-Output (Install-GuardTrellis)
        exit 0
    } catch [GtRefusal] {
        [Console]::Error.WriteLine("error: $($_.Exception.Message)")
        exit $_.Exception.Code
    } catch {
        [Console]::Error.WriteLine("error: $($_.Exception.Message)")
        exit 1
    }
}
