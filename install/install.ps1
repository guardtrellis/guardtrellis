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
     `cosign verify-blob` when gh is missing, bound to this repository, its release
     workflow and the tag v<version>. Online, gh and cosign use their own trust root.
     Offline, the trusted root is one you pass with -TrustedRoot, or one whose SHA-256 a
     release copy of this script pins; a trust root that merely sits next to the artifacts
     is never used. gh and cosign are only ever run by absolute path, never from the
     current directory. With no verifier or trust root, it refuses unless -SkipAttestation
     is given together with a pinned SHA-256.
  5. Unpacks into a fresh <Prefix>\versions\<version>.<random>\ (on macOS and Linux also
     stripping setuid, setgid, sticky and group/world-write bits), runs
     `guardtrellis version --json` to confirm the binary works and carries the pinned
     version, writes install-receipt.json, and points the stable path at it in one
     operation: <Prefix>\current\guardtrellis.exe on Windows (a directory junction,
     retargeted in place), <Prefix>/bin/guardtrellis elsewhere (a symlink, renamed over).
     A hook never finds the stable path missing; if the switch fails, the old version stays.
  6. Prints the absolute path to use in hook configs as the only output object.

Exit status: 0 installed, 1 refused or failed, 2 usage error.

Names below mirror packaging/targets.toml; tests/delivery/test_targets.py keeps them equal.

.PARAMETER Version
Install this version instead of the pinned one (no pinned hash then).
.PARAMETER Offline
Install from this directory: the archive and SHA256SUMS, plus for attestation
<archive>.intoto.jsonl (gh) or <archive>.sigstore.json (cosign). Same checks, no network.
.PARAMETER TrustedRoot
Verify offline against this Sigstore trusted root (from `gh attestation trusted-root`).
This is a trust decision: take it from a source you trust, not from the same place as the
artifacts.
.PARAMETER ArchiveSha256
The archive's SHA-256, obtained out of band; the archive must match it.
.PARAMETER Prefix
Install root. Default: %LOCALAPPDATA%\Programs\GuardTrellis on Windows,
$XDG_DATA_HOME/guardtrellis (or ~/.local/share/guardtrellis) elsewhere.
.PARAMETER BaseUrl
Download from this https:// mirror of the release assets.
.PARAMETER Target
Install the build for this target instead of the detected one, for example windows-x64 on
Windows on Arm (runs under x64 emulation).
.PARAMETER SkipAttestation
Install without checking the attestation. Only with a pinned SHA-256: -ArchiveSha256, or a
release copy of this script at its own version.
#>
[CmdletBinding()]
param(
    [string]$Version = '',
    [string]$Offline = '',
    [string]$Prefix = '',
    [string]$BaseUrl = '',
    [string]$Target = '',
    [string]$TrustedRoot = '',
    [string]$ArchiveSha256 = '',
    [switch]$SkipAttestation
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$GtPrefixGiven = $PSBoundParameters.ContainsKey('Prefix')  # script scope: functions see their own

# --- Pinned by packaging/render.py when a release is cut. Empty in the source tree. ---
$GtVersion = '' # @rendered version
$GtSha256SumsSha256 = '' # @rendered sha256sums
$GtTrustedRootSha256 = '' # @rendered trusted-root
# --- end of pinned values ---

$GtRepo = 'guardtrellis/guardtrellis'
$GtDownloadBase = 'https://github.com/guardtrellis/guardtrellis/releases/download/v{version}'
$GtSignerWorkflow = 'guardtrellis/guardtrellis/.github/workflows/release-platform.yml'
$GtOidcIssuer = 'https://token.actions.githubusercontent.com'
$GtCertIdentity = 'https://github.com/guardtrellis/guardtrellis/.github/workflows/release-platform.yml@refs/tags/v{version}'
$GtSourceRef = 'refs/tags/v{version}'
$GtChecksums = 'SHA256SUMS'
$GtAttestationSuffix = '.intoto.jsonl'
$GtSignatureSuffix = '.sigstore.json'
$GtTrustedRoot = 'trusted_root.jsonl'
$GtReceipt = 'install-receipt.json'
$GtManifest = 'guardtrellis-manifest.json'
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

# --- paths: never write, move or remove through a link this script did not make ---------

function Test-GtReparse($Item) { return [bool]($Item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) }

function Get-GtItem([string]$Path) {
    # The item itself (a link, not its target), or $null when nothing is there.
    try { return Get-Item -LiteralPath $Path -Force -ErrorAction Stop } catch { return $null }
}

function New-GtName([string]$Stem) { return $Stem + [System.Guid]::NewGuid().ToString('N') }

function Test-GtLinkOwnerOk($Item) {
    if (Test-GtWindows) {
        try { $owner = (Get-Acl -LiteralPath $Item.FullName).Owner } catch { return $false }
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        return ($owner -eq $me -or $owner -eq 'BUILTIN\Administrators' -or $owner -eq 'NT AUTHORITY\SYSTEM')
    }
    try { $owner = [string]$Item.User } catch { return $false }
    return ($owner -eq [Environment]::UserName -or $owner -eq 'root')
}

function Assert-GtLinksOnPath([string]$Path, [bool]$RefuseAnyLink) {
    # Refuse when $Path or an existing ancestor is a link owned by another user, or any
    # link at all when $RefuseAnyLink. Trailing separators are dropped first: "link/"
    # names the target, which would hide the link.
    $p = $Path
    while ($p.Length -gt 3 -and ($p.EndsWith('/') -or $p.EndsWith('\'))) { $p = $p.Substring(0, $p.Length - 1) }
    if ($p.Length -gt 1 -and $p.EndsWith('/')) { $p = $p.Substring(0, $p.Length - 1) }
    while ($p) {
        $item = Get-GtItem $p
        if ($null -ne $item -and (Test-GtReparse $item)) {
            if ($RefuseAnyLink) {
                Stop-Gt "$p is a link or junction; refusing to install through it (pass -Prefix to choose the place)"
            }
            if (-not (Test-GtLinkOwnerOk $item)) {
                Stop-Gt "$p is a symbolic link owned by another user; refusing to install through it"
            }
        }
        $parent = Split-Path -Parent $p
        if (-not $parent -or $parent -eq $p) { break }
        $p = $parent
    }
}

function Resolve-GtPhysical([string]$Path) {
    # The link-free absolute form of $Path, which need not exist yet.
    if (Test-GtWindows) { return [System.IO.Path]::GetFullPath($Path) }
    $rest = @()
    $p = $Path
    while (-not (Test-Path -LiteralPath $p -PathType Container)) {
        $rest = @(Split-Path -Leaf $p) + $rest
        $p = Split-Path -Parent $p
        if (-not $p) { $p = '/' }
    }
    $ErrorActionPreference = 'Continue'
    $base = [string](& /bin/sh -c 'cd -P -- "$1" && pwd -P' sh $p)
    if ($LASTEXITCODE -ne 0 -or -not $base) { Stop-Gt "cannot resolve $Path" }
    foreach ($part in $rest) { $base = $base.TrimEnd('/') + '/' + $part }
    return $base
}

function Test-GtUnder([string]$Path, [string]$Root) {
    if (-not $Root) { return $false }
    $sep = [string][System.IO.Path]::DirectorySeparatorChar
    $how = [System.StringComparison]::Ordinal
    if (Test-GtWindows) { $how = [System.StringComparison]::OrdinalIgnoreCase }
    return ($Path.TrimEnd('/', '\') + $sep).StartsWith($Root.TrimEnd('/', '\') + $sep, $how)
}

function Test-GtSystemPath([string]$Path) {
    if (Test-GtWindows) {
        $roots = @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData)
        if ($Path.TrimEnd('\') -match '^[A-Za-z]:$') { return $true }
    } else {
        if ($Path.TrimEnd('/') -eq '') { return $true }
        $roots = @('/bin', '/sbin', '/usr', '/etc', '/lib', '/lib32', '/lib64', '/libx32', '/boot',
            '/dev', '/proc', '/sys', '/run', '/System', '/Library', '/Applications', '/private/etc')
    }
    foreach ($root in $roots) { if ($root -and (Test-GtUnder $Path $root)) { return $true } }
    return $false
}

function Assert-GtLayout([string]$PrefixDir, [string]$Exe) {
    # Everything under the prefix this run writes must be a real directory, or the stable
    # link in exactly the form this script makes; anything else is refused, not replaced.
    $dirs = @(Join-Path $PrefixDir 'versions')
    if (-not (Test-GtWindows)) { $dirs += (Join-Path $PrefixDir 'bin') }
    foreach ($d in $dirs) {
        $item = Get-GtItem $d
        if ($null -eq $item) { continue }
        if (Test-GtReparse $item) { Stop-Gt "$d is a link or junction; refusing to install through it" }
        if (-not $item.PSIsContainer) { Stop-Gt "$d is not a directory; move it away and re-run" }
    }
    if (Test-GtWindows) {
        $current = Join-Path $PrefixDir 'current'
        $item = Get-GtItem $current
        if ($null -ne $item) {
            $target = ''
            if (Test-GtReparse $item) { try { $target = [string]($item.Target | Select-Object -First 1) } catch { $target = '' } }
            $versions = (Join-Path $PrefixDir 'versions').TrimEnd('\')
            $ours = $false
            if ($target) {
                $full = [System.IO.Path]::GetFullPath($target).TrimEnd('\')
                $ours = ((Split-Path -Parent $full) -ieq $versions) -and ((Split-Path -Leaf $full) -notmatch '^\.\.?$')
            }
            if (-not $ours) { Stop-Gt "$current is not a junction this installer made; move it away and re-run" }
        }
    } else {
        $stable = Join-Path (Join-Path $PrefixDir 'bin') $Exe
        $item = Get-GtItem $stable
        if ($null -ne $item) {
            $target = ''
            if ($item.LinkType -eq 'SymbolicLink') { $target = [string]$item.Target }
            $form = '^\.\./versions/[^/]+/' + [regex]::Escape($Exe) + '$'
            if ($target -notmatch $form -or $target -match '^\.\./versions/\.\.?/') {
                Stop-Gt "$stable is not a link this installer made; move it away and re-run"
            }
            if (Test-Path -LiteralPath $stable -PathType Container) {
                Stop-Gt "$stable points at a directory, not a binary; move it away and re-run"
            }
        }
    }
}

function Assert-GtNoEscapingLinks([string]$RootDir, [string]$Archive) {
    # Every link in the unpacked archive must stay inside it. Without ResolveLinkTarget
    # (Windows PowerShell 5.1) every link is refused.
    $rootFull = Resolve-GtPhysical $RootDir
    foreach ($item in @(Get-ChildItem -LiteralPath $RootDir -Recurse -Force -Attributes ReparsePoint)) {
        $inside = $false
        try {
            $final = $item.ResolveLinkTarget($true)
            if ($null -ne $final) { $inside = Test-GtUnder (Resolve-GtPhysical $final.FullName) $rootFull }
        } catch {
            $inside = $false
        }
        if (-not $inside) { Stop-Gt "$Archive holds a link that points outside it: $($item.Name); refusing to install" }
    }
}

function Remove-GtOurs([string]$Path, [string]$Parent) {
    # Remove a directory this run made directly under $Parent; never a link. Directory.Delete
    # removes links inside the tree without following them (Remove-Item -Recurse may follow
    # a junction on Windows PowerShell 5.1).
    $item = Get-GtItem $Path
    if ($null -eq $item) { return }
    if ((Test-GtReparse $item) -or -not $item.PSIsContainer -or ((Split-Path -Parent $Path) -ne $Parent)) {
        Stop-Gt "internal error: refusing to remove $Path"
    }
    [System.IO.Directory]::Delete($Path, $true)
}

# --- tools: never from the current directory or a relative PATH entry ------------------------

function Test-GtAbsolute([string]$Path) {
    if (Test-GtWindows) { return ($Path -match '^[A-Za-z]:[\\/]' -or $Path -match '^\\\\') }
    return $Path.StartsWith('/')
}

function Get-GtCleanPath {
    # PATH without empty, "." or other relative entries, which all mean "the current directory".
    $sep = [System.IO.Path]::PathSeparator
    return (@($env:PATH -split [regex]::Escape([string]$sep) | Where-Object { $_ -and (Test-GtAbsolute $_) }) -join $sep)
}

function Find-GtTool([string]$Name) {
    # The absolute path of application $Name on the clean PATH, never in the current directory
    # (on Windows only $Name.exe: never a .cmd or .bat a repository could plant).
    $here = (Get-Location).ProviderPath.TrimEnd('/', '\')
    $file = $Name
    if (Test-GtWindows) { $file = "$Name.exe" }
    foreach ($dir in ($env:PATH -split [regex]::Escape([string][System.IO.Path]::PathSeparator))) {
        if (-not $dir -or -not (Test-GtAbsolute $dir)) { continue }
        $full = ''
        try { $full = (Resolve-GtPhysical $dir).TrimEnd('/', '\') } catch { continue }
        if ($full -eq $here -or ((Test-GtWindows) -and $full -ieq $here)) { continue }
        $candidate = Join-Path $dir $file
        if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { continue }
        $command = Get-Command -Name $candidate -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -ne $command -and (Test-GtAbsolute $command.Source)) { return $command.Source }
    }
    return ''
}

# --- the stable path: switched in one operation ---------------------------------------------

function Move-GtLinkIntoPlace([string]$NewLink, [string]$Stable) {
    # rename(2) over our old link: a hook sees the old binary or the new one, never neither.
    [System.IO.File]::Move($NewLink, $Stable, $true)
}

$GtJunctionSource = @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

public static class GtJunction {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security,
        uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle handle, uint code, byte[] input, int inputSize,
        IntPtr output, int outputSize, out int returned, IntPtr overlapped);

    // Points an existing junction at another directory with one FSCTL_SET_REPARSE_POINT:
    // the junction itself is never removed, so paths through it never stop resolving.
    public static void Retarget(string junction, string target) {
        string full = Path.GetFullPath(target);
        byte[] substitute = Encoding.Unicode.GetBytes(@"\??\" + full);
        byte[] print = Encoding.Unicode.GetBytes(full);
        int dataLength = 8 + substitute.Length + 2 + print.Length + 2;
        byte[] buffer = new byte[8 + dataLength];
        BitConverter.GetBytes(0xA0000003u).CopyTo(buffer, 0);             // IO_REPARSE_TAG_MOUNT_POINT
        BitConverter.GetBytes((ushort)dataLength).CopyTo(buffer, 4);
        BitConverter.GetBytes((ushort)0).CopyTo(buffer, 8);               // substitute name offset
        BitConverter.GetBytes((ushort)substitute.Length).CopyTo(buffer, 10);
        BitConverter.GetBytes((ushort)(substitute.Length + 2)).CopyTo(buffer, 12);  // print name offset
        BitConverter.GetBytes((ushort)print.Length).CopyTo(buffer, 14);
        substitute.CopyTo(buffer, 16);
        print.CopyTo(buffer, 16 + substitute.Length + 2);
        const uint GenericWrite = 0x40000000, ShareAll = 7, OpenExisting = 3;
        const uint BackupSemantics = 0x02000000, OpenReparsePoint = 0x00200000;
        using (SafeFileHandle handle = CreateFileW(junction, GenericWrite, ShareAll, IntPtr.Zero,
                OpenExisting, BackupSemantics | OpenReparsePoint, IntPtr.Zero)) {
            if (handle.IsInvalid) { throw new Win32Exception(Marshal.GetLastWin32Error()); }
            int returned;
            if (!DeviceIoControl(handle, 0x000900A4, buffer, buffer.Length, IntPtr.Zero, 0,
                    out returned, IntPtr.Zero)) {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
        }
    }
}
'@

function Set-GtJunctionTarget([string]$Junction, [string]$Target) {
    if (-not ('GtJunction' -as [type])) { Add-Type -TypeDefinition $GtJunctionSource }
    [GtJunction]::Retarget($Junction, $Target)
}

function Set-GtStablePath([string]$PrefixDir, [string]$InstallDir, [string]$Exe) {
    # Assert-GtLayout has checked that what is there is ours. Throws if the switch did not
    # happen; the old stable path is then unchanged.
    $copy = Split-Path -Leaf $InstallDir
    if (Test-GtWindows) {
        $current = Join-Path $PrefixDir 'current'
        if ($null -eq (Get-GtItem $current)) {
            # First install: no hook can point here yet.
            New-Item -ItemType Junction -Path $current -Target $InstallDir | Out-Null
        } else {
            Set-GtJunctionTarget $current $InstallDir
        }
        $now = [string]((Get-GtItem $current).Target | Select-Object -First 1)
        if (-not $now -or ([System.IO.Path]::GetFullPath($now).TrimEnd('\') -ine $InstallDir.TrimEnd('\'))) {
            Stop-Gt "$current did not switch to $copy"
        }
        return (Join-Path $current $Exe)
    }
    $binDir = Join-Path $PrefixDir 'bin'
    if ($null -eq (Get-GtItem $binDir)) { New-Item -ItemType Directory -Path $binDir | Out-Null }
    $stable = Join-Path $binDir $Exe
    $target = "../versions/$copy/$Exe"
    $tmp = Join-Path $binDir (New-GtName '.link.')
    New-Item -ItemType SymbolicLink -Path $tmp -Target $target | Out-Null
    try {
        Move-GtLinkIntoPlace $tmp $stable
    } finally {
        $left = Get-GtItem $tmp
        if ($null -ne $left -and $left.LinkType -eq 'SymbolicLink') { [System.IO.File]::Delete($tmp) }  # our own new link
    }
    if ([string](Get-GtItem $stable).Target -ne $target) { Stop-Gt "$stable did not switch to $copy" }
    return $stable
}

function New-GtInstallDir([string]$Versions, [string]$Ver) {
    # A fresh <version>.<6 random characters> name, never one that exists.
    for ($i = 0; $i -lt 8; $i++) {
        $path = Join-Path $Versions ($Ver + '.' + [System.Guid]::NewGuid().ToString('N').Substring(0, 6))
        if ($null -eq (Get-GtItem $path)) { return $path }
    }
    Stop-Gt "cannot find a free directory name in $Versions"
}

function Install-GuardTrellis {
    $env:PATH = Get-GtCleanPath
    $ver = $Version
    if (-not $ver) { $ver = $GtVersion }
    if (-not $ver) { Stop-GtUsage 'this copy of the script pins no version; pass -Version X.Y.Z' }
    if ($ver -cnotmatch $GtVersionPattern) { Stop-GtUsage "not a release version: $ver" }
    if ($Offline -and $BaseUrl) { Stop-GtUsage '-Offline and -BaseUrl cannot be combined' }
    $pinnedSums = ''
    if ($ver -eq $GtVersion -and $GtSha256SumsSha256) { $pinnedSums = $GtSha256SumsSha256 }
    $archivePin = ''
    if ($ArchiveSha256) {
        $archivePin = $ArchiveSha256.ToLowerInvariant()
        if ($archivePin -cnotmatch '^[0-9a-f]{64}$') { Stop-GtUsage '-ArchiveSha256 needs 64 hex digits' }
    }
    $certIdentity = $GtCertIdentity.Replace('{version}', $ver)
    $sourceRef = $GtSourceRef.Replace('{version}', $ver)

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
    if ($tgt.StartsWith('linux-') -and @(Get-ChildItem -Path '/lib' -Filter 'ld-musl-*.so.1' -ErrorAction SilentlyContinue).Count) {
        Stop-Gt 'unsupported platform: Linux with musl libc; the Linux builds need glibc'
    }
    if ($SkipAttestation -and -not $pinnedSums -and -not $archivePin) {
        Stop-Gt "-SkipAttestation needs a pinned SHA-256: pass -ArchiveSha256 with the archive's hash from a source you trust, or use the release copy of this script at its own version"
    }
    $ext = $GtTargets[$tgt].Ext
    $exe = $GtTargets[$tgt].Exe
    $archive = "guardtrellis-$ver-$tgt$ext"
    $root = "guardtrellis-$ver-$tgt"

    # --- install root ---
    # Without -Prefix, the install must stay in your profile and out of system directories,
    # whatever links lie on the way. With -Prefix, you chose the place; links owned by
    # another user are refused either way.
    $explicit = $GtPrefixGiven
    if ($explicit -and -not $Prefix) { Stop-GtUsage '-Prefix needs a directory' }
    if (-not $explicit) {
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
    if ($Prefix -match '[\x00-\x1f]') { Stop-Gt 'the install prefix contains control characters' }
    # Checked on the path as given, before GetFullPath would fold the components away.
    if (@($Prefix -split '[\\/]' | Where-Object { $_ -eq '.' -or $_ -eq '..' }).Count -gt 0) {
        Stop-Gt "the install prefix must not contain . or .. components: $Prefix"
    }
    $Prefix = [System.IO.Path]::GetFullPath($Prefix)
    Assert-GtLinksOnPath $Prefix ($onWindows -and -not $explicit)
    $prefixReal = Resolve-GtPhysical $Prefix
    if (-not $explicit) {
        if ($onWindows) {
            $allowed = @([System.IO.Path]::GetFullPath($env:LOCALAPPDATA))
        } else {
            $dataHome = $env:XDG_DATA_HOME
            if (-not $dataHome) { $dataHome = Join-Path $env:HOME '.local/share' }
            $allowed = @((Resolve-GtPhysical $env:HOME), (Resolve-GtPhysical $dataHome))
        }
        if (-not (@($allowed | Where-Object { Test-GtUnder $prefixReal $_ }).Count)) {
            Stop-Gt "the default install location $Prefix resolves to $prefixReal, outside your home directory; pass -Prefix to install there on purpose"
        }
        if (Test-GtSystemPath $prefixReal) {
            Stop-Gt "the default install location $Prefix resolves into a system directory ($prefixReal); pass -Prefix to install there on purpose"
        }
    }
    New-Item -ItemType Directory -Force -Path $prefixReal | Out-Null
    $prefixDir = $prefixReal
    if ((Resolve-GtPhysical $prefixDir) -ne $prefixDir) { Stop-Gt "$prefixDir changed while installing; refusing to continue" }
    $versions = Join-Path $prefixDir 'versions'
    Assert-GtLayout $prefixDir $exe

    $tempRoot = [System.IO.Path]::GetTempPath()
    if (-not (Test-GtAbsolute $tempRoot)) {
        Stop-Gt "TMPDIR must be an absolute path (it is ""$($tempRoot.TrimEnd('/', '\'))"")"
    }
    Assert-GtLinksOnPath $tempRoot $false
    $work = Join-Path $tempRoot (New-GtName 'guardtrellis-install.')
    New-Item -ItemType Directory -Path $work | Out-Null
    if (-not $onWindows) { [void](Invoke-GtTool 'chmod' @('700', $work)) }
    $staging = ''
    $installDir = ''
    $committed = $false
    try {
        # --- fetch ---
        if ($Offline) {
            if (-not (Test-Path -LiteralPath $Offline -PathType Container)) { Stop-Gt "offline directory not found: $Offline" }
            $sourceKind = 'offline'
            if (-not (Test-Path -LiteralPath (Join-Path $Offline $archive) -PathType Leaf)) { Stop-Gt "offline directory has no $archive" }
            if (-not (Test-Path -LiteralPath (Join-Path $Offline $GtChecksums) -PathType Leaf)) { Stop-Gt "offline directory has no $GtChecksums" }
            # Copy first, then check the copies, so nothing can change between check and use.
            foreach ($name in @($archive, $GtChecksums, "$archive$GtAttestationSuffix", "$archive$GtSignatureSuffix")) {
                $from = Join-Path $Offline $name
                if (Test-Path -LiteralPath $from -PathType Leaf) { Copy-Item -LiteralPath $from -Destination (Join-Path $work $name) }
            }
            # A trusted root found with the artifacts counts only if this script pins its hash.
            $offered = Join-Path $Offline $GtTrustedRoot
            if (-not $TrustedRoot -and $GtTrustedRootSha256 -and (Test-Path -LiteralPath $offered -PathType Leaf)) {
                Copy-Item -LiteralPath $offered -Destination (Join-Path $work "offered-$GtTrustedRoot")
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

        $trustedRootPath = Join-Path $work $GtTrustedRoot
        $offeredCopy = Join-Path $work "offered-$GtTrustedRoot"
        if ($TrustedRoot) {
            if (-not (Test-Path -LiteralPath $TrustedRoot -PathType Leaf)) { Stop-Gt "-TrustedRoot file not found: $TrustedRoot" }
            Copy-Item -LiteralPath $TrustedRoot -Destination $trustedRootPath
        } elseif (Test-Path -LiteralPath $offeredCopy -PathType Leaf) {
            if ((Get-GtSha256 $offeredCopy) -ne $GtTrustedRootSha256) {
                Stop-Gt "$GtTrustedRoot in $Offline does not match the trusted root pinned in this script; refusing to install"
            }
            Move-Item -LiteralPath $offeredCopy -Destination $trustedRootPath
        }

        # --- checksums ---
        if ($pinnedSums) {
            if ((Get-GtSha256 $sumsPath) -ne $pinnedSums) {
                Stop-Gt "$GtChecksums does not match the hash pinned in this script; refusing to install"
            }
            Write-GtNote "$GtChecksums matches the hash pinned in this script"
        } elseif ($archivePin) {
            Write-GtNote "note: no $GtChecksums hash is pinned for $ver; relying on -ArchiveSha256"
        } else {
            Write-GtNote "note: no $GtChecksums hash is pinned for $ver; relying on the attestation"
        }
        $expected = Read-GtSha256Sums $sumsPath $archive
        $actual = Get-GtSha256 $archivePath
        if ($actual -ne $expected) {
            Stop-Gt "checksum mismatch for ${archive}: the file is corrupt or has been tampered with; refusing to install"
        }
        Write-GtNote "SHA-256 of $archive matches $GtChecksums"
        if ($archivePin) {
            if ($actual -ne $archivePin) {
                Stop-Gt "$archive does not match the SHA-256 given with -ArchiveSha256; refusing to install"
            }
            Write-GtNote "SHA-256 of $archive matches -ArchiveSha256"
        }

        # --- attestation ---
        if ($SkipAttestation) {
            $lines = @(
                '',
                'WARNING ****************************************************************',
                'WARNING  -SkipAttestation: the Sigstore attestation was NOT checked.'
            )
            if ($archivePin) {
                $lines += 'WARNING  Only the SHA-256 given with -ArchiveSha256 protects this install.'
            } else {
                $lines += 'WARNING  Only the SHA-256 pinned in this script protects this install.'
            }
            $lines += 'WARNING ****************************************************************'
            $lines += ''
            foreach ($line in $lines) { Write-GtNote $line }
            $attState = 'skipped'
            $attMethod = 'none'
        } else {
            $ghBundle = Join-Path $work "$archive$GtAttestationSuffix"
            $cosignBundle = Join-Path $work "$archive$GtSignatureSuffix"
            $gh = Find-GtTool 'gh'
            $cosign = Find-GtTool 'cosign'
            if (-not $gh -and -not $cosign) {
                Stop-Gt 'neither gh nor cosign is installed, so the Sigstore attestation cannot be checked. Install gh (https://cli.github.com) or cosign, or re-run with -SkipAttestation and -ArchiveSha256 (not recommended).'
            }
            if ($sourceKind -eq 'offline' -and -not (Test-Path -LiteralPath $trustedRootPath -PathType Leaf)) {
                Stop-Gt 'offline verification needs a trusted root: pass -TrustedRoot FILE with a Sigstore trusted root from a source you trust (gh attestation trusted-root), or use a release copy of this script, which pins one. A trusted root that comes with the artifacts is not used.'
            }
            if ($sourceKind -eq 'download' -and $gh) {
                # Optional: with the bundle, gh needs no GitHub API call (and no gh login).
                try { Get-GtFile "$base/$archive$GtAttestationSuffix" $ghBundle } catch { Remove-Item -LiteralPath $ghBundle -Force -ErrorAction SilentlyContinue }
            }
            if ($gh -and ($sourceKind -eq 'download' -or (Test-Path -LiteralPath $ghBundle))) {
                $ghArgs = @('attestation', 'verify', $archivePath, '--repo', $GtRepo,
                    '--signer-workflow', $GtSignerWorkflow, '--source-ref', $sourceRef, '--deny-self-hosted-runners')
                if (Test-Path -LiteralPath $ghBundle) { $ghArgs += @('--bundle', $ghBundle) }
                if (Test-Path -LiteralPath $trustedRootPath) { $ghArgs += @('--custom-trusted-root', $trustedRootPath) }
                Write-GtNote 'Verifying the attestation with gh'
                if ((Invoke-GtTool $gh $ghArgs) -ne 0) { Stop-Gt "gh attestation verify failed for $archive; refusing to install" }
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
                    '--certificate-identity', $certIdentity,
                    '--certificate-oidc-issuer', $GtOidcIssuer)
                if ($sourceKind -eq 'offline') { $cosignArgs += '--offline=true' }
                if (Test-Path -LiteralPath $trustedRootPath) { $cosignArgs += @('--trusted-root', $trustedRootPath) }
                Write-GtNote 'Verifying the signature with cosign'
                if ((Invoke-GtTool $cosign $cosignArgs) -ne 0) { Stop-Gt "cosign verify-blob failed for $archive; refusing to install" }
                $attMethod = 'cosign'
            } else {
                Stop-Gt "offline directory has no $archive$GtAttestationSuffix for gh; cannot verify the attestation"
            }
            $attState = 'verified'
        }

        # --- unpack and check ---
        Assert-GtLayout $prefixDir $exe
        if ($null -eq (Get-GtItem $versions)) { New-Item -ItemType Directory -Path $versions | Out-Null }
        $staging = Join-Path $versions (New-GtName '.staging.')
        New-Item -ItemType Directory -Path $staging | Out-Null
        Expand-GtArchive $archivePath $staging $ext
        foreach ($entry in Get-ChildItem -LiteralPath $staging -Force) {
            if ($entry.Name -ne $root) { Stop-Gt "$archive holds unexpected top-level entry: $($entry.Name)" }
        }
        $rootDir = Join-Path $staging $root
        if (-not (Test-Path -LiteralPath $rootDir -PathType Container)) { Stop-Gt "$archive has no $root/ directory" }
        # A fresh directory per install: the stable path keeps pointing at a complete copy until
        # the one operation that switches it.
        $installDir = New-GtInstallDir $versions $ver
        Move-Item -LiteralPath $rootDir -Destination $installDir
        Remove-GtOurs $staging $versions
        $staging = ''
        if (-not $onWindows) {
            # Whatever modes the archive carried: no setuid, setgid or sticky bits, no group/world write.
            if ((Invoke-GtTool 'chmod' @('-R', 'u-s,g-s,o-t,go-w', $installDir)) -ne 0) { Stop-Gt "could not set safe modes in $installDir" }
        }
        $exePath = Join-Path $installDir $exe
        if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) { Stop-Gt "$archive has no $root/$exe" }
        if ((Get-Item -LiteralPath $exePath -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint) { Stop-Gt "$archive has no $root/$exe" }
        Assert-GtNoEscapingLinks $installDir $archive
        $receiptPath = Join-Path $installDir $GtReceipt
        if ($null -ne (Get-GtItem $receiptPath)) { Stop-Gt "$archive already holds $GtReceipt; refusing to install" }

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
        # The build manifest lists every file of the build; doctor checks them against it,
        # and against this record of the manifest installed.
        $manifestHash = $null
        $manifestItem = Get-GtItem (Join-Path $installDir $GtManifest)
        if ($null -ne $manifestItem -and -not $manifestItem.PSIsContainer -and
            -not ($manifestItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
            $manifestHash = Get-GtSha256 $manifestItem.FullName
        }

        # --- install ---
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
            manifest_sha256   = $manifestHash
            sha256sums_pinned = [bool]$pinnedSums
            attestation       = [ordered]@{ state = $attState; method = $attMethod }
            source            = $sourceKind
            stable_path       = $stableForReceipt
            installed_at      = [DateTime]::UtcNow.ToString('s') + 'Z'
        }
        # A new file (CreateNew fails on anything already there, a link included), then a rename.
        $receiptTmp = Join-Path $installDir (New-GtName '.receipt.')
        $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes((($receipt | ConvertTo-Json -Depth 4) + "`n"))
        $stream = [System.IO.File]::Open($receiptTmp, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write)
        try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
        Move-Item -LiteralPath $receiptTmp -Destination $receiptPath

        Assert-GtLayout $prefixDir $exe
        $stable = Set-GtStablePath $prefixDir $installDir $exe
        $committed = $true

        # Older copies of this same version: no hook points at them any more.
        $copyPattern = '^' + [regex]::Escape($ver) + '\.[0-9A-Za-z]{6}$'
        foreach ($copy in @(Get-ChildItem -LiteralPath $versions -Force)) {
            if ($copy.FullName -eq $installDir -or $copy.Name -cnotmatch $copyPattern) { continue }
            if ($copy.PSIsContainer -and -not (Test-GtReparse $copy)) { Remove-GtOurs $copy.FullName $versions }
        }

        Write-GtNote "Installed GuardTrellis $ver ($tgt) in $installDir"
        if ($attState -eq 'verified') { Write-GtNote "Attestation verified with $attMethod" } else { Write-GtNote 'Attestation NOT verified (-SkipAttestation)' }
        Write-GtNote 'Use this absolute path in hook configs (it stays the same across upgrades):'
        return $stable
    } finally {
        # Directories this run made with fresh names; never links. A copy that never became
        # current is removed, so a failed install leaves the old version as it was.
        $mine = @($staging, $work)
        if (-not $committed) { $mine += $installDir }
        foreach ($path in $mine) {
            if (-not $path) { continue }
            $item = Get-GtItem $path
            if ($null -ne $item -and $item.PSIsContainer -and -not (Test-GtReparse $item)) { [System.IO.Directory]::Delete($path, $true) }
        }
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
