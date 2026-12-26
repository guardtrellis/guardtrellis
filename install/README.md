# Installing the GuardTrellis binary

GuardTrellis ships as a standalone binary for macOS (Apple silicon and Intel), Linux (x64
and arm64, glibc) and Windows (x64). Agent hooks call it by an absolute path, so the
install scripts print that path at the end.

The platform packages are in review. Use these commands only after the corresponding
channel is listed for your release. For Homebrew or Scoop, [register the repository](#homebrew-and-scoop)
before the first install.

| Route | Command | Hook path |
| --- | --- | --- |
| Install script (macOS, Linux) | `sh install.sh` | `~/.local/share/guardtrellis/bin/guardtrellis` |
| Install script (Windows) | `powershell -ExecutionPolicy Bypass -File install.ps1` | `%LOCALAPPDATA%\Programs\GuardTrellis\current\guardtrellis.exe` |
| Homebrew | `brew install guardtrellis/tap/guardtrellis` | `$(brew --prefix)/bin/guardtrellis` |
| Scoop (GuardTrellis bucket) | `scoop install guardtrellis/guardtrellis` | `~\scoop\apps\guardtrellis\current\guardtrellis.exe` |
| winget | `winget install GuardTrellis.GuardTrellis` | the path `where guardtrellis` prints |
| macOS package | `guardtrellis-<version>-darwin-<cpu>.pkg` | `/usr/local/guardtrellis/bin/guardtrellis` |

Each hook path stays the same across upgrades. Use one route per machine.

## Homebrew and Scoop

Both clients read the default branch of [the GuardTrellis repository](https://github.com/guardtrellis/guardtrellis).
Wait until it contains the manifest for your client and the matching release assets are
available. If you already registered the name, check its remote before installing.

**Homebrew** reads `Formula/guardtrellis.rb`. The explicit [tap URL](https://docs.brew.sh/Taps)
is important because the short form assumes a repository named `homebrew-tap`.

```sh
brew tap guardtrellis/tap https://github.com/guardtrellis/guardtrellis.git
brew install guardtrellis/tap/guardtrellis
```

**Scoop** reads `bucket/guardtrellis.json`. Use the [bucket name](https://github.com/ScoopInstaller/Scoop/wiki/Buckets)
when installing so Scoop selects the intended manifest.

```powershell
scoop bucket add guardtrellis https://github.com/guardtrellis/guardtrellis.git
scoop install guardtrellis/guardtrellis
```

Run `guardtrellis version --json` and `guardtrellis doctor` before configuring hooks. On
removal, remove the hooks before uninstalling the package. If you no longer use the
source, run `brew untap guardtrellis/tap` or `scoop bucket rm guardtrellis`.

### Staging a release update

From the reviewed release checkout, confirm that `VERSION` matches the signed archives.
Use their verified checksums and a fresh output directory.

```sh
python packaging/render.py repository --version "$(cat VERSION)" \
  --sha256sums dist/SHA256SUMS --out dist/repository
```

Compare both files against the reviewed release manifests. Open a single pull request
to the default branch with only `Formula/guardtrellis.rb` and `bucket/guardtrellis.json`
from that output. Confirm that all five URLs serve the reviewed hashes before merging.
Merging changes what the package managers offer. Keep the last verified pair available
for a rollback. WinGet uses the same release assets and a separate
[community submission](https://learn.microsoft.com/en-us/windows/package-manager/package/repository).

## Download, check, then run

Never pipe a download into a shell. Download the script, verify it, then run it:

```sh
curl -fsSLO https://github.com/guardtrellis/guardtrellis/releases/download/v<VERSION>/install.sh
gh attestation verify install.sh --repo guardtrellis/guardtrellis \
  --signer-workflow guardtrellis/guardtrellis/.github/workflows/release-platform.yml \
  --source-ref refs/tags/v<VERSION>
sh install.sh
```

On Windows, download `install.ps1` the same way, verify it with the same `gh` command, and
run `powershell -NoProfile -ExecutionPolicy Bypass -File install.ps1`.

The release copy of each script pins the version, the SHA-256 of the release's
`SHA256SUMS` and the SHA-256 of the release's Sigstore trusted root. A copy from the source
tree pins nothing: pass `--version`.

## What the scripts check

1. `SHA256SUMS` against the hash pinned in the script (release copies), then the archive
   against `SHA256SUMS`.
2. The archive's Sigstore attestation with `gh attestation verify`, or with
   `cosign verify-blob` when gh is missing. Both checks are bound to the
   guardtrellis/guardtrellis release workflow, run for the tag `v<version>` on a
   GitHub-hosted runner; an attestation made on another branch or tag fails.
3. The binary runs on this machine and reports the expected version.

Then they install into a fresh `versions/<version>.<random>/` directory, strip setuid,
setgid, sticky and group/world-write bits, and switch the hook path to it in one step. If
the switch fails, the previous version stays in place and keeps working.

gh and cosign are only ever run by absolute path from your `PATH`; empty, `.` and relative
`PATH` entries are ignored, and so is the current directory, so a tool planted in a
repository you are working in is never run.

## Offline installs

```sh
sh install.sh --offline DIR --trusted-root ~/trusted_root.jsonl
```

`DIR` holds the archive, `SHA256SUMS`, and `<archive>.intoto.jsonl` (for gh) or
`<archive>.sigstore.json` (for cosign).

Offline verification needs a Sigstore trusted root:

- **Release copy of the script:** it pins the hash of the release's `trusted_root.jsonl`,
  so that file may sit in `DIR`. A file that doesn't match the pin is refused.
- **Otherwise:** pass `--trusted-root FILE` (`-TrustedRoot` in PowerShell). This is a trust
  decision. Get the file from a source you trust, for example
  `gh attestation trusted-root > trusted_root.jsonl` on a connected machine. Don't take it
  from the same place as the artifacts.

A trusted root that only sits next to the artifacts is never used. Whoever writes that
directory could otherwise choose which certificates count.

## Skipping the attestation

`--skip-attestation` (`-SkipAttestation`) is accepted only with a SHA-256 pinned
independently of the download:

- the release copy of the script, installing its own version; or
- `--archive-sha256 HEX` (`-ArchiveSha256`), with the archive's hash from a source you
  trust.

Without one of these, `SHA256SUMS` and the archive come from the same place, so they would
prove nothing, and the script refuses.

## Options

| `install.sh` | `install.ps1` | Meaning |
| --- | --- | --- |
| `--version V` | `-Version V` | Install version V (the release copy pins its own) |
| `--offline DIR` | `-Offline DIR` | Install from a local directory |
| `--trusted-root FILE` | `-TrustedRoot FILE` | Trusted root for offline verification |
| `--archive-sha256 H` | `-ArchiveSha256 H` | The archive must have this SHA-256 |
| `--prefix DIR` | `-Prefix DIR` | Install root (default: your home or profile) |
| `--base-url URL` | `-BaseUrl URL` | An https:// mirror of the release assets |
| `--skip-attestation` | `-SkipAttestation` | Skip Sigstore; needs a pinned SHA-256 |
| | `-Target T` | Install another target, e.g. `windows-x64` on Windows on Arm |

Without `--prefix`, the install must stay inside your home (or XDG data) directory and out
of system directories, whatever links lie on the way. Links owned by another user are
refused on any prefix.

## Checking an installed binary

`guardtrellis doctor --verify-attestation` re-checks the installed binary's attestation
with gh or cosign. Without the flag, doctor reports what is known locally, from the
`install-receipt.json` next to the binary.

## Uninstall

Remove the hook entries first (`guardtrellis uninstall <host>`). Then delete the install
root: `~/.local/share/guardtrellis`, or `%LOCALAPPDATA%\Programs\GuardTrellis` on Windows.
For the macOS package, delete `/usr/local/guardtrellis` and `/etc/paths.d/guardtrellis`.

## Known limits

- **macOS package:** its preinstall check refuses links planted where the package writes.
  It runs before Installer lays out the files, though, so on a Mac whose `/usr/local` is
  user-writable a link could still be planted in between. On such a Mac, prefer the
  install script with a prefix only you can write to.
- **Old versions:** other versions are kept side by side under `versions/` and are not
  pruned.
