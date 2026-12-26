#!/bin/sh
# GuardTrellis installer for macOS and Linux (POSIX sh).
#
# Download this script, check it, then run it. Never pipe a download into a shell:
#
#   curl -fsSLO https://github.com/guardtrellis/guardtrellis/releases/download/v<VERSION>/install.sh
#   gh attestation verify install.sh --repo guardtrellis/guardtrellis
#   sh install.sh
#
# What it does:
#   1. Detects the OS and CPU (darwin-arm64, darwin-x64, linux-x64, linux-arm64).
#   2. Fetches the pinned version's archive and SHA256SUMS, from the GitHub release or from
#      a local directory (--offline DIR), into a private temporary directory.
#   3. Checks SHA256SUMS against the hash pinned in this script (release copies only), then
#      the archive against SHA256SUMS.
#   4. Verifies the archive's Sigstore attestation with `gh attestation verify`, or with
#      `cosign verify-blob` when gh is missing, bound to this repository, its release
#      workflow and the tag v<version>. Online, gh and cosign use their own trust root.
#      Offline, the trusted root is one you pass with --trusted-root, or one whose SHA-256
#      a release copy of this script pins; a trust root that merely sits next to the
#      artifacts is never used. With no verifier or no trust root, it refuses unless
#      --skip-attestation is given together with a pinned SHA-256.
#   5. Unpacks into a fresh <prefix>/versions/<version>.<random>/, strips setuid, setgid,
#      sticky and group/world-write bits, runs `guardtrellis version --json` to confirm the
#      binary works and carries the pinned version, writes install-receipt.json, and points
#      <prefix>/bin/guardtrellis at it with one rename, so a hook never finds it missing.
#      Older copies of the same version are removed after the switch.
#   6. Prints the absolute path to use in hook configs, alone on stdout. Everything else
#      goes to stderr.
#
# Options:
#   --version V         Install version V instead of the pinned one (no pinned hash then).
#   --offline DIR       Install from DIR, which holds the archive and SHA256SUMS, plus for
#                       attestation <archive>.intoto.jsonl (gh) or <archive>.sigstore.json
#                       (cosign). Same checks, no network.
#   --trusted-root FILE Verify offline against this Sigstore trusted root (from
#                       `gh attestation trusted-root`). This is a trust decision: take it
#                       from a source you trust, not from the same place as the artifacts.
#   --prefix DIR        Install root. Default: ${XDG_DATA_HOME:-$HOME/.local/share}/guardtrellis
#   --base-url URL      Download from this https:// mirror of the release assets.
#   --archive-sha256 H  The archive's SHA-256, obtained out of band; the archive must match.
#   --skip-attestation  Install without checking the attestation. Only with a pinned
#                       SHA-256: --archive-sha256, or a release copy at its own version.
#   -h, --help          Show this help.
#
# Exit status: 0 installed, 1 refused or failed, 2 usage error.
#
# Names below mirror packaging/targets.toml; tests/delivery/test_targets.py keeps them equal.

set -eu

# --- Pinned by packaging/render.py when a release is cut. Empty in the source tree. ---
GT_VERSION='' # @rendered version
GT_SHA256SUMS_SHA256='' # @rendered sha256sums
GT_TRUSTED_ROOT_SHA256='' # @rendered trusted-root
# --- end of pinned values ---

GT_REPO='guardtrellis/guardtrellis'
GT_DOWNLOAD_BASE='https://github.com/guardtrellis/guardtrellis/releases/download/v{version}'
GT_SIGNER_WORKFLOW='guardtrellis/guardtrellis/.github/workflows/release-platform.yml'
GT_OIDC_ISSUER='https://token.actions.githubusercontent.com'
GT_CERT_IDENTITY='https://github.com/guardtrellis/guardtrellis/.github/workflows/release-platform.yml@refs/tags/v{version}'
GT_SOURCE_REF='refs/tags/v{version}'
GT_CHECKSUMS='SHA256SUMS'
GT_ATTESTATION_SUFFIX='.intoto.jsonl'
GT_SIGNATURE_SUFFIX='.sigstore.json'
GT_TRUSTED_ROOT='trusted_root.jsonl'
GT_RECEIPT='install-receipt.json'
GT_MANIFEST='guardtrellis-manifest.json'
GT_EXECUTABLE='guardtrellis'

gt_target_for() {
  # $1: uname -s, $2: uname -m. Prints the target name, or fails for an unknown platform.
  case "$1/$2" in
    Darwin/arm64) echo darwin-arm64 ;;
    Darwin/x86_64) echo darwin-x64 ;;
    Linux/x86_64|Linux/amd64) echo linux-x64 ;;
    Linux/aarch64|Linux/arm64) echo linux-arm64 ;;
    *) return 1 ;;
  esac
}

say() { printf '%s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
usage_error() { printf 'error: %s\nRun with --help for usage.\n' "$*" >&2; exit 2; }

usage() {
  # Print the comment block at the top of this file, without the leading "# ".
  sed -n '2,/^# Names below/p' "$0" | sed -e '$d' -e 's/^# \{0,1\}//' >&2
}

gt_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{ print tolower($1) }'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{ print tolower($1) }'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 -r "$1" | awk '{ print tolower($1) }'
  else
    return 1
  fi
}

gt_hash_of() {
  # Prints the SHA-256 of $1, or dies: never returns an empty or malformed hash.
  _h=$(gt_sha256 "$1") || die "no SHA-256 tool found (need sha256sum, shasum or openssl)"
  gt_is_hex64 "$_h" || die "could not hash $1"
  printf '%s\n' "$_h"
}

gt_is_hex64() {
  [ "${#1}" -eq 64 ] || return 1
  case "$1" in *[!0-9a-f]*) return 1 ;; esac
  return 0
}

gt_expected_hash() {
  # $1: SHA256SUMS file, $2: file name. Prints the listed hash. Exit 3: malformed file,
  # 4: listed twice with different hashes, 5: not listed.
  awk -v name="$2" '
    { sub(/\r$/, "") }
    /^[ \t]*$/ { next }
    {
      if ($0 !~ /^[0-9a-fA-F]+ [ *][^ \t]+$/ || length($1) != 64) { bad = 1; next }
      file = $2
      sub(/^\*/, "", file)
      if (file != name) { next }
      hash = tolower($1)
      count++
      if (count == 1) { first = hash } else if (hash != first) { conflict = 1 }
    }
    END {
      if (bad) { exit 3 }
      if (conflict) { exit 4 }
      if (count == 0) { exit 5 }
      print first
    }
  ' "$1"
}

gt_json_string() {
  # A JSON string literal for $1 (backslash and double quote escaped; callers reject
  # control characters before they get here).
  printf '"%s"' "$(printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')"
}

gt_has_control_chars() {
  case "$1" in *[[:cntrl:]]*) return 0 ;; esac
  return 1
}

gt_fetch() {
  # $1: URL, $2: output file. HTTPS only; never executes what it fetches.
  case "$1" in https://*) ;; *) die "refusing to download from a non-https URL: $1" ;; esac
  if command -v curl >/dev/null 2>&1; then
    curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location \
      --retry 3 --output "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget --https-only --quiet --tries=3 --output-document="$2" "$1"
  else
    die "need curl or wget to download; or use --offline DIR"
  fi
}

gt_is_musl() {
  if command -v ldd >/dev/null 2>&1 && ldd --version 2>&1 | grep -qi musl; then
    return 0
  fi
  for _f in /lib/ld-musl-*.so.1; do
    [ -e "$_f" ] && return 0
  done
  return 1
}

# --- tools: never from the current directory or a relative PATH entry --------------------

gt_clean_path() {
  # PATH without empty, "." or other relative entries, which all mean "the current directory".
  _out=''
  _saved_ifs=$IFS
  IFS=:
  set -f
  for _d in $PATH; do
    case "$_d" in /*) _out="${_out:+$_out:}$_d" ;; esac
  done
  set +f
  IFS=$_saved_ifs
  printf '%s\n' "$_out"
}
PATH=$(gt_clean_path)
export PATH

gt_find_tool() {
  # The absolute path of executable $1 on PATH, never in the current directory itself.
  _cwd=$(pwd -P)
  _found=''
  _saved_ifs=$IFS
  IFS=:
  set -f
  for _d in $PATH; do
    if [ -f "$_d/$1" ] && [ -x "$_d/$1" ] \
      && [ "$(cd -P "$_d" 2>/dev/null && pwd -P)" != "$_cwd" ]; then
      _found="$_d/$1"
      break
    fi
  done
  set +f
  IFS=$_saved_ifs
  [ -n "$_found" ] || return 1
  printf '%s\n' "$_found"
}

# --- paths: never write, chmod or remove through a link this script did not make ---------

gt_uid=$(id -u)

gt_link_owner_ok() {
  # True when the symlink $1 itself (not its target) belongs to this user or to root.
  [ -n "$(find "$1" -prune \( -user "$gt_uid" -o -user 0 \) -print 2>/dev/null)" ]
}

gt_check_links_on_path() {
  # Refuse when $1 or any existing ancestor is a symlink owned by another user. Trailing
  # slashes are dropped first: "link/" names the target, which would hide the link.
  _p=$(printf '%s\n' "$1" | sed -e 's#//*#/#g' -e 's#\(.\)/$#\1#')
  while :; do
    if [ -L "$_p" ] && ! gt_link_owner_ok "$_p"; then
      die "$_p is a symbolic link owned by another user; refusing to install through it"
    fi
    case "$_p" in /|.|'') break ;; esac
    _p=$(dirname "$_p")
  done
}

gt_resolve() {
  # The absolute, link-free form of $1, which need not exist yet: resolve the deepest
  # existing directory, then append the rest (which holds no . or .. components).
  _rest=''
  _p=$1
  while [ ! -d "$_p" ]; do
    _rest="/${_p##*/}$_rest"
    _p=$(dirname "$_p")
  done
  _base=$(cd -P "$_p" && pwd -P) || return 1
  [ "$_base" = / ] && _base=''
  printf '%s%s\n' "$_base" "$_rest"
}

gt_is_system_path() {
  case "$1/" in
    /|/bin/*|/sbin/*|/usr/*|/etc/*|/lib/*|/lib32/*|/lib64/*|/libx32/*|/boot/*|/dev/*|\
    /proc/*|/sys/*|/run/*|/System/*|/Library/*|/Applications/*|/private/etc/*) return 0 ;;
  esac
  return 1
}

gt_check_layout() {
  # Everything under the prefix this run writes must be a real directory, or the stable
  # link in exactly the form this script makes; anything else is refused, not replaced.
  for _d in "$prefix/versions" "$prefix/bin"; do
    if [ -L "$_d" ]; then die "$_d is a symbolic link; refusing to install through it"; fi
    if [ -e "$_d" ] && [ ! -d "$_d" ]; then die "$_d is not a directory; move it away and re-run"; fi
  done
  if [ -L "$stable" ]; then
    command -v readlink >/dev/null 2>&1 || die "need readlink to check $stable"
    _t=$(readlink "$stable") || die "cannot read the link $stable"
    _v=${_t#../versions/}
    _v=${_v%/"$GT_EXECUTABLE"}
    case "$_t" in "../versions/$_v/$GT_EXECUTABLE") ;; *) _v=/ ;; esac
    case "$_v" in ''|.|..|*/*)
      die "$stable is not a link this installer made; move it away and re-run" ;;
    esac
    if [ -d "$stable" ]; then
      die "$stable points at a directory, not a binary; move it away and re-run"
    fi
  elif [ -e "$stable" ]; then
    die "$stable exists and is not a link this installer made; move it away and re-run"
  fi
}

gt_link_escapes() {
  # $1: physical root, $2: a symlink under it. True when the link points outside the root
  # (or anywhere that cannot be resolved).
  if [ -d "$2" ]; then
    _r=$(cd -P "$2" 2>/dev/null && pwd -P) || return 0
  else
    _t=$(readlink "$2") || return 0
    case "$_t" in /*) return 0 ;; esac
    _r=$(cd -P "$(dirname "$2")" 2>/dev/null && cd -P "$(dirname "$_t")" 2>/dev/null && pwd -P) \
      || return 0
  fi
  case "$_r/" in "$1"/*) return 1 ;; esac
  return 0
}

gt_first_outside() {
  # Reads archive member names; prints the first top-level name other than $1, and fails.
  while IFS= read -r _entry; do
    case "$_entry" in
      "$1"|"$1"/*) ;;
      *) printf '%s\n' "${_entry%%/*}"; exit 1 ;;
    esac
  done
}

gt_check_unpacked_links() {
  # $1: the unpacked root. Prints the first link that leaves it, and fails.
  _root=$(cd -P "$1" && pwd -P) || return 1
  find "$1" -type l -print | while IFS= read -r _link; do
    if gt_link_escapes "$_root" "$_link"; then
      printf '%s\n' "${_link#"$1"/}"
      exit 1
    fi
  done
}

gt_remove_ours() {
  # rm -rf only a directory directly under <prefix>/versions, and never a link.
  case "$1" in
    "$prefix/versions/"*/*|"$prefix/versions/") die "internal error: refusing to remove $1" ;;
    "$prefix/versions/"?*) ;;
    *) die "internal error: refusing to remove $1" ;;
  esac
  if [ -L "$1" ] || [ ! -d "$1" ]; then die "internal error: refusing to remove $1"; fi
  rm -rf "${1:?}"
}

# --- arguments ---------------------------------------------------------------------------

version=''
offline=''
prefix=''
prefix_explicit=0
base_url=''
skip_attestation=0
archive_pin=''
trusted_root_arg=''

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version) [ "$#" -ge 2 ] || usage_error "--version needs a value"; version=$2; shift 2 ;;
    --version=*) version=${1#*=}; shift ;;
    --offline) [ "$#" -ge 2 ] || usage_error "--offline needs a directory"; offline=$2; shift 2 ;;
    --offline=*) offline=${1#*=}; shift ;;
    --prefix) [ "$#" -ge 2 ] || usage_error "--prefix needs a directory"; prefix=$2; prefix_explicit=1; shift 2 ;;
    --prefix=*) prefix=${1#*=}; prefix_explicit=1; shift ;;
    --base-url) [ "$#" -ge 2 ] || usage_error "--base-url needs a URL"; base_url=$2; shift 2 ;;
    --base-url=*) base_url=${1#*=}; shift ;;
    --skip-attestation) skip_attestation=1; shift ;;
    --archive-sha256) [ "$#" -ge 2 ] || usage_error "--archive-sha256 needs a value"; archive_pin=$2; shift 2 ;;
    --archive-sha256=*) archive_pin=${1#*=}; shift ;;
    --trusted-root) [ "$#" -ge 2 ] || usage_error "--trusted-root needs a file"; trusted_root_arg=$2; shift 2 ;;
    --trusted-root=*) trusted_root_arg=${1#*=}; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage_error "unknown option: $1" ;;
  esac
done

[ -n "$offline" ] && [ -n "$base_url" ] && usage_error "--offline and --base-url cannot be combined"
[ "$prefix_explicit" -eq 1 ] && [ -z "$prefix" ] && usage_error "--prefix needs a directory"

if [ -z "$version" ]; then
  version=$GT_VERSION
  [ -n "$version" ] || usage_error "this copy of the script pins no version; pass --version X.Y.Z"
fi
case "$version" in
  *[!0-9A-Za-z.+-]*|'') usage_error "not a release version: $version" ;;
esac
printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([-.+][0-9A-Za-z][0-9A-Za-z.-]*)?$' \
  || usage_error "not a release version: $version"

pinned_sums=''
if [ "$version" = "$GT_VERSION" ] && [ -n "$GT_SHA256SUMS_SHA256" ]; then
  pinned_sums=$GT_SHA256SUMS_SHA256
fi
if [ -n "$archive_pin" ]; then
  archive_pin=$(printf '%s\n' "$archive_pin" | tr 'A-F' 'a-f')
  gt_is_hex64 "$archive_pin" || usage_error "--archive-sha256 needs 64 hex digits"
fi
cert_identity=$(printf '%s\n' "$GT_CERT_IDENTITY" | sed "s/{version}/$version/")
source_ref=$(printf '%s\n' "$GT_SOURCE_REF" | sed "s/{version}/$version/")

# --- platform ----------------------------------------------------------------------------

uname_s=$(uname -s)
uname_m=$(uname -m)
case "$uname_s" in
  MINGW*|MSYS*|CYGWIN*|Windows_NT) die "this is Windows; use install.ps1 instead" ;;
esac
if [ "$uname_s" = Darwin ] && [ "$uname_m" = x86_64 ] \
  && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || true)" = 1 ]; then
  uname_m=arm64 # a Rosetta shell on Apple silicon: install the native build
fi
target=$(gt_target_for "$uname_s" "$uname_m") \
  || die "unsupported platform: $uname_s $uname_m (supported: darwin-arm64, darwin-x64, linux-x64, linux-arm64)"
if [ "$uname_s" = Linux ] && gt_is_musl; then
  die "unsupported platform: Linux with musl libc; the Linux builds need glibc"
fi

archive="guardtrellis-$version-$target.tar.gz"
root="guardtrellis-$version-$target"
if [ "$skip_attestation" -eq 1 ] && [ -z "$pinned_sums" ] && [ -z "$archive_pin" ]; then
  die "--skip-attestation needs a pinned SHA-256: pass --archive-sha256 with the archive's hash from a source you trust, or use the release copy of this script at its own version"
fi

# --- install root ------------------------------------------------------------------------

# Without --prefix, the install must stay in your home (or XDG data) directory and out of
# system directories, whatever links lie on the way. With --prefix, you chose the place;
# links owned by another user are refused either way.
if [ "$prefix_explicit" -eq 0 ]; then
  [ -n "${HOME:-}" ] || die "HOME is not set; pass --prefix"
  prefix="${XDG_DATA_HOME:-$HOME/.local/share}/guardtrellis"
fi
gt_has_control_chars "$prefix" && die "the install prefix contains control characters"
case "$prefix" in /*) ;; *) prefix="$(pwd -P)/$prefix" ;; esac
case "/$prefix/" in
  */../*|*/./*) die "the install prefix must not contain . or .. components: $prefix" ;;
esac
prefix=$(printf '%s\n' "$prefix" | sed -e 's#//*#/#g' -e 's#/$##')
[ -n "$prefix" ] || prefix=/
gt_check_links_on_path "$prefix"
prefix_real=$(gt_resolve "$prefix") || die "cannot resolve $prefix"
if [ "$prefix_explicit" -eq 0 ]; then
  home_real=$(gt_resolve "$HOME") || die "cannot resolve HOME"
  data_real=$(gt_resolve "${XDG_DATA_HOME:-$HOME/.local/share}") || die "cannot resolve the data directory"
  case "$prefix_real/" in
    "$home_real"/*|"$data_real"/*) ;;
    *) die "the default install location $prefix resolves to $prefix_real, outside your home directory; pass --prefix to install there on purpose" ;;
  esac
  if gt_is_system_path "$prefix_real"; then
    die "the default install location $prefix resolves into a system directory ($prefix_real); pass --prefix to install there on purpose"
  fi
fi
gt_has_control_chars "$prefix_real" && die "the install prefix contains control characters"
mkdir -p "$prefix_real" || die "cannot create $prefix_real"
prefix=$(cd -P "$prefix_real" && pwd -P) || die "cannot enter $prefix_real"
[ "$prefix" = "$prefix_real" ] || die "$prefix_real changed while installing; refusing to continue"
stable="$prefix/bin/$GT_EXECUTABLE"
gt_check_layout

# --- work area ---------------------------------------------------------------------------

temp_root=${TMPDIR:-/tmp}
case "$temp_root" in
  /*) ;;
  *) die "TMPDIR must be an absolute path (it is \"$temp_root\")" ;;
esac
gt_check_links_on_path "$temp_root"

work=''
installdir=''
cleanup() {
  # $work and $installdir were made by this run (mktemp -d), so this removes nothing else.
  [ -n "$work" ] && rm -rf "${work:?}"
  [ -n "$installdir" ] && gt_remove_ours "$installdir"
  return 0
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

work=$(mktemp -d "$temp_root/guardtrellis-install.XXXXXX") || die "cannot create a temporary directory in $temp_root"
chmod 700 "$work"

# --- fetch -------------------------------------------------------------------------------

if [ -n "$offline" ]; then
  [ -d "$offline" ] || die "offline directory not found: $offline"
  source_kind=offline
  [ -f "$offline/$archive" ] || die "offline directory has no $archive"
  [ -f "$offline/$GT_CHECKSUMS" ] || die "offline directory has no $GT_CHECKSUMS"
  # Copy first, then check the copies, so nothing can change between check and use.
  cp "$offline/$archive" "$work/$archive"
  cp "$offline/$GT_CHECKSUMS" "$work/$GT_CHECKSUMS"
  for extra in "$archive$GT_ATTESTATION_SUFFIX" "$archive$GT_SIGNATURE_SUFFIX"; do
    if [ -f "$offline/$extra" ]; then cp "$offline/$extra" "$work/$extra"; fi
  done
  # A trusted root found with the artifacts counts only if this script pins its hash.
  if [ -z "$trusted_root_arg" ] && [ -n "$GT_TRUSTED_ROOT_SHA256" ] && [ -f "$offline/$GT_TRUSTED_ROOT" ]; then
    cp "$offline/$GT_TRUSTED_ROOT" "$work/offered-$GT_TRUSTED_ROOT"
  fi
else
  source_kind=download
  if [ -z "$base_url" ]; then
    base_url=$(printf '%s\n' "$GT_DOWNLOAD_BASE" | sed "s/{version}/$version/")
  fi
  base_url=${base_url%/}
  say "Downloading GuardTrellis $version for $target"
  gt_fetch "$base_url/$GT_CHECKSUMS" "$work/$GT_CHECKSUMS" || die "could not download $GT_CHECKSUMS"
  gt_fetch "$base_url/$archive" "$work/$archive" || die "could not download $archive"
fi

trusted_root="$work/$GT_TRUSTED_ROOT"
if [ -n "$trusted_root_arg" ]; then
  [ -f "$trusted_root_arg" ] || die "--trusted-root file not found: $trusted_root_arg"
  cp "$trusted_root_arg" "$trusted_root"
elif [ -f "$work/offered-$GT_TRUSTED_ROOT" ]; then
  root_hash=$(gt_hash_of "$work/offered-$GT_TRUSTED_ROOT")
  [ "$root_hash" = "$GT_TRUSTED_ROOT_SHA256" ] \
    || die "$GT_TRUSTED_ROOT in $offline does not match the trusted root pinned in this script; refusing to install"
  mv "$work/offered-$GT_TRUSTED_ROOT" "$trusted_root"
fi

# --- checksums ---------------------------------------------------------------------------

if [ -n "$pinned_sums" ]; then
  sums_hash=$(gt_hash_of "$work/$GT_CHECKSUMS")
  [ "$sums_hash" = "$pinned_sums" ] \
    || die "$GT_CHECKSUMS does not match the hash pinned in this script; refusing to install"
  say "$GT_CHECKSUMS matches the hash pinned in this script"
elif [ -n "$archive_pin" ]; then
  say "note: no $GT_CHECKSUMS hash is pinned for $version; relying on --archive-sha256"
else
  say "note: no $GT_CHECKSUMS hash is pinned for $version; relying on the attestation"
fi

status=0
expected=$(gt_expected_hash "$work/$GT_CHECKSUMS" "$archive") || status=$?
case "$status" in
  0) ;;
  3) die "$GT_CHECKSUMS is malformed; refusing to install" ;;
  4) die "$GT_CHECKSUMS lists $archive twice with different hashes; refusing to install" ;;
  5) die "$GT_CHECKSUMS has no checksum for $archive; refusing to install" ;;
  *) die "could not read $GT_CHECKSUMS" ;;
esac
gt_is_hex64 "$expected" || die "$GT_CHECKSUMS has a malformed checksum for $archive"
actual=$(gt_hash_of "$work/$archive")
[ "$actual" = "$expected" ] \
  || die "checksum mismatch for $archive: the file is corrupt or has been tampered with; refusing to install"
say "SHA-256 of $archive matches $GT_CHECKSUMS"
if [ -n "$archive_pin" ]; then
  [ "$actual" = "$archive_pin" ] \
    || die "$archive does not match the SHA-256 given with --archive-sha256; refusing to install"
  say "SHA-256 of $archive matches --archive-sha256"
fi

# --- attestation -------------------------------------------------------------------------

attestation_state=''
attestation_method=''
if [ "$skip_attestation" -eq 1 ]; then
  say ''
  say 'WARNING ****************************************************************'
  say 'WARNING  --skip-attestation: the Sigstore attestation was NOT checked.'
  if [ -n "$archive_pin" ]; then
    say 'WARNING  Only the SHA-256 given with --archive-sha256 protects this install.'
  else
    say 'WARNING  Only the SHA-256 pinned in this script protects this install.'
  fi
  say 'WARNING ****************************************************************'
  say ''
  attestation_state=skipped
  attestation_method=none
else
  gh_bundle="$work/$archive$GT_ATTESTATION_SUFFIX"
  cosign_bundle="$work/$archive$GT_SIGNATURE_SUFFIX"
  gh=$(gt_find_tool gh) || gh=''
  cosign=$(gt_find_tool cosign) || cosign=''
  if [ -z "$gh" ] && [ -z "$cosign" ]; then
    die "neither gh nor cosign is installed, so the Sigstore attestation cannot be checked. Install gh (https://cli.github.com) or cosign, or re-run with --skip-attestation and --archive-sha256 (not recommended)."
  fi
  if [ "$source_kind" = offline ] && [ ! -f "$trusted_root" ]; then
    die "offline verification needs a trusted root: pass --trusted-root FILE with a Sigstore trusted root from a source you trust (gh attestation trusted-root), or use a release copy of this script, which pins one. A trusted root that comes with the artifacts is not used."
  fi
  if [ "$source_kind" = download ] && [ -n "$gh" ]; then
    # Optional: with the bundle, gh needs no GitHub API call (and no gh login).
    gt_fetch "$base_url/$archive$GT_ATTESTATION_SUFFIX" "$gh_bundle" 2>/dev/null || rm -f "${gh_bundle:?}"
  fi
  if [ -n "$gh" ] && { [ "$source_kind" = download ] || [ -f "$gh_bundle" ]; }; then
    set -- attestation verify "$work/$archive" --repo "$GT_REPO" \
      --signer-workflow "$GT_SIGNER_WORKFLOW" --source-ref "$source_ref" --deny-self-hosted-runners
    if [ -f "$gh_bundle" ]; then set -- "$@" --bundle "$gh_bundle"; fi
    if [ -f "$trusted_root" ]; then set -- "$@" --custom-trusted-root "$trusted_root"; fi
    say "Verifying the attestation with gh"
    "$gh" "$@" >&2 || die "gh attestation verify failed for $archive; refusing to install"
    attestation_method=gh
  elif [ -n "$cosign" ]; then
    if [ ! -f "$cosign_bundle" ]; then
      if [ "$source_kind" = download ]; then
        gt_fetch "$base_url/$archive$GT_SIGNATURE_SUFFIX" "$cosign_bundle" \
          || die "could not download $archive$GT_SIGNATURE_SUFFIX for cosign"
      else
        die "offline directory has no $archive$GT_SIGNATURE_SUFFIX (cosign) or $archive$GT_ATTESTATION_SUFFIX (gh); cannot verify the attestation"
      fi
    fi
    set -- verify-blob "$work/$archive" --bundle "$cosign_bundle" \
      --certificate-identity "$cert_identity" --certificate-oidc-issuer "$GT_OIDC_ISSUER"
    if [ "$source_kind" = offline ]; then set -- "$@" --offline=true; fi
    if [ -f "$trusted_root" ]; then set -- "$@" --trusted-root "$trusted_root"; fi
    say "Verifying the signature with cosign"
    "$cosign" "$@" >&2 || die "cosign verify-blob failed for $archive; refusing to install"
    attestation_method=cosign
  else
    die "offline directory has no $archive$GT_ATTESTATION_SUFFIX for gh; cannot verify the attestation"
  fi
  attestation_state=verified
fi

# --- unpack and check --------------------------------------------------------------------

gt_check_layout
[ -d "$prefix/versions" ] || mkdir "$prefix/versions" || die "cannot create $prefix/versions"
bad_entry=$(tar -tzf "$work/$archive" | gt_first_outside "$root") \
  || die "$archive holds unexpected top-level entry: $bad_entry"
# A fresh directory per install: the stable link keeps pointing at a complete copy until
# the one rename that switches it.
installdir=$(mktemp -d "$prefix/versions/$version.XXXXXX") || die "cannot create a directory in $prefix/versions"
chmod 755 "$installdir"
tar -x -z -o -f "$work/$archive" -C "$installdir" --strip-components=1 \
  || die "could not unpack $archive"
# Whatever modes the archive carried: no setuid, setgid or sticky bits, no group/world write.
chmod -R u-s,g-s,o-t,go-w "$installdir" || die "could not set safe modes in $installdir"
executable="$installdir/$GT_EXECUTABLE"
if [ ! -f "$executable" ] || [ -L "$executable" ]; then
  die "$archive has no $root/$GT_EXECUTABLE"
fi
[ -x "$executable" ] || die "$root/$GT_EXECUTABLE in $archive is not executable"
bad_link=$(gt_check_unpacked_links "$installdir") \
  || die "$archive holds a symbolic link that points outside it: $bad_link; refusing to install"
receipt="$installdir/$GT_RECEIPT"
if [ -e "$receipt" ] || [ -L "$receipt" ]; then
  die "$archive already holds $GT_RECEIPT; refusing to install"
fi

reported=$("$executable" version --json 2>/dev/null) \
  || die "the unpacked binary does not run on this machine ($target); refusing to install"
case "$(printf '%s' "$reported" | tr -d ' \t\r\n')" in
  *"\"version\":\"$version\""*) ;;
  *) die "the unpacked binary does not report version $version; refusing to install" ;;
esac
binary_hash=$(gt_hash_of "$executable")
# The build manifest lists every file of the build; doctor checks them against it, and
# against this record of the manifest installed.
manifest_json=null
if [ -f "$installdir/$GT_MANIFEST" ] && [ ! -L "$installdir/$GT_MANIFEST" ]; then
  manifest_json="\"$(gt_hash_of "$installdir/$GT_MANIFEST")\""
fi

# --- install -----------------------------------------------------------------------------

installed_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
# A fresh file from mktemp (O_EXCL), renamed into place: nothing is written through a link.
receipt_tmp=$(mktemp "$installdir/.receipt.XXXXXX") || die "cannot write $GT_RECEIPT"
{
  printf '{\n'
  printf '  "schema": 1,\n'
  printf '  "tool": "install.sh",\n'
  printf '  "version": %s,\n' "$(gt_json_string "$version")"
  printf '  "target": %s,\n' "$(gt_json_string "$target")"
  printf '  "archive": %s,\n' "$(gt_json_string "$archive")"
  printf '  "archive_sha256": "%s",\n' "$actual"
  printf '  "binary_sha256": "%s",\n' "$binary_hash"
  printf '  "manifest_sha256": %s,\n' "$manifest_json"
  printf '  "sha256sums_pinned": %s,\n' "$([ -n "$pinned_sums" ] && echo true || echo false)"
  printf '  "attestation": {"state": "%s", "method": "%s"},\n' "$attestation_state" "$attestation_method"
  printf '  "source": "%s",\n' "$source_kind"
  printf '  "stable_path": %s,\n' "$(gt_json_string "$stable")"
  printf '  "installed_at": "%s"\n' "$installed_at"
  printf '}\n'
} >"$receipt_tmp"
chmod 644 "$receipt_tmp"
mv "$receipt_tmp" "$receipt"

[ -d "$prefix/bin" ] || mkdir "$prefix/bin" || die "cannot create $prefix/bin"
link_dir=$(mktemp -d "$prefix/bin/.link.XXXXXX") || die "cannot create $prefix/bin/.link"
new_target="../versions/${installdir##*/}/$GT_EXECUTABLE"
ln -s "$new_target" "$link_dir/$GT_EXECUTABLE"
gt_check_layout
# One rename(2) over the old link (checked above to be ours, pointing at a file): a hook
# sees either the old binary or the new one. If it fails, nothing changed.
if ! mv -f "$link_dir/$GT_EXECUTABLE" "$stable"; then
  rm -f "${link_dir:?}/${GT_EXECUTABLE:?}"
  rmdir "$link_dir"
  die "could not switch $stable to $version; the installed version is unchanged"
fi
rmdir "$link_dir"
[ "$(readlink "$stable")" = "$new_target" ] || die "$stable did not switch to $version"
current=$installdir
installdir=''

# Older copies of this same version: no hook points at them any more.
for copy in "$prefix/versions/$version".*; do
  [ "$copy" = "$current" ] && continue
  suffix=${copy##*/}
  suffix=${suffix#"$version".}
  case "$suffix" in ??????) ;; *) continue ;; esac
  case "$suffix" in *[!0-9A-Za-z]*) continue ;; esac
  if [ -d "$copy" ] && [ ! -L "$copy" ]; then gt_remove_ours "$copy"; fi
done

say "Installed GuardTrellis $version ($target) in $current"
case "$attestation_state" in
  verified) say "Attestation verified with $attestation_method" ;;
  *) say "Attestation NOT verified (--skip-attestation)" ;;
esac
say "Use this absolute path in hook configs (it stays the same across upgrades):"
printf '%s\n' "$stable"
