"""Sensitive-path rules for reads judged before the content is read (``file_read_pre``), and
the path normalisation they share with self-protection.

A path is checked as written (made absolute against the event's working directory, ``..``
collapsed) and as resolved (symlinks followed), so neither a symlink named ``notes.txt``
pointing at ``.env`` nor ``./a/../.env`` slips past. Matching ignores case, Unicode
compatibility forms, trailing dots and spaces in a name and NTFS stream suffixes
(``.env::$DATA``), which Windows and macOS treat as the same file.

The credential-file list overlaps WS1.6's protected paths (``guardtrellis.config``), which
decide what an exclude may never cover; these rules decide which reads are denied.
"""

from __future__ import annotations

import os
import re
import unicodedata
from collections.abc import Iterable

__all__ = ["RULES", "fold", "forms", "sensitive"]

# (finding code, pattern on the folded absolute path). Codes have class sensitive_path.
RULES: tuple[tuple[str, str], ...] = (
    # .env, .env.local, prod.env; not .env.example and other templates, not a type
    # declaration (.env.d.ts), not source code named after its subject (app.env.ts). A
    # .env.js or .env.py stays: some projects keep the values themselves there.
    (
        "sensitive_path_env_file",
        r"(?:^|/)(?!\.env\.d\.[cm]?ts$)"
        r"(?![^/.][^/]*\.(?:[cm]?[jt]s|[jt]sx|py|rb|go|rs|java|kt|cs|php|swift"
        r"|vue|css|html?|mdx?)$)"
        r"[^/]*\.env(?:\.(?!(?:example|sample|template|dist|defaults|schema|tpl)$)[^/.]+)*$",
    ),
    ("sensitive_path_env_file", r"(?:^|/)\.envrc$"),
    # Bundles that hold public certificates by convention are not keys (a key pasted into
    # one is still found in its content). cert.pem stays: it often travels with its key.
    (
        "sensitive_path_private_key",
        r"(?:^|/)(?!(?:full)?chain\.pem$|ca(?:cert|-cert|-bundle|-certificates)?\.pem$)"
        r"[^/]*\.(?:pem|key|p12|pfx|jks|keystore|ppk|p8)$",
    ),
    ("sensitive_path_private_key", r"(?:^|/)id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?$"),
    (
        "sensitive_path_ssh",
        r"(?:^|/)\.ssh/(?![^/]*\.pub$|known_hosts[^/]*$|config$|authorized_keys$)[^/]+$",
    ),
    ("sensitive_path_cloud_credentials", r"(?:^|/)\.aws/credentials$"),
    ("sensitive_path_cloud_credentials", r"(?:^|/)\.azure/"),
    (
        "sensitive_path_cloud_credentials",
        r"(?:^|/)\.config/gcloud/(?:credentials\.db|access_tokens\.db"
        r"|application_default_credentials\.json|legacy_credentials/)",
    ),
    ("sensitive_path_cloud_credentials", r"(?:^|/)\.kube/config$"),
    ("sensitive_path_cloud_credentials", r"(?:^|/)\.docker/config\.json$"),
    (
        "sensitive_path_registry_credentials",
        r"(?:^|/)(?:\.netrc|_netrc|\.npmrc|\.pypirc|\.git-credentials)$",
    ),
    ("sensitive_path_registry_credentials", r"(?:^|/)\.(?:gem|cargo)/credentials(?:\.toml)?$"),
    ("sensitive_path_registry_credentials", r"(?:^|/)\.pgpass$"),
    ("sensitive_path_registry_credentials", r"(?:^|/)\.config/gh/hosts\.yml$"),
    ("sensitive_path_cloud_credentials", r"(?:^|/)\.vault-token$"),
    ("sensitive_path_credentials_file", r"(?:^|/)credentials(?:\.json)?$"),
    ("sensitive_path_terraform", r"\.tfvars(?:\.json)?$"),
    ("sensitive_path_terraform", r"(?:^|/)terraform\.tfstate(?:\.backup)?$"),
    ("sensitive_path_gnupg", r"(?:^|/)\.gnupg/"),
    ("sensitive_path_password_store", r"\.kdbx?$"),
)
_COMPILED = tuple((code, re.compile(pattern)) for code, pattern in RULES)
_STREAM = re.compile(r"(?<=[^/:]):[^/]*$")
_DRIVE = re.compile(r"^[a-z]:")


def fold(path: str) -> str:
    """The form of an absolute path that matching sees: POSIX separators, NFKC, case
    folded, no trailing dots or spaces in a name, no NTFS stream suffix."""
    text = unicodedata.normalize("NFKC", path).replace("\\", "/").casefold()
    drive = ""
    match = _DRIVE.match(text)
    if match:
        drive, text = match.group(), text[2:]
    parts = []
    for part in text.split("/"):
        part = _STREAM.sub("", part).rstrip(". ")
        if part:
            parts.append(part)
    return drive + "/" + "/".join(parts)


_WINDOWS = os.name == "nt"


def expanduser(path: str) -> str:
    """``path`` with a leading ``~`` expanded as a shell and git expand it. On Windows that
    is ``$HOME`` when it is set (Git Bash sets it; git reads it), where os.path.expanduser
    reads ``%USERPROFILE%``; elsewhere os.path.expanduser reads ``$HOME`` itself."""
    home = os.environ.get("HOME") if _WINDOWS else None
    if home and (path == "~" or path[:2] in ("~/", "~\\")):
        return home + path[1:]
    return os.path.expanduser(path)


def _home() -> str:
    try:
        return expanduser("~")
    except Exception:
        return ""


def homes() -> list[str]:
    """The home directory ``~`` names and, where it differs (``$HOME`` set on Windows), the
    user's profile folder: Claude Code, Codex and Cursor keep their files there whatever
    ``$HOME`` says."""
    found = [_home()]
    try:
        found.append(os.path.expanduser("~"))
    except Exception:
        pass
    return [home for home in dict.fromkeys(found) if home]


def expand(path: str) -> str:
    """``~``, ``$HOME`` and ``${HOME}`` expanded; nothing else."""
    if not path.startswith("~") and "HOME" not in path:
        return path
    home = _home()
    if path == "~" or path.startswith(("~/", "~\\")):
        path = home + path[1:]
    return path.replace("${HOME}", home).replace("$HOME", home)


def forms(path: str, cwd: str | None) -> tuple[str, ...]:
    """The folded forms of ``path`` as written and as resolved. Errors give the written
    form only, so a path that cannot be resolved is still matched as written."""
    try:
        raw = expand(path)
        base = cwd if cwd and os.path.isabs(cwd) else os.getcwd()
        lexical = os.path.normpath(os.path.join(base, raw))
    except (ValueError, OSError, TypeError):
        return ()
    out = [fold(lexical)]
    try:
        resolved = fold(os.path.realpath(lexical))
        if resolved not in out:
            out.append(resolved)
    except (ValueError, OSError):
        pass
    return tuple(out)


def sensitive(path: str, cwd: str | None) -> list[str]:
    """The sensitive-path codes ``path`` matches (as written or as resolved), each once."""
    return _match(forms(path, cwd))


def _match(folded: Iterable[str]) -> list[str]:
    found: list[str] = []
    for form in folded:
        for code, pattern in _COMPILED:
            if code not in found and pattern.search(form):
                found.append(code)
    return found
