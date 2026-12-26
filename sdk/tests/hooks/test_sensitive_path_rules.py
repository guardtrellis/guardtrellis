"""The sensitive-path rules (``hooks._paths``), called directly: which reads they deny by
path, the templates and public files they leave alone, and the folding that makes other
spellings of a path (case, compatibility forms, trailing dots and spaces, NTFS streams,
drive letters, ``..`` and symlinks) match the same rule."""

from __future__ import annotations

import ntpath
import os
import time

import pytest

from guardtrellis.hooks import _paths


@pytest.mark.parametrize(
    ("path", "codes"),
    [
        ("/p/.env", ["sensitive_path_env_file"]),
        ("/p/.env.local", ["sensitive_path_env_file"]),
        ("/p/prod.env", ["sensitive_path_env_file"]),
        ("/p/.envrc", ["sensitive_path_env_file"]),
        ("/p/.env.example", []),
        ("/p/.env.sample", []),
        ("/p/.env.template", []),
        ("/p/.env.dist", []),
        ("/p/environment.ts", []),
        ("/p/server.pem", ["sensitive_path_private_key"]),
        # Source code and type declarations named after the environment, not the values.
        ("/p/src/app.env.ts", []),
        ("/p/src/app.env.test.ts", []),
        ("/p/src/server.env.mjs", []),
        ("/p/src/settings.env.py", []),
        ("/p/docs/prod.env.md", []),
        ("/p/.env.d.ts", []),
        ("/p/.env.js", ["sensitive_path_env_file"]),
        ("/p/.env.local.ts", ["sensitive_path_env_file"]),
        ("/p/prod.env", ["sensitive_path_env_file"]),
        ("/p/prod.env.local", ["sensitive_path_env_file"]),
        ("/p/app.env.ts.bak", ["sensitive_path_env_file"]),
        ("/p/app.env.ts/.env", ["sensitive_path_env_file"]),
        ("/p/app.env.json", ["sensitive_path_env_file"]),
        # Public certificates by convention; cert.pem often holds its key as well.
        ("/etc/letsencrypt/live/x/fullchain.pem", []),
        ("/etc/letsencrypt/live/x/chain.pem", []),
        ("/usr/lib/python3/site-packages/certifi/cacert.pem", []),
        ("/p/ca-bundle.pem", []),
        ("/p/certs/ca.pem", []),
        ("/etc/letsencrypt/live/x/privkey.pem", ["sensitive_path_private_key"]),
        ("/p/cert.pem", ["sensitive_path_private_key"]),
        ("/p/my-chain.pem", ["sensitive_path_private_key"]),
        ("/p/ca.key", ["sensitive_path_private_key"]),
        ("/p/fullchain.pem/tls.key", ["sensitive_path_private_key"]),
        ("/p/tls.key", ["sensitive_path_private_key"]),
        ("/home/u/.ssh/id_ed25519", ["sensitive_path_private_key", "sensitive_path_ssh"]),
        ("/home/u/.ssh/id_rsa.pub", []),
        ("/home/u/.ssh/known_hosts", []),
        ("/home/u/.ssh/config", []),
        ("/home/u/.ssh/authorized_keys", []),
        ("/home/u/.ssh/deploy_token", ["sensitive_path_ssh"]),
        (
            "/home/u/.aws/credentials",
            ["sensitive_path_cloud_credentials", "sensitive_path_credentials_file"],
        ),
        ("/home/u/.aws/config", []),
        ("/home/u/.azure/accessTokens.json", ["sensitive_path_cloud_credentials"]),
        ("/home/u/.config/gcloud/credentials.db", ["sensitive_path_cloud_credentials"]),
        ("/home/u/.config/gcloud/configurations/config_default", []),
        ("/home/u/.kube/config", ["sensitive_path_cloud_credentials"]),
        ("/home/u/.docker/config.json", ["sensitive_path_cloud_credentials"]),
        ("/home/u/.netrc", ["sensitive_path_registry_credentials"]),
        ("/home/u/.npmrc", ["sensitive_path_registry_credentials"]),
        ("/home/u/.cargo/credentials.toml", ["sensitive_path_registry_credentials"]),
        ("/home/u/.pgpass", ["sensitive_path_registry_credentials"]),
        ("/home/u/.config/gh/hosts.yml", ["sensitive_path_registry_credentials"]),
        ("/home/u/.vault-token", ["sensitive_path_cloud_credentials"]),
        ("/p/credentials.json", ["sensitive_path_credentials_file"]),
        ("/p/prod.tfvars", ["sensitive_path_terraform"]),
        ("/p/terraform.tfstate.backup", ["sensitive_path_terraform"]),
        ("/home/u/.gnupg/secring.gpg", ["sensitive_path_gnupg"]),
        ("/p/vault.kdbx", ["sensitive_path_password_store"]),
        ("/p/notes.txt", []),
    ],
)
def test_the_rules_name_credential_files_only(path, codes):
    assert _paths.sensitive(path, "/") == codes


@pytest.mark.parametrize(
    "name", [".env" * 30_000, "a" + ".env.a" * 20_000, "a.env" + ".ts" * 40_000]
)
def test_a_very_long_name_is_judged_at_once(name):
    start = time.thread_time()
    _paths.sensitive(f"/p/{name}", "/")
    assert time.thread_time() - start < 1


@pytest.mark.parametrize(
    "spelling",
    [
        "/p/.ENV",
        "/p/.env.",
        "/p/.env. . ",
        "/p/.env::$DATA",
        "/p/.env:stream",
        "/p/\uff0eenv",  # a fullwidth full stop folds to "."
        "/p/sub/../.env",
        "C:\\p\\.env",
    ],
)
def test_other_spellings_of_a_path_match_its_rule(spelling):
    assert _paths.sensitive(spelling, "/") == ["sensitive_path_env_file"]


@pytest.mark.parametrize(
    ("path", "folded"),
    [
        ("/A/B.txt", "/a/b.txt"),
        ("C:\\Users\\X\\.env", "c:/users/x/.env"),
        ("/a//b/", "/a/b"),
        ("/a/b. /c", "/a/b/c"),
        ("/a/b::$DATA", "/a/b"),
        ("/a/:x", "/a/:x"),  # a colon that starts a name is not a stream
        ("/a/...", "/a"),  # a name of dots alone goes
    ],
)
def test_folding(path, folded):
    assert _paths.fold(path) == folded


def test_a_relative_path_is_read_against_the_working_directory():
    assert _paths.sensitive(".env", "/work/project") == ["sensitive_path_env_file"]
    work = os.path.abspath("/work")  # on Windows, on the current drive
    assert _paths.forms("a/../b", work) == (_paths.fold(os.path.join(work, "b")),)


def test_a_symlink_is_matched_as_written_and_as_resolved(tmp_path):
    (tmp_path / ".env").write_text("x")
    (tmp_path / "notes.txt").symlink_to(tmp_path / ".env")
    assert _paths.sensitive(str(tmp_path / "notes.txt"), None) == ["sensitive_path_env_file"]
    assert _paths.forms(str(tmp_path / "notes.txt"), None) == (
        _paths.fold(str(tmp_path / "notes.txt")),
        _paths.fold(str(tmp_path / ".env")),
    )


@pytest.fixture
def windows_home(monkeypatch, tmp_path):
    """Python on Windows: os.path.expanduser reads %USERPROFILE% and ignores $HOME."""
    monkeypatch.setattr(os.path, "expanduser", ntpath.expanduser)
    monkeypatch.setattr(_paths, "_WINDOWS", True)
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "profile"))
    return tmp_path


def test_on_windows_home_is_what_git_bash_and_git_read(windows_home, monkeypatch):
    """Git Bash expands ``~`` to $HOME and git reads $HOME; os.path.expanduser does not."""
    monkeypatch.setenv("HOME", "/home/someone")
    for path in ("~/.env", "$HOME/.env", "${HOME}/.env", "~\\.env"):
        assert _paths.expand(path).replace("\\", "/") == "/home/someone/.env", path
    assert _paths.expanduser("~/x") == "/home/someone/x"
    assert _paths.homes() == ["/home/someone", str(windows_home / "profile")]
    monkeypatch.delenv("HOME")  # unset: the profile folder, as git and Git Bash take it
    assert _paths.expand("~/.env") == str(windows_home / "profile") + "/.env"
    assert _paths.homes() == [str(windows_home / "profile")]


def test_the_home_directory_is_expanded(monkeypatch):
    monkeypatch.setenv("HOME", "/home/someone")
    for path in ("~/.env", "$HOME/.env", "${HOME}/.env", "~\\.env"):
        assert _paths.expand(path).replace("\\", "/") == "/home/someone/.env", path
    assert _paths.expand("~other/.env") == "~other/.env"
    assert _paths.expand("~") == "/home/someone"
