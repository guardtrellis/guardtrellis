"""The duplication guard: no detection logic outside sdk/ (scripts/check_duplication.py).

Fake tokens are built at run time, so this file never carries a credential-shaped literal.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from conftest import ROOT, SDK_SRC

ALLOWLIST = Path("tests/structure/duplication_allowlist.toml")
FAKE_GITHUB_TOKEN = "gh" + "p_" + "A1b2C3d4" * 4 + "E5f6"
FAKE_STRIPE_KEY = "sk" + "_live_" + "Z9y8X7w6" * 3


def make_tree(tmp_path: Path, files: dict[str, str | bytes], allowlist: str = "") -> Path:
    root = tmp_path / "repo"
    (root / ALLOWLIST).parent.mkdir(parents=True)
    (root / ALLOWLIST).write_text(allowlist)
    for relative, content in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content)
    return root


def run(dup, root: Path, capsys) -> tuple[int, str]:
    code = dup.main(["--root", str(root), "--sdk-src", str(SDK_SRC)])
    captured = capsys.readouterr()
    return code, captured.out + captured.err


def allow(path: str, checks: list[str], reason: str = "fixture tokens for the arm's tests") -> str:
    quoted = ", ".join(f'"{c}"' for c in checks)
    return f'[[allow]]\npath = "{path}"\nchecks = [{quoted}]\nreason = "{reason}"\n'


# --- passes ---------------------------------------------------------------------------


def test_the_repository_passes(dup, capsys):
    assert dup.main(["--root", str(ROOT)]) == 0, capsys.readouterr().out


def test_an_empty_tree_passes(dup, tmp_path, capsys):
    code, out = run(dup, make_tree(tmp_path, {}), capsys)
    assert code == 0, out
    assert "0 file(s)" in out


def test_an_arm_that_calls_the_binary_passes(dup, tmp_path, capsys):
    root = make_tree(
        tmp_path,
        {
            "arms/vscode/src/extension.ts": (
                "import { execFile } from 'node:child_process';\n"
                "export function check(text: string) {\n"
                "  return execFile(binary, ['check', '--protocol', '1'], { input: text });\n"
                "}\n"
                "const words = line.split(/\\s+/);\n"
                "const id = /^[0-9a-f]{8}-[0-9a-f]{4}$/;\n"
            ),
            "arms/vscode/package.json": '{"name": "guardtrellis", "version": "0.2.1"}\n',
            "arms/claude-code/tests/test_hook.py": "def test_hook():\n    assert True\n",
            "arms/codex/test/helpers.py": "VALUE = 1\n",
            "examples/run.py": "import subprocess\n",
            "arms/README.md": "Arms call the SDK binary; none of them detects anything.\n",
        },
    )
    code, out = run(dup, root, capsys)
    assert code == 0, out


# --- planted violations -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "content", "check"),
    [
        ("arms/vscode/src/prefixes.ts", "const PREFIXES = ['ghp_', 'gho_'];\n", "signature"),
        ("arms/vscode/src/stripe.ts", 'if (s.startsWith("sk_live_")) block();\n', "signature"),
        ("examples/aws.js", "const key = /AKIA[0-9A-Z]{16}/;\n", "signature"),
        ("arms/cursor/hooks/pem.sh", 'grep -q -- "-----BEGIN " "$1"\n', "signature"),
        ("arms/vscode/src/fine.ts", "const fine = 'github_pat_';\n", "signature"),
        ("arms/codex/src/token.ts", "const t = /gh[pousr]_[A-Za-z0-9]{36}/;\n", "detector_regex"),
        ("arms/codex/src/hex.ts", "const sha = /\\b[a-f0-9]{40}\\b/;\n", "detector_regex"),
        ("arms/codex/src/word.ts", "const w = /\\w{32,}/;\n", "detector_regex"),
        (
            "arms/vscode/src/kw.ts",
            "const kw = /(?:password|secret)\\s*[:=]\\s*(\\S+)/i;\n",
            "detector_regex",
        ),
        (
            "arms/vscode/src/bearer.ts",
            "const b = /Bearer\\s+[A-Za-z0-9._~+\\/-]+=*/;\n",
            "detector_regex",
        ),
        ("arms/vscode/src/kw.json", '{"pattern": "api[_-]?key\\\\s*[:=]"}\n', "detector_regex"),
        ("arms/claude-code/hook.py", 'print("hello")\n', "python"),
        ("arms/claude-code/scripts/nested/run.py", "", "python"),
        ("arms/loose.py", "", "python"),
    ],
)
def test_a_planted_violation_fails(dup, tmp_path, capsys, path, content, check):
    code, out = run(dup, make_tree(tmp_path, {path: content}), capsys)
    assert code == 1, out
    assert f"{path}:" in out and f": {check}:" in out, out


def test_a_fixture_token_fails_until_it_is_allowlisted(dup, tmp_path, capsys):
    fixture = "arms/vscode/test/fixtures/tokens.json"
    files = {fixture: f'{{"github": "{FAKE_GITHUB_TOKEN}", "stripe": "{FAKE_STRIPE_KEY}"}}\n'}
    code, out = run(dup, make_tree(tmp_path / "a", files), capsys)
    assert code == 1 and f"{fixture}:1: signature" in out, out
    code, out = run(dup, make_tree(tmp_path / "b", files, allow(fixture, ["signature"])), capsys)
    assert code == 0, out
    assert "2 allowlisted" in out


def test_output_never_echoes_the_matched_text(dup, tmp_path, capsys):
    root = make_tree(
        tmp_path,
        {
            "arms/vscode/src/leak.ts": (
                f"// line one\nconst t = '{FAKE_GITHUB_TOKEN}';\nconst s = '{FAKE_STRIPE_KEY}';\n"
            )
        },
    )
    code, out = run(dup, root, capsys)
    assert code == 1
    assert "arms/vscode/src/leak.ts:2: signature" in out
    assert "arms/vscode/src/leak.ts:3: signature" in out
    for secret_part in (FAKE_GITHUB_TOKEN, FAKE_STRIPE_KEY, "A1b2C3d4", "Z9y8X7w6"):
        assert secret_part not in out


def test_python_outside_tests_cannot_be_allowlisted(dup, tmp_path, capsys):
    root = make_tree(tmp_path, {"arms/codex/hook.py": ""}, allow("arms/codex/hook.py", ["python"]))
    code, out = run(dup, root, capsys)
    assert code == 2 and "cannot be allowlisted" in out, out


def test_an_allowance_covers_only_the_checks_it_names(dup, tmp_path, capsys):
    fixture = "arms/vscode/test/fixtures/detector.ts"
    root = make_tree(
        tmp_path,
        {fixture: f"const t = '{FAKE_GITHUB_TOKEN}';\nconst r = /[A-Za-z0-9]{{36}}/;\n"},
        allow(fixture, ["signature"]),
    )
    code, out = run(dup, root, capsys)
    assert code == 1 and f"{fixture}:2: detector_regex" in out, out


@pytest.mark.parametrize(
    ("files", "entry", "message"),
    [
        ({}, allow("arms/vscode/test/gone.ts", ["signature"]), "not present"),
        (
            {"arms/vscode/test/clean.ts": "export {};\n"},
            allow("arms/vscode/test/clean.ts", ["signature"]),
            "no longer needs it",
        ),
        (
            {"arms/vscode/test/tokens.ts": f"'{FAKE_GITHUB_TOKEN}'\n"},
            allow("arms/vscode/test/tokens.ts", ["signature", "detector_regex"]),
            "detector_regex but no longer needs it",
        ),
    ],
    ids=["file-gone", "file-clean", "check-unused"],
)
def test_a_stale_allowlist_entry_fails(dup, tmp_path, capsys, files, entry, message):
    code, out = run(dup, make_tree(tmp_path, files, entry), capsys)
    assert code == 1 and message in out, out


@pytest.mark.parametrize(
    "allowlist",
    [
        '[[allow]]\npath = "arms/vscode/test/*.ts"\nchecks = ["signature"]\nreason = "glob"\n',
        '[[allow]]\npath = "arms/vscode/test/a.ts"\nchecks = ["signature"]\nreason = " "\n',
        '[[allow]]\npath = "arms/vscode/test/a.ts"\nchecks = ["signature"]\n',
        '[[allow]]\npath = "arms/vscode/test/a.ts"\nchecks = []\nreason = "r"\n',
        '[[allow]]\npath = "arms/vscode/test/a.ts"\nchecks = ["everything"]\nreason = "r"\n',
        '[[allow]]\npath = "sdk/tests/a.py"\nchecks = ["signature"]\nreason = "r"\n',
        '[[allow]]\npath = "arms/../sdk/a.py"\nchecks = ["signature"]\nreason = "r"\n',
        '[[allow]]\npath = "/arms/a.ts"\nchecks = ["signature"]\nreason = "r"\n',
        '[[allow]]\npath = "arms/a.ts"\nchecks = ["signature"]\nreason = "r"\nextra = 1\n',
        allow("arms/a.ts", ["signature"]) + allow("arms/a.ts", ["detector_regex"]),
        'ignore = ["arms/"]\n',
        "[[allow]\n",
    ],
    ids=[
        "glob",
        "blank-reason",
        "no-reason",
        "no-checks",
        "unknown-check",
        "outside-arms",
        "dotdot",
        "absolute",
        "unknown-key",
        "duplicate",
        "unknown-top-level",
        "not-toml",
    ],
)
def test_a_malformed_allowlist_fails_closed(dup, tmp_path, capsys, allowlist):
    code, out = run(dup, make_tree(tmp_path, {"arms/a.ts": "export {};\n"}, allowlist), capsys)
    assert code == 2, out


def test_a_missing_allowlist_fails_closed(dup, tmp_path, capsys):
    root = make_tree(tmp_path, {})
    (root / ALLOWLIST).unlink()
    code, out = run(dup, root, capsys)
    assert code == 2 and "missing" in out


def test_missing_sdk_sources_fail_closed(dup, tmp_path, capsys):
    root = make_tree(tmp_path, {})
    assert dup.main(["--root", str(root), "--sdk-src", str(tmp_path / "nowhere")]) == 2
    assert "cannot run" in capsys.readouterr().err


def test_too_few_derived_signatures_fail_closed(dup, tmp_path, capsys):
    sdk = tmp_path / "sdk_src"
    sdk.mkdir()
    (sdk / "scanners.py").write_text('import re\nX = re.compile(r"ghp_[A-Za-z0-9]{36}")\n')
    root = make_tree(tmp_path, {})
    assert dup.main(["--root", str(root), "--sdk-src", str(sdk)]) == 2
    assert "derived only 1 signatures" in capsys.readouterr().err


def test_binary_files_and_node_modules_are_not_scanned(dup, tmp_path, capsys):
    root = make_tree(
        tmp_path,
        {
            "arms/vscode/node_modules/lib/index.js": "const p = 'ghp_';\n",
            "arms/vscode/media/icon.png": b"\x89PNG\x00\x00ghp_\x00",
        },
    )
    code, out = run(dup, root, capsys)
    assert code == 0, out


def test_in_a_checkout_new_files_count_and_ignored_ones_do_not(dup, tmp_path, capsys):
    root = make_tree(
        tmp_path,
        {
            ".gitignore": "out/\n",
            "arms/vscode/out/bundle.js": "const p = 'ghp_';\n",
            "arms/vscode/src/clean.ts": "export {};\n",
        },
    )
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    code, out = run(dup, root, capsys)
    assert code == 0, out
    (root / "arms/vscode/src/new.ts").write_text("const p = 'ghp_';\n")
    code, out = run(dup, root, capsys)
    assert code == 1 and "arms/vscode/src/new.ts:1: signature" in out, out


# --- deriving signatures ------------------------------------------------------------------


def test_signatures_are_derived_from_the_sdk_patterns(dup):
    signatures = {s.text: s for s in dup.derive_signatures(SDK_SRC)}
    for prefix in ("ghp_", "github_pat_", "AKIA", "ASIA", "sk_live_", "sk_test_", "-----BEGIN "):
        assert prefix in signatures, prefix
    assert all(len(text) >= dup.MIN_SIGNATURE_CHARS for text in signatures)
    for word in ("password", "secret", "your_", "the_", "REDACTED", "postgres://"):
        assert word not in signatures
    assert signatures["ghp_"].patterns  # every signature says where it came from


def test_derivation_folds_names_branches_and_skips_unanchored_patterns(dup, tmp_path):
    module = tmp_path / "secrets.py"
    module.write_text(
        "import re\n"
        "from typing import Final\n"
        '_B = r"(?<![A-Za-z0-9_\\-])"\n'
        "PREFIXED = {\n"
        '    "openai": re.compile(\n'
        '        _B + r"(?:sk-(?:proj|admin)-[A-Za-z0-9]{40}|sk-[A-Z]{20})", re.ASCII\n'
        "    ),\n"
        '    "slack": (re.compile(r"xox[bp]-[0-9]+"), re.compile(r"(?i:slack)")),\n'
        "}\n"
        'HEADER: Final = re.compile(r"-----BEGIN ((?:RSA )?PRIVATE KEY)-----")\n'
        'PLACEHOLDER = re.compile(r"(?:your|the)[_-][a-z]+|x+")\n'
        'KEYWORD = re.compile(r"(?i:password)=.+")\n'
        'LOWER = re.compile(r"postgres://", re.IGNORECASE | re.ASCII)\n'
        'WIDE = re.compile(r"[a-z][0-9]{4}")\n'
    )
    found: dict[str, set[str]] = {}
    for name, pattern, flags in dup.compiled_patterns(module):
        found.setdefault(name, set()).update(dup.literal_prefixes(pattern, flags))
    assert found["openai"] == {"sk-proj-", "sk-admin-", "sk-"}
    assert found["slack"] == {"xoxb-", "xoxp-"}
    assert found["HEADER"] == {"-----BEGIN "}
    assert found["PLACEHOLDER"] == set(), "a branch that starts anywhere is not a format"
    assert found["KEYWORD"] == set() and found["LOWER"] == set(), "case-insensitive words"
    assert found["WIDE"] == set()


def test_list_signatures_prints_what_is_checked(dup, capsys):
    assert dup.main(["--list-signatures"]) == 0
    out = capsys.readouterr().out
    assert "'ghp_'" in out and "github_classic" in out
