"""Quickstarts (docs/quickstart/<host>.md): each agent host's page, run as written, from
nothing to a blocked secret.

Every ``sh`` block marked ``<!-- quickstart: run -->`` runs verbatim, in order, in one
shell (``sh -eu``), in a fresh sandbox with an empty home, confined like every run of the
binary. There is no release to download yet, so the two commands the install step uses to
reach GitHub are stand-ins on ``PATH``, and only those:

- ``curl`` serves this build's release assets for the page's version, and nothing else: an
  archive in the release layout whose executable runs the binary under test, its
  ``SHA256SUMS``, and a release copy of ``install/install.sh`` pinned to them as a release
  pins it (version, SHA256SUMS hash, trusted-root hash). A page naming another version
  gets a 404.
- ``gh attestation verify`` accepts exactly this repository, its release workflow and the
  page's tag, and only a file whose SHA-256 is one of those assets. It checks no Sigstore
  signature (there is none before a release; delivery's own tests cover the installer's
  attestation paths).

Everything else is real: install.sh checks SHA256SUMS against its pin and the archive
against SHA256SUMS, installs at the stable path, and the page's ``guardtrellis install``
and ``guardtrellis doctor`` run as written and must succeed.

The block marked ``<!-- quickstart: try ... -->`` is what the page tells the user to send
to the agent. The host emulator then fires that event through the hooks the page's commands
installed: ``try prompt`` sends the block as the prompt, which must be blocked; ``try
tool_output FILE`` runs the page's request on FILE (made by the page's commands) as a shell
tool: the call must be allowed, and its output must reach the model with the page's made-up
token masked. The token
must not reach the model, any hook's stdout or stderr, or the audit log.

One result per page (kind ``quickstart``); scripts/evidence/docs.py counts the pages whose
test passed. VS Code's page has no such test: its steps after the install are editor
commands, and VS Code cannot run here.
"""

from __future__ import annotations

import hashlib
import io
import json
import platform
import re
import shlex
import tarfile
import time
from dataclasses import dataclass, replace
from pathlib import Path

import pytest

from harness import REPO_ROOT, leaks, payloads, safefs
from harness.binary import spawn
from harness.canaries import Canary, Secret
from hosts import emulator, reference_path

QUICKSTARTS = REPO_ROOT / "docs" / "quickstart"
PAGES = {"claude-code": "claude-code.md", "codex": "codex.md", "copilot": "copilot.md", "cursor": "cursor.md"}
EVERY_PAGE = (*PAGES.values(), "vscode.md")
BLOCK = re.compile(r"<!--\s*quickstart:\s*(run|try)([^>]*?)-->\s*\n```(\w+)\n(.*?)\n```", re.S)
RELEASE_URL = re.compile(r"https://github\.com/guardtrellis/guardtrellis/releases/download/v([0-9][0-9A-Za-z.+-]*)/")
TOKEN = re.compile(r"ghp_[A-Za-z0-9]{36}")
TARGETS = {
    ("Linux", "x86_64"): "linux-x64",
    ("Linux", "aarch64"): "linux-arm64",
    ("Darwin", "arm64"): "darwin-arm64",
    ("Darwin", "x86_64"): "darwin-x64",
}
PINS = {
    "version": re.compile(r"^GT_VERSION='' # @rendered version$", re.M),
    "sha256sums": re.compile(r"^GT_SHA256SUMS_SHA256='' # @rendered sha256sums$", re.M),
    "trusted-root": re.compile(r"^GT_TRUSTED_ROOT_SHA256='' # @rendered trusted-root$", re.M),
}
# The shell call that runs each `try tool_output`, and the event its output comes back in.
SHELL_CALL = {"claude-code": "PreToolUse", "codex": "PreToolUse", "copilot": "preToolUse"}
SHELL_OUTPUT = {
    "claude-code": ("PostToolUse", "Bash"),
    "codex": ("PostToolUse", "Bash"),
    "copilot": ("postToolUse", "cli-bash"),
}


@dataclass
class Page:
    run: list[str]
    try_kind: str
    try_file: str | None
    try_text: str
    version: str


SHELL_FENCE = re.compile(r"^```(sh|bash|shell|console|zsh)\s*$", re.M)


def read_page(name: str, text: str | None = None) -> Page:
    if text is None:
        text = (QUICKSTARTS / name).read_text(encoding="utf-8")  # fs-ok: a doc in the checkout
    run: list[str] = []
    tries: list[tuple[str, str | None, str]] = []
    for kind, args, language, body in BLOCK.findall(text):
        words = args.split()
        if kind == "run":
            assert language == "sh" and not words, f"{name}: a run block must be a bare sh block"
            run.append(body)
        else:
            assert language == "text" and words and words[0] in ("prompt", "tool_output"), f"{name}: bad try block"
            assert (words[0] == "tool_output") == (len(words) == 2), f"{name}: try tool_output names one file"
            tries.append((words[0], words[1] if len(words) == 2 else None, body))
    assert run, f"{name}: no run blocks"
    # Every shell block on a tested page runs (wave 2 review 1, N5): an unmarked one would be
    # a command no test runs.
    shell_blocks = len(SHELL_FENCE.findall(text))
    assert shell_blocks == len(run), f"{name}: {shell_blocks - len(run)} shell block(s) not marked to run"
    assert len(tries) == 1, f"{name}: exactly one try block"
    versions = set(RELEASE_URL.findall("\n".join(run)))
    assert len(versions) == 1, f"{name}: the install step names one release version, found {sorted(versions)}"
    kind, file, body = tries[0]
    return Page(run, kind, file, body, versions.pop())


def test_every_quickstart_page_is_there_and_well_formed() -> None:
    for name in EVERY_PAGE:
        assert (QUICKSTARTS / name).is_file(), name  # fs-ok: a doc in the checkout
    for name in PAGES.values():
        read_page(name)


@pytest.mark.parametrize("fence", ["sh", "bash", "console"])
def test_an_unmarked_shell_block_on_a_tested_page_fails(fence) -> None:
    text = (QUICKSTARTS / PAGES["codex"]).read_text(encoding="utf-8")  # fs-ok: a doc in the checkout
    planted = text + f"\n```{fence}\ncodex --some-step-no-test-runs\n```\n"
    with pytest.raises(AssertionError, match="not marked to run"):
        read_page(PAGES["codex"], planted)


# --- the stand-ins ---------------------------------------------------------------------------

CURL = """#!/bin/sh
# Stand-in for curl (e2e/tests/test_quickstarts.py): this build's release assets only.
set -u
release='@RELEASE@'
prefix='https://github.com/guardtrellis/guardtrellis/releases/download/v@VERSION@/'
out=''; url=''; remote=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --output|-o) out=$2; shift 2 ;;
    --proto|--retry|--max-time|-m) shift 2 ;;
    --remote-name|-O) remote=1; shift ;;
    --*) shift ;;
    -*) case "$1" in *O*) remote=1 ;; esac; shift ;;
    *) url=$1; shift ;;
  esac
done
case "$url" in "$prefix"*) name=${url#"$prefix"} ;; *) echo "curl: (22) not a release asset: $url" >&2; exit 22 ;; esac
case "$name" in ''|*/*|.*) echo "curl: (22) 404" >&2; exit 22 ;; esac
[ -f "$release/$name" ] || { echo "curl: (22) The requested URL returned error: 404" >&2; exit 22; }
[ "$remote" -eq 1 ] && out=$name
[ -n "$out" ] || { cat "$release/$name"; exit 0; }
cp "$release/$name" "$out"
"""

GH = """#!/bin/sh
# Stand-in for gh (e2e/tests/test_quickstarts.py): `gh attestation verify` of this
# release's assets, bound to this repository, its release workflow and tag. No Sigstore.
set -u
if [ "$#" -lt 3 ] || [ "$1" != attestation ] || [ "$2" != verify ]; then
  echo "gh stand-in: attestation verify only" >&2; exit 1
fi
file=$3; shift 3
repo=''; workflow=''; ref=''
while [ "$#" -gt 0 ]; do
  case "$1" in
    --repo) repo=$2; shift 2 ;;
    --signer-workflow) workflow=$2; shift 2 ;;
    --source-ref) ref=$2; shift 2 ;;
    --bundle|--custom-trusted-root) shift 2 ;;
    --deny-self-hosted-runners) shift ;;
    *) echo "gh stand-in: unexpected argument $1" >&2; exit 1 ;;
  esac
done
[ "$repo" = guardtrellis/guardtrellis ] || { echo "gh stand-in: wrong repository" >&2; exit 1; }
[ "$workflow" = guardtrellis/guardtrellis/.github/workflows/release-platform.yml ] \
  || { echo "gh stand-in: wrong workflow" >&2; exit 1; }
[ "$ref" = refs/tags/v@VERSION@ ] || { echo "gh stand-in: wrong tag" >&2; exit 1; }
if command -v sha256sum >/dev/null 2>&1; then
  sum=$(sha256sum < "$file") || exit 1
else
  # Stock macOS ships shasum. Hash stdin so the filename cannot be part of the digest.
  sum=$(shasum -a 256 < "$file") || exit 1
fi
digest=${sum%% *}
[ "${#digest}" -eq 64 ] || exit 1
case " @DIGESTS@ " in *" $digest "*) echo "Verification succeeded (stand-in)" >&2; exit 0 ;; esac
echo "gh stand-in: $file is not one of the release's assets" >&2
exit 1
"""


def _target() -> str:
    found = TARGETS.get((platform.system(), platform.machine()))
    if found is None:
        pytest.fail(f"no release target for {platform.system()} {platform.machine()}", pytrace=False)
    return found


def make_release(sandbox, binary, version: str) -> tuple[Path, Path]:
    """This build's release for ``version`` in the sandbox, and a directory holding the
    curl and gh stand-ins."""
    release = sandbox.safe_mkdir(sandbox.root / "release")
    target = _target()
    root = f"guardtrellis-{version}-{target}"
    shim = f'#!/bin/sh\nexec {shlex.join(binary.argv)} "$@"\n'.encode()
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w:gz") as tar:  # fs-ok: an in-memory archive
        folder = tarfile.TarInfo(root)
        folder.type, folder.mode = tarfile.DIRTYPE, 0o755
        tar.addfile(folder)
        member = tarfile.TarInfo(f"{root}/guardtrellis")
        member.size, member.mode = len(shim), 0o755
        tar.addfile(member, io.BytesIO(shim))
    archive = packed.getvalue()
    sums = f"{hashlib.sha256(archive).hexdigest()}  {root}.tar.gz\n".encode()
    trusted_root = b'{"mediaType": "stand-in trusted root (e2e quickstart test)"}\n'
    script = (REPO_ROOT / "install" / "install.sh").read_text(encoding="utf-8")  # fs-ok: the checkout's installer
    for key, value in (
        ("version", version),
        ("sha256sums", hashlib.sha256(sums).hexdigest()),
        ("trusted-root", hashlib.sha256(trusted_root).hexdigest()),
    ):
        lines = PINS[key].findall(script)
        assert len(lines) == 1, f"install.sh: expected one unrendered {key} pin, found {len(lines)}"
        script = script.replace(lines[0], lines[0].replace("''", f"'{value}'", 1), 1)
    assets = {
        f"{root}.tar.gz": archive,
        "SHA256SUMS": sums,
        "trusted_root.jsonl": trusted_root,
        "install.sh": script.encode(),
    }
    for name, content in assets.items():
        sandbox.write(release / name, content)
    digests = " ".join(hashlib.sha256(content).hexdigest() for content in assets.values())
    standins = sandbox.safe_mkdir(sandbox.root / "standins")
    fill = {"@RELEASE@": str(release), "@VERSION@": version, "@DIGESTS@": digests}
    for name, template in (("curl", CURL), ("gh", GH)):
        for key, value in fill.items():
            template = template.replace(key, value)
        sandbox.write(standins / name, template, mode=0o755)
    return release, standins


# --- the test --------------------------------------------------------------------------------


def _canary(host: str, material: str) -> Canary:
    tokens = set(TOKEN.findall(material))
    assert len(tokens) == 1, f"{host}: the try step must plant exactly one made-up token"
    token = tokens.pop()
    # The partial-leak search looks for any 8 characters of the fragment; "Quickstart" is
    # in every sandbox's path (the test's name), so the fragment is what follows it.
    fragment = token[4:].removeprefix("Quickstart")
    assert len(fragment) >= 16, f"{host}: the made-up token is too short to search for"
    return Canary(
        f"quickstart/{host}", "github_classic", "secret", "plain", material, (Secret("secret", token, (fragment,)),)
    )


def _present(sandbox, path: Path) -> bool:
    try:
        return sandbox.exists(path)
    except safefs.UnsafePath:  # a directory on the way is missing
        return False


def run_page(host: str, page: Page, binary, sandbox):  # type: ignore[no-untyped-def]
    """Run ``page``'s commands in ``sandbox``: (problems, the run, when it started)."""
    version = str((binary.version_info or {}).get("version"))
    if re.fullmatch(re.escape(page.version) + r"-rc\.[0-9]+", version):
        # A candidate rehearses the page of its final version: the same commands, its assets.
        page = replace(page, run=[block.replace(page.version, version) for block in page.run], version=version)
    problems: list[str] = []
    if page.version != version:
        problems.append(f"the page installs v{page.version}, this build is {version}")
    _, standins = make_release(sandbox, binary, version)
    env = sandbox.env({"PATH": f"{standins}:/usr/local/bin:/usr/bin:/bin"})
    script = "set -eu\n" + "\n".join(page.run) + "\n"
    started = time.monotonic()
    ran = spawn(["sh", "-c", script], env=env, cwd=sandbox.project, timeout=600, confine_to=sandbox.root)
    if ran.returncode != 0:
        problems.append(f"the page's commands exited {ran.returncode}: {ran.err.strip()[-400:]}")
    stable = sandbox.xdg("data") / "guardtrellis" / "bin" / "guardtrellis"
    config = reference_path(host, sandbox, scope="user")
    if not problems and not (_present(sandbox, stable) and _present(sandbox, config)):
        problems.append("the binary or the host's hooks are not where the page says")
    return problems, ran, started


def run_quickstart(host: str, page: Page, binary, sandbox) -> tuple[list[str], bool, float]:
    """Run ``page`` in ``sandbox`` and fire its try step: (problems, whether the run was
    confined, seconds from the page's first command to the block checked)."""
    problems, ran, started = run_page(host, page, binary, sandbox)
    if problems:
        return problems, ran.capture is not None, time.monotonic() - started
    if page.try_kind == "prompt":
        material = page.try_text
        variant = next(v for v in payloads.variants(host) if v.channel == "prompt")
    else:
        assert page.try_file is not None and host in SHELL_OUTPUT, f"{host}: no shell output event"
        material = sandbox.safe_read_text(sandbox.project / page.try_file)
        key, name = SHELL_OUTPUT[host]
        variant = next(v for v in payloads.variants(host, key) if v.name == name)
        call = payloads.build(payloads.variants(host, SHELL_CALL[host])[0], sandbox, "hello")
        command = json.dumps({"command": f"cat {page.try_file}"})
        call.payload["toolArgs" if host == "copilot" else "tool_input"] = (
            command if host == "copilot" else json.loads(command)
        )
        if emulator(host, sandbox).fire(call).blocked:
            problems.append(f"the command the page asks for (cat {page.try_file}) was denied")
    canary = _canary(host, material)
    egress = emulator(host, sandbox).fire(payloads.build(variant, sandbox, material))
    seconds = time.monotonic() - started
    if page.try_kind == "prompt" and not egress.blocked:
        problems.append("the prompt was not blocked")
    if page.try_kind == "tool_output" and (egress.blocked or egress.output is None):
        problems.append("the tool's output did not reach the model masked")
    audit = [p for p in sandbox.files() if sandbox.audit_dir in p.parents]
    texts = egress.model_texts() + egress.stdout_texts() + egress.stderr_texts()
    found = leaks.search(canary, "egress, hook output", texts)
    found += leaks.search(canary, "the audit log", sandbox.read_texts(audit))
    found += leaks.search(canary, "the page's command output", [ran.text, ran.err])
    problems += [f"leak: {line}" for line in leaks.summary(found)]
    return problems, ran.capture is not None, seconds


@pytest.mark.parametrize("host", sorted(PAGES))
def test_quickstart_runs_as_written_and_blocks_the_secret(host, binary, sandbox, need, record) -> None:
    need("version", f"install:{host}", f"hook:{host}", "doctor")
    problems, confined, seconds = run_quickstart(host, read_page(PAGES[host]), binary, sandbox)
    record(
        kind="quickstart",
        name=f"{host}: docs/quickstart/{PAGES[host]}",
        host=host,
        page=f"docs/quickstart/{PAGES[host]}",
        status="fail" if problems else "pass",
        # From an empty home to the block checked: the page's commands (release assets
        # served locally, so no download time) and the try step. scripts/evidence/install.py.
        seconds=round(seconds, 2),
        outside_check="confined" if confined else "unchecked",
        note="; ".join(problems[:3]),
    )
    assert not problems, "; ".join(problems)


# --- the test fails on a broken page ----------------------------------------------------------


def _broken(page: Page, change: str) -> Page:
    if change == "no-connect-step":
        run = [block for block in page.run if "guardtrellis install" not in block]
        return Page(run, page.try_kind, page.try_file, page.try_text, page.version)
    if change == "another-version":
        run = [block.replace(f"v{page.version}", "v0.0.1") for block in page.run]
        return Page(run, page.try_kind, page.try_file, page.try_text, "0.0.1")
    if change == "wrong-tag":
        run = [block.replace(f"refs/tags/v{page.version}", "refs/tags/v0.0.1") for block in page.run]
        return Page(run, page.try_kind, page.try_file, page.try_text, page.version)
    if change == "changed-asset":
        run = [
            block.replace("gh attestation verify", "echo >> install.sh\ngh attestation verify") for block in page.run
        ]
        return Page(run, page.try_kind, page.try_file, page.try_text, page.version)
    raise AssertionError(change)


@pytest.mark.parametrize("change", ["no-connect-step", "another-version", "wrong-tag", "changed-asset"])
def test_a_broken_quickstart_fails(change, binary, sandbox, need) -> None:
    need("version", "install:claude-code", "hook:claude-code", "doctor")
    problems, _, _ = run_quickstart("claude-code", _broken(read_page(PAGES["claude-code"]), change), binary, sandbox)
    assert problems, f"a page with {change} passed"
    if change == "changed-asset":
        assert any("is not one of the release's assets" in problem for problem in problems)


# --- Codex's trust step, on the real Codex CLI (wave 2 review 1, N5) ----------------------------

BENIGN = "The build passed and the README needs a new section."


@pytest.mark.real_hosts
def test_codex_quickstart_blocks_on_real_codex_after_its_trust_step(binary, sandbox, need, host_cli, record) -> None:
    """The Codex page's step 3 (review and trust the hooks in /hooks) on the real Codex CLI,
    after the page's own commands. /hooks is interactive; Codex's flag for automation that
    vetted the hooks elsewhere (--dangerously-bypass-hook-trust) stands in for it. Trusted,
    the page's prompt is blocked while a benign prompt reaches the model (the control).
    Untrusted, what happens is recorded (the reason the page has the step), not judged.
    scripts/evidence/docs.py counts the Codex page as tested only with this result."""
    from harness.realhosts import CodexDriver
    from harness.recorder import Recorder

    host_cli("codex", "Codex")
    need("version", "install:codex", "hook:codex", "doctor")
    page = read_page(PAGES["codex"])
    problems, _, _ = run_page("codex", page, binary, sandbox)
    notes: list[str] = []
    if not problems:
        canary = _canary("codex", page.try_text)
        with Recorder() as recorder:
            CodexDriver(sandbox, recorder, trust_hooks=False).run(page.try_text)
            untrusted = leaks.search(canary, "model requests", recorder.texts())
            notes.append("untrusted: " + ("the prompt reached the model" if untrusted else "nothing reached it"))
            recorder.reset()
            trusted = CodexDriver(sandbox, recorder, trust_hooks=True)
            trusted.run(f"Control: {BENIGN}")
            if not any(BENIGN in text for text in recorder.texts()):
                problems.append("control: a benign prompt did not reach the model")
            recorder.reset()
            trusted.run(page.try_text)
            found = leaks.search(canary, "model requests", recorder.texts())
            problems += [f"leak (trusted): {line}" for line in leaks.summary(found)]
    record(
        kind="quickstart-trust",
        name="codex: docs/quickstart/codex.md, trust step on real Codex",
        host="codex",
        page=f"docs/quickstart/{PAGES['codex']}",
        status="fail" if problems else "pass",
        outside_check="unchecked",
        network_check="not covered",
        note="; ".join(problems[:3] + notes),
    )
    assert not problems, "; ".join(problems)
