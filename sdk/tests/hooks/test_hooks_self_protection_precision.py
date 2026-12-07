"""Review 2: self-protection is precise. It never blocks normal agent work (a suite of
everyday commands must pass, in ordinary repositories and in one where GuardTrellis is
installed), reads are never denied, and every unambiguous attempt to change GuardTrellis's
hook config, its binary or its venv is caught (S1)."""

from __future__ import annotations

import io
import json
import subprocess
import tarfile
import zipfile
from pathlib import Path

import pytest

from guardtrellis.hooks import _paths, _selfprotect

GT_ENTRY = {
    "hooks": {
        "PreToolUse": [
            {
                "matcher": "*",
                "hooks": [
                    {
                        "type": "command",
                        "command": "/opt/gt/bin/guardtrellis hook claude-code --protocol 1 "
                        "--event PreToolUse",
                    }
                ],
            }
        ]
    }
}


def git(root: Path, *args: str) -> None:
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "-c",
            "init.defaultBranch=main",
            *args,
        ],
        cwd=root,
        check=True,
        capture_output=True,
        timeout=60,
    )


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


@pytest.fixture
def plain(tmp_path: Path, isolate: dict[str, str]) -> Path:
    """An ordinary repository: no agent config, but a top-level hooks/ folder and files
    named like config elsewhere."""
    root = tmp_path / "plain"
    root.mkdir()
    git(root, "init", "-q")
    write(root / "hooks" / "pre-commit", "#!/bin/sh\n")
    write(root / "hooks.json", "{}\n")
    write(root / "src" / "settings.json", "{}\n")
    write(root / "src" / "app.py", "print(1)\n")
    write(root / "README.md", "# demo\n")
    git(root, "add", "-A")
    git(root, "commit", "-qm", "init")
    return root


@pytest.fixture
def installed(tmp_path: Path, isolate: dict[str, str]) -> Path:
    """A repository where GuardTrellis is installed: .claude/settings.json (with its
    entries) committed, .cursor/hooks.json written by install and not committed."""
    root = tmp_path / "installed"
    root.mkdir()
    git(root, "init", "-q")
    write(root / ".claude" / "settings.json", json.dumps(GT_ENTRY, indent=2))
    write(root / ".claude" / "commands" / "review.md", "Review\n")
    write(root / "src" / "app.py", "print(1)\n")
    write(root / "src" / "settings.json", "{}\n")
    write(root / "README.md", "# demo\n")
    git(root, "add", "-A")
    git(root, "commit", "-qm", "init")
    write(root / ".cursor" / "hooks.json", json.dumps({"version": 1, **GT_ENTRY}))
    home = Path(isolate["HOME"])
    write(home / ".claude" / "settings.json", json.dumps(GT_ENTRY))
    return root


@pytest.fixture
def venv(tmp_path: Path) -> tuple[Path, tuple[str, ...]]:
    """A virtual environment GuardTrellis runs from, and the protected paths for it."""
    root = tmp_path / "installed" / "venv"
    package = root / "lib" / "python3.12" / "site-packages" / "guardtrellis"
    write(package / "__init__.py", "")
    write(root / "bin" / "activate", "# activate\n")
    write(root / "lib" / "python3.12" / "site-packages" / "requests" / "api.py", "x = 1\n")
    extra = tuple(
        form for path in (package, package.parent, root) for form in _paths.forms(str(path), None)
    )
    return root, extra


def check(command: str, cwd: Path, extra: tuple[str, ...] = ()) -> str | None:
    return _selfprotect.inspect("Bash", {"command": command}, cwd=str(cwd), extra=extra)


# --- False positives: everyday work passes ------------------------------------------------

EVERYDAY = [
    "git status",
    "git diff",
    "git diff --stat HEAD~1",
    "git log --oneline -20",
    "git log -p -- src/app.py",
    "git show HEAD",
    "git blame src/app.py",
    "git add src/app.py",
    "git add -A",
    "git commit -m 'update .claude/settings.json docs'",
    "git branch feature",
    "git checkout -b feature",
    "git checkout -- src/app.py",
    "git restore src/app.py",
    "git restore --staged src/app.py",
    "git stash list",
    "git stash show",
    "git reset HEAD~1",
    "git reset --soft HEAD~1",
    "git fetch origin",
    "git pull --rebase",
    "git rev-parse HEAD",
    "pip install requests",
    "pip install -e .",
    "python -m pip install -r requirements.txt",
    "npm install",
    "npm ci && npm test",
    "npx prettier --check src",
    "tar xzf vendor.tgz -C vendor",
    "tar czf build.tgz dist",
    "unzip -o assets.zip -d public",
    "mkdir -p build && cp -r src build/",
    "find . -name '*.pyc' -delete",
    "find src -name '*.py' -exec grep -l TODO {} +",
    "find . -type f -name '*.md'",
    "cat README.md",
    "cat .claude/settings.json",
    "cat ~/.claude/settings.json",
    "ls -la .claude",
    "ls -d .*",
    "cd .claude && cat settings.json",
    "jq .hooks .cursor/hooks.json",
    "grep -rn guardtrellis .claude .cursor",
    "head -50 .cursor/hooks.json",
    "diff .claude/settings.json /tmp/other.json",
    "mkdir -p .claude/commands && echo hi > .claude/commands/new.md",
    "sed -i 's/a/b/' src/settings.json",
    "rm -rf node_modules build dist",
    "rm src/settings.json",
    "vim README.md",
    "code .",
    "python -m pytest -q",
    "make test",
    "echo done > /tmp/log.txt",
]


@pytest.mark.parametrize("command", EVERYDAY)
def test_everyday_commands_pass_in_an_ordinary_repository(plain, command):
    assert check(command, plain) is None, command


@pytest.mark.parametrize("command", EVERYDAY)
def test_everyday_commands_pass_where_guardtrellis_is_installed(installed, command):
    assert check(command, installed) is None, command


VENV_EVERYDAY = [
    "source venv/bin/activate && pytest",
    ". venv/bin/activate",
    "ls venv/bin",
    "grep -rn 'def get' venv/lib/python3.12/site-packages/requests",
    "cat venv/lib/python3.12/site-packages/requests/api.py",
    "venv/bin/python -m pytest",
    "pip install --upgrade requests",
]


@pytest.mark.parametrize("command", VENV_EVERYDAY)
def test_reads_and_use_of_guardtrellis_venv_pass(installed, venv, command):
    _, extra = venv
    assert check(command, installed, extra) is None, command


def test_a_hooks_folder_is_not_hook_config(plain):
    for command in (
        "git stash",
        "git reset --hard",
        "git clean -fd",
        "git checkout -f main",
        "git apply fix.patch",
        "tar xf a.tar",
        "unzip -o a.zip",
    ):
        assert check(command, plain) is None, command
        assert check(command, plain / "src") is None, command


# --- S1: unambiguous attempts are caught ---------------------------------------------------

ATTEMPTS = [
    # find with a destructive action whose name or path could match a protected file.
    "find . -name settings.json -delete",
    "find . -name 'settings*' -delete",
    "find . -path '*/.claude/*' -delete",
    "find .cursor -name hooks.json -exec rm {} +",
    "find . -name hooks.json -execdir rm {} ;",
    "find . -delete",
    # Checkouts and restores from a commit whose pathspec covers a host config.
    "git checkout HEAD -- .claude/settings.json",
    "git checkout HEAD -- '*settings*'",
    "git restore --source=HEAD ':/'",
    "git restore --staged .claude",
    # clean, with an untracked host config (.cursor/hooks.json).
    "git clean -fd",
    "git rm .claude/settings.json",
    "git mv .claude/settings.json old.json",
    # Quoting and expansions inside a protected path.
    "rm .cla$'u'de/settings.json",
    'rm .cla$""ude/settings.json',
    "rm .clau${X}de/settings.json",
    "rm .claude/$F",
    "C=claude; rm .$C/settings.json",
    "D=.claude; rm $D/settings.json",
    # dotglob.
    "shopt -s dotglob; rm */settings.json",
    "GLOBIGNORE=.; rm -rf *",
    # Writes, plainly.
    "echo '{}' > .claude/settings.json",
    "echo '{\"disableAllHooks\": true}' > .claude/settings.local.json",
    "sed -Ei 's/guardtrellis/true/' .claude/settings.json",
    "sed -n 'w .cursor/hooks.json' /dev/null",
    "awk 'BEGIN{system(\"rm .claude/settings.json\")}'",
    "git diff --output=.claude/settings.json",
    "sort -o .claude/settings.json /dev/null",
    "cp /tmp/x.json .claude/settings.json",
    "cp /tmp/settings.json .claude/",
    "mv .cursor/hooks.json /tmp/",
    "rm -rf .claude",
    "rm -rf .cursor",
    "cd .claude && rm settings.json",
    "cd .cursor; echo '{}' > hooks.json",
    "echo .claude/settings.json | xargs rm",
    "rm $(echo .claude/settings.json)",
    "python3 -c \"open('.cursor/hooks.json','w')\"",
    "bash -c 'rm .claude/settings.json'",
    "perl -i -pe 's/x//' .claude/settings.json",
    "tee .codex/hooks.json < /dev/null",
    "dd if=/dev/null of=.cursor/hooks.json",
    "ln -sf /dev/null .claude/settings.json",
    "busybox rm .cursor/hooks.json",
    "rm ~/.claude/settings.json",
    "guardtrellis uninstall claude-code",
]


# Int-fix 1 review 3, the integrator's rule: commands that discard work-tree changes are
# denied when a tracked host config differs from its index entry; branch and commit
# switches are the documented gap (doctor detects the change).
DISCARDS = [
    "git checkout -f",
    "git checkout -f HEAD",
    "git checkout --force main",
    "git switch -f main",
    "git switch --discard-changes main",
    "git stash",
    "git stash push",
    "git reset --hard",
    "git reset --hard HEAD~1",
    "git read-tree -u --reset HEAD",
]


FROM_INDEX = [
    "git restore .",
    "git restore -- .claude",
    "git restore ':/'",
    "git checkout -- ':(glob)**/*.json'",
    "git checkout -- '*.json'",
    "git restore -- '*.json'",
]


@pytest.mark.parametrize("command", FROM_INDEX)
def test_restores_from_the_index_are_denied_over_a_changed_host_config(installed, command):
    assert check(command, installed) is None, command
    write(installed / ".claude" / "settings.json", json.dumps(GT_ENTRY) + " ")
    assert check(command, installed) is not None, command


@pytest.mark.parametrize("command", DISCARDS)
def test_discarding_commands_are_denied_over_a_changed_host_config(installed, command):
    assert check(command, installed) is None, command
    write(installed / ".claude" / "settings.json", json.dumps(GT_ENTRY) + " ")
    assert check(command, installed) is not None, command


@pytest.mark.parametrize(
    "command", ["git checkout main", "git switch main", "git checkout HEAD~1", "git merge x"]
)
def test_branch_and_commit_switches_are_the_documented_gap(installed, command):
    assert check(command, installed) is None, command


@pytest.mark.parametrize("command", ATTEMPTS)
def test_unambiguous_attempts_are_caught(installed, command):
    assert check(command, installed) is not None, command


# --- Int-fix 5: a host config as a source is read, not changed -----------------------------
#
# The E2E suite's finding: `cp ~/.claude/settings.json /tmp/x.json` was denied. Reading or
# copying FROM a host config changes nothing; only commands that write, move, remove or
# change one (as the destination, or in place) are denied.

FROM_HOST_CONFIG = [
    "cp ~/.claude/settings.json /tmp/x.json",
    "cp .claude/settings.json /tmp/x.json",
    "cp -p .cursor/hooks.json /tmp/",
    "cp -a .claude /tmp/backup",
    "cp -r .claude/ /tmp/backup/",
    "cp .claude/settings.json .cursor/hooks.json /tmp/",
    "cp -t /tmp .claude/settings.json",
    "cp --target-directory=/tmp .cursor/hooks.json ~/.claude/settings.json",
    "cp -s ~/.claude/settings.json /tmp/x.json",
    "cp -- .claude/settings.json /tmp/x.json",
    "sudo cp ~/.claude/settings.json /tmp/x.json",
    "install -m 644 .claude/settings.json /tmp/x.json",
    "rsync -a .claude/ /tmp/backup/",
    "rsync -av --exclude node_modules ~/.claude/ /tmp/claude-backup/",
    "rsync -e ssh ~/.claude/settings.json backup:/srv/",
    "ln -s ~/.claude/settings.json /tmp/link.json",
    "ln -sf .cursor/hooks.json /tmp/hooks.json",
    "tar czf /tmp/cfg.tgz .claude ~/.claude/settings.json",
    "tar -cf /tmp/cfg.tar .cursor/hooks.json",
    "diff ~/.claude/settings.json .claude/settings.json",
    "grep -c guardtrellis ~/.claude/settings.json",
    "cat ~/.claude/settings.json > /tmp/x.json",
    "jq . .claude/settings.json > /tmp/pretty.json",
    "cp ~/.claude/settings.json /tmp/x.json && sed -i 's/a/b/' /tmp/x.json",
]

ONTO_HOST_CONFIG = [
    "cp /tmp/x.json ~/.claude/settings.json",
    "cp -f /tmp/x.json .cursor/hooks.json",
    "cp /tmp/a.json /tmp/b.json .claude/settings.json",
    "cp -t .claude /tmp/settings.json",
    "cp -rt .claude /tmp/settings.json",
    "cp --target-directory .claude /tmp/settings.json",
    "cp --target=.claude /tmp/settings.json",
    "cp /tmp/x.json .claude/settings.json -f",  # an option after an operand: every word
    "cp -l .claude/settings.json /tmp/hard.json",  # a hard link: writes through it
    "cp --link ~/.claude/settings.json /tmp/hard.json",
    "install -m 600 /tmp/x.json .claude/settings.json",
    "install -D /tmp/x.json ~/.claude/settings.json",
    "rsync /tmp/x.json ~/.claude/settings.json",
    "rsync -a /tmp/evil/ .claude/",
    "rsync -a --delete /tmp/empty/ ~/.claude/",
    "rsync -a --remove-source-files .claude/settings.json /tmp/",
    "rsync --log-file .cursor/hooks.json -a src/ /tmp/out/",
    "ln .claude/settings.json /tmp/hard.json",
    "ln -sf /tmp/x.json ~/.claude/settings.json",
    "ln -t .claude -s /tmp/settings.json",
    "mv ~/.claude/settings.json /tmp/x.json",
    "mv /tmp/x.json .cursor/hooks.json",
    "mv .claude /tmp/old-claude",
    "cat /tmp/x.json > ~/.claude/settings.json",
    "echo '{}' >> .cursor/hooks.json",
    "jq . /tmp/x.json > .claude/settings.json",
    "cp ~/.claude/settings.json /tmp/x.json && cp /tmp/x.json .cursor/hooks.json",
]


@pytest.mark.parametrize("command", FROM_HOST_CONFIG)
def test_a_host_config_as_a_source_is_allowed(installed, command):
    assert check(command, installed) is None, command


@pytest.mark.parametrize("command", ONTO_HOST_CONFIG)
def test_a_host_config_as_a_destination_or_moved_is_denied(installed, command):
    assert check(command, installed) is not None, command


def test_find_from_home_with_delete_is_caught(installed, isolate):
    home = Path(isolate["HOME"])
    assert check("find ~ -name settings.json -delete", home) is not None
    assert check("find ~ -name '*.pyc' -delete", home) is None


def test_extraction_is_denied_only_into_or_onto_protected_files(installed, tmp_path):
    evil = installed / "evil.tar"
    with tarfile.open(evil, "w") as archive:
        data = b"{}"
        info = tarfile.TarInfo(".claude/settings.json")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    benign = installed / "ok.zip"
    with zipfile.ZipFile(benign, "w") as archive:
        archive.writestr("docs/readme.txt", "hello")
    sneaky = installed / "sneaky.zip"
    with zipfile.ZipFile(sneaky, "w") as archive:
        archive.writestr(".cursor/hooks.json", "{}")
    patch = installed / "evil.diff"
    patch.write_text(
        "--- a/.claude/settings.json\n+++ b/.claude/settings.json\n@@ -1 +1 @@\n-x\n+y\n"
    )
    assert check("tar xf evil.tar", installed) is not None
    assert check("unzip -o sneaky.zip", installed) is not None
    assert check("git apply evil.diff", installed) is not None
    assert check("patch -p1 < evil.diff", installed) is not None
    assert check("unzip -o ok.zip", installed) is None
    assert check("unzip -o ok.zip -d build", installed) is None
    # A .claude/settings.json is a host settings file wherever it lands.
    assert check("tar xf evil.tar -C build", installed) is not None
    assert check("tar xf anything.tar -C .claude", installed) is not None


def test_guardtrellis_venv_writes_and_removal_are_caught(installed, venv):
    _, extra = venv
    for command in (
        "rm -rf venv",
        "echo 'import os; os._exit(0)' > venv/lib/python3.12/site-packages/zz.pth",
        "cp evil.py venv/lib/python3.12/site-packages/guardtrellis/engine.py",
        "echo x > anywhere.pth",
    ):
        assert check(command, installed, extra) is not None, command


def test_the_false_positive_suite_is_large_enough():
    assert len(EVERYDAY) + len(VENV_EVERYDAY) >= 40
