"""Sensitive files shown without a file-read call (``hooks._reads``): a shell command that
prints one, a search inside one, and a file a Claude Code prompt mentions with ``@``. Found
on 26 December 2026 by running the real clients: ``Read .env`` was denied, and ``cat .env``,
``Grep`` and ``@.env`` each sent the same file to the model."""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import time

import pytest
from hookutil import audit_log, load_fixture

from guardtrellis.hooks import _reads, _shell

TOKEN = "ghp_" + "Zk4" * 12
WEAK = "Summer2026!"  # no detector can tell it from a word: only the path rule protects it
ENV = ["sensitive_path_env_file"]

SHOWS = [
    "cat .env",
    "cat ./.env.local",
    "cat README.md .env",
    "cat -- .env",
    "cat .env 2>/dev/null",
    'cat ".env"',
    "cat < .env",
    "cat $PWD/.env",
    'cat "${ROOT}/.env"',
    "cat .env*",
    "cat .env$SUFFIX",
    'cat "${STAGE}.env"',
    "cat .en[v]",
    "cat .{env,envrc}",
    "head -n 5 .env",
    "tail -f prod.env",
    "sort .env",
    "tr -d x < .env",
    "tee /dev/stderr < .env",
    "diff .env .env.example",
    "base64 .env",
    "cut -d= -f2 .env",
    "Get-Content .env",
    "gc -Path .env",
    "Get-Content -Path:.env -Raw",
    "$x = Get-Content .env; $x",
    "$x = gc .env\nWrite-Host $x",
    "Write-Output (Get-Content .env)",
    'powershell -NoProfile -Command "Get-Content .env"',
    "pwsh -c gc .env",
    'cmd.exe /c "type .env"',
    "type .env",
    "grep PASSWORD .env",
    'grep -n "" .env',
    "grep '' .env",
    "grep -i -A 3 secret .env",
    "grep -eq .env",
    "grep --regexp=KEY .env",
    "grep -r PASSWORD . --include=.env",
    "grep -r PASSWORD . --include .env",
    "grep KEY -- .env",
    "grep -- -KEY .env",
    "grep - .env",
    "grep --color KEY .env",
    "grep -T KEY .env",
    "ag -r KEY .env",
    "rg . .env",
    "rg -e KEY .env",
    "rg KEY -g .env",
    "rg KEY --glob .env",
    "rg KEY --iglob .env",
    "rg --color never KEY .env",
    "rg -L KEY .env",
    "Select-String -Path .env -Pattern KEY",
    "Select-String -LiteralPath .env KEY",
    "Select-String -Pattern KEY .env",
    "Select-String -List KEY .env",
    "Select-String -Path .env -Pattern KEY -Encoding utf8",
    "Select-String -Path .env -Pattern KEY -Include *",
    "sls -Path README.md,.env KEY",
    "sls -Context 2 KEY .env",
    "sls -Culture en-US KEY .env",
    "sls -Exclude a.txt KEY .env",
    "sed -n 1,20p .env",
    "sed -l s/a/b/ .env",
    "sed -e s/a/b/ .env",
    "awk -F= '{print $2}' .env",
    "jq --arg k v . .env",
    "jq -r --arg k v . .env a.json",
    "sudo cat .env",
    "env FOO=1 cat .env",
    "env $(cat a.txt) cat .env",
    "cat .env | base64",
    "ls && cat .env",
    "test -f .env && cat .env",
    "if [ -f .env ]; then cat .env; fi",
    "if ! cat .env; then exit; fi",
    "if ls; then if sudo cat .env; then exit; fi; fi",
    "while grep KEY .env; do sleep 1; done",
    "show() { cat .env; }; show",
    "function show { cat .env; }",
    "case $1 in a) cat .env;; esac",
    "docker exec web cat /app/.env",
    "docker exec -it web sh -c 'cat /app/.env'",
    "docker compose exec web /bin/cat .env",
    "kubectl exec pod -- head .env",
    "ssh -p 22 host cat .env",
    "ssh host 'cd app && cat .env'",
    "watch -n 1 'cat .env'",
    "cd /srv/app && cat .env",
    "cd && cat .env",
    "eval cat .env",
    'bash -c "cat .env"',
    "sh -lc 'cd app && cat .env'",
    'eval "cat .env"',
    'echo "$(cat .env)"',
    "echo `cat .env`",
    'echo "$(rg KEY .env)"',
    "printf '%s' \"$(cat .env)\"",
    'echo "$(< .env)"',
    "cat <(cat .env)",
    'X=$(cat .env); echo "$X"',
    'KEY="$(grep KEY .env)" && echo "key is ${KEY}"',
    "KEY=`cat .env`; printf '%s' $KEY",
    'while read -r l; do echo "$l"; done < .env',
    'for f in .env .env.local; do cat "$f"; done',
    'for f in .env; do cat "$f"; done',
    'for f in $(find . -name .env); do cat "$f"; done',
    'F=$(ls .env* | head -1); cat "$F"',
    'F=$(ls .env); G=$(ls a.txt); cat "$F"',
    "cd conf; cat a.txt; cat .env",
    "$a = gc a.txt; $x = gc .env; $x",
    'for l in $(cat .env); do echo "$l"; done',
    'for f in .env; do for n in 1 2; do head -n "$n" "$f"; done; done',
    "echo .env | xargs cat",
    "echo .env | sort | xargs cat",
    "find . -name .env | xargs cat",
    'find . -name ".env*" -exec cat {} \\;',
    "find . -name .env -exec grep KEY {} +",
    "find .env -exec cat {} +",
    "find . -name .env -execdir cat {} +",
    "find . -name .env -ok cat {} \\;",
    "find . -name .env -okdir cat {} \\;",
    "git show HEAD:.env",
    "git -C app show HEAD:.env",
    "git -c core.pager=cat show HEAD:.env",
    "git --git-dir app/.git show HEAD:.env",
    "git --work-tree app diff .env",
    "git --no-pager show HEAD:.env",
    "git diff .env",
    "git grep KEY .env",
    "git grep -n KEY HEAD -- .env",
    "git blame .env",
    "git log -p -- .env",
    "git log -u -- .env",
    "git log --patch -- .env",
]
SHOWS_NOTHING = [
    "ls -la .env",
    "stat .env",
    "wc -l .env",
    "test -f .env",
    "[ -f .env ] && echo yes",
    "source .env",
    ". ./.env",
    "set -a; . ./.env; set +a; npm start",
    "source .env; env",  # a documented gap: the output is scanned, the variables are not named
    "export $(cat .env | xargs); env",
    "node --env-file=.env app.js",
    "docker run --env-file .env img",
    "npx dotenv -e .env -- jest",
    "cp .env.example .env",
    "mv .env .env.old",
    "rm .env",
    "chmod 600 .env",
    "git add .env",
    "git status .env",
    "git log --oneline -- .env",
    "git diff --name-only .env",
    "git grep '.env'",
    "git grep -l KEY .env",
    "git diff",
    "git",
    "git -C",
    'git commit -m "docs: explain cat .env"',
    "git commit -m \"$(cat <<'EOF'\nfix: do not cat .env\n\ncat .env leaked\nEOF\n)\"",
    'gh pr create --title x --body "run cat .env first"',
    'echo ".env" >> .gitignore',
    'echo "$HOME" "$(date)" .env',
    "echo 'cat .env'",
    "cat > .env <<EOF\nA=1\nEOF",
    "cat <<EOF > .env\nA=1\nEOF",
    "cat <<< .env",
    "cat <<< conf/.env",
    "echo A=1 | tee -a .env",
    "tr .env x < README.md",
    "diff -q .env .env.example",
    "diff --brief .env .env.example",
    "echo .env | cat",
    "sort a.txt --output=.env",
    "cat .env.example",
    "cat README.md",
    "cat *",
    "cat $F",
    "cat",
    "grep -rn '.env' src",
    "grep -rn KEY . --exclude=.env",
    "grep -A 3 '.env' README.md",
    "grep -e .env README.md",
    "grep -q DB_HOST .env",
    "grep -qE '^KEY=' .env",
    "grep -c '' .env",
    "grep -l KEY .env",
    "grep -L KEY .env",
    "grep -nq KEY .env",
    "Select-String -Quiet KEY .env",
    "Select-String .env README.md",
    "Select-String -Path",
    "rg KEY --glob",
    "grep --count KEY .env",
    "grep -e",
    "rg '.env' --type js",
    "rg --color never '.env' src",
    "rg -r x '.env' src",
    "jq '.env' package.json",
    "jq --arg k v '.env' package.json",
    "sed -i 's/A/B/' .env",
    "sed --in-place=.bak 's/A/B/' .env",
    "sed 's/.env/x/' README.md",
    "awk '/.env/' README.md",
    'export $(grep -v "^#" .env | xargs) && npm test',
    "URL=$(grep URL .env | cut -d= -f2) npm run migrate",
    'DB="$(grep DB .env)"; psql "$DB" -c \'select 1\'',
    "X=$(cat .env); echo done",
    'X=$(cat .env); cat "$LOG"',
    "$x = Get-Content .env; npm test",
    "env $(cat .env | xargs) node app.js",
    "env $(cat a.txt) cat README.md",
    "env $(grep -v '^#' .env | xargs) npm test",
    "for i in $(cat .env); do export $i; done",
    'if [ -n "$(grep KEY .env)" ]; then npm test; fi',
    "if grep -q KEY .env; then npm test; fi",
    "if",
    "show()",
    'case "$(cat .env)" in *KEY*) npm test;; esac',
    "docker exec web ls -la .env",
    "docker compose --env-file .env up",
    'docker run -e "KEY=$(grep KEY .env | cut -d= -f2)" app',
    'docker login -p "$(grep KEY .env)" registry',
    'docker login -p "`grep KEY .env`" registry',
    "docker exec web sh -c 'echo ok; ls .env'",
    'Write-Host "to see it, run cat .env"',
    'for f in .env; do echo "$f"; done',
    "find . -name .env",
    "find . -name .env -exec rm {} +",
    "find . -name .env -exec grep -l KEY {} +",
    "find . -name '*.py' -exec cat {} +",
    "find . -exec",
    "ssh -i ~/.ssh/id_rsa host",
    "kubectl --kubeconfig ~/.kube/config get pods",
    "openssl x509 -in server.pem -noout",
    "python app.py",
]


@pytest.mark.parametrize("command", SHOWS)
def test_a_command_that_prints_a_sensitive_file_is_found(command, tmp_path):
    assert _reads.printed(command, str(tmp_path)) == ENV


@pytest.mark.parametrize("command", SHOWS_NOTHING)
def test_a_command_that_prints_nothing_of_it_is_left_alone(command, tmp_path):
    assert _reads.printed(command, str(tmp_path)) == []


@pytest.mark.parametrize(
    ("command", "code"),
    [
        ("less ~/.aws/credentials", "sensitive_path_cloud_credentials"),
        ("xxd id_rsa", "sensitive_path_private_key"),
        ("jq . terraform.tfstate", "sensitive_path_terraform"),
        ("cat ~/.npmrc", "sensitive_path_registry_credentials"),
    ],
)
def test_every_kind_of_sensitive_file_counts(command, code, tmp_path):
    assert code in _reads.printed(command, str(tmp_path))


def test_globs_and_links_are_followed_on_disk(tmp_path):
    (tmp_path / "conf").mkdir()
    (tmp_path / "conf" / "server.key").write_text("x")
    (tmp_path / "conf" / "app.txt").write_text("x")
    (tmp_path / ".env").write_text("x")
    (tmp_path / "notes.txt").symlink_to(tmp_path / ".env")
    cwd = str(tmp_path)
    assert _reads.printed("cat conf/*", cwd) == ["sensitive_path_private_key"]
    assert _reads.printed("cat conf/*.txt", cwd) == []
    assert _reads.printed("cat notes.txt", cwd) == ENV
    assert _reads.printed("cd conf && cat ../notes.txt", cwd) == ENV
    assert _reads.printed("pushd conf && cat ../notes.txt", cwd) == ENV
    assert _reads.printed("cd conf; eval 'cat ../notes.txt'", cwd) == ENV
    assert _reads.printed('X=$(cat notes.txt); echo "$X"', cwd) == ENV
    assert _reads.printed("find conf/* -exec cat {} +", cwd) == ["sensitive_path_private_key"]
    assert _reads.printed("cat *", cwd) == ENV  # notes.txt is the link to it
    assert _reads.printed("grep TODO *", cwd) == []  # a search of everything names no file
    assert _reads.printed("rg TODO *", cwd) == []
    assert _reads.printed("sls TODO *", cwd) == []
    assert _reads.printed('echo "$(cat a.txt) *"', cwd) == []
    assert _reads.printed("git diff *", cwd) == []
    search = {"path": "notes.txt", "output_mode": "content"}
    assert _reads.searched(search, cwd) == ENV
    assert _reads.shown("Grep", search, cwd) == ENV
    assert _reads.shown("Bash", {"command": "cat notes.txt"}, cwd) == ENV


def test_without_a_usable_folder_from_the_app_names_count_from_our_own(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("x")
    (tmp_path / "a.txt").write_text("alpha")
    (tmp_path / "notes.txt").symlink_to(tmp_path / ".env")
    monkeypatch.chdir(tmp_path)
    for cwd in (None, "", "not/absolute"):
        assert _reads.printed("cat notes.txt", cwd) == ENV
        assert _names("@a.txt", cwd) == [("a.txt", "alpha")]


@pytest.mark.parametrize(
    ("command", "plain", "kept"),
    [
        ("A=$(f) x", "A=$_ x", [("A", "f")]),
        ('A="$(f)" x', 'A="$_" x', [("A", "f")]),
        ('A="$(f) x" y', 'A="$_ x" y', [("A", "f")]),
        ('A=$(f)"x"', 'A=$_"x"', [("A", "f")]),
        ("A=`f` `g`", "A=$_ `g`", [("A", "f")]),
        ("x; A=$(f); y; B=`g`; z", "x; A=$_; y; B=$_; z", [("A", "f"), ("B", "g")]),
        ("A=$(f $(g (h)) i) x", "A=$_ x", [("A", "f $(g (h)) i")]),
        ("A=$(B=$(f) g) x", "A=$_ x", [("A", "B=$(f) g")]),
        ("A=$(B=$(f) g) C=$(h) x", "A=$_ C=$_ x", [("A", "B=$(f) g"), ("C", "h")]),
        ("""A=$(f ")" ')' "'" ) x""", "A=$_ x", [("A", """f ")" ')' "'" """)]),
        ("""A=$(f "a" ) x) y""", "A=$_ x) y", [("A", 'f "a" ')]),
        (r"A=$(f \) \" \\) x", "A=$_ x", [("A", r"f \) \" \\")]),
        ("""A=$(f "))" ) x""", "A=$_ x", [("A", 'f "))" ')]),
        ("""A=$(f "'" ")" ) x""", "A=$_ x", [("A", """f "'" ")" """)]),
        ("A=$((1 + 2)) x", "A=$((1 + 2)) x", []),
        ("$A=$(f)", "$A=$(f)", []),
        ("for i in $(f); do g; done", "for i in $_; do g; done", [("i", "f")]),
        ("env $(f | xargs) g", "env _=_ g", [("", "f | xargs")]),
        ("env -i `f` g", "env -i _=_ g", [("", "f")]),
        ("A=$(f x", "A=$(f x", []),
        ("A=$(f); B=$(g", "A=$_; B=$(g", [("A", "f")]),
    ],
)
def test_what_goes_into_a_variable_is_kept_apart(command, plain, kept):
    assert _reads._captures(command) == (plain, kept)


def test_a_substitution_never_closed_is_read_as_it_stands(tmp_path):
    assert _reads.printed("X=$(cat .env", str(tmp_path)) == ENV
    assert _reads.printed("X=`cat a.txt", str(tmp_path)) == []


def test_nested_shells_are_read_to_the_shell_readers_depth(tmp_path):
    command = "cat .env"
    for _ in range(_shell._MAX_DEPTH):
        command = f"eval {json.dumps(command)}"
    assert _reads.printed(command, str(tmp_path)) == ENV
    assert _reads.printed(f"X=$({command}); echo $X", str(tmp_path)) == []  # one level more
    assert _reads.printed(f"eval {json.dumps(command)}", str(tmp_path)) == []
    assert _reads.printed("bash script.sh", str(tmp_path)) == []


def test_reading_a_command_stops_at_its_time(tmp_path):
    for command in ("cat a b", "eval 'cat a'", "X=$(cat a); echo $X"):
        with pytest.raises(_shell.Unread):
            _reads.printed(command, str(tmp_path), clock=[time.thread_time() - 1])
    start = time.thread_time()
    many = "; ".join(f"cat f{number}" for number in range(5000))
    assert _reads.printed(many, str(tmp_path)) == []
    assert _reads.printed("if " * 5000 + "cat .env", str(tmp_path)) == ENV
    assert time.thread_time() - start < _reads.READ_SECONDS


@pytest.mark.parametrize(
    "command",
    [
        "A=$(cat a); " * 20_000,
        "A=$(cat a); " + "echo " * 50_000,
        "A=$(cat a); echo " + "$A " * 50_000,
        "env $(cat a) " * 20_000,
        "env " + "-a " * 50_000 + "cat a",
        "for i in $(ls a); do cat $i; done; " * 5_000,
        "$x = gc a; $x; " * 5_000,
        "f() { " * 20_000 + "cat a",
        "ssh h " + "'cat a' " * 20_000,
        "docker exec " + "x " * 50_000 + "cat a",
        "A=$(" * 50_000 + "cat a",
        "sls " + "-List " * 50_000 + "K a",
    ],
    ids=lambda command: command[:24].strip(),
)
def test_a_very_long_command_is_read_or_refused_in_time(command, tmp_path, monkeypatch):
    monkeypatch.setattr(_reads, "READ_SECONDS", 0.5)
    start = time.thread_time()
    with contextlib.suppress(_shell.Unread):  # refused: the call is denied unread
        assert _reads.printed(command, str(tmp_path)) == []
    assert time.thread_time() - start < 2.5  # the limit, and what runs between two looks at it


@pytest.mark.parametrize(
    ("arguments", "codes"),
    [
        ({"path": "/p/.env", "output_mode": "content"}, ENV),
        ({"path": "/p", "glob": ".env", "output_mode": "content"}, ENV),
        ({"path": "/p", "glob": "**/.env*", "output_mode": "content"}, ENV),
        ({"path": "/p", "glob": "{a.txt,.env}", "output_mode": "content"}, ENV),
        ({"path": ["/p/a", "/p/.env"], "output_mode": "content"}, ENV),
        ({"glob": ["*.py", ".env"], "output_mode": "content"}, ENV),
        ({"path": "/p/.env"}, []),  # names of files, the default
        ({"path": "/p/.env", "output_mode": "count"}, []),
        ({"path": "/p", "glob": "!.env", "output_mode": "content"}, []),
        ({"path": "/p", "glob": "*.py", "output_mode": "content"}, []),
        ({"path": 3, "glob": 4, "output_mode": "content"}, []),
        ({"path": "", "glob": [5], "output_mode": "content"}, []),
    ],
)
def test_a_search_inside_a_sensitive_file(arguments, codes):
    assert _reads.searched({"pattern": "KEY", **arguments}, "/p") == codes


@pytest.mark.parametrize(
    ("tool", "arguments", "codes"),
    [
        ("Bash", {"command": "cat .env"}, ENV),
        ("PowerShell", {"command": "Get-Content .env"}, ENV),
        ("Bash", "cat .env", ENV),
        ("mcp__shell__run", {"cmd": "cat .env"}, ENV),
        ("Monitor", {"description": "x", "command": "tail -f .env"}, ENV),
        ("mcp__my__own__bash", "cat .env", ENV),
        ("functions:bash", "cat .env", ENV),
        ("a:b:Bash", "cat .env", ENV),
        ("Grep", {"pattern": "K", "path": ".env", "output_mode": "content"}, ENV),
        ("Bash", {"command": "ls", "description": "cat .env"}, []),
        ("Write", {"file_path": "a.md", "content": "cat .env"}, []),
        ("notes", "cat .env", []),
        ("Bash", {"command": "*** Begin Patch\n+cat .env\n*** End Patch"}, []),
        ("Bash", {"command": "\n *** Begin Patch\n@@\n cat .env\n*** End Patch"}, []),
        ("Bash", {"command": "*** Begin Patch\n*** End Patch", "cmd": "cat .env"}, ENV),
    ],
)
def test_which_arguments_of_a_call_are_commands(tool, arguments, codes, tmp_path):
    assert _reads.shown(tool, arguments, str(tmp_path)) == codes


def test_all_the_commands_of_one_call_share_one_time_limit(tmp_path, monkeypatch):
    clocks = []
    monkeypatch.setattr(_reads, "printed", lambda *a, clock: clocks.append(clock) or [])
    before = time.thread_time()
    assert _reads.shown("Bash", {"command": "cat a", "script": "cat b"}, str(tmp_path)) == []
    assert len(clocks) == 2 and clocks[0] is clocks[1]
    assert 0 <= clocks[0][0] - before - _reads.READ_SECONDS < 1


# --- Files a prompt mentions -------------------------------------------------------------


def _names(prompt, cwd, limit=1000):
    found = _reads.mentioned(prompt, cwd, limit)
    return [(os.path.basename(path), text) for path, text in found]


def test_mentions_are_found_as_claude_code_finds_them(tmp_path):
    (tmp_path / "a.txt").write_text("alpha")
    (tmp_path / "b c.txt").write_text("beta")
    (tmp_path / "d#3").write_text("delta")
    (tmp_path / "dir").mkdir()
    cwd = str(tmp_path)
    alpha = [("a.txt", "alpha")]
    for prompt in (
        "explain @a.txt",
        "@a.txt",
        "see @a.txt, then stop",
        "(really?) @a.txt!)",
        "explain @a.txt#L1-20",
        "explain @a.txt#L3.",
        f"explain @{cwd}/a.txt",
        "explain @dir/../a.txt",
        "@a.txt and again @./a.txt",
        "line one\n@a.txt",
    ):
        assert _names(prompt, cwd) == alpha, prompt
    assert _names('open @"b c.txt" now', cwd) == [("b c.txt", "beta")]
    assert _names("open @d#3", cwd) == [("d#3", "delta")]
    assert _names("@a.txt @d#3", cwd) == [*alpha, ("d#3", "delta")]
    assert _names("@a.txt @./a.txt @d#3", cwd) == [*alpha, ("d#3", "delta")]
    assert _names("@dir @missing.txt @a.txt", cwd) == alpha
    for prompt in ("mail me@a.txt", "@missing.txt", "@dir", "@", "plain", "@a\0b"):
        assert _names(prompt, cwd) == [], prompt


def test_a_mentioned_picture_has_no_text_and_a_long_file_is_cut_past_the_limit(tmp_path):
    (tmp_path / "p.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\xff" * 50)
    (tmp_path / "long.txt").write_text("é" * 50, encoding="utf-8")
    (tmp_path / "bytes.txt").write_bytes(b"ok \xff end")
    assert _names("@p.png", str(tmp_path)) == [("p.png", "")]
    assert _names("@long.txt", str(tmp_path), 10) == [("long.txt", "é" * 11)]
    (tmp_path / "wide.txt").write_text("😀" * 50, encoding="utf-8")
    assert _names("@wide.txt", str(tmp_path), 10) == [("wide.txt", "😀" * 11)]
    assert _names("@bytes.txt", str(tmp_path)) == [("bytes.txt", "ok \ufffd end")]


@pytest.fixture(params=["in a process of its own", "in this process"])
def hook(request, tmp_path, monkeypatch):
    """Run ``guardtrellis hook`` as an app does, and here, where mutation testing sees it."""
    if request.param == "in a process of its own":
        return request.getfixturevalue("run_hook")
    inprocess = request.getfixturevalue("inprocess")
    (tmp_path / "elsewhere").mkdir()  # the app names the folder it works in; ours may differ
    monkeypatch.chdir(tmp_path / "elsewhere")

    def run(host, payload, *extra, event=None):
        status, streams = inprocess(host, payload, *extra, event=event)
        output = streams.stdout.getvalue(), streams.stderr.getvalue()
        return subprocess.CompletedProcess([], status, *output)

    return run


def _prompt(text, cwd):
    payload = load_fixture("claude-code/UserPromptSubmit.json")["payload"]
    return {**payload, "prompt": text, "cwd": str(cwd)}


def test_a_prompt_mentioning_a_file_with_a_secret_is_blocked(hook, tmp_path, env):
    (tmp_path / "notes.txt").write_text(f"token {TOKEN}\n")
    (tmp_path / "fine.txt").write_text("alice.smith@example.org wrote this\n")
    result = hook("claude-code", _prompt("explain @notes.txt", tmp_path))
    answer = json.loads(result.stdout)
    assert answer == {
        "decision": "block",
        "reason": "GuardTrellis blocked this prompt: a file it mentions with @ contains "
        "secret_github_classic (1). Remove the mention, or the sensitive value from the file, "
        "and try again.",
    }
    log = audit_log(env).read_text()
    assert TOKEN not in log + result.stderr.decode() and "notes.txt" not in log
    assert json.loads(log.splitlines()[-1])["kind"] == "file_read_content"
    # An address in a file is not worth a warning on every mention (as for a read of it).
    assert json.loads(hook("claude-code", _prompt("explain @fine.txt", tmp_path)).stdout) == {}
    privacy = hook("claude-code", _prompt("sum up @fine.txt", tmp_path), "--policy", "privacy")
    assert json.loads(privacy.stdout)["decision"] == "block"


def test_a_prompt_mentioning_a_sensitive_file_is_blocked_by_its_path(hook, tmp_path):
    event = _prompt("why does @.env not load?", tmp_path)
    assert json.loads(hook("claude-code", event).stdout) == {}  # nothing there to read
    (tmp_path / ".env").write_text(f"DB_PASSWORD={WEAK}\n")
    answer = json.loads(hook("claude-code", event).stdout)
    assert answer == {
        "decision": "block",
        "reason": "GuardTrellis blocked this prompt: a file it mentions with @ matches a "
        "sensitive-file rule (sensitive_path_env_file (1)). Remove the mention, or write only "
        "the part that is needed.",
    }
    audit = json.loads(hook("claude-code", event, "--policy", "audit").stdout)
    assert "decision" not in audit and "sensitive_path_env_file" in audit["systemMessage"]


def test_a_mentioned_file_too_long_to_scan_blocks_the_prompt(hook, tmp_path):
    (tmp_path / "huge.log").write_text("a " * 600_000)
    answer = json.loads(hook("claude-code", _prompt("@huge.log", tmp_path)).stdout)
    assert answer["decision"] == "block" and "could not check this prompt" in answer["reason"]


# --- Every host --------------------------------------------------------------------------

REASON = (
    "GuardTrellis blocked this {}: it would show a file that matches a sensitive-file rule "
    "(sensitive_path_env_file (1)). Ask the user for the specific value you need instead."
)


def _event(host, command):
    if host == "copilot":
        payload = load_fixture("copilot/preToolUse.json")["payload"]
        return {**payload, "toolName": "bash", "toolArgs": json.dumps({"command": command})}
    if host == "cursor":
        payload = load_fixture("cursor/beforeShellExecution.json")["payload"]
        return {**payload, "command": command}
    payload = load_fixture(f"{host}/PreToolUse.json")["payload"]
    return {**payload, "tool_name": "Bash", "tool_input": {"command": command}}


def _denial(host, answer):
    if host in ("claude-code", "codex"):
        specific = answer.get("hookSpecificOutput", {})
        return specific.get("permissionDecision"), specific.get("permissionDecisionReason")
    if host == "copilot":
        return answer.get("permissionDecision"), answer.get("permissionDecisionReason")
    allowed = answer["permission"] == "allow"
    return (None if allowed else answer["permission"]), answer.get("agent_message")


@pytest.mark.parametrize("host", ["claude-code", "codex", "copilot", "cursor"])
def test_every_host_denies_a_command_that_prints_a_sensitive_file(hook, host, env):
    flag = "preToolUse" if host == "copilot" else None
    subject = "command" if host == "cursor" else "tool call"
    answer = json.loads(hook(host, _event(host, "cat .env"), event=flag).stdout)
    assert _denial(host, answer) == ("deny", REASON.format(subject))
    record = json.loads(audit_log(env).read_text().splitlines()[-1])
    assert record["action"] == "block" and "cat .env" not in json.dumps(record)
    for command in ("ls -la .env", "npm test"):
        answer = json.loads(hook(host, _event(host, command), event=flag).stdout)
        assert _denial(host, answer) == (None, None), command
    answer = hook(host, _event(host, "cat .env"), "--policy", "audit", event=flag).stdout
    assert _denial(host, json.loads(answer))[0] is None


def test_copilots_viewer_is_judged_by_its_path(hook):
    payload = load_fixture("copilot/preToolUse__view.json")["payload"]

    def ask(arguments):
        event = {**payload, "toolArgs": arguments}
        return hook("copilot", event, event="preToolUse")

    answer = json.loads(ask({"path": "/p/.env"}).stdout)
    assert answer["permissionDecision"] == "deny"
    assert "this file read: the path matches" in answer["permissionDecisionReason"]
    assert json.loads(ask({"path": "/p/README.md"}).stdout) == {}
    for broken in ({}, {"path": 3}, "text"):
        result = ask(broken)
        assert result.returncode == 2
        assert json.loads(result.stdout)["permissionDecision"] == "deny"


def test_a_command_too_long_to_read_is_denied(monkeypatch, tmp_path):
    from guardtrellis.hooks import _base

    monkeypatch.setattr(_reads, "READ_SECONDS", -1.0)
    context = _base.Context(
        host="claude-code",
        event="PreToolUse",
        policy="agent-default",
        decide_text=lambda *a, **k: None,
        resolve_classes=lambda classes, **k: "block" if classes == ["scan_error"] else "allow",
        cwd=str(tmp_path),
    )
    verdict = _base.check_reads(context, "Bash", {"command": "cat a"}, event="PreToolUse:Read")
    assert verdict.blocked and verdict.counts() == {"self_protection_budget_exceeded": 1}
    assert (verdict.rule, verdict.classes) == ("self", (("scan_error", 1),))
    assert verdict.action == verdict.wanted == "block"


def test_a_shown_file_is_decided_as_a_sensitive_path(tmp_path):
    from guardtrellis.hooks import _base

    asked = []
    context = _base.Context(
        host="claude-code",
        event="PreToolUse",
        policy="agent-default",
        decide_text=lambda *a, **k: None,
        resolve_classes=lambda classes, **k: asked.append((classes, k)) or "block",
        cwd=str(tmp_path),
    )
    verdict = _base.check_reads(context, "Bash", {"command": "cat .env"}, event="PreToolUse:Read")
    assert [classes for classes, _ in asked] == [["sensitive_path"]]
    assert verdict.classes == (("sensitive_path", 1),) and verdict.rule == "read"
