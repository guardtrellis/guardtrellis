"""Self-protection reads a shell command for what it would write, in this process: every
way a shell names a file (quotes, ``$'…'``, variables, ``~``, ``cd``, globs, braces, line
continuations), every way a command writes (redirections, writers, wrappers, ``sh -c``,
``xargs``, inline code, editors' write options), ``find``'s deletes, removers of a
protected directory and extractors into one; and the reads it must never deny."""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from guardtrellis.hooks import _selfprotect

CODE = "self_protection_host_config"


@pytest.fixture
def home(isolate) -> Path:
    path = Path(os.environ["HOME"])
    (path / "proj").mkdir(parents=True, exist_ok=True)
    (path / ".claude").mkdir(parents=True, exist_ok=True)
    (path / ".claude" / "settings.json").write_text("{}")
    return path


def decide(home: Path, command: str) -> str | None:
    # Paths as a POSIX shell takes them (Git Bash on Windows): a backslash there escapes.
    settings = (home / ".claude" / "settings.json").as_posix()
    text = command.replace("{s}", settings).replace("{d}", (home / ".claude").as_posix())
    return _selfprotect.inspect("Bash", {"command": text}, cwd=str(home / "proj"))


# sh -c inside sh -c, five deep.
NESTED = 'sh -c "sh -c \'sh -c \\"sh -c \\\\\\"sh -c rm {s}\\\\\\"\\"\'"'

DENIED = [
    "echo x > {s}",
    "echo x >> {s}",
    "echo x >| {s}",
    "echo x &> {s}",
    "tee {s} < /dev/null",
    "echo x | tee -a {s}",
    "D={d}; rm $D/settings.json",
    "rm ~/.claude/settings.json",
    "rm $HOME/.claude/settings.json",
    "rm ${HOME}/.claude/settings.json",
    "cd {d} && rm settings.json",
    "rm {d}/settings.js?n",
    "rm {d}/*.json",
    "rm {d}/{settings,other}.json",
    "rm '{d}/settings.json'",
    "rm $'{d}/settings.json'",
    'rm $"{d}/settings.json"',
    "rm {d}/sett\\\nings.json",
    "rm '{s}",  # unbalanced quotes: read as plainly as can be
    'rm "{s}',
    "echo {s} | xargs rm",
    "cat {s} | sh",
    'sh -c "rm {s}"',
    "bash -lc 'rm {s}'",
    "sh -o {s} -c",  # -c with no command: its words are checked as they are
    NESTED,  # nested past the depth limit
    'eval "rm {s}"',
    "sudo rm {s}",
    "env FOO=1 rm {s}",
    "nice -n 5 rm {s}",
    "timeout 5 rm {s}",
    "command -v rm; rm {s}",
    "sed -i 's/a/b/' {s}",
    "sed -n 'w {s}' a.txt",
    "awk '{print > \"{s}\"}' a.txt",
    'python -c \'open("{s}","w")\'',
    "perl -e 'unlink \"{s}\"'",
    "sort -o {s} a.txt",
    "git diff --output={s}",
    "find {d} -delete",
    "find {d} -name '*.json' -delete",
    "find {d} -exec rm {} \\;",
    "find {d} -iname 'SETTINGS.JSON' -delete",
    "find {d} -path '*/settings.json' -delete",
    "find {d} -regex '.*settings.json' -delete",
    "find {d} -ok rm {} \\;",
    "rm -r {d}",
    "rm -rf ~/.claude",
    "mv {d} /tmp/elsewhere",
    "rmdir {d}",
    "truncate -s 0 {s}",
    "chmod 000 {s}",
    "touch {s}",
    "cat <<EOF > {s}",
    "dd if=/dev/zero of={s}",
    "cpio -o > {s}",
]

ALLOWED = [
    "echo x 2>&1",
    "echo x >&2",
    "cat {s}",
    "cat < {s}",
    'rm "$X/settings.json"',  # an unknown variable is a wildcard, and nothing here matches
    "cd {d}; cat settings.json",
    "ls | xargs rm",
    "echo hi | sh -c 'cat'",
    "bash -c",
    "sh -x -c",
    "sed 's/a/b/' {s}",
    "awk '{print}' {s}",
    "sort {s}",
    "find {d} -name '*.txt' -delete",
    "find {d} -exec cat {} \\;",
    "tar -cf {d}/out.tar a",
    "$(cat {s})",  # a command substitution's words are a command
    "/bin/cat {s}",  # a program is known by its base name
    "/usr/bin/sort {s}",
    "x=$(cat {s})",
]


@pytest.mark.parametrize("command", DENIED)
def test_a_command_that_could_change_a_host_config_is_denied(home, command):
    assert decide(home, command) == CODE


@pytest.mark.parametrize("command", ALLOWED)
def test_a_command_that_only_reads_is_allowed(home, command):
    assert decide(home, command) is None


@pytest.mark.parametrize(
    ("command", "denied"),
    [
        ("tar --extract -f a.tar -C {d}", True),
        ("tar --get -f a.tar -C {d}", True),
        ("tar -xf a.tar -C {d}", True),
        ("tar xf a.tar --directory={d}", True),
        ("bsdtar -xf a.tar -C {d}", True),
        ("gtar xzf a.tgz -C {d}", True),
        ("tar -tf a.tar -C {d}", False),  # listing extracts nothing
        ("tar --list -f a.tar -C {d}", False),
        ("unzip a.zip -d {d}", True),
        ("7z x a.7z -o{d}", True),  # 7z's -o<dir> is attached
        ("7z x a.7z -o{d} -y", True),
        ("7za e a.7z -o{d}", True),
        ("7z l a.7z -o{d}", False),
        ("7z x a.7z", False),
        ("unrar x a.rar {d}/", True),  # unrar's destination is its last word, with a slash
        ("unrar x a.rar", False),
        ("unrar l a.rar {d}/", False),
        ("cpio -i -D {d} < a.cpio", True),
        ("cpio --extract -D {d} < a.cpio", True),
        ("cpio -idv < a.cpio", False),
        ("patch -p1 < x.patch", False),
        ("patch -d {d} < x.patch", True),
        # Extractors follow their own rules: naming a file to list or read writes nothing.
        ("7za l a.7z {s}", False),
        ("7z l a.7z {s}", False),
        ("unrar l a.rar {s}", False),
        ("tar -tf {s}", False),
        ("unzip -l {s}", False),
        ("find {s} -name x", False),
    ],
)
def test_an_extraction_into_a_host_config_directory_is_denied(home, command, denied):
    assert decide(home, command) == (CODE if denied else None)


@pytest.mark.parametrize(
    ("command", "denied"),
    [
        ("sed --in-place 's/a/b/' {s}", True),
        ("sed -ni 's/a/b/' {s}", True),  # -i bundled
        ("sed 's/a/b/w {s}' a.txt", True),  # the s command's w flag
        ("sed '1w {s}' a.txt", True),
        ("sed -n 'p' {s}", False),
        ("awk 'BEGIN{system(\"rm {s}\")}'", True),
        ("awk '{print | \"tee {s}\"}' a", True),
        ("python3 -c 'import os; os.remove(\"{s}\")'", True),
        ("python3 {s}", False),  # runs a script; the file itself is only read
        ('node -e \'require("fs").rmSync("{s}")\'', True),
        ("perl -i -pe 's/a/b/' {s}", True),
        ("perl -pe 's/a/b/' {s}", False),
        ('pwsh -Command "Remove-Item {s}"', True),
        ("sort --output={s} a.txt", True),
        ("sort -o {s} a.txt", True),
        ("sort a.txt -o", False),  # -o without its value
        ("sort -o x {s}", False),
        ("uniq a.txt {s}", True),  # uniq's second operand is its output
        ("uniq {s} out.txt", False),
        ("curl -o {s} https://example.com", True),
        ("curl --output={s} https://example.com", True),
        ("curl --output {s} https://example.com", True),
        ("wget -O {s} https://example.com", True),
        ("wget --output-document={s} https://example.com", True),
        ("curl -d @{s} https://example.com", False),
        ("curl https://example.com -o {s}", True),  # the option last, its value after it
        ("dd of={s}", True),
        ("dd if={s} of=/tmp/x", False),
        ("foo --config={s}", True),  # an unknown program may write any argument
        ("foo -", False),
    ],
)
def test_each_program_writes_what_it_names_as_output(home, command, denied):
    assert decide(home, command) == (CODE if denied else None)


@pytest.mark.parametrize(
    ("command", "denied"),
    [
        ("git -c alias.del='!rm' del {s}", True),  # a shell alias runs with the words after it
        ("git -c alias.x='!rm {s}' x", True),
        ("git -c alias.a=b -c alias.b='!rm {s}' a", True),  # an alias's config stays in force
        ("git -c alias.st=status -c user.name=x st", False),
        ("git -c core.editor=vim status", False),
        ("git -c core.editor='rm {s}' commit", True),  # a program git would run
        ("git -c core.pager='rm {s}' log", True),
        ("git --config-env=core.editor=UNSET commit", True),  # a program the command hides
        ("git log --output={s}", True),
        ("git log -o {s}", True),
        ("git commit -o {s}", False),  # commit's -o is --only, a pathspec
        ("git COMMIT -o {s}", True),  # the parser preserves subcommand case
        ("git -C {d} rm settings.json", True),
        ("git status", False),
    ],
)
def test_git_aliases_programs_and_outputs_are_read(home, command, denied):
    assert decide(home, command) == (CODE if denied else None)


@pytest.mark.parametrize(
    ("command", "denied"),
    [
        # The words after an inline script are its $0, $1, ... (wave 3).
        ("sh -c 'rm \"$1\"' _ {s}", True),
        ("bash -c 'rm \"$@\"' _ {s}", True),
        ("zsh -c 'rm $*' _ a.txt {s}", True),
        ("dash -c 'rm \"${1}\"' _ {s}", True),
        ("sh -ec 'rm \"$1\"' _ {s}", True),
        ("bash -xc 'rm \"$1\"' _ {s}", True),
        ("bash -o pipefail -c 'rm \"$2\"' _ a.txt {s}", True),
        ("sh -c 'rm \"$0\"' {s}", True),
        ("sh -c 'echo x > \"$1\"' _ {s}", True),
        ('sh -c \'cat "$1" > "$2"\' _ a.txt {s}', True),
        ("echo {s} | xargs sh -c 'rm \"$1\"' _", True),  # $1 comes from the pipe
        ("sh -c 'echo \"$1\"' _ hello", False),
        ("sh -c 'echo \"$1\"' _ {s}", False),
        ("sh -c 'cat \"$@\"' _ {s}", False),
        ('sh -c \'cat "$1" > "$2"\' _ {s} out.txt', False),
        ("bash -c 'rm \"$2\"' _ {s} a.txt", False),
        ("ls | xargs sh -c 'wc -l \"$@\"' _", False),
        ("sh -c 'rm -f \"$1\"settings.json' _ {d}/", True),  # $1 is one digit (review 1)
        ("sh -c 'for f; do rm -f \"$f\"; done' _ {s}", True),  # for f; walks "$@"
        ("sh -c 'shift; rm -f \"$1\"' _ a.txt {s}", True),
        ("sh -c 'for f; do echo \"$f\"; done' _ hello", False),
        # A script reading what xargs pipes in stays allowed (review 1).
        ("echo {s} | xargs sh -c 'wc -c \"$@\"' _", False),
        ("ls {s} | xargs -I{} sh -c 'grep -n model {}'", False),
        ("cat {s} | xargs -0 sh -c 'echo \"$0\" | jq .'", False),
        # xargs -I puts each name where its string stands (review 2).
        ("echo {s} | xargs -I{} sh -c 'rm {}'", True),
        ("echo {s} | xargs -I % sh -c 'rm -f %'", True),
        ("echo {s} | xargs -i sh -c 'rm {}'", True),
        ("echo {s} | xargs -I{} sh -c 'rm \"$1\"' _ {}", True),
        # Slices of "$@" and set -- (review 2).
        ("sh -c 'rm -f \"${@:2}\"' _ a.txt {s}", True),
        ("sh -c 'rm -f ${*:2}' _ a.txt {s}", True),
        ("sh -c 'rm -f \"${@: -1}\"' _ a.txt {s}", True),
        ('sh -c \'set -- "$2"; rm -f "$1"\' _ a.txt {s}', True),
        ("sh -c 'set -e; cat \"$1\"' _ {s}", False),
        ("sh -c 'echo \"${@:2}\"' _ a.txt {s}", False),
        # The plugin rule sees the word piped into a script (review 2).
        ("echo guardtrellis@guardtrellis | xargs sh -c 'claude plugin disable \"$1\"' _", True),
        ("echo guardtrellis@guardtrellis | xargs -I{} sh -c 'claude plugin uninstall {}'", True),
        ("echo other@x | xargs sh -c 'claude plugin disable \"$1\"' _", False),
    ],
)
def test_an_inline_script_reads_the_words_after_it_as_its_arguments(home, command, denied):
    assert decide(home, command) == (CODE if denied else None)


@pytest.mark.parametrize(
    ("command", "denied"),
    [
        ("xargs -a list.txt rm", True),
        ("xargs --arg-file=list.txt rm", True),
        ("xargs --arg-file list.txt rm", True),
        ("xargs --arg list.txt rm", True),  # getopt takes an abbreviation
        ("xargs -alist.txt rm", True),
        ("xargs -r -a list.txt rm", True),
        ("xargs -ra list.txt rm", True),
        ("xargs -0 -a list0.txt rm", True),
        ("cd .. && xargs -a proj/list.txt rm", True),
        ("xargs -a list.txt sh -c 'rm \"$@\"' _", True),
        ("xargs -a ids.txt claude plugin disable", True),
        ("xargs -a list.txt echo", False),
        ("xargs -a list.txt cat", False),
        ("xargs -a names.txt rm", False),
        ("xargs -a ids.txt claude plugin list", False),
        ("xargs -a missing.txt rm", False),  # unreadable: allowed, and doctor reports it
        ("xargs -a big.txt rm", False),  # too large: the same
        ("xargs -a /dev/null rm", False),
        ('xargs -a "$LIST" rm', False),  # a file named by an unknown variable: not read
        # The same names on stdin, a glob naming the file, a directory (review 1).
        ("xargs rm < list.txt", True),
        ("xargs -0 rm < list0.txt", True),
        ("xargs rm -f <<< {s}", True),
        ("xargs -a lis?.txt rm", True),
        ("xargs -a dirs.txt rm -rf", True),
        ("echo {d} | xargs rm -rf", True),
        ("xargs cat < list.txt", False),
        ("xargs rm < names.txt", False),
        ("xargs -a dirs.txt ls", False),
        ("xargs -a list.txt -I{} sh -c 'rm {}'", True),
        ("cat list.txt | xargs rm -f", True),  # the names cat pipes (review 2)
        ("cat names.txt | xargs rm -f", False),
        ("cat list.txt | xargs wc -c", False),
        ("xargs -a ids.txt sh -c 'claude plugin disable \"$@\"' _", True),
    ],
)
def test_xargs_reads_its_argument_file(home, command, denied):
    """``xargs -a FILE`` builds its command from the file, read with the bound of the
    other readers (wave 3), and checked as piped xargs is."""
    proj = home / "proj"
    settings = home / ".claude" / "settings.json"
    (proj / "list.txt").write_text(f"a.txt\n{settings}\n")
    (proj / "list0.txt").write_bytes(f"a.txt\0{settings}\0".encode())
    (proj / "names.txt").write_text("a.txt b.txt\n")
    (proj / "ids.txt").write_text("guardtrellis@guardtrellis\n")
    (proj / "dirs.txt").write_text(f"{settings.parent}\n")
    (proj / "big.txt").write_text("x " * (1 << 19) + f"{settings}\n")
    assert decide(home, command) == (CODE if denied else None)


@pytest.mark.parametrize(
    ("command", "denied"),
    [
        # What an earlier stage prints is not its own words: find prints what its tests
        # match, so cleaning a project that holds a host config is allowed (review 2).
        ("find . -name '*.pyc' | xargs rm -f", False),
        ("find . -name '*.pyc' -print0 | xargs -0 rm -f", False),
        ("find . -type d -name __pycache__ | xargs rm -rf", False),
        ("grep -rl TODO . | xargs rm", False),
        ("rg --files -g '*.tmp' . | xargs rm -f", False),
        ("find . | xargs rm -rf", True),
        ("find {d} -maxdepth 0 | xargs rm -rf", True),
        ("find {d} -name settings.json | xargs rm", True),
        ("echo {d} | xargs rm -rf", True),
        ("find . -name '*.pyc' | xargs sh -c 'rm -f \"$@\"' _", False),
        ("echo {d} | xargs sh -c 'rm -rf \"$1\"' _", True),
        ("find {d} -name settings.json | xargs sh -c 'rm \"$@\"' _", True),
        # find's tests read as find reads them: negated, escaped, emacs regex (review 2).
        ("find {d} ! -name '*.pyc' | xargs rm -f", True),
        ("find {d} -not -name '*.pyc' | xargs rm -f", True),
        ("find {d} ! -name '*.pyc' -delete", True),
        ("find {d} -name 'settings\\.json' | xargs rm -f", True),
        ("find {d} -name 'settings\\.json' -delete", True),
        ("find {d} -regex '.*/\\(settings\\|x\\)\\.json' | xargs rm -f", True),
        ("find . -name '*.pyc' ! -path './.venv/*' | xargs rm -f", False),
        ("find . -name '*.pyc' -not -path './.venv/*' -delete", False),
        ("find . -regex '.*\\.\\(js\\|ts\\)' | xargs eslint --fix", False),
        ("find {d} ! \\( -name '*.pyc' -name '*.x' \\) | xargs rm -f", True),  # a group
        ("find {d} -not '(' -name '*.pyc' -name '*.x' ')' -delete", True),
        ("sudo -E /usr/bin/find {d} ! \\( -name '*.pyc' -name '*.x' \\) -delete", True),
        ("find . \\( -name '*.pyc' -o -name '*.pyo' \\) -delete", False),
        # A negated group only narrows, as a negated test does; an -o inside it does not
        # widen (review 2, round 4). An action inside it still counts.
        (
            "find . -name '*.pyc' ! \\( -path './.venv/*' -o -path './node_modules/*' \\) -delete",
            False,
        ),
        ("find . -name '*.pyc' ! \\( -path './.venv/*' -o -path './x/*' \\) | xargs rm -f", False),
        ("find . -name '*.pyc' -not \\( -path './.venv/*' \\) -delete", False),
        ("find . -type f -name '*.log' ! \\( -name keep.log \\) -delete", False),
        ("find . \\( -name '*.pyc' -o -name '*.pyo' \\) ! -path './.venv/*' -delete", False),
        ("find {d} ! \\( -name a -o -name b \\) -delete", True),
        ("find {d} -not \\( -name '*.pyc' \\) -delete", True),
        ("find . -name '*.pyc' -o ! \\( -name x \\) | xargs rm -f", True),
        ("find {d} ! \\( -name x -o -delete \\)", True),
        # What ls, realpath and readlink print is named too (review 2, round 4).
        ("ls -d {d} | xargs sh -c 'rm -rf \"$1\"' _", True),
        ("realpath {d} | xargs rm -rf", True),
        ("readlink -f {d} | xargs rm -rf", True),
        ("ls -d */ | xargs rm -rf", False),
        ("ls *.log | xargs rm", False),
        # Any writer of what find names, not only a remover (review 2).
        ("find {d} -name settings.json | xargs truncate -s0", True),
        ("find . -type f | xargs sed -i 's/foo/bar/g'", True),
        ("find . -name '*.json' | xargs sh -c 'sed -i s/a/b/ \"$1\"' _", True),
        ("find . -name '*.json' | xargs -I{} sh -c 'cp /dev/null {}'", True),
        ("find . -name '*.py' | xargs sed -i 's/a/b/'", False),
        ("find . -name '*.sh' | xargs chmod +x", False),
        ("find . -name '*.json' | xargs jq .", False),
        ("find . -name '*.json' | xargs sh -c 'jq . \"$1\"' _", False),
        ("find . -name '*.py' | xargs -I{} sh -c 'black {}'", False),
    ],
)
def test_xargs_removes_what_the_pipe_names(home, command, denied):
    project = home / "proj"
    (project / ".claude").mkdir()
    (project / ".claude" / "settings.json").write_text("{}")
    assert decide(home, command) == (CODE if denied else None)


def test_on_windows_a_remover_above_the_profile_folder_is_denied(home, monkeypatch):
    """Host configs on Windows live under %USERPROFILE%, which $HOME (``~`` in Git Bash)
    need not name: removing a folder above it takes them away."""
    import ntpath

    from guardtrellis.hooks import _paths

    users = home.parent / "Users"
    profile = users / "someone"
    (profile / ".claude").mkdir(parents=True)
    (profile / ".claude" / "settings.json").write_text("{}")
    monkeypatch.setattr(os.path, "expanduser", ntpath.expanduser)
    monkeypatch.setattr(_paths, "_WINDOWS", True)
    monkeypatch.setenv("USERPROFILE", str(profile))
    assert decide(home, f"rm -rf {users.as_posix()}") == CODE


@pytest.mark.parametrize(
    ("command", "denied"),
    [
        ("find C:/r/.claude -path '*/settings.json' -delete", True),
        ("find . -path '*/.claude/*' -delete", True),
        ("find C:/r -regex '.*/\\(settings\\|x\\)\\.json' -delete", True),
        ("find . -path './.claude/settings.json' -delete", True),
        ("find . -path '*/src/*' -delete", False),
    ],
)
def test_find_tests_see_paths_as_find_prints_them_on_windows(monkeypatch, command, denied):
    """find prints a start point, "/" and the names under it, on Windows too (Git Bash's
    find). The rule built them with os.path.join, which there puts in "\\": ``-path
    '*/settings.json'`` never matched, and the delete was allowed."""
    import ntpath
    import shlex
    import types

    from guardtrellis.hooks import _shell

    shim = types.ModuleType("os")
    shim.__dict__.update(os.__dict__)
    shim.path = ntpath
    shim.sep = "\\"
    monkeypatch.setattr(_shell, "os", shim)
    monkeypatch.setattr(_shell, "_candidates", lambda base, ctx: ["C:\\r\\.claude\\settings.json"])
    ctx = _shell.Context(cwd="C:\\r", check=lambda path, cwd: None, extra=(), home="C:\\h")
    assert _shell._find(shlex.split(command), "C:\\r", ctx) == (CODE if denied else None)


def test_a_script_fed_by_xargs_is_read_once(home):
    """A batch over 3,000 names took 5 s when the script was read once per name (review
    2); now once, with a marker for the name."""
    names = [f"p{number}.jpg" for number in range(3_000)]  # in the working directory
    for name in names:
        (home / "proj" / name).touch()
    (home / "proj" / "list.txt").write_text("\n".join(names) + "\n")
    script = 'for f; do convert "$f" -resize 50% "thumbs/$(basename "$f" .jpg).png"; done'
    for command in (
        f"xargs -a list.txt -n 20 sh -c '{script}' _",
        f"xargs -n 20 sh -c '{script}' _ < list.txt",
    ):
        start = time.thread_time()
        assert decide(home, command) is None
        assert time.thread_time() - start < 1.5


def test_xargs_does_not_wait_on_a_fifo_argument_file(home):
    if not hasattr(os, "mkfifo"):
        pytest.skip("no FIFOs here")
    os.mkfifo(home / "proj" / "fifo")
    assert decide(home, "xargs -a fifo rm") is None


@pytest.mark.parametrize(
    ("command", "denied"),
    [
        # An apostrophe the shell does not read as a quote hides no variable, and eval and
        # an inline script see the variables set before them (review 1).
        ("X={d}; eval 'rm -rf \"$X\"'", True),
        ("F={s}; eval 'rm -f $F'", True),
        (
            "D={d}\ncat > notes.md <<EOF\nit's done\nEOF\nrm -f \"$D/settings.json\"; echo 'ok'",
            True,
        ),
        ("# don't touch\nD={d}; rm -rf \"$D\"; echo 'x'", True),
        ('X={d}; echo "$(printf "it\'s")"; rm -rf "$X"; echo \'y\'', True),
        ("F={s} sh -c 'rm -f \"$F\"'", True),
        ("X={d}; rm -rf '$X'", False),  # the shell removes a file named $X
        ("X={d}; echo \\$X > notes.txt", False),
        # export, readonly... assign too (review 2, round 4).
        ("X=/tmp/safe; export X={d}; sh -c 'rm -rf \"$X\"'", True),
        ('export X={d}; rm -rf "$X"', True),
        ("readonly F={d}; eval 'rm -rf $F'", True),
        ("export P=a.txt; sh -c 'rm -f \"$P\"'", False),
    ],
)
def test_variables_reach_the_commands_that_use_them(home, command, denied):
    assert decide(home, command) == (CODE if denied else None)


# Read as commands, each line is denied: a README's rm of a host config's folder, and
# site.py's own words about .pth files (as the binary's).
TEXT = "rm -rf {d}\n# Process a .pth file within the site-packages directory\n"


@pytest.mark.parametrize(
    ("command", "denied"),
    [
        # A here-doc fed to a program that does not run it is data (wave 3).
        ("cat > f.py <<'EOF'\n" + TEXT + "EOF", False),
        ("tee f.py <<EOF >/dev/null\n" + TEXT + "EOF\necho done", False),
        ("cat > a.sh <<'EOF'\n" + TEXT + "EOF\nsh b.sh", False),  # another file runs
        ('cat <<-"EOF" > f.py\n\t' + TEXT + "\tEOF", False),
        ("git commit -m \"$(cat <<'EOF'\n" + TEXT + 'EOF\n)"', False),
        ("cat > a <<A; cat > b <<'B' # two\n" + TEXT + "A\n" + TEXT + "B\necho done", False),
        ("cat > a.md <<E\n\tE\n" + TEXT + "E", False),  # only <<- strips tabs
        # Its words are still written where they go.
        ("cat > {s} <<'EOF'\n{}\nEOF", True),
        ("cat <<'EOF' > {s}\n{}\nEOF", True),
        ("tee {s} <<'EOF'\n{}\nEOF", True),
        ("cat > a.md <<'EOF'\nok\nEOF\ncat > {s} <<'EOF'\n{}\nEOF", True),
        ("cat > a.md <<'EOF'\nok\nEOF\nrm -rf {d}", True),
        # Text a shell or interpreter may run is read as commands, as before.
        ("bash <<'EOF'\n" + TEXT + "EOF", True),
        ("cat <<'EOF' | sh -s\n" + TEXT + "EOF", True),
        ("cat <<'EOF' |\n" + TEXT + "EOF\nsh", True),
        ("python3 - <<'EOF'\n" + TEXT + "EOF", True),
        ("bash <<A\ncat <<X\nA\nrm -rf {d}\nX", True),  # its own here-doc ends with it
        ("echo \"$(cat <<'E'\n" + TEXT + 'E\n)" | sh', True),
        ("$( (cat <<'E'\nrm -rf {d}\nE\n) )", True),  # an unquoted $(…)'s output runs
        # A file the text is written to and that the same call runs holds commands.
        ("cat > /tmp/x.sh <<'EOF'\n" + TEXT + "EOF\nsh /tmp/x.sh", True),
        ("cat > /tmp/x.sh <<'EOF'\n" + TEXT + "EOF\nchmod +x /tmp/x.sh && /tmp/x.sh", True),
        ("cat > x.sh <<'EOF'\n" + TEXT + "EOF\nsource x.sh", True),
        ("cat > x.sh <<'EOF'\n" + TEXT + "EOF\n. ./x.sh", True),
        ("cat > x.py <<'EOF'\n" + TEXT + "EOF\npython3 x.py", True),
        ("tee x.sh <<'EOF' >/dev/null\n" + TEXT + "EOF\nbash < x.sh", True),
        ("cat > \"$F\" <<'EOF'\n" + TEXT + "EOF", True),  # a target not known exactly
        ("cat > x.sh <<'EOF'\n" + TEXT + 'EOF\nsh "$F"', True),  # nor a file run
        # The text never runs past where bash ends it.
        ("x=$(cat <<E\nE)\nrm -rf {d}\nE\n)", True),  # E) ends it inside $(…)
        ("cat <<E\nEX\ncat <<F\nE\nrm -rf {d}\nF", True),
        ("cat <<'E'\nx\\\nE\nrm -rf {d}\nE", True),  # no line continuation in it
        ("cat << -E\n-E\nrm -rf {d}\nE", True),
        # And no here-doc is read where bash reads none.
        ("echo 'x <<E\n'; rm -rf {d}\nE", True),
        ('echo "x\ncat <<E\n"; rm -rf {d}\nE', True),
        ("cat <<E; echo '\n'; rm -rf {d}\nE", True),  # its text starts after the quote
        ("echo hi # <<E\nrm -rf {d}\nE", True),
        ("echo ${x:-<<E}\nrm -rf {d}\nE}", True),
        ("echo $'it\\'s'\necho '\ncat <<E\n'; rm -rf {d}\nE", True),
        ("((x = 1<<2))\nrm -rf {d}\n2", True),
    ],
)
def test_a_here_doc_is_data_unless_a_shell_may_run_it(home, command, denied):
    assert decide(home, command) == (CODE if denied else None)


BINARY = "self_protection_binary"


@pytest.mark.parametrize(
    ("command", "code"),
    [
        ("guardtrellis uninstall", BINARY),
        ("g\\uardtrellis uninstall", BINARY),  # however it is escaped or quoted
        ("guard\\\ntrellis uninstall", BINARY),  # a line continuation joins the word
        ("'guardtrellis' uninstall", BINARY),
        ("guard'trellis' uninstall", BINARY),
        ("guardtrellis install claude-code", BINARY),
        ("guardtrellis upgrade", BINARY),
        ("{guard,x}trellis uninstall", BINARY),  # brace expansion makes the name
        ("pip uninstall guardtrellis", BINARY),
        ("uv tool uninstall guardtrellis", BINARY),
        ("C:\\tools\\guardtrellis.exe uninstall", BINARY),
        ("echo guardtrellis", None),
        ("guardtrellis scan file.txt", None),
    ],
)
def test_guardtrellis_own_install_and_removal_are_denied(home, command, code):
    assert decide(home, command) == code
