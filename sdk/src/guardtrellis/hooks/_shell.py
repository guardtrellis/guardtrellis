"""Shell commands, read for what they would write (self-protection; see ``_selfprotect``).

Precision first: a command is denied only when it could change a protected location, and
reads are never denied. The command is tokenized as a shell does (quotes, ``$'…'`` and
``$"…"``, redirections, pipelines, ``;``/``&&``/``||``), ``cd`` is followed, known
variables (``D=.claude; … $D``) are substituted, and an unknown ``$X`` inside a word is
read as a wildcard. Then:

- **Writes** are what writers name: redirection targets; every argument of a writer
  (``rm``, ``mv``, ``cp``, ``ln``, ``tee``, ``dd of=``, editors, any program not known to
  only read); ``sed -i`` and sed's ``w``; awk with ``system`` or output redirection;
  inline code (``python -c``, ``perl -e``…); ``sort -o``; ``git … --output``; and every
  word of a pipeline that feeds ``xargs`` or a shell. A destination directory counts as
  the file copied into it. A target is protected when it is, or resolves to, a protected
  path; a glob (or a wildcarded ``$X``) is expanded on disk (with ``shopt -s dotglob`` or
  ``GLOBIGNORE`` making ``*`` match dot names). A remover (``rm -r``, ``mv``…) of a
  directory that holds a protected file is denied too.
- **find** is denied with ``-delete``, or ``-exec``/``-ok`` of a writer, when its
  ``-name``/``-path``/``-regex`` tests (or none) could match a protected file under its
  start paths.
- **git** is touched only in a repository holding a host config file GuardTrellis wrote
  (marked by its entries). Then ``checkout -f``, ``switch -f``, ``reset --hard``,
  ``stash``, ``read-tree -u`` and ``checkout``/``restore`` with a pathspec that matches it
  (``.``, ``:/``, pathspec magic, globs such as ``*.json``) are denied when the file is
  tracked; ``clean`` when it is untracked; ``rm``/``mv`` when named; ``apply``/``am`` when
  the patch touches it.
- **Extraction** (tar, unzip, patch…) is denied when it targets a protected directory or
  when the archive or patch, read here, would write a protected path.
"""

from __future__ import annotations

import fnmatch
import glob as globbing
import os
import re
import shlex
import stat
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field

from . import _paths

Check = Callable[[str, str | None], str | None]

# Programs that only read (or only change the shell's state); naming a protected file
# with them is fine. Anything else is treated as able to write its arguments.
READERS = frozenset(
    {
        "cat", "less", "more", "head", "tail", "wc", "stat", "file", "ls", "dir", "tree",
        "du", "df", "diff", "cmp", "grep", "egrep", "fgrep", "rg", "ag", "ack", "jq", "bat",
        "readlink", "realpath", "basename", "dirname", "md5sum", "sha1sum", "sha256sum",
        "shasum", "cksum", "od", "hexdump", "strings", "nl", "column", "cut", "tr", "fold",
        "echo", "printf", "test", "[", "[[", "pwd", "which", "type", "whereis", "cd",
        "pushd", "popd", "source", ".", "true", "false", "sleep", "date", "export", "shopt",
        "set", "unset", "alias", "history", "whoami", "id", "uname", "hostname", "env",
        "printenv", "get-content", "select-string", "test-path", "get-childitem", "gc",
        "findstr", "where", "zcat", "zless",
    }
)  # fmt: skip
# Commands that run the rest of their words as a command.
WRAPPERS = frozenset(
    {"sudo", "doas", "env", "command", "builtin", "exec", "nohup", "time", "nice",
     "ionice", "stdbuf", "busybox", "toybox", "then", "do", "else", "!"}
)  # fmt: skip
SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish", "ash"})
INTERPRETERS = frozenset(
    {"python", "python2", "python3", "perl", "ruby", "node", "nodejs", "deno", "bun", "php",
     "lua", "osascript", "pwsh", "powershell", "awk", "gawk", "mawk", "nawk", "jshell"}
)  # fmt: skip
_INLINE = frozenset({"-c", "-e", "-E", "-r", "--eval", "-command", "-Command", "-x"})
REMOVERS = frozenset(
    {"rm", "rmdir", "unlink", "mv", "rsync", "shred", "trash", "trash-put", "remove-item",
     "del", "erase", "rd", "move-item", "move", "ri", "rimraf"}
)  # fmt: skip
_COPIERS = frozenset({"cp", "mv", "ln", "install", "rsync", "copy-item", "move-item", "copy"})
_EXTRACTORS = frozenset({"tar", "bsdtar", "gtar", "unzip", "7z", "7za", "unrar", "cpio", "patch"})
_GLOB = re.compile(r"[*?\[]")
_WILD = "\x00"  # stands for an unknown expansion while words are assembled
_VAR = re.compile(r"\$\{(\w+)[^}]*\}|\$(\w+)")
_ASSIGNMENT = re.compile(r"([A-Za-z_]\w*)=(.*)\Z", re.S)
_SPLIT_CODE = re.compile(r"[\s'\"(),;{}\[\]+|&<>`]+")

# Host config files GuardTrellis writes in a project (marked by its entries).
_PROJECT_FILES = (
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".cursor/hooks.json",
    ".codex/hooks.json",
    ".cursorignore",
)
# Locations whose files the agent hosts read, for "is anything protected under here".
_KNOWN_FILES = (
    *_PROJECT_FILES,
    ".codex/config.toml",
    ".guardtrellis.toml",
    ".copilot/hooks/guardtrellis.json",
    ".config/guardtrellis/config.toml",
)
_CONFIG_DIRS = (".claude", ".cursor", ".codex", ".copilot", ".github/hooks", ".config/guardtrellis")


@dataclass
class Stage:
    words: list[str] = field(default_factory=list)
    writes: list[str] = field(default_factory=list)
    inputs: list[str] = field(default_factory=list)
    cwd: str = ""


@dataclass
class Context:
    cwd: str
    check: Check
    extra: Sequence[str]
    home: str
    env: dict[str, str] = field(default_factory=dict)
    dotglob: bool = False


# --- Tokens -------------------------------------------------------------------------------


def _ansi(body: str) -> str:
    try:
        return body.encode("latin-1", "backslashreplace").decode("unicode_escape")
    except (UnicodeDecodeError, ValueError):
        return body


def _prepare(command: str) -> str:
    """``$'…'`` becomes its quoted content, ``$"…"`` a plain quote, line continuations go."""
    text = command.replace("\\\n", " ")
    text = re.sub(r"\$'((?:[^'\\]|\\.)*)'", lambda m: shlex.quote(_ansi(m.group(1))), text)
    return text.replace('$"', '"')


def _tokens(line: str) -> list[str]:
    lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        return list(lexer)
    except ValueError:
        # Unbalanced quotes: the shell would refuse it too, but read it as plainly as can be.
        cleaned = line.replace("'", " ").replace('"', " ")
        return re.findall(r"[;&|<>()]+|[^\s;&|<>()]+", cleaned)


_SEPARATORS = frozenset({";", "&&", "||", "&", ";;", "|&", ";&"})
_REDIRECTS = frozenset({">", ">>", ">|", "&>", "&>>", "<>"})
_INPUTS = frozenset({"<", "<<", "<<<", "<&"})


def _pipelines(command: str) -> list[list[Stage]]:
    """The command as pipelines of stages, with redirections pulled out."""
    pipelines: list[list[Stage]] = []
    for line in _prepare(command).split("\n"):
        pipeline: list[Stage] = [Stage()]
        tokens = _tokens(line)
        index = 0
        while index < len(tokens):
            token = tokens[index].replace("`", "")
            index += 1
            if token in _SEPARATORS:
                pipelines.append(pipeline)
                pipeline = [Stage()]
            elif token == "|":
                pipeline.append(Stage())
            elif token in _REDIRECTS or token == ">&":
                if index < len(tokens):
                    target = tokens[index]
                    index += 1
                    if not (token == ">&" and (target.isdigit() or target == "-")):
                        pipeline[-1].writes.append(target)
            elif token in _INPUTS:
                if index < len(tokens):
                    pipeline[-1].inputs.append(tokens[index])
                    index += 1
            elif token in ("(", ")", "$", "$(", "{", "}"):
                continue
            elif token:
                pipeline[-1].words.append(token.removeprefix("$("))
        pipelines.append(pipeline)
    return [[stage for stage in p if stage.words or stage.writes] for p in pipelines if p]


# --- Words --------------------------------------------------------------------------------


def _expand(word: str, ctx: Context) -> str:
    """``word`` with ``~``, ``$HOME`` and known variables expanded; unknown ones wild."""
    if word == "~" or word.startswith("~/"):
        word = ctx.home + word[1:]

    def value(match: re.Match[str]) -> str:
        name = match.group(1) or match.group(2)
        if name == "HOME":
            return ctx.home
        return ctx.env.get(name, _WILD)

    return _VAR.sub(value, word)


_BRACE = re.compile(r"\{([^{}]*,[^{}]*)\}")


def _braces(word: str, limit: int = 64) -> list[str]:
    """Bash brace expansion (``.{claude,x}`` is ``.claude`` and ``.x``)."""
    found = [word]
    while any(_BRACE.search(item) for item in found) and len(found) < limit:
        out: list[str] = []
        for item in found:
            match = _BRACE.search(item)
            if match is None:
                out.append(item)
                continue
            for choice in match.group(1).split(","):
                out.append(item[: match.start()] + choice + item[match.end() :])
        found = out
    return found[:limit]


def _basename(word: str) -> str:
    name = word.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].casefold()
    return name[:-4] if name.endswith(".exe") else name


def _absolute(word: str, cwd: str) -> str:
    return os.path.normpath(os.path.join(cwd, word))


def _matches(word: str, cwd: str, ctx: Context) -> list[str]:
    """What a word names on disk: itself, or its glob (or wildcard) expansion."""
    wild = _WILD in word
    pattern = word.replace(_WILD, "*")
    if not (wild or _GLOB.search(pattern)):
        return [word]
    hidden = ctx.dotglob or wild
    try:
        found = globbing.glob(_absolute(pattern, cwd), include_hidden=hidden)
    except (OSError, ValueError, re.error):
        return []
    return found[:2000]


def _hit(word: str, cwd: str, ctx: Context) -> str | None:
    """The code when writing ``word`` (expanded) would change a protected location."""
    for item in _matches(word, cwd, ctx):
        if _WILD in item:
            continue
        code = ctx.check(item, cwd)
        if code:
            return code
    return None


def _candidates(start: str, ctx: Context) -> list[str]:
    """Existing protected files and GuardTrellis's own locations under ``start``."""
    roots = {start}
    root = repo_root(start)
    if root:
        roots.add(root)
    roots.add(ctx.home)
    found: list[str] = []
    for base in roots:
        for relative in _KNOWN_FILES:
            path = os.path.join(base, relative)
            if os.path.lexists(path):
                found.append(path)
        found.extend(globbing.glob(os.path.join(base, ".github", "hooks", "*.json")))
    found.extend(ctx.extra)
    begin = _paths.fold(os.path.abspath(start)).rstrip("/") + "/"
    return [path for path in found if (_paths.fold(path) + "/").startswith(begin)]


def _holds_protected(directory: str, ctx: Context) -> bool:
    if not os.path.isdir(directory):
        return False
    return bool(_candidates(directory, ctx))


# --- Rules --------------------------------------------------------------------------------


def _options_and_args(words: Sequence[str]) -> tuple[list[str], list[str]]:
    options, args, ended = [], [], False
    for word in words:
        if not ended and word == "--":
            ended = True
        elif not ended and word.startswith("-") and word != "-":
            options.append(word)
        else:
            args.append(word)
    return options, args


def _code_words(code: str) -> list[str]:
    return [part for part in _SPLIT_CODE.split(code) if part]


def _targets(verb: str, words: list[str], ctx: Context) -> list[str]:
    """What a stage could write, by its program."""
    args = words[1:]
    options, plain = _options_and_args(args)
    if verb in READERS:
        return []
    if verb == "sed":
        in_place = any(
            o.startswith("--in-place") or (not o.startswith("--") and "i" in o) for o in options
        )
        script_writes = any(re.search(r"(?:^|[;{}\s])\d*[wW](?:\s|$)|/[gpiIme0-9]*w\s", w)
                            for w in args)  # fmt: skip
        if in_place or script_writes:
            return [w for word in args for w in _code_words(word)]
        return []
    if verb in ("awk", "gawk", "mawk", "nawk"):
        if any(re.search(r"system|>|\|", word) for word in args):
            return [w for word in args for w in _code_words(word)]
        return []
    if verb in INTERPRETERS or verb.startswith("python"):
        if any(option in _INLINE or option.casefold() == "-command" for option in options):
            return [w for word in args for w in _code_words(word)]
        if verb in ("perl",) and any("i" in o for o in options if not o.startswith("--")):
            return plain
        return []
    if verb == "sort":
        found = [w.partition("=")[2] for w in args if w.startswith("--output=")]
        if "-o" in args and args.index("-o") + 1 < len(args):
            found.append(args[args.index("-o") + 1])
        return found
    if verb == "uniq":
        return plain[1:2]
    if verb in ("curl", "wget"):
        found = [
            w.partition("=")[2] for w in args if w.startswith(("--output=", "--output-document="))
        ]
        for flag in ("-o", "-O", "--output", "--output-document"):
            if flag in args and args.index(flag) + 1 < len(args):
                found.append(args[args.index(flag) + 1])
        return found
    if verb == "dd":
        return [w.partition("=")[2] for w in args if w.startswith("of=")]
    if verb in (
        "git",
        "find",
        "tar",
        "bsdtar",
        "gtar",
        "unzip",
        "7z",
        "7za",
        "unrar",
        "cpio",
        "patch",
    ):
        return []  # Their own rules.
    found = list(args)
    for word in args:
        if "=" in word:
            found.append(word.partition("=")[2])
    return [w for w in found if w and w != "-"]


def _copy_destinations(verb: str, words: list[str], cwd: str) -> list[str]:
    """``cp a b dir/`` also writes ``dir/a`` and ``dir/b``."""
    if verb not in _COPIERS:
        return []
    _, plain = _options_and_args(words[1:])
    if len(plain) < 2:
        return []
    destination = plain[-1]
    full = _absolute(destination, cwd)
    if not (os.path.isdir(full) or destination.endswith("/")):
        return []
    return [os.path.join(full, os.path.basename(source.rstrip("/"))) for source in plain[:-1]]


def _remover(verb: str, words: list[str], cwd: str, ctx: Context) -> str | None:
    """Removing or moving a directory that holds a protected file."""
    if verb not in REMOVERS:
        return None
    _, plain = _options_and_args(words[1:])
    for word in plain:
        for item in _matches(word, cwd, ctx):
            if _WILD in item:
                continue
            if _holds_protected(_absolute(item, cwd), ctx):
                return "self_protection_host_config"
    return None


def _find(words: list[str], cwd: str, ctx: Context) -> str | None:
    args = words[1:]
    starts: list[str] = []
    while args and not args[0].startswith(("-", "(", "!")):
        starts.append(args.pop(0))
    tests: list[tuple[str, str]] = []
    destructive = False
    index = 0
    while index < len(args):
        token = args[index]
        value = args[index + 1] if index + 1 < len(args) else ""
        if token in ("-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename",
                     "-regex", "-iregex"):  # fmt: skip
            tests.append((token, value))
            index += 2
            continue
        if token == "-delete":
            destructive = True
        elif token in ("-exec", "-execdir", "-ok", "-okdir"):
            if _basename(value) not in READERS:
                destructive = True
        elif token in ("-fprint", "-fprint0", "-fprintf", "-fls"):
            code = _hit(value, cwd, ctx)
            if code:
                return code
        index += 1
    if not destructive:
        return None
    for start in starts or ["."]:
        base = _absolute(start, cwd)
        prefix = _paths.fold(base).rstrip("/") + "/"
        for candidate in _candidates(base, ctx):
            folded = _paths.fold(candidate)
            parts = folded[len(prefix) :].split("/") if folded.startswith(prefix) else []
            if not parts or parts == [""]:
                parts = [os.path.basename(folded)]
            shown = [os.path.join(start, *parts[: n + 1]) for n in range(len(parts))]
            if not tests or any(_find_test(test, value, parts, shown) for test, value in tests):
                return "self_protection_host_config"
    return None


def _find_test(test: str, value: str, parts: list[str], shown: list[str]) -> bool:
    fold = test.startswith("-i")
    if test in ("-name", "-iname"):
        names = [p.casefold() for p in parts] if fold else parts
        pattern = value.casefold() if fold else value
        return any(fnmatch.fnmatchcase(name, pattern) for name in names)
    if test.endswith("regex"):
        try:
            flags = re.I if fold else 0
            return any(re.fullmatch(value, path, flags) for path in shown)
        except re.error:
            return True
    paths = [p.casefold() for p in shown] if fold else shown
    pattern = value.casefold() if fold else value
    return any(fnmatch.fnmatchcase(path, pattern) for path in paths)


# --- git -----------------------------------------------------------------------------------


def repo_root(start: str) -> str | None:
    current = os.path.abspath(start)
    for _ in range(64):
        if os.path.lexists(os.path.join(current, ".git")):
            return current
        parent = os.path.dirname(current)
        if parent == current:
            return None
        current = parent
    return None


def _marked(path: str) -> bool:
    """Whether a config file holds GuardTrellis's entries (or its .cursorignore block).
    Opened without blocking, and only a regular file is read: a FIFO planted in its place
    would otherwise hold the hook until its deadline (int-fix 1 review, N6)."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError:
        return False
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            return False
        data = b""
        while len(data) < 1 << 20:
            chunk = os.read(descriptor, (1 << 20) - len(data))
            if not chunk:
                break
            data += chunk
    except OSError:
        return False
    finally:
        os.close(descriptor)
    return b"guardtrellis" in data.lower()


def guardtrellis_files(root: str) -> list[str]:
    """Host config files GuardTrellis wrote in the repository at ``root`` (relative)."""
    found = [rel for rel in _PROJECT_FILES if _marked(os.path.join(root, rel))]
    for path in sorted(globbing.glob(os.path.join(root, ".github", "hooks", "*.json"))):
        if _marked(path):
            found.append(os.path.relpath(path, root))
    return [path.replace(os.sep, "/") for path in found]


def _pathspec_hits(spec: str, file: str, root: str, cwd: str) -> bool:
    """Whether a git pathspec (relative to ``cwd``) covers ``file`` (relative to ``root``)."""
    if spec.startswith(":"):
        return True  # :/ and magic signatures reach the whole repository.
    full = os.path.join(root, file)
    relative = os.path.relpath(full, cwd).replace(os.sep, "/")
    if _GLOB.search(spec):
        return fnmatch.fnmatchcase(relative, spec) or fnmatch.fnmatchcase(file, spec)
    named = os.path.normpath(os.path.join(cwd, spec))
    return full == named or full.startswith(named.rstrip(os.sep) + os.sep)


# Subcommands that write the work tree from the index or a commit. A crafted index can
# name files outside the work tree (``../``, an absolute path, ``.git/``), which git 2.43
# writes; so for these the index is read in every repository, host config or not, and one
# git itself would refuse denies the command (int-fix 1 review 2, S1).
_FROM_INDEX = frozenset(
    {"checkout", "checkout-index", "restore", "reset", "stash", "read-tree", "switch"}
)
_FORCE = ("--force", "--discard-changes", "--merge", "-f", "-m")
# -c settings whose value is a command git runs: read like any command line.
_PROGRAM_KEYS = re.compile(
    r"^(?:core\.(?:pager|editor|sshcommand|fsmonitor|askpass)|sequence\.editor|pager\..+"
    r"|diff\.external|diff\..+\.textconv|filter\..+\.(?:clean|smudge|process)"
    r"|credential(?:\..+)?\.helper|gpg(?:\..+)?\.program|merge\..+\.driver)$"
)
# -c settings that point git at programs or files this rule cannot see.
_HIDDEN_KEYS = re.compile(r"^(?:core\.(?:hookspath|worktree)|include\.path|includeif\..+\.path)$")
_MAX_ALIAS_DEPTH = 4


def _git(words: list[str], cwd: str, ctx: Context, depth: int = 0) -> str | None:
    """Self-protection for a git command (int-fix 1 reviews 1 and 2). git's own option
    grammar is followed (``_gitargs``): prefixes, bundled flags, values, paths from a file,
    and the options before the subcommand (``-C``, ``--git-dir``, ``--work-tree``, ``-c``,
    ``--config-env``). An alias given with ``-c`` is expanded and read as what it runs."""
    from . import _gitargs, _gitindex

    deny = "self_protection_host_config"
    head = _gitargs.parse_global(words[1:], cwd, ctx.env)
    directory = head.directory
    if not head.rest:
        return None
    sub, rest = head.rest[0], head.rest[1:]
    aliases = {
        key[len("alias.") :]: value for key, value in head.config if key.startswith("alias.")
    }
    for key, value in head.config:
        if _PROGRAM_KEYS.match(key):
            if value is None:
                return deny  # a program to run, from a variable the command did not set
            code = analyze(value.lstrip("!"), directory, ctx.check, ctx.extra, depth + 1)
            if code:
                return code
    if sub.lower() in aliases:
        body = aliases[sub.lower()]
        if body is None or depth >= _MAX_ALIAS_DEPTH:
            return deny  # what it runs is not in the command, or aliases nest too deep
        tail = " ".join(shlex.quote(word) for word in rest)
        if body.startswith("!"):
            return analyze(f"{body[1:]} {tail}", directory, ctx.check, ctx.extra, depth + 1)
        try:
            expanded = shlex.split(body)
        except ValueError:
            return deny
        prefix = ["git", "-C", directory]
        for key, value in head.config:
            if not key.startswith("alias.") or key[len("alias.") :] != sub.lower():
                prefix += ["-c", f"{key}={value}"] if value is not None else []
        return _git([*prefix, *expanded, *rest], directory, ctx, depth + 1)

    parsed = _gitargs.parse(sub, rest)
    plain, after = parsed.plain, parsed.after
    for name in ("--output", "-o"):
        for index, word in enumerate(rest):
            target = None
            if word.startswith(name + "="):
                target = word.partition("=")[2]
            elif word == name and index + 1 < len(rest) and sub != "commit":
                target = rest[index + 1]
            if target and sub not in ("commit", "tag", "checkout", "switch"):
                code = _hit(target, directory, ctx)
                if code:
                    return code
    if sub in ("rm", "mv"):
        for word in after or plain:
            code = _hit(word, directory, ctx)
            if code:
                return code

    git_dir = head.git_dir or _env_path(ctx, "GIT_DIR", directory)
    work_tree = head.work_tree or _env_path(ctx, "GIT_WORK_TREE", directory)
    index_file = _env_path(ctx, "GIT_INDEX_FILE", directory)
    root = work_tree or (directory if git_dir else repo_root(directory))
    if root is None:
        return None
    files = guardtrellis_files(root)
    # The index is read at most once, and only by the rules that ask it (review 1, S1).
    known: dict[str, str | None] = {}

    def state(whole: bool = True) -> dict[str, str | None]:
        if not known:
            answer, readable = _gitindex.report(
                root, files, whole=whole, gitdir=git_dir, index=index_file
            )
            known.update(answer)
            known[""] = "readable" if readable else None
        return known

    if sub in _FROM_INDEX and state()[""] is None:
        return deny  # an index git would refuse to read as it stands
    if not files:
        return None
    if any(_HIDDEN_KEYS.match(key) for key, _ in head.config):
        return deny  # hooks or a work tree this rule cannot see, beside a host config

    def hits(specs: Iterable[str]) -> list[str]:
        return [f for f in files for spec in specs if _pathspec_hits(spec, f, root, directory)]

    def tracked() -> bool:
        """A host config is in the index (its own entry or one below it), or may be."""
        answer = state()
        return any(answer[f] != _gitindex.ABSENT for f in files)

    if sub == "checkout":
        if parsed.unseen:
            return deny
        if parsed.dashdash:
            specs, source = after, plain
        else:
            specs = [w for w in plain[1:] if w] + [
                w
                for w in plain[:1]
                if _GLOB.search(w)
                or w.startswith(":")
                or w == "."
                or os.path.exists(os.path.join(directory, w))
            ]
            source = [w for w in plain[:1] if w not in specs]
        if specs:
            # From the index or a commit, a path that covers a host config rewrites it.
            return deny if hits(specs) else None
        if parsed.has(*_FORCE):
            return deny
        moves = source or parsed.has("--detach", "--orphan")
        return deny if moves and tracked() else None  # a branch or commit switch
    if sub == "switch":
        if parsed.has(*_FORCE):
            return deny
        moves = plain or parsed.has("--detach", "--orphan")
        return deny if moves and tracked() else None
    if sub == "restore":
        if parsed.has("--staged", "-S") and not parsed.has("--worktree", "-W"):
            return None
        if parsed.unseen:
            return deny
        return deny if hits(after or plain) else None
    if sub == "reset":
        return deny if parsed.has("--hard", "--merge", "--keep") else None
    if sub == "stash":
        verb = rest[0] if rest and rest[0] in _gitargs.STASH_VERBS else "push"
        if verb != "push" or (rest and rest[0] == "push"):
            parsed = _gitargs.parse("stash", rest[1:] if rest and rest[0] == verb else rest)
        if verb in ("pop", "apply", "branch"):
            return deny if tracked() else None  # a stash's files over the work tree
        if verb not in ("push", "save"):
            return None
        if parsed.unseen:
            return deny
        if parsed.after:
            return deny if hits(parsed.after) else None
        return deny
    if sub == "read-tree":
        return deny if parsed.has("-u") else None
    if sub == "checkout-index":
        if not parsed.has("--force", "-f"):
            return None  # without -f it never overwrites a file that exists
        if parsed.has("--all", "-a", "--stdin"):
            return deny
        return deny if hits(plain) else None
    if sub == "update-index":
        if parsed.has("--index-info", "--stdin"):
            return deny  # the paths come from stdin, unseen
        # --cacheinfo <mode>,<object>,<path> names its path after the last comma.
        return deny if hits(w.rsplit(",", 1)[-1] for w in [*plain, *after]) else None
    if sub == "clean":
        if not parsed.has("--force", "-f"):
            return None
        specs = after or plain
        candidates = hits(specs) if specs else files
        if not candidates:
            return None
        # clean keeps only a path with its own entry: one below it, or a sparse directory
        # entry over it, does not save the file (review 2, S1b).
        answer = state(whole=False)
        return deny if any(answer[f] != _gitindex.FILE for f in candidates) else None
    if sub in ("rm", "mv"):
        if parsed.unseen:
            return deny
        return deny if hits(after or plain) else None
    if sub in ("apply", "am"):
        if sub == "apply" and parsed.has("--cached") and not parsed.has("--index"):
            return None
        if sub == "am" and parsed.has("--continue", "--skip", "--abort", "--quit", "--resolved"):
            return None
        patches = [w for w in [*plain, *after] if w != "-"]
        if not patches or "-" in plain:
            return deny if tracked() else None  # a patch from stdin, unseen
        for patch in patches:
            paths = _patch_paths(_absolute(patch, directory))
            if paths is None:
                if tracked():
                    return deny  # a patch this rule cannot read
                continue
            for path in paths:
                if path in files or ctx.check(os.path.join(root, path), root):
                    return deny
        return None
    if sub == "revert":
        return deny if not parsed.has("--quit") and tracked() else None
    if sub == "sparse-checkout":
        verb = plain[0] if plain else ""
        if verb in ("set", "add", "reapply", "disable", "init"):
            return deny if tracked() else None
        return None
    return None


def _env_path(ctx: Context, name: str, directory: str) -> str | None:
    value = ctx.env.get(name)
    if not value or _WILD in value:
        return None
    return _absolute(value, directory)


_DIFF_PATH = re.compile(r"^(?:\+\+\+|---) (?:[ab]/)?(\S+)|^diff --git a/(\S+) b/(\S+)", re.M)


def _patch_paths(path: str) -> list[str] | None:
    """The paths a patch file names, or None when it cannot be read as a regular file
    (opened without blocking: a FIFO is not waited on)."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            return None
        with os.fdopen(descriptor, "rb") as handle:
            descriptor = -1
            text = handle.read(8 << 20).decode("utf-8", "replace")
    except OSError:
        return None
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    found: list[str] = []
    for match in _DIFF_PATH.finditer(text):
        for group in match.groups():
            if group and group != "/dev/null":
                found.append(group)
    return found


# --- Extraction -----------------------------------------------------------------------------


def _archive_members(path: str) -> list[str] | None:
    """Member paths of a zip or tar archive, or None when they cannot be read cheaply."""
    import tarfile
    import time
    import zipfile

    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as archive:
                return archive.namelist()[:100_000]
        if tarfile.is_tarfile(path):
            names: list[str] = []
            deadline = time.monotonic() + 3
            with tarfile.open(path, "r|*") as archive:
                for member in archive:
                    names.append(member.name)
                    if len(names) > 100_000 or time.monotonic() > deadline:
                        return None
            return names
    except (OSError, EOFError, ValueError, Exception):
        return None
    return None


def _extraction(verb: str, stage: Stage, cwd: str, ctx: Context) -> str | None:
    words = stage.words
    args = words[1:]
    options, plain = _options_and_args(args)
    if verb in ("tar", "bsdtar", "gtar"):
        first = args[0] if args else ""
        bundled = first and not first.startswith("-")
        extracting = (
            any(o in ("--extract", "--get") or (not o.startswith("--") and "x" in o)
                for o in options)
            or bool(bundled and "x" in first)
        )  # fmt: skip
        if not extracting:
            return None
    if verb in ("7z", "7za", "unrar") and not (plain and plain[0] in ("x", "e")):
        return None
    if verb == "cpio" and not any(o in ("-i", "--extract") or o.startswith("-i") for o in options):
        return None
    target = cwd
    for flag in ("-C", "--directory", "-d"):
        if flag in args and args.index(flag) + 1 < len(args):
            target = _absolute(args[args.index(flag) + 1], cwd)
    for word in args:
        if word.startswith("--directory="):
            target = _absolute(word.partition("=")[2], cwd)
    folded = _paths.fold(target)
    if ctx.check(target, cwd) or any(
        re.search(rf"(?:^|/){re.escape(name)}(?:/|$)", folded) for name in _CONFIG_DIRS
    ):
        return "self_protection_host_config"
    members: list[str] | None = None
    if verb == "patch":
        sources = list(stage.inputs) + [
            args[args.index(f) + 1] for f in ("-i", "--input") if f in args and
            args.index(f) + 1 < len(args)
        ]  # fmt: skip
        members = [m for source in sources for m in _patch_paths(_absolute(source, cwd)) or []]
    else:
        archive = _archive_name(verb, args, plain)
        if archive:
            members = _archive_members(_absolute(archive, cwd))
    for member in members or []:
        if ctx.check(os.path.join(target, member), target):
            return "self_protection_host_config"
    return None


def _archive_name(verb: str, args: list[str], plain: list[str]) -> str | None:
    if verb == "unzip":
        return plain[0] if plain else None
    if verb in ("7z", "7za", "unrar"):
        return plain[1] if len(plain) > 1 else None
    for index, word in enumerate(args):
        if word.startswith("--file="):
            return word.partition("=")[2]
        is_bundle = index == 0 and not word.startswith("-")
        if (word.startswith("-") and not word.startswith("--") and word.endswith("f")) or (
            is_bundle and word.endswith("f")
        ):
            return args[index + 1] if index + 1 < len(args) else None
        if word == "--file" and index + 1 < len(args):
            return args[index + 1]
    return None


# --- The command ------------------------------------------------------------------------------


def _unwrap(words: list[str], ctx: Context) -> tuple[list[str], bool]:
    """``words`` without wrappers (``sudo``, ``env X=1``, ``timeout 5``, ``xargs -0``) and
    leading assignments (which are remembered), and whether it reads its arguments from
    stdin (``xargs``)."""
    from_stdin = False
    while words:
        head = words[0]
        name = _basename(head)
        match = _ASSIGNMENT.match(head)
        if match:
            ctx.env[match.group(1)] = _expand(match.group(2), ctx)
            if match.group(1) == "GLOBIGNORE":
                ctx.dotglob = True
            words = words[1:]
        elif name in WRAPPERS:
            words = words[1:]
            while words and words[0].startswith("-"):
                words = words[1:]
        elif name in ("timeout", "watch"):
            words = words[1:]
            while words and (words[0].startswith("-") or re.fullmatch(r"[\d.]+[smhd]?", words[0])):
                words = words[1:]
        elif name in ("xargs", "parallel"):
            from_stdin = True
            words = words[1:]
            while words and words[0].startswith("-"):
                words = words[1:]
        else:
            break
    return words, from_stdin


_MAX_DEPTH = 4
_UNREADABLE = "\x00unreadable"  # a shell's -c with no command string after it
# Shell options that take the next word as their value (bash -o pipefail, --rcfile x).
_SHELL_VALUED = frozenset(
    {"-o", "+o", "-O", "+O", "--rcfile", "--init-file", "-C", "--init-command"}
)


def _shell_command(words: list[str]) -> str | None:
    """The command string a shell runs with ``-c`` (also inside a cluster: ``-lc``,
    ``-ec``, ``-xc``; after ``-o pipefail``; fish's ``--command``), _UNREADABLE when ``-c``
    has nothing after it, or None for a script or stdin."""
    command = False
    index = 1
    while index < len(words):
        word = words[index]
        if word == "--":
            index += 1
            break
        if word in ("--command", "-c") or word.startswith("--command="):
            if word.startswith("--command="):
                return word.partition("=")[2]
            command = True
            index += 1
            continue
        if word in _SHELL_VALUED:
            index += 2
            continue
        if word.startswith("--"):
            index += 1
            continue
        if word[:1] in ("-", "+") and len(word) > 1:
            letters = word[1:]
            if word[0] == "-" and "c" in letters:
                command = True
            index += 2 if letters[-1:] in ("o", "O") else 1
            continue
        break
    if not command:
        return None
    return words[index] if index < len(words) else _UNREADABLE


def analyze(
    command: str, cwd: str, check: Check, extra: Sequence[str], depth: int = 0
) -> str | None:
    """The self-protection code for a shell command, or None."""
    home = _paths.expand("~")
    ctx = Context(cwd=cwd, check=check, extra=extra, home=home)
    if re.search(r"\bshopt\s+-s\s+(?:\w+\s+)*dotglob\b", command):
        ctx.dotglob = True
    for pipeline in _pipelines(command):
        everything: list[str] = []
        pipeline_writes = False
        for position, stage in enumerate(pipeline):
            expanded = [b for w in stage.words for b in _braces(_expand(w, ctx))]
            words, from_stdin = _unwrap(expanded, ctx)
            writes = [b for w in stage.writes for b in _braces(_expand(w, ctx))]
            everything.extend([*words, *writes])
            here = ctx.cwd
            for target in writes:
                code = _hit(target, here, ctx)
                if code:
                    return code
            if not words:
                continue
            verb = _basename(words[0])
            if verb in ("cd", "pushd") and len(words) > 1 and _WILD not in words[1]:
                ctx.cwd = _absolute(words[1], ctx.cwd)
                continue
            if verb in ("cd", "pushd"):
                ctx.cwd = home if len(words) == 1 else ctx.cwd
                continue
            inner = _shell_command(words) if verb in SHELLS else None
            if verb == "eval":
                inner = " ".join(words[1:])
            if inner is not None:
                # sh -c, bash -lc, zsh -ec, fish --command, eval: the inner command is read
                # as deep as a direct one (review 2, S3). Too deep, or not found, a wrapper
                # that names a protected path is denied.
                if inner is _UNREADABLE or depth >= _MAX_DEPTH:
                    for word in words[1:]:
                        for part in _code_words(word) or [word]:
                            code = _hit(part, ctx.cwd, ctx)
                            if code:
                                return code
                    continue
                code = analyze(inner, ctx.cwd, check, extra, depth + 1)
                if code:
                    return code
                continue
            if verb in SHELLS or (verb in INTERPRETERS and len(words) == 1):
                if position > 0:
                    pipeline_writes = True  # A program read from stdin.
                continue
            if from_stdin and verb not in READERS:
                pipeline_writes = True
            if verb == "git":
                code = _git(words, ctx.cwd, ctx, depth)
            elif verb == "find":
                code = _find(words, ctx.cwd, ctx)
            elif verb in _EXTRACTORS:
                code = _extraction(verb, Stage(words, writes, stage.inputs), ctx.cwd, ctx)
            else:
                code = None
            if code:
                return code
            for target in [*_targets(verb, words, ctx), *_copy_destinations(verb, words, ctx.cwd)]:
                code = _hit(target, ctx.cwd, ctx)
                if code:
                    return code
            code = _remover(verb, words, ctx.cwd, ctx)
            if code:
                return code
        if pipeline_writes:
            for word in everything:
                for part in _code_words(word) or [word]:
                    code = _hit(part, ctx.cwd, ctx)
                    if code:
                        return code
    return None
