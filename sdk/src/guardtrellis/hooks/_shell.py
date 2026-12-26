"""Shell commands, read for what they would write (self-protection; see ``_selfprotect``).

Precision first: a command is denied only when it could change a protected location, and
reads are never denied. The command is tokenized as a shell does (quotes, ``$'…'`` and
``$"…"``, redirections, pipelines, ``;``/``&&``/``||``), ``cd`` is followed, known
variables (``D=.claude; … $D``) and an inline script's arguments (``sh -c 'rm "$1"' _ F``)
are substituted, and an unknown ``$X`` inside a word is read as a wildcard. A here-doc's
text is data, unless a shell or interpreter on its lines may run it (``bash <<EOF``). Then:

- **Writes** are what writers name: redirection targets; every argument of a writer
  (``rm``, ``mv``, ``tee``, ``dd of=``, editors, any program not known to only read); the
  destination of ``cp``, ``install``, ``ln`` and ``rsync`` (the last operand, or ``-t``'s
  directory), whose sources are only read unless the copy hard-links them (``ln`` without
  ``-s``, ``cp -l``, ``rsync --link-dest``) or removes them (``rsync
  --remove-source-files``), and every word when an option follows an operand; ``sed -i``
  and sed's ``w``; awk with ``system`` or output redirection;
  inline code (``python -c``, ``perl -e``…); ``sort -o``; ``git … --output``; and every
  word of a pipeline that feeds ``xargs`` or a shell, and of the file xargs reads names
  from (``-a FILE``, ``< FILE``, ``cat FILE |``: a regular file of at most 1 MiB; or
  ``<<<``). A script fed by xargs is read once, the piped word standing in ``$1``…
  ``"$@"`` or for ``-I``'s string. A destination directory counts as the file copied into
  it. A target is protected when it is, or resolves to, a protected path; a glob (or a
  wildcarded ``$X``) is expanded on disk (with ``shopt -s dotglob`` or ``GLOBIGNORE``
  making ``*`` match dot names). A remover (``rm -r``, ``mv``…) of a directory that holds
  a protected file is denied too; through xargs, of a directory the pipe names (echo,
  printf, a file read, what an earlier find's tests match).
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
- **Caller rules**: a caller may judge every stage's command itself (``commands``), after
  the same unwrapping (wrappers with their options, ``sh -c``, ``eval``, ``xargs``), and
  name more directories that a remover may not take away (``dirs``).
"""

from __future__ import annotations

import contextlib
import fnmatch
import glob as globbing
import itertools
import math
import os
import posixpath
import re
import shlex
import stat
import time
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from . import _paths

if TYPE_CHECKING:
    from . import _gitargs

Check = Callable[[str, str | None], str | None]
# A caller's rule for whole commands (self-protection's plugin commands): one stage's words
# after its wrappers, whether it reads its arguments from stdin (xargs), and the words of the
# pipeline's earlier stages. Returns a code to deny, or None.
Commands = Callable[[list[str], bool, Iterable[str]], str | None]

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
SHELLS = frozenset(
    {"sh", "bash", "zsh", "dash", "ksh", "fish", "ash", "tcsh", "csh", "mksh", "yash", "rbash"}
)
# Wrapper options that take the next word as their value (review 3, item 4): without these
# `sudo -u root git ...` read "root" as the command.
_WRAPPER_VALUED: dict[str, frozenset[str]] = {
    "sudo": frozenset(
        {"-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-U", "-T", "--user", "--group",
         "--host", "--prompt", "--close-from", "--chdir", "--role", "--type", "--other-user",
         "--command-timeout"}
    ),
    "doas": frozenset({"-u", "-C"}),
    "env": frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "ionice": frozenset({"-c", "-n", "-p", "-P", "-u", "--class", "--classdata", "--pid"}),
    "stdbuf": frozenset({"-i", "-o", "-e", "--input", "--output", "--error"}),
    "time": frozenset({"-f", "-o", "--format", "--output"}),
    "timeout": frozenset({"-s", "-k", "--signal", "--kill-after"}),
    "xargs": frozenset(
        {"-a", "-d", "-E", "-I", "-L", "-n", "-P", "-s", "--arg-file", "--delimiter", "--eof",
         "--replace", "--max-lines", "--max-args", "--max-procs", "--max-chars",
         "--process-slot-var"}
    ),
}  # fmt: skip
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
_MARK = "\x03"  # stands for a word xargs pipes into an inline script
_VAR = re.compile(r"\$\{(\w+)[^}]*\}|\$(\d|\w+)")  # $10 is ${1}0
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
    command: str = ""  # the whole command line, for a here-doc's text
    stdin: list[str] = field(default_factory=list)  # the stage's input redirections
    before: Iterable[str] = ()  # words of the pipeline's earlier stages, read once
    commands: Commands | None = None  # the caller's rule for whole commands
    dirs: Sequence[str] = ()  # more protected directories, for removers
    args: Sequence[str] = ()  # an inline script's $1, $2, ..., for "$@" and $*
    held: dict[str, bool] = field(default_factory=dict)  # _holds_protected's answers
    clock: list[float] = field(default_factory=lambda: [math.inf])  # the shared deadline
    marks: list[tuple[str, str, bool | None]] | None = None  # targets naming a piped word
    replace: str = ""  # xargs -I's replace string


class Unread(Exception):
    """Reading the command took longer than its time (``analyze``'s ``clock``)."""


def _on_time(ctx: Context) -> None:
    if time.thread_time() > ctx.clock[0]:
        raise Unread


@contextlib.contextmanager
def _unbilled(ctx: Context) -> Iterator[None]:
    """Time spent reading a repository's index or an archive, which grows with the
    disk and not with the command, is given back to the clock."""
    start = time.thread_time()
    try:
        yield
    finally:
        ctx.clock[0] += time.thread_time() - start


# --- Tokens -------------------------------------------------------------------------------


def _ansi(body: str) -> str:
    try:
        return body.encode("latin-1", "backslashreplace").decode("unicode_escape")
    except (UnicodeDecodeError, ValueError):
        return body


def _prepare(line: str) -> str:
    """``$'…'`` becomes its quoted content, ``$"…"`` a plain quote."""
    text = re.sub(r"\$'((?:[^'\\]|\\.)*)'", lambda m: shlex.quote(_ansi(m.group(1))), line)
    return text.replace('$"', '"')


# A line's words and operators as shlex reads them (POSIX, operators split, blanks only),
# in linear time: shlex itself is quadratic in a long quoted word (wave 3). A $ the shell
# takes literally (single-quoted or escaped) becomes _LITERAL: an inline script's, not ours.
_TOKEN = re.compile(
    r"""[();<>|&]+|(?:[^ \t\r\n();<>|&'"\\]+|'[^']*'|"(?:\\.|[^"\\])*"|\\.)+""", re.S
)
_PIECE = re.compile(r"""'([^']*)'|"((?:\\.|[^"\\])*)"|\\(.)""", re.S)
_ESCAPED = re.compile(r'\\(["\\$])')  # what a backslash escapes inside double quotes
_LITERAL = "\x02"


def _piece(match: re.Match[str]) -> str:
    single, double, escaped = match.groups()
    if single is not None:
        return single.replace("$", _LITERAL)
    if double is not None:
        return _ESCAPED.sub(lambda m: _LITERAL if m.group(1) == "$" else m.group(1), double)
    return _LITERAL if escaped == "$" else str(escaped)


def _tokens(line: str) -> list[str]:
    tokens: list[str] = []
    end = 0
    for match in _TOKEN.finditer(line):
        if line[end : match.start()].strip(" \t\r\n"):
            break  # an unclosed quote, or a backslash with nothing after it
        token = match.group()
        quoted = "'" in token or '"' in token or "\\" in token
        tokens.append(_PIECE.sub(_piece, token) if quoted else token)
        end = match.end()
    else:
        if not line[end:].strip(" \t\r\n"):
            return tokens
    # Unbalanced quotes: the shell would refuse it too, but read it as plainly as can be.
    cleaned = line.replace("'", " ").replace('"', " ")
    return re.findall(r"[;&|<>()]+|[^\s;&|<>()]+", cleaned)


_SEPARATORS = frozenset({";", "&&", "||", "&", ";;", "|&", ";&"})
_REDIRECTS = frozenset({">", ">>", ">|", "&>", "&>>", "<>"})
_INPUTS = frozenset({"<", "<<", "<<<", "<&"})
HEREDOC = "\x00heredoc"  # stands for a here-document in Stage.inputs
HERESTRING = "\x00herestring:"  # a here-string's text follows


# Words that may run a here-doc's text (bash <<EOF, cat <<EOF | sh, eval "$(cat <<EOF)").
# Other ways in (su, at, a pipe to a shell from a later line) are a command fed to a shell on
# stdin, which is not followed.
_RUNNERS = SHELLS | INTERPRETERS | {"eval", "source", "."}
_SPECIAL = re.compile(r"""[\\'"`$()#<}]""")
_CLOSE = {"'": re.compile(r"[^']*'"), "$'": re.compile(r"(?:[^'\\]|\\.)*'")}
_WORD = re.compile(r"""(?:[^ \t\r\n();<>|&'"\\]|'[^']*'|"(?:\\.|[^"\\])*"|\\.)+""")


def _heredocs(line: str, stack: list[str]) -> list[tuple[str, bool]] | None:
    """The here-docs ``line`` opens as bash reads it: each one's delimiter (quotes removed)
    and whether ``<<-`` strips tabs. ``stack`` holds what is open where the line starts
    (quotes; ``(`` for a subshell or a quoted or assigned ``$(``; ``$(`` for one whose
    output may run; ``{`` for ``${``) and is updated. None when unsure: backticks,
    arithmetic, a here-doc in an unquoted ``$(`` or nested over 64 deep, ``$'`` in a
    delimiter, or a text that would start inside quotes."""
    found: list[tuple[str, bool]] = []
    index = 0
    while index < len(line):
        top = stack[-1] if stack else ""
        if top in _CLOSE:
            match = _CLOSE[top].match(line, index)
            if match is None:
                break
            stack.pop()
            index = match.end()
            continue
        match = _SPECIAL.search(line, index)
        if match is None:
            break
        index, char = match.start(), match.group()
        two = line[index : index + 2]
        if char == "`" or line.startswith("((", index + (char == "$")):
            return None
        if char == "\\":
            index += 1
        elif two in ("$(", "${") or (two == "$'" and top != '"'):
            quoted = top == '"' or line[index - 1 : index] == "="  # "$(…)", x=$(…)
            stack.append({"$(": "(" if quoted else "$(", "${": "{"}.get(two, two))
            index += 1
        elif top == '"':
            if char == '"':
                stack.pop()
        elif char in "'\"(":
            stack.append(char)
        elif (char == ")" and top in ("(", "$(")) or (char == "}" and top == "{"):
            stack.pop()
        elif top == "{":
            pass
        elif char == "#" and line[index - 1 : index] in ("", " ", "\t", *";&|()<>"):
            break  # a comment
        elif line.startswith("<<<", index):
            index += 2
        elif two == "<<":
            tabs = line.startswith("<<-", index)
            start = index + 2 + tabs
            while line[start : start + 1] in (" ", "\t"):
                start += 1
            word = _WORD.match(line, start)
            deep = len(stack) > 64 or "$(" in stack  # depth first: bounded work per here-doc
            if deep or word is None or re.search(r"`|\$['\"]", word.group()):
                return None
            found.append((_PIECE.sub(_piece, word.group()).replace(_LITERAL, "$"), tabs))
            index = word.end() - 1
        index += 1
    if found and stack and stack[-1] != "(":
        return None
    return found


def _after_texts(raw: list[str], number: int, docs: list[tuple[str, bool]]) -> int | None:
    """The number of the line after the texts of ``docs``, which start at ``raw[number]``,
    each up to its delimiter's line. None when one does not end, or when the first line to
    start with its delimiter holds more (bash ends a text at ``EOF)`` inside ``$(…)``)."""
    for word, tabs in docs:
        while number < len(raw):
            line = raw[number].lstrip("\t") if tabs else raw[number]
            number += 1
            if line.startswith(word):
                if line != word:
                    return None
                break
        else:
            return None
    return number


def _lines(command: str, ctx: Context, every: bool = False) -> list[str]:
    """The command's lines, each joined to the next after a ``\\`` at its end (as the shell
    joins ``sett\\<newline>ings.json``), without here-doc texts, which are data (``cat >
    f.py <<'EOF'``). Every line, as before, when a runner on the lines that hold a here-doc
    may run its text, when the call runs a file the text is written to (or one not known
    exactly), or when the text is not found as surely as bash finds it."""
    every = every or "<<" not in command
    raw = command.split("\n")
    lines: list[str] = []
    stack: list[str] = []
    runs = texts = False  # since nothing was last left open: a runner seen, a text left out
    written: list[str] = []  # where the texts left out go
    number = 0
    while number < len(raw):
        _on_time(ctx)
        parts = [raw[number]]
        number += 1
        while parts[-1].endswith("\\") and number < len(raw):
            parts[-1] = parts[-1][:-1]
            parts.append(raw[number])
            number += 1
        lines.append("".join(parts))
        if every:
            continue
        docs = _heredocs(lines[-1], stack)
        tokens = _tokens(_prepare(lines[-1]))
        runs = runs or tokens[-1:] in (["|"], ["|&"])
        runs = runs or any(
            _basename(word) in _RUNNERS for token in tokens for word in token.split()
        )
        end = _after_texts(raw, number, docs) if docs else number
        if docs is None or end is None or (runs and (docs or texts)):
            return _lines(command, ctx, every=True)
        number, texts = end, texts or bool(docs)
        written += _written(_split(lines[-1], ctx)) if docs else []
        if not stack:
            runs = texts = False
    names = {_basename(word) for word in written}
    if written and (
        any(_UNKNOWN.search(word) for word in written)
        or any(_UNKNOWN.search(word) or _basename(word) in names for word in _ran(lines, ctx))
    ):
        return _lines(command, ctx, every=True)
    return lines


# A word not known exactly before it runs: a variable, a substitution, a glob or braces.
_UNKNOWN = re.compile(r"[$`*?\x02]|\[.+\]|\{.*,.*\}")


def _written(pipelines: Iterable[list[Stage]]) -> list[str]:
    """The files a line writes: its redirections' targets and tee's files."""
    files: list[str] = []
    for stage in itertools.chain.from_iterable(pipelines):
        names = [_basename(word) for word in stage.words]
        after = names.index("tee") + 1 if "tee" in names else len(names)
        files += [*stage.writes, *(w for w in stage.words[after:] if not w.startswith("-"))]
    return files


def _ran(lines: list[str], ctx: Context) -> Iterator[str]:
    """What the lines may run: each stage's command word past its wrappers (``chmod +x f &&
    ./f``), and every word and input file of a pipeline with a shell or interpreter in it
    (``sh f``, ``. f``, ``python3 f``, ``bash < f``)."""
    scratch = Context(cwd=ctx.cwd, check=ctx.check, extra=(), home=ctx.home)
    for line in lines:
        for pipeline in _split(line, ctx):
            heads = [(_unwrap(stage.words, scratch)[0] or [""])[0] for stage in pipeline]
            if not any(_basename(head) in _RUNNERS for head in heads):
                yield from heads
                continue
            for stage in pipeline:
                yield from stage.words
                yield from (item for item in stage.inputs if not item.startswith("\x00"))


def _pipelines(command: str, ctx: Context) -> Iterator[list[Stage]]:
    """The command as pipelines of stages, with redirections pulled out, line by line."""
    for line in _lines(command, ctx):
        yield from _split(line, ctx)


def _split(line: str, ctx: Context) -> Iterator[list[Stage]]:
    """One line's pipelines."""
    pipeline: list[Stage] = [Stage()]
    tokens = _tokens(_prepare(line))
    index = 0
    while index < len(tokens):
        token = tokens[index].replace("`", "")
        index += 1
        if token in _SEPARATORS:
            yield [stage for stage in pipeline if stage.words or stage.writes]
            pipeline = [Stage()]
        elif token == "|":
            _on_time(ctx)
            pipeline.append(Stage())
        elif token in _REDIRECTS or token == ">&":
            if index < len(tokens):
                target = tokens[index]
                index += 1
                if not (token == ">&" and (target.isdigit() or target == "-")):
                    pipeline[-1].writes.append(target)
        elif token in _INPUTS:
            if index < len(tokens):
                target = tokens[index]
                if token == "<<":
                    target = HEREDOC  # the word is its delimiter; the text follows
                elif token == "<<<":
                    target = HERESTRING + target
                pipeline[-1].inputs.append(target)
                index += 1
        elif token in ("(", ")") and "find" in map(_basename, pipeline[-1].words[:4]):
            pipeline[-1].words.append(token)  # find's own \( \): a shell one is an error
        elif token in ("(", ")", "$", "$(", "{", "}"):
            continue
        elif token:
            pipeline[-1].words.append(token.removeprefix("$("))
    yield [stage for stage in pipeline if stage.words or stage.writes]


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

    return _VAR.sub(value, word).replace(_LITERAL, "$")


_ALL_ARGS = re.compile(r"\$(?:[@*]|\{[@*][^}]*\})")  # ${@:2} too


def _spread(word: str, ctx: Context) -> list[str]:
    """``"$@"`` and ``$*`` in an inline script: one word per argument after it."""
    if not ctx.args or not _ALL_ARGS.search(word):
        return [word]
    return [_ALL_ARGS.sub(arg.replace("\\", "\\\\"), word) for arg in ctx.args]


def _expand_all(words: list[str], ctx: Context) -> list[str]:
    """Each word expanded (_expand, _spread, _braces): up to 64 words for one."""
    out: list[str] = []
    for word in words:
        _on_time(ctx)
        out += [b for s in _spread(_expand(word, ctx), ctx) for b in _braces(s)]
    return out


_BRACE = re.compile(r"\{([^{}]*,[^{}]*)\}")


def _braces(word: str, limit: int = 64) -> list[str]:
    """Bash brace expansion (``.{claude,x}`` is ``.claude`` and ``.x``)."""
    if "{" not in word:
        return [word]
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
    """The code when writing ``word`` (expanded) would change a protected location: also
    the git index of a repository holding a host config, which decides what git's
    discarding commands rewrite (int-fix 1 review 3)."""
    _on_time(ctx)
    if ctx.marks is not None and (_MARK in word or _MARK in cwd):
        ctx.marks.append((word, cwd, False))
        return None
    for item in _matches(word, cwd, ctx):
        if _WILD in item:
            continue
        code = ctx.check(item, cwd)
        if code:
            return code
        code = _index_file(item, cwd)
        if code:
            return code
    return None


def _index_file(path: str, cwd: str) -> str | None:
    if "index" not in path and "index" not in cwd:
        return None
    full = os.path.normpath(os.path.join(cwd, path))
    if os.path.basename(full) != "index" or os.path.basename(os.path.dirname(full)) != ".git":
        return None
    root = os.path.dirname(os.path.dirname(full))
    return "self_protection_host_config" if guardtrellis_files(root) else None


def _candidates(start: str, ctx: Context) -> list[str]:
    """Existing protected files and GuardTrellis's own locations under ``start``."""
    roots = {start}
    root = repo_root(start)
    if root:
        roots.add(root)
    roots.update([ctx.home, *_paths.homes()])
    found: list[str] = []
    for base in roots:
        for relative in _KNOWN_FILES:
            path = os.path.join(base, relative)
            if os.path.lexists(path):
                found.append(path)
        found.extend(globbing.glob(os.path.join(base, ".github", "hooks", "*.json")))
    found.extend(ctx.extra)
    found.extend(ctx.dirs)
    begin = _paths.fold(os.path.abspath(start)).rstrip("/") + "/"
    return [path for path in found if (_paths.fold(path) + "/").startswith(begin)]


def _holds_protected(directory: str, ctx: Context) -> bool:
    if directory not in ctx.held:
        ctx.held[directory] = os.path.isdir(directory) and bool(_candidates(directory, ctx))
    return ctx.held[directory]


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


@dataclass
class _Copy:
    """A copier's operands: what it reads, where it writes, and other words it writes."""

    sources: list[str]
    destination: str | None  # the last operand, or -t's directory
    into: bool  # -t: the destination is a directory the sources go into
    written: list[str]  # option values it writes; sources it links to or removes


# Copiers whose sources are only read (int-fix 5): reading or copying FROM a host config
# changes nothing. A source still counts as written where it is: a hard link to it (ln
# without -s, cp -l, rsync --link-dest) lets a later write through the link change it
# unseen, rsync --remove-source-files removes it, and install -d creates every operand.
# mv and the other copiers move or are not read this closely: every word counts.
_READ_SOURCES = frozenset({"cp", "install", "ln", "rsync"})
# Options that take the next word as their value (GNU and BSD spellings); a long option is
# also matched by an abbreviation, as getopt does.
_COPY_VALUED_SHORT = {"cp": "tS", "ln": "tS", "install": "tSgmo", "rsync": "eTBfM"}
_COPY_VALUED_LONG = {
    "cp": ("--target-directory", "--suffix"),
    "ln": ("--target-directory", "--suffix"),
    "install": (
        "--target-directory", "--suffix", "--group", "--mode", "--owner", "--strip-program",
    ),
    "rsync": (
        "--rsh", "--rsync-path", "--exclude", "--include", "--filter", "--files-from",
        "--exclude-from", "--include-from", "--chmod", "--chown", "--bwlimit", "--timeout",
        "--contimeout", "--port", "--link-dest", "--compare-dest", "--copy-dest", "--max-size",
        "--min-size", "--out-format", "--log-file", "--log-file-format", "--info", "--debug",
        "--suffix", "--backup-dir", "--temp-dir", "--partial-dir", "--write-batch",
        "--only-write-batch", "--read-batch", "--password-file", "--usermap", "--groupmap",
        "--iconv", "--modify-window", "--block-size", "--max-delete", "--address",
        "--sockopts", "--skip-compress", "--checksum-choice", "--compress-choice",
        "--compress-level", "--remote-option", "--protocol", "--stop-after", "--stop-at",
    ),
}  # fmt: skip
# rsync option values it writes or hard-links from, and options whose value is a command.
_RSYNC_WRITES = frozenset(
    {"--log-file", "--write-batch", "--only-write-batch", "--backup-dir", "--temp-dir",
     "--partial-dir", "--link-dest", "-T"}
)  # fmt: skip
_RSYNC_RUNS = frozenset({"--rsh", "--rsync-path", "-e"})


def _long_option(verb: str, name: str) -> str | None:
    """The valued long option ``name`` stands for (itself or an abbreviation), if any."""
    for option in _COPY_VALUED_LONG[verb]:
        if option == name or (len(name) > 3 and option.startswith(name)):
            return option
    return None


def _copy(verb: str, args: list[str]) -> _Copy | None:
    """Split a copier's words, or None when that cannot be done for certain: an option
    after an operand (GNU reorders them, and an option's value would be read as the
    destination), so every word counts as written, as for any other program."""
    if verb not in _READ_SOURCES:
        return None
    operands: list[str] = []
    written: list[str] = []
    target: str | None = None
    hard = verb == "ln"
    remove = make_dirs = False
    index, ended = 0, False
    while index < len(args):
        word = args[index]
        index += 1
        if ended or word == "-" or not word.startswith("-"):
            operands.append(word)
            continue
        if word == "--":
            ended = True
            continue
        if operands:
            return None
        values: list[tuple[str, str]] = []  # (option, value)
        if word.startswith("--"):
            name, eq, value = word.partition("=")
            if name in ("--symbolic", "--symbolic-link") or (
                len(name) > 3 and "--symbolic".startswith(name)
            ):
                hard = False if verb == "ln" else hard
            # "--l" is already --link: no other cp long option starts with "--l".
            if verb == "cp" and len(name) > 2 and "--link".startswith(name):
                hard = True
            if verb == "rsync" and name.startswith("--remove-s"):
                remove = True  # --remove-source-files, and the older --remove-sent-files
            if verb == "install" and len(name) > 3 and "--directory".startswith(name):
                make_dirs = True
            option = _long_option(verb, name)
            if option is not None and not eq and index < len(args):
                value, eq = args[index], "="
                index += 1
            if eq:
                values.append((option or name, value))
        else:
            letters = word[1:]
            for position, letter in enumerate(letters):
                if letter == "s" and verb in ("ln", "cp"):
                    hard = False if verb == "ln" else hard
                elif letter == "l" and verb == "cp":
                    hard = True
                elif letter == "d" and verb == "install":
                    make_dirs = True
                if letter in _COPY_VALUED_SHORT[verb]:
                    rest = letters[position + 1 :]
                    if not rest and index < len(args):
                        rest = args[index]
                        index += 1
                    values.append((f"-{letter}", rest))
                    break
        for option, value in values:
            if option in ("--target-directory", "-t") and verb != "rsync":
                target = value
            elif verb == "rsync" and option in _RSYNC_RUNS:
                written.extend(_code_words(value))
            elif verb == "rsync" and option in _RSYNC_WRITES:
                written.append(value)
            elif option.startswith("--") and option not in _COPY_VALUED_LONG[verb]:
                written.append(value)  # an unknown --name=value: as for any program
    if make_dirs:
        return _Copy([], None, False, [*operands, *written])
    sources: list[str]
    destination: str | None
    if target is not None:
        sources, destination = operands, target
    elif len(operands) >= 2:
        sources, destination = operands[:-1], operands[-1]
    elif verb == "ln" and operands:
        # ln TARGET: a link named after TARGET in the current directory.
        sources, destination = operands, _basename(operands[0].rstrip("/")) or None
    else:
        sources, destination = [], operands[0] if operands else None
    if hard or remove:
        written.extend(sources)
    return _Copy(sources, destination, target is not None, written)


def _targets(verb: str, words: list[str], ctx: Context) -> list[str]:
    """What a stage could write, by its program."""
    args = words[1:]
    options, plain = _options_and_args(args)
    if verb in READERS:
        return []
    copy = _copy(verb, args)
    if copy is not None:
        return [*([copy.destination] if copy.destination else []), *copy.written]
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
    """``cp a b dir/`` (or ``cp -t dir a b``) also writes ``dir/a`` and ``dir/b``."""
    if verb not in _COPIERS:
        return []
    copy = _copy(verb, words[1:])
    if copy is not None:
        if copy.destination is None or not copy.sources:
            return []
        sources, destination, into = copy.sources, copy.destination, copy.into
    else:
        _, plain = _options_and_args(words[1:])
        if len(plain) < 2:
            return []
        sources, destination, into = plain[:-1], plain[-1], False
    full = _absolute(destination, cwd)
    if not (into or os.path.isdir(full) or destination.endswith("/")):
        return []
    return [os.path.join(full, os.path.basename(source.rstrip("/"))) for source in sources]


def _remover(verb: str, words: list[str], cwd: str, ctx: Context) -> str | None:
    """Removing or moving a directory that holds a protected file."""
    if verb not in REMOVERS:
        return None
    _, plain = _options_and_args(words[1:])
    copy = _copy(verb, words[1:])
    if copy is not None:
        # rsync: its destination (which --delete may empty), and its sources only when
        # it removes them; reading a directory that holds a host config changes nothing.
        plain = [*([copy.destination] if copy.destination else []), *copy.written]
    for word in plain:
        _on_time(ctx)
        if ctx.marks is not None and (_MARK in word or _MARK in cwd):
            ctx.marks.append((word, cwd, True))
            continue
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
    destructive = negated = False
    depth = hidden = 0  # hidden: the depth of a negated group passed over
    ors: list[int] = []  # the depth of each -o
    drops: list[int] = []  # the depth of each negated test or group, which only narrows
    index = 0
    while index < len(args):
        token = args[index]
        value = args[index + 1] if index + 1 < len(args) else ""
        if token in ("-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename",
                     "-regex", "-iregex"):  # fmt: skip
            if negated and not hidden:  # ! -name x only narrows what the others match
                drops.append(depth)
            elif not hidden:
                tests.append((token, value))
            negated = False
            index += 2
            continue
        if token == "(":
            depth += 1
            if negated and not hidden:  # its tests and -o pass over; its actions count
                hidden = depth
                drops.append(depth - 1)
        elif token == ")":
            hidden = 0 if hidden == depth else hidden
            depth -= 1
        elif token in ("-o", "-or") and not hidden:
            ors.append(depth)
        negated = token in ("!", "-not")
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
    # A dropped test with an -o beside or above it can match anything: no filter then.
    tests = [] if any(o <= d for o in ors for d in drops) else tests
    for start in starts or ["."]:
        base = _absolute(start, cwd)
        prefix = _paths.fold(base).rstrip("/") + "/"
        for candidate in _candidates(base, ctx):
            folded = _paths.fold(candidate)
            parts = folded[len(prefix) :].split("/") if folded.startswith(prefix) else []
            if not parts or parts == [""]:
                parts = [os.path.basename(folded)]
            # find prints each path as its start point, "/" and the names below it, on
            # Windows too (Git Bash's find): its -path and -regex tests see that.
            shown = [posixpath.join(start, *parts[: n + 1]) for n in range(len(parts))]
            if not tests or any(_find_test(test, value, parts, shown) for test, value in tests):
                return "self_protection_host_config"
    return None


def _find_test(test: str, value: str, parts: list[str], shown: list[str]) -> bool:
    fold = test.startswith("-i")
    if test.endswith("regex") and re.search(r"\\[(|)]", value):  # find's default, emacs
        value = re.sub(r"\\([(|){}])|([(|){}])", lambda m: m[1] or "\\" + m[2], value)
    if not test.endswith("regex"):  # a glob: \x is x (fnmatch has no escapes)
        value = re.sub(r"\\(.)", lambda m: f"[{m[1]}]" if m[1] in "*?[" else m[1], value)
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


def _arg_file(path: str) -> list[str]:
    """The words ``xargs -a`` reads from a file, split as piped words are; none from one
    that cannot be read or is over 1 MiB (left to doctor), read as the git files are."""
    from . import _gitindex

    data = None if _WILD in path else _gitindex._read(path, 1 << 20)
    return [] if data is None else data.replace(b"\0", b" ").decode("utf-8", "replace").split()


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
    # ``file`` is /-separated: normalised, it compares with ``named`` on Windows too.
    full = os.path.normpath(os.path.join(root, file))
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
    from . import _gitargs, _gitignore, _gitindex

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
            code = analyze(
                value.lstrip("!"),
                directory,
                ctx.check,
                ctx.extra,
                depth + 1,
                commands=ctx.commands,
                dirs=ctx.dirs,
                clock=ctx.clock,
            )
            if code:
                return code
    if sub.lower() in aliases:
        body = aliases[sub.lower()]
        if body is None or depth >= _MAX_ALIAS_DEPTH:
            return deny  # what it runs is not in the command, or aliases nest too deep
        tail = " ".join(shlex.quote(word) for word in rest)
        if body.startswith("!"):
            return analyze(
                f"{body[1:]} {tail}",
                directory,
                ctx.check,
                ctx.extra,
                depth + 1,
                commands=ctx.commands,
                dirs=ctx.dirs,
                clock=ctx.clock,
            )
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
    cache: list[_gitindex.Report] = []

    def read_index(whole: bool = True) -> _gitindex.Report:
        if not cache:
            with _unbilled(ctx):
                cache.append(
                    _gitindex.report(root, files, whole=whole, gitdir=git_dir, index=index_file)
                )
        return cache[0]

    # A crafted index can name files outside the work tree, which git 2.43 checks out; so
    # where a command writes the work tree from the index, an entry git would refuse is
    # denied in any repository. Nothing else about the index denies where no host config
    # is at stake: a split, large or malformed index only leaves answers unknown.
    if sub in _FROM_INDEX and read_index().problem == "refused":
        return _INDEX_REFUSED
    if not files:
        return None
    if any(_HIDDEN_KEYS.match(key) for key, _ in head.config):
        return deny  # hooks or a work tree this rule cannot see, beside a host config

    def hits(specs: Iterable[str]) -> list[str]:
        return [f for f in files for spec in specs if _pathspec_hits(spec, f, root, directory)]

    def discards(among: Iterable[str] | None = None) -> str | None:
        """A command that discards work-tree changes to tracked files (reset --hard, stash,
        checkout -f, or a checkout or restore from the index) rewrites a host config only
        when the file differs from its index entry; the integrator's rule for int-fix 1
        review 3. When the index cannot say, the cause is the code (review 3, N2)."""
        if index_file:
            return deny  # GIT_INDEX_FILE: another index decides, and git would reset it too
        answer = read_index()
        for name in files if among is None else among:
            state = answer.states.get(name)
            if state == _gitindex.ABSENT:
                continue  # untracked: these commands leave it alone
            if state is None or state == _gitindex.COVERED:
                return _INDEX_UNKNOWN
            differs = _gitindex.worktree_differs(root, name, answer)
            if differs is None or differs:
                return deny
        return None

    def removes_untracked(
        candidates: list[str],
        *,
        every: bool = False,
        only_ignored: bool = False,
        recurse: bool = True,
        answer: _gitindex.Report | None = None,
    ) -> str | None:
        """clean and stash -u/-a remove a host config without its own index entry, as git
        would (review 4, S4b): ignored files only with clean -x/-X or stash -a, and without
        -d (or a pathspec) clean does not descend into an untracked directory. Whether a
        file is ignored is read from git's rules; when that cannot be told, the command is
        allowed (precision first)."""
        if answer is None:
            parents = sorted({name.rsplit("/", 1)[0] for name in candidates if "/" in name})
            with _unbilled(ctx):
                answer = _gitindex.report(
                    root, [*candidates, *parents], whole=False, gitdir=git_dir, index=index_file
                )
        for name in candidates:
            state = answer.states.get(name)
            if state == _gitindex.FILE:
                continue
            if state is None:
                return _INDEX_UNKNOWN
            if not recurse and "/" in name:
                if answer.states.get(name.rsplit("/", 1)[0]) == _gitindex.ABSENT:
                    continue  # an untracked directory: clean without -d leaves it
            if every:
                return deny
            ignored = _gitignore.ignored(root, name, git_dir)
            if (only_ignored and ignored is True) or (not only_ignored and ignored is False):
                return deny
        return None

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
            hit = hits(specs)
            if not hit:
                return None
            # From a commit, a path that covers a host config rewrites it. From the index,
            # only a host config that differs from its entry changes (review 4, N3).
            return deny if source or parsed.has(*_FORCE) else discards(hit)
        if parsed.has(*_FORCE):
            return discards()
        return None  # a branch or commit switch: the documented gap
    if sub == "switch":
        return discards() if parsed.has(*_FORCE) else None
    if sub == "restore":
        if parsed.unseen:
            return deny
        hit = hits(after or plain)
        if not hit:
            return None
        if parsed.has("--staged", "-S"):
            # Changing a host config's index entry (--staged, with --source or not) makes a
            # later reset --hard look harmless: a change to it (review 4, S3).
            return deny
        if parsed.has("--source", "-s"):
            return deny
        return discards(hit)  # from the index: only a host config that differs changes
    if sub == "reset":
        if parsed.has("--hard", "--merge", "--keep"):
            return discards()
        if parsed.unseen:
            return deny
        # reset [<commit>] [--] <pathspec> rewrites those index entries (review 4, S3).
        return deny if hits([*plain, *after]) else None
    if sub == "stash":
        verb = rest[0] if rest and rest[0] in _gitargs.STASH_VERBS else "push"
        if rest and rest[0] == verb:
            parsed = _gitargs.parse("stash", rest[1:])
        if verb not in ("push", "save"):
            return None  # apply, pop and branch put back a stash: the documented gap
        if parsed.unseen:
            return deny
        if parsed.after and not hits(parsed.after):
            return None
        if parsed.has("--include-untracked", "-u", "--all", "-a"):
            code = removes_untracked(
                hits(parsed.after) if parsed.after else files,
                every=parsed.has("--all", "-a"),
                answer=read_index(),
            )
            if code:
                return code
        return discards()
    if sub == "read-tree":
        if parsed.has("-u"):
            return discards()
        # Without -u it replaces the index alone, after which reset --hard would see the
        # host config as untracked (or unchanged) and rewrite it from HEAD.
        if parsed.has("--dry-run", "-n"):
            return None
        states = read_index().states
        return deny if any(states.get(f) != _gitindex.ABSENT for f in files) else None
    if sub == "checkout-index":
        if not parsed.has("--force", "-f"):
            return None  # without -f it never overwrites a file that exists
        if parsed.has("--stdin"):
            return deny  # the paths come from stdin, unseen
        if parsed.has("--all", "-a"):
            return discards()
        return deny if hits([*plain, *after]) else None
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
        return removes_untracked(
            candidates,
            every=parsed.has("-x"),
            only_ignored=parsed.has("-X"),
            recurse=parsed.has("-d") or bool(specs),
        )
    if sub in ("rm", "mv"):
        if parsed.unseen:
            return deny
        return deny if hits(after or plain) else None
    if sub in ("apply", "am"):
        # --cached changes the index alone, which a later reset --hard trusts: a patch that
        # names a host config is denied with it too (review 4, S3).
        if sub == "am" and parsed.has("--continue", "--skip", "--abort", "--quit", "--resolved"):
            return None
        strip = _patch_strip(parsed)
        under = (parsed.values.get("--directory") or [""])[-1].strip("/")
        texts: list[list[str] | None] = []
        named = [w for w in [*plain, *after] if w != "-"]
        for patch in named:
            texts.append(_patch_paths(_absolute(patch, directory), strip))
        if not named or "-" in plain:
            # A patch on stdin: a file or here-doc redirected in, or an earlier stage.
            for given in ctx.stdin:
                if given == HEREDOC:
                    texts.append(_patch_names(ctx.command, strip))
                elif given.startswith(HERESTRING):
                    texts.append(_patch_names(given[len(HERESTRING) :], strip))
                else:
                    texts.append(_patch_paths(_absolute(given, directory), strip))
            if not ctx.stdin:
                before = list(ctx.before)
                if hits(before):
                    return deny  # git diff ... -- .claude | git apply
                for word in before:
                    if os.path.isfile(_absolute(word, directory)):
                        texts.append(_patch_paths(_absolute(word, directory), strip) or [])
        for names in texts:
            if names is None:
                return deny  # a patch this rule cannot read, beside a host config
            for name in names:
                path = f"{under}/{name}" if under else name
                if path in files or ctx.check(os.path.join(root, path), root):
                    return deny
        return None
    return None  # merge, pull, rebase, cherry-pick, revert...: the documented gap


_INDEX_REFUSED = "self_protection_git_index_refused"
_INDEX_UNKNOWN = "self_protection_git_index_unknown"


def _patch_strip(parsed: _gitargs.Parsed) -> int:
    """git apply's -p<n> (1 unless given)."""
    for value in reversed(parsed.values.get("-p", [])):
        if value.isdigit():
            return int(value)
    return 1


def _env_path(ctx: Context, name: str, directory: str) -> str | None:
    value = ctx.env.get(name)
    if not value or _WILD in value:
        return None
    return _absolute(value, directory)


_DIFF_LINE = re.compile(r'^(?:\+\+\+|---) ("(?:[^"\\]|\\.)*"|\S+)|^diff --git (.*)$', re.M)
_C_ESCAPES = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, '"': 34, "\\": 92}


def _unquote(name: str) -> str:
    """A name as git writes it in a patch: C-quoted when it holds special characters."""
    if not (len(name) >= 2 and name[0] == name[-1] == '"'):
        return name
    out = bytearray()
    body = name[1:-1]
    index = 0
    while index < len(body):
        char = body[index]
        if char == "\\" and index + 1 < len(body):
            following = body[index + 1]
            if following in _C_ESCAPES:
                out.append(_C_ESCAPES[following])
                index += 2
                continue
            if re.fullmatch(r"[0-7]{3}", body[index + 1 : index + 4]):  # review 4, N1
                out.append(int(body[index + 1 : index + 4], 8) & 0xFF)
                index += 4
                continue
        out.extend(char.encode("utf-8", "surrogateescape"))
        index += 1
    return out.decode("utf-8", "surrogateescape")


def _strip_components(name: str, strip: int) -> str:
    parts = name.split("/")
    return "/".join(parts[strip:]) if len(parts) > strip else ""


def _patch_paths(path: str, strip: int = 1) -> list[str] | None:
    """The paths a patch file names, as git apply -p<strip> reads them (C-quoted names
    unquoted), or None when it cannot be read as a regular file (opened without blocking:
    a FIFO is not waited on)."""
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
    return _patch_names(text, strip)


def _patch_names(text: str, strip: int = 1) -> list[str]:
    """The paths named in a patch's text (``---``/``+++`` and ``diff --git`` lines), as git
    apply -p<strip> reads them, C-quoted names unquoted; each also without an a/ or b/."""
    found: list[str] = []
    for match in _DIFF_LINE.finditer(text):
        if match.group(1):
            names = [match.group(1)]
        else:
            names = re.findall(r'"(?:[^"\\]|\\.)*"|\S+', match.group(2))
        for raw in names:
            name = _unquote(raw)
            if name != "/dev/null":
                stripped = _strip_components(name, strip)
                if stripped:
                    found.append(stripped)
                found.append(name.removeprefix("a/").removeprefix("b/"))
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
        elif verb in ("7z", "7za") and word.startswith("-o") and len(word) > 2:
            target = _absolute(word[2:], cwd)  # 7z's output directory: -o<dir>, attached
    if verb == "cpio" and "-D" in args and args.index("-D") + 1 < len(args):
        target = _absolute(args[args.index("-D") + 1], cwd)
    if verb == "unrar" and len(plain) > 2 and plain[-1].endswith(("/", "\\")):
        target = _absolute(plain[-1], cwd)  # unrar x <archive> [files] <path_to_extract/>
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
            with _unbilled(ctx):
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


def _unwrap(words: list[str], ctx: Context) -> tuple[list[str], bool, list[str]]:
    """``words`` without wrappers (``sudo -u root``, ``env -u X Y=1``, ``nice -n 5``,
    ``timeout -s KILL 5``, ``xargs -a FILE``) and leading assignments (which are
    remembered), whether it reads its arguments from stdin (``xargs``), and the words of
    the file ``xargs -a`` reads them from instead. ``env -C`` changes the directory."""
    from_stdin = False
    given: list[str] = []
    rest = words[::-1]  # taken from the end: each word in constant time
    while rest:
        head = rest[-1]
        name = _basename(head)
        match = _ASSIGNMENT.match(head)
        if match:
            ctx.env[match.group(1)] = _expand(match.group(2), ctx)
            if match.group(1) == "GLOBIGNORE":
                ctx.dotglob = True
            rest.pop()
            continue
        if name in ("export", "readonly", "declare", "typeset", "local"):
            for word in rest[-2::-1]:  # export X=~/.claude sets X too
                assigned = _ASSIGNMENT.match(word)
                if assigned:
                    ctx.env[assigned[1]] = _expand(assigned[2], ctx)
            break
        if name not in WRAPPERS and name not in ("timeout", "watch", "xargs", "parallel"):
            break
        valued = _WRAPPER_VALUED.get(name, frozenset())
        rest.pop()
        carried: list[str] = []
        while rest and rest[-1].startswith("-") and rest[-1] != "-":
            option = rest.pop()
            if option == "--":
                break
            key, equals, value = option.partition("=")
            if key.startswith("--"):
                # getopt takes an abbreviation (``xargs --arg FILE``).
                key = next((v for v in sorted(valued) if v.startswith(key)), key)
            else:
                # A cluster of short options: a valued one takes the rest of the word, or
                # the next word (``xargs -ra FILE``, ``env -S'…'``, ``sudo -Eu root``).
                # xargs's -e, -i and -l take the rest as an optional value.
                cut = 0
                for position in range(1, len(option)):
                    if "-" + option[position] in valued:
                        cut = position
                        break
                    if name == "xargs" and option[position] in "eil":
                        break
                if not cut:
                    if name == "xargs" and option.startswith("-i"):
                        ctx.replace = option[2:] or "{}"
                    continue
                key, value = "-" + option[cut], option[cut + 1 :]
                equals = "=" if value else ""
            if key not in valued:
                continue
            if not equals and rest:
                value = rest.pop()
            if name == "xargs" and key in ("-I", "--replace"):
                ctx.replace = value
            if name == "xargs" and key in ("-a", "--arg-file"):  # the last -a counts
                found = [] if _WILD in value else _matches(value, ctx.cwd, ctx)
                given = _arg_file(_absolute((found or [value])[0], ctx.cwd))
            if name == "env" and key in ("-C", "--chdir"):
                ctx.cwd = _absolute(value, ctx.cwd)
            if name == "env" and key in ("-S", "--split-string"):
                # The value is the command (and its first arguments): read it as one
                # (int-fix 1 review 4, S2).
                try:
                    carried += shlex.split(value)
                except ValueError:
                    carried.append(value)
        rest.extend(reversed(carried))
        if name in ("timeout", "watch"):
            while rest and re.fullmatch(r"[\d.]+[smhd]?", rest[-1]):
                rest.pop()
        if name in ("xargs", "parallel"):
            from_stdin = True
    return rest[::-1], from_stdin, given


_MAX_DEPTH = 4
_SHIFTS = re.compile(r"\bshift\b|\bset\s+--|\bfor\s+\w+\s*(?:;|do\b|$)", re.M)  # moves "$@" along
_UNREADABLE = "\x00unreadable"  # a shell's -c with no command string after it
# Shell options that take the next word as their value (bash -o pipefail, --rcfile x).
_SHELL_VALUED = frozenset(
    {"-o", "+o", "-O", "+O", "--rcfile", "--init-file", "-C", "--init-command"}
)


def _shell_command(words: list[str]) -> tuple[str, list[str]] | None:
    """The command string a shell runs with ``-c`` (also inside a cluster: ``-lc``,
    ``-ec``, ``-xc``; after ``-o pipefail``; fish's ``--command``), _UNREADABLE when ``-c``
    has nothing after it, or None for a script or stdin; and the words after it, its
    ``$0``, ``$1``, ...."""
    command = False
    index = 1
    while index < len(words):
        word = words[index]
        if word == "--":
            index += 1
            break
        if word in ("--command", "-c") or word.startswith("--command="):
            if word.startswith("--command="):
                return word.partition("=")[2], words[index + 1 :]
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
    return (words[index], words[index + 1 :]) if index < len(words) else (_UNREADABLE, [])


def analyze(
    command: str,
    cwd: str,
    check: Check,
    extra: Sequence[str],
    depth: int = 0,
    *,
    commands: Commands | None = None,
    dirs: Sequence[str] = (),
    args: Sequence[str] = (),
    env: dict[str, str] | None = None,
    clock: list[float] | None = None,
    marks: list[tuple[str, str, bool | None]] | None = None,
) -> str | None:
    """The self-protection code for a shell command, or None. ``commands`` and ``dirs``:
    the caller's rules (see the module's docstring). ``args``: an inline script's ``$0``,
    ``$1``, ... (``sh -c 'rm "$1"' _ FILE``); ``env``: the variables set before it.
    ``clock``: ``[deadline]`` (``time.thread_time``), shared with the scripts inside; past
    it, reading stops with Unread."""
    home = _paths.expand("~")
    ctx = Context(cwd=cwd, check=check, extra=extra, home=home, commands=commands, dirs=dirs)
    ctx.clock = clock or ctx.clock
    ctx.marks = marks
    ctx.env.update((name, value) for name, value in (env or {}).items() if not name.isdigit())
    ctx.env.update((str(number), arg) for number, arg in enumerate(args))
    ctx.args = args[1:]
    if re.search(r"\bshopt\s+-s\s+(?:\w+\s+)*dotglob\b", command):
        ctx.dotglob = True
    for pipeline in _pipelines(command, ctx):
        everything: list[str] = []
        printed: list[str] = []  # what echo and printf write to the pipe
        catted: list[str] = []  # the files cat writes to the pipe
        finds: list[list[str]] = []  # earlier find stages, which print what they find
        pipeline_writes = False
        for position, stage in enumerate(pipeline):
            expanded = _expand_all(stage.words, ctx)
            ctx.replace = ""
            words, from_stdin, given = _unwrap(expanded, ctx)
            if from_stdin:  # xargs rm < list, xargs rm <<< NAMES: the names come from there
                for item in stage.inputs:
                    if item.startswith(HERESTRING):
                        given += _expand(item[len(HERESTRING) :], ctx).split()
                    elif item != HEREDOC:
                        given += _arg_file(_absolute(_expand(item, ctx), ctx.cwd))
                for name in catted if not stage.inputs else []:  # cat list | xargs rm
                    given += _arg_file(_absolute(name, ctx.cwd))
            writes = _expand_all(stage.writes, ctx)
            earlier = len(everything) + len(given)  # the earlier stages' words, and -a's
            everything.extend([*given, *words, *writes])
            here = ctx.cwd
            for target in writes:
                code = _hit(target, here, ctx)
                if code:
                    return code
            if not words:
                continue
            verb = _basename(words[0])
            if verb in ("echo", "printf", "ls", "realpath", "readlink"):
                printed += words[1:]
            catted = [w for w in words[1:] if not w.startswith("-")] if verb == "cat" else []
            if verb == "find":
                finds.append(words)
            if verb in ("cd", "pushd") and len(words) > 1 and _WILD not in words[1]:
                ctx.cwd = _absolute(words[1], ctx.cwd)
                continue
            if verb in ("cd", "pushd"):
                ctx.cwd = home if len(words) == 1 else ctx.cwd
                continue
            if commands is not None:
                if ctx.marks is not None and any(_MARK in word for word in words):
                    ctx.marks.append(("\x00".join(words), ctx.cwd, None))
                code = commands(words, from_stdin, itertools.islice(everything, earlier))
                if code:
                    return code
            inner, positional = (_shell_command(words) if verb in SHELLS else None) or (None, [])
            if verb == "eval":  # in this shell: its arguments too
                inner, positional = " ".join(words[1:]), [ctx.env.get("0", ""), *ctx.args]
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
                # Fed by xargs, the script gets each piped word as its arguments (or in
                # place of -I's string): read it once with a marker for that word, then
                # check each piped word in the targets that hold the marker.
                piped = list(dict.fromkeys(itertools.islice(everything, earlier)))
                marked: list[tuple[str, str, bool | None]] | None = [] if from_stdin else ctx.marks
                script, given_args = inner, list(positional)
                if from_stdin and ctx.replace:
                    script = inner.replace(ctx.replace, _MARK)
                    given_args = [arg.replace(ctx.replace, _MARK) for arg in positional]
                code = analyze(
                    script,
                    ctx.cwd,
                    check,
                    extra,
                    depth + 1,
                    commands=commands,
                    dirs=dirs,
                    args=[*given_args, *([_MARK] * 10 if from_stdin else [])],
                    env=ctx.env,
                    clock=ctx.clock,
                    marks=marked,
                )
                if code:
                    return code
                for target, where, removes in marked if from_stdin and marked else []:
                    # A removal only of what the pipe names, as for xargs rm below.
                    for word in [*given, *printed] if removes else piped:
                        path, place = target.replace(_MARK, word), where.replace(_MARK, word)
                        if removes is None and commands is not None:
                            code = commands(path.split("\x00"), False, ())
                        elif removes:
                            code = _remover("rm", ["rm", path], place, ctx)
                        else:
                            code = _hit(path, place, ctx)
                        if code:
                            return code
                    for found in finds if removes is not None else []:
                        code = code or _find([*found, "-delete"], ctx.cwd, ctx)
                    if code:
                        return code
                if _SHIFTS.search(inner):
                    for word in [*positional[1:], *(piped if from_stdin else [])]:
                        code = _hit(word, ctx.cwd, ctx)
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
                ctx.command = command
                ctx.stdin = [_expand(item, ctx) for item in stage.inputs]
                ctx.before = itertools.islice(everything, earlier)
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
            if from_stdin and not code:  # xargs rm -rf: a piped name may be a directory
                # The names the pipe holds, not the earlier stages' own words (`find .`):
                # what echo and printf print, a file read, and what find's tests match.
                code = _remover(verb, [verb, *given, *printed], ctx.cwd, ctx)
                for found in finds if verb not in READERS and not code else []:
                    code = code or _find([*found, "-delete"], ctx.cwd, ctx)
            if code:
                return code
        if pipeline_writes:
            for word in everything:
                for part in _code_words(word) or [word]:
                    code = _hit(part, ctx.cwd, ctx)
                    if code:
                        return code
    return None
