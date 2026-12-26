"""File reads that carry no path of their own to check: a shell command that would print a
sensitive file (``cat .env``), a search inside one, and a file a prompt mentions with ``@``.

The path rules (``_paths``) deny an agent's own read of ``.env``. The next thing an agent
tries is the shell, so the same rules apply to what a command would print. Only commands
that print a file's content count. ``ls``, ``test -f .env``, ``source .env``,
``--env-file .env``, ``cp .env.example .env``, ``git add`` and an edit in place show nothing
of it, nor does a value kept in a variable (``URL=$(grep URL .env)``) unless it is echoed.

Not covered: a program that opens the file itself (a script, ``python -c``), a copy read
under another name, and a search of a whole directory. Their output is still scanned.
"""

from __future__ import annotations

import os
import re
import stat
import time
from collections.abc import Iterator, Mapping, Sequence
from typing import Any

from . import _paths, _shell

__all__ = ["READ_SECONDS", "mentioned", "printed", "searched", "shown"]

# This thread's CPU for one call's commands. Past it the call is denied unread, as for
# self-protection (_selfprotect.SHELL_SECONDS).
READ_SECONDS = 3.0

# Programs whose operands are files they print, whole or in part.
_PRINTERS = frozenset(
    {
        "cat", "less", "more", "head", "tail", "bat", "batcat", "nl", "tac", "rev", "sort",
        "uniq", "cut", "column", "fold", "paste", "join", "comm", "diff", "sdiff", "xxd", "od",
        "hexdump", "strings", "base64", "base32", "zcat", "zless", "get-content", "gc", "type",
        "expand", "fmt", "pr", "iconv", "view",
    }
)  # fmt: skip
# Programs whose first operand is a pattern or a program, not a file, unless an option gives
# it; and their options that take the next word (``--arg`` takes two).
_PATTERN_FIRST: dict[str, frozenset[str]] = {
    "grep": frozenset("-e -f --regexp --file".split()),
    "sed": frozenset("-e -f --expression --file".split()),
    "awk": frozenset("-f --file".split()),
    "jq": frozenset("-f --from-file".split()),
}
_ALIASES = {
    "egrep": "grep", "fgrep": "grep", "rg": "grep", "ag": "grep", "ack": "grep", "zgrep": "grep",
    "select-string": "grep", "sls": "grep", "findstr": "grep", "gsed": "sed", "gawk": "awk",
    "mawk": "awk", "nawk": "awk", "yq": "jq",
}  # fmt: skip
_VALUED: dict[str, frozenset[str]] = {
    "grep": frozenset(
        "-A -B -C -m -d -D -g -t -T -j --after-context --before-context --context --max-count "
        "--type --glob --iglob --include --exclude --exclude-dir --color --threads -pattern".split()
    ),
    "sed": frozenset({"-l", "--line-length"}),
    "awk": frozenset({"-F", "-v", "--field-separator", "--assign"}),
    "jq": frozenset({"--indent", "-L"}),
}
_TWO_VALUES = frozenset({"--arg", "--argjson", "--slurpfile", "--rawfile"})
# grep options that print no line of the file: a count, names, or nothing.
_QUIET = frozenset(
    "--quiet --silent --count --files-with-matches --files-without-match --files".split()
)
_GIT_READS = frozenset({"show", "diff", "blame", "annotate", "cat-file", "log"})
_GIT_QUIET = frozenset("--stat --numstat --shortstat --name-only --name-status --quiet -s".split())
_WORD = re.compile(
    r"(?<![\w-])(?:"
    + "|".join(sorted(map(re.escape, {*_PRINTERS, *_PATTERN_FIRST, *_ALIASES, "git", "done"})))
    + r")(?![\w-])|\$\(\s*<",
    re.IGNORECASE,
)
_SHORT = re.compile(r"\$\(\s*<\s*([^\s)\"]+)")  # $(< FILE), the shell's own cat
_EMPTY = re.compile(r"(?<!\S)(?:\"\"|'')(?!\S)")  # grep "" FILE: dropped as a word, still a pattern
_GLOBS = re.compile(r"[*?\[\]]")
_CAPTURE = re.compile(r"(?<![\w$-])(\w+)=\"?(\$\((?!\()|`)")


def _codes(word: str, ctx: _shell.Context, *, disk: bool = True) -> list[str]:
    """The sensitive-path codes of a word that names a file: as written (a glob without its
    wildcards, an unknown variable left out), and for a glob what it matches on disk."""
    if time.thread_time() > ctx.clock[0]:
        raise _shell.Unread
    found = _paths.sensitive(_GLOBS.sub("", word).replace(_shell._WILD, ""), ctx.cwd)
    if disk and not found and _shell._WILD not in word and _GLOBS.search(word):
        for item in _shell._matches(word, ctx.cwd, ctx):
            found = _paths.sensitive(item, ctx.cwd)
            if found:
                break
    return found


def _any(words: Sequence[str], ctx: _shell.Context, *, disk: bool = True) -> list[str]:
    for word in words:
        codes = _codes(word, ctx, disk=disk) if word else []
        if codes:
            return codes
    return []


def _operands(verb: str, words: Sequence[str]) -> list[str] | None:
    """The files a pattern-first program (``grep``, ``sed``, ``awk``, ``jq``) prints from,
    and a search's file globs; None when it prints none of their content."""
    given, valued = _PATTERN_FIRST[verb], _VALUED[verb]
    files: list[str] = []
    globs: list[str] = []
    pattern = False
    rest = list(reversed(words))
    while rest:
        word = rest.pop()
        if word == "--":
            files += reversed(rest)
            break
        if not word.startswith("-") or word == "-":
            files.append(word)
            continue
        name, equals, value = word.partition("=")
        if verb == "sed" and (word.startswith("-i") or name == "--in-place"):
            return None
        if verb == "grep":
            if name in _QUIET:
                return None
            if name.casefold() in ("-path", "-literalpath"):
                globs.append(rest.pop() if rest else "")
                continue
            cluster = re.match(r"-([a-zA-Z]+)", word) if not word.startswith("--") else None
            for letter in cluster.group(1) if cluster and name != "-pattern" else "":
                if letter in "qclL" and name.casefold() != "-pattern":
                    return None
                if f"-{letter}" in given or f"-{letter}" in valued:
                    break
        if name in _TWO_VALUES:
            del rest[-2:]
        elif name in given or name in valued or name.casefold() in valued:
            pattern = pattern or name in given or name.casefold() == "-pattern"
            if not equals:
                value = rest.pop() if rest else ""
            if name in ("-g", "--glob", "--iglob", "--include"):
                globs.append(value)
        elif word[:2] in given:  # -e'PATTERN'
            pattern = True
    return [*globs, *(files if pattern or globs and not files else files[1:])]


def _git(words: Sequence[str]) -> list[str]:
    """The files a git command prints: ``show REV:PATH``, ``diff PATH``, ``blame PATH``."""
    index = 1
    while index < len(words) and words[index].startswith("-"):
        index += 2 if words[index] in ("-C", "-c", "--git-dir", "--work-tree") else 1
    if index >= len(words) or words[index] not in _GIT_READS or _GIT_QUIET & set(words):
        return []
    if words[index] == "log" and not {"-p", "-u", "--patch"} & set(words):
        return []
    return [word.rsplit(":", 1)[-1] for word in words[index + 1 :] if not word.startswith("-")]


def _stage(
    words: list[str], inputs: Sequence[str], piped: Sequence[str], looped: Sequence[str],
    ctx: _shell.Context,
) -> list[str]:  # fmt: skip
    """The codes of what one command prints. ``piped``: the names xargs gives it.
    ``looped``: the words of the ``for`` loops around it, for a file named by a variable."""
    verb = _shell._basename(words[0])
    verb = _ALIASES.get(verb, verb)
    if verb == "find":
        for index, word in enumerate(words):
            if word in ("-exec", "-execdir", "-ok") and index + 1 < len(words):
                command = [*words[index + 1 :], *(["x"] if len(words) == index + 2 else [])]
                program = _ALIASES.get(_shell._basename(command[0]), _shell._basename(command[0]))
                if program in _PATTERN_FIRST:
                    shows = _operands(program, [*command[1:], "x"]) is not None
                else:
                    shows = program in _PRINTERS
                if shows:
                    return _any([w for w in words[1:index] if not w.startswith("-")], ctx)
        return []
    if verb == "git":
        return _any(_git(words), ctx, disk=False)
    if verb in ("echo", "printf"):
        if "$(" not in ctx.command and "`" not in ctx.command:
            return []
        parts = [part for word in words[1:] for part in _shell._code_words(word)]
        for index, part in enumerate(parts):
            inner = _ALIASES.get(_shell._basename(part), _shell._basename(part))
            if inner in _PRINTERS or inner in _PATTERN_FIRST:
                return _any(parts[index + 1 :], ctx, disk=False)
        return _any([*inputs, *_SHORT.findall(ctx.command)], ctx)
    if verb == "done":
        return _any(inputs, ctx)
    if verb in _PATTERN_FIRST:
        files = _operands(verb, words[1:])
        if files is None:
            return []
        disk = verb != "grep"  # a search of `*` names no file
    elif verb in _PRINTERS:
        files, disk = [word for word in words[1:] if not word.startswith("-")], True
    else:
        return []
    names = [*files, *inputs, *piped]
    if any(_shell._WILD in word for word in files):
        names += looped
    return _any(names, ctx, disk=disk)


def _captures(command: str) -> tuple[str, list[tuple[str, str]]]:
    """``command`` with each ``NAME=$(...)`` emptied, and the (name, inner command) pairs:
    what such a command prints goes into the variable, not to the agent."""
    out: list[str] = []
    kept: list[tuple[str, str]] = []
    end = 0
    for match in _CAPTURE.finditer(command):
        if match.start() < end:
            continue
        start = index = match.end()
        if match.group(2) == "`":
            index = command.find("`", start)
        else:
            depth, quote = 1, ""
            while index < len(command):
                char = command[index]
                if char == "\\":
                    index += 1
                elif quote:
                    quote = "" if char == quote else quote
                elif char in "'\"":
                    quote = char
                elif char in "()":
                    depth += 1 if char == "(" else -1
                    if depth == 0:
                        break
                index += 1
        if not 0 <= index < len(command):
            break  # never closed: read as it stands
        kept.append((match.group(1), command[start:index]))
        out += [command[end : match.start()], match.group(1), "=_"]
        end = index + 1
        if match.group(0)[len(match.group(1)) + 1] == '"' and command[end : end + 1] == '"':
            end += 1
    return "".join([*out, command[end:]]), kept


def printed(
    command: str, cwd: str | None, *, clock: list[float] | None = None, depth: int = 0
) -> list[str]:
    """The sensitive-path codes of a file ``command`` would print, or an empty list. Raises
    ``_shell.Unread`` when the command takes more than READ_SECONDS to read."""
    if not _WORD.search(command):
        return []
    clock = clock or [time.thread_time() + READ_SECONDS]
    base = cwd if cwd and os.path.isabs(cwd) else os.getcwd()
    plain, captures = _captures(_EMPTY.sub(".", command))
    ctx = _shell.Context(
        cwd=base, check=lambda path, where: None, extra=(), home=_paths.expand("~"), clock=clock
    )
    ctx.command = plain
    looped: list[str] = []
    for pipeline in _shell._pipelines(plain, ctx):
        earlier: list[str] = []
        for stage in pipeline:
            words, from_stdin, given = _shell._unwrap(_shell._expand_all(stage.words, ctx), ctx)
            inputs = [
                _shell._expand(item, ctx)
                for item in stage.inputs
                if item != _shell.HEREDOC and not item.startswith(_shell.HERESTRING)
            ]
            if words:
                verb = _shell._basename(words[0])
                if verb == "for":
                    looped += words[3:]
                elif verb in ("cd", "pushd"):
                    if len(words) > 1 and _shell._WILD not in words[1]:
                        ctx.cwd = _shell._absolute(words[1], ctx.cwd)
                else:
                    inner = " ".join(words[1:]) if verb == "eval" else None
                    if verb in _shell.SHELLS:
                        inner = (_shell._shell_command(words) or (None,))[0]
                    if inner is not None:
                        inside = depth < _shell._MAX_DEPTH
                        codes = (
                            printed(inner, ctx.cwd, clock=clock, depth=depth + 1) if inside else []
                        )
                    else:
                        piped = [*given, *earlier] if from_stdin else []
                        codes = _stage(words, inputs, piped, looped, ctx)
                    if codes:
                        return codes
            earlier += words[1:]
    for name, inner in captures:
        shown = re.search(rf"\b(?:echo|printf)\b[^;&|\n]*\$\{{?{re.escape(name)}\b", plain)
        if shown:
            codes = printed(inner, base, clock=clock, depth=depth + 1)
            if codes:
                return codes
    return []


# --- Search and view tools ---------------------------------------------------------------


def searched(arguments: Mapping[str, Any], cwd: str | None) -> list[str]:
    """The codes of a search tool's call (Claude Code's ``Grep``, Copilot's ``grep``) that
    returns lines of a sensitive file: one its path or its file glob names. Without
    ``output_mode: "content"`` the tool returns names or counts."""
    if arguments.get("output_mode") != "content":
        return []
    paths = arguments.get("path")
    named = [paths] if isinstance(paths, str) else paths if isinstance(paths, list) else []
    globs = arguments.get("glob")
    for item in [globs] if isinstance(globs, str) else globs if isinstance(globs, list) else []:
        if isinstance(item, str) and not item.startswith("!"):
            named = [*named, *(_GLOBS.sub("", part) for part in _shell._braces(item))]
    for path in named:
        codes = _paths.sensitive(path, cwd) if isinstance(path, str) and path else []
        if codes:
            return codes
    return []


def shown(tool_name: str, tool_input: Any, cwd: str | None) -> list[str]:
    """The sensitive-path codes of a file one tool call would show: a search tool's, or any
    shell command in its arguments (found as self-protection finds them)."""
    from ._base import iter_strings
    from ._selfprotect import _COMMAND_KEYS, _SHELL_TOOLS

    name = tool_name.casefold().rsplit("__", 1)[-1].rsplit(":", 1)[-1]
    if name == "grep" and isinstance(tool_input, Mapping):
        return searched(tool_input, cwd)
    shell = name in _SHELL_TOOLS
    if isinstance(tool_input, str):
        commands = [tool_input] if shell else []
    else:
        commands = [
            text
            for key, text in iter_strings(tool_input)
            if key is not None and key.casefold() in _COMMAND_KEYS
        ]
    clock = [time.thread_time() + READ_SECONDS]
    for command in commands:
        if command.lstrip().startswith("*** Begin Patch"):
            continue
        codes = printed(command, cwd, clock=clock)
        if codes:
            return codes
    return []


# --- Files a prompt mentions --------------------------------------------------------------

_MENTION = re.compile(r"(?<!\S)@(?:\"([^\"\n]+)\"|(\S+))")
_LINES = re.compile(r"#L?\d+(?:-L?\d+)?$")
_TRAILING = ".,;:!?)]}'\""
# Files the client attaches as pictures or documents: no text to scan (decision-table.md).
_NOT_TEXT = (b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"RIFF", b"%PDF-")


def mentioned(prompt: str, cwd: str | None, limit: int) -> Iterator[tuple[str, str]]:
    """(path, text) of each regular file ``prompt`` mentions with ``@``, as Claude Code finds
    them: ``@path``, ``@"a path"``, ``@path#L1-20``, with punctuation after it left out. The
    text stops one character past ``limit``, so that a longer file is over the scan's cap."""
    base = cwd if cwd and os.path.isabs(cwd) else os.getcwd()
    seen: set[str] = set()
    for match in _MENTION.finditer(prompt):
        written = match.group(1) or match.group(2)
        forms = [written, _LINES.sub("", written), written.rstrip(_TRAILING)]
        forms.append(_LINES.sub("", forms[-1]))
        for form in dict.fromkeys(forms):
            path = os.path.normpath(os.path.join(base, _paths.expand(form)))
            if path in seen:
                break
            try:
                if not stat.S_ISREG(os.stat(path).st_mode):
                    continue
                with open(path, "rb") as file:
                    raw = file.read(4 * (limit + 1))
            except (OSError, ValueError):
                continue
            seen.add(path)
            text = "" if raw.startswith(_NOT_TEXT) else raw.decode("utf-8", errors="replace")
            yield path, text[: limit + 1]
            break
