"""git's command-line grammar, as far as self-protection needs it (int-fix 1 review 2, S2).

Rules about git commands must see an option however it is spelled. git's parse-options
accepts any unambiguous prefix of a long option (``--har`` is ``--hard``), bundles short
flags (``-qf``), takes an option's value attached or as the next word (``-mwip``,
``-m wip``, ``--message=wip``, ``--message wip``), and reads paths from a file or stdin
(``--pathspec-from-file``). ``parse`` turns a subcommand's words into canonical option
names, their values, the plain words before ``--`` and the words after it.

The tables list every option the rules ask about and every option that takes a value;
other options may be missing. A prefix is resolved against the table: when it fits
several entries it counts as all of them (git would refuse it as ambiguous), and when it
fits none it is kept as written. So a missing option can only make a rule deny a command
git would refuse anyway, never let a listed option through.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

__all__ = ["Global", "Parsed", "STASH_VERBS", "parse", "parse_global"]

# subcommand: (short options taking a value, long options taking a value, other long options)
_SPEC: dict[str, tuple[str, frozenset[str], frozenset[str]]] = {
    "checkout": (
        "bB",
        frozenset({"--orphan", "--conflict", "--pathspec-from-file"}),
        frozenset(
            {"--force", "--merge", "--detach", "--pathspec-file-nul", "--patch", "--ours",
             "--theirs", "--quiet", "--progress", "--no-progress", "--track", "--no-track",
             "--guess", "--no-guess", "--overlay", "--no-overlay", "--recurse-submodules",
             "--no-recurse-submodules", "--overwrite-ignore", "--no-overwrite-ignore",
             "--ignore-other-worktrees", "--ignore-skip-worktree-bits"}
        ),
    ),
    "switch": (
        "cC",
        frozenset({"--create", "--force-create", "--orphan", "--conflict"}),
        frozenset(
            {"--force", "--discard-changes", "--merge", "--detach", "--guess", "--no-guess",
             "--track", "--no-track", "--quiet", "--progress", "--no-progress",
             "--recurse-submodules", "--no-recurse-submodules", "--ignore-other-worktrees"}
        ),
    ),
    "restore": (
        "s",
        frozenset({"--source", "--conflict", "--pathspec-from-file"}),
        frozenset(
            {"--staged", "--worktree", "--patch", "--ours", "--theirs", "--merge",
             "--ignore-unmerged", "--overlay", "--no-overlay", "--pathspec-file-nul",
             "--quiet", "--progress", "--no-progress", "--recurse-submodules",
             "--no-recurse-submodules", "--ignore-skip-worktree-bits"}
        ),
    ),
    "reset": (
        "",
        frozenset({"--pathspec-from-file"}),
        frozenset(
            {"--hard", "--merge", "--keep", "--soft", "--mixed", "--quiet", "--no-quiet",
             "--pathspec-file-nul", "--intent-to-add", "--recurse-submodules",
             "--no-recurse-submodules", "--patch", "--refresh", "--no-refresh"}
        ),
    ),
    "stash": (
        "m",
        frozenset({"--message", "--pathspec-from-file"}),
        frozenset(
            {"--keep-index", "--no-keep-index", "--include-untracked",
             "--no-include-untracked", "--only-untracked", "--all", "--pathspec-file-nul",
             "--patch", "--staged", "--quiet", "--index"}
        ),
    ),
    "read-tree": (
        "",
        frozenset({"--prefix", "--index-output", "--exclude-per-directory"}),
        frozenset(
            {"--reset", "--trivial", "--aggressive", "--dry-run", "--empty",
             "--no-sparse-checkout", "--recurse-submodules", "--no-recurse-submodules",
             "--quiet"}
        ),
    ),
    "checkout-index": (
        "",
        frozenset({"--prefix", "--stage"}),
        frozenset(
            {"--force", "--all", "--stdin", "--temp", "--index", "--quiet", "--no-create",
             "--ignore-skip-worktree-bits"}
        ),
    ),
    "update-index": (
        "",
        frozenset({"--chmod"}),
        frozenset(
            {"--index-info", "--stdin", "--remove", "--force-remove", "--add", "--cacheinfo",
             "--assume-unchanged", "--no-assume-unchanged", "--skip-worktree",
             "--no-skip-worktree", "--refresh", "--really-refresh", "--replace",
             "--info-only", "--unmerged", "--ignore-missing", "--again", "--verbose"}
        ),
    ),
    "clean": (
        "e",
        frozenset({"--exclude"}),
        frozenset({"--force", "--dry-run", "--quiet", "--interactive"}),
    ),
    "rm": (
        "",
        frozenset({"--pathspec-from-file"}),
        frozenset(
            {"--cached", "--force", "--dry-run", "--quiet", "--ignore-unmatch", "--sparse",
             "--pathspec-file-nul"}
        ),
    ),
    "mv": ("", frozenset(), frozenset({"--force", "--dry-run", "--verbose", "--sparse"})),
    "apply": (
        "pC",
        frozenset(
            {"--directory", "--exclude", "--include", "--whitespace", "--build-fake-ancestor"}
        ),
        frozenset(
            {"--cached", "--index", "--check", "--stat", "--numstat", "--summary",
             "--reverse", "--reject", "--3way", "--verbose", "--recount", "--unsafe-paths",
             "--allow-empty", "--intent-to-add", "--apply", "--no-add"}
        ),
    ),
    "am": (
        "pC",
        frozenset({"--patch-format", "--resolvemsg", "--whitespace", "--directory",
                   "--exclude", "--include"}),
        frozenset(
            {"--continue", "--skip", "--abort", "--quit", "--3way", "--keep", "--signoff",
             "--quiet", "--resolved", "--retry", "--show-current-patch"}
        ),
    ),
    "revert": (
        "mX",
        frozenset({"--mainline", "--strategy", "--strategy-option", "--cleanup"}),
        frozenset(
            {"--continue", "--skip", "--quit", "--abort", "--no-edit", "--edit",
             "--no-commit", "--signoff", "--reference", "--rerere-autoupdate"}
        ),
    ),
    "sparse-checkout": (
        "",
        frozenset(),
        frozenset({"--cone", "--no-cone", "--sparse-index", "--no-sparse-index",
                   "--skip-checks", "--stdin"}),
    ),
}  # fmt: skip

STASH_VERBS = frozenset(
    {"push", "save", "pop", "apply", "drop", "list", "show", "branch", "clear", "create", "store"}
)


@dataclass
class Parsed:
    """A subcommand's words: canonical option names (``--hard``, ``-f``), the values they
    took, the plain words before ``--``, the words after it, and whether paths come from a
    file or stdin that the rules cannot see."""

    options: set[str] = field(default_factory=set)
    values: dict[str, list[str]] = field(default_factory=dict)
    plain: list[str] = field(default_factory=list)
    after: list[str] = field(default_factory=list)
    unseen: bool = False
    dashdash: bool = False

    def has(self, *names: str) -> bool:
        return any(name in self.options for name in names)


def _resolve(name: str, known: frozenset[str]) -> list[str]:
    """The table entries a long option name stands for: itself, or those it is a prefix
    of (several when git would call it ambiguous), or itself when it fits none."""
    if name in known:
        return [name]
    fits = sorted(option for option in known if option.startswith(name))
    return fits or [name]


def parse(sub: str, words: Sequence[str]) -> Parsed:
    shorts, valued, flags = _SPEC.get(sub, ("", frozenset(), frozenset()))
    known = valued | flags
    out = Parsed()
    index = 0
    while index < len(words):
        word = words[index]
        index += 1
        if word == "--":
            out.dashdash = True
            out.after = list(words[index:])
            break
        if word.startswith("--") and len(word) > 2:
            name, equals, value = word.partition("=")
            names = _resolve(name, known)
            takes = any(option in valued for option in names)
            if takes and not equals and index < len(words):
                value = words[index]
                index += 1
            for option in names:
                out.options.add(option)
                if takes:
                    out.values.setdefault(option, []).append(value)
            continue
        if word.startswith("-") and len(word) > 1 and not word[1:].isdigit():
            letters = word[1:]
            for position, letter in enumerate(letters):
                out.options.add("-" + letter)
                if letter in shorts:
                    value = letters[position + 1 :]
                    if not value and index < len(words):
                        value = words[index]
                        index += 1
                    out.values.setdefault("-" + letter, []).append(value)
                    break
            continue
        out.plain.append(word)
    if "--pathspec-from-file" in out.options or (
        sub in ("checkout-index", "update-index", "sparse-checkout") and "--stdin" in out.options
    ):
        out.unseen = True
    return out


@dataclass
class Global:
    """What comes before the subcommand: where git runs (``-C``), which repository and
    work tree (``--git-dir``, ``--work-tree``), and configuration given on the command
    line (``-c name=value``, ``--config-env name=variable``), in order."""

    directory: str
    git_dir: str | None = None
    work_tree: str | None = None
    config: list[tuple[str, str | None]] = field(default_factory=list)
    rest: list[str] = field(default_factory=list)


_GLOBAL_VALUED = frozenset(
    {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--attr-source"}
)


def parse_global(words: Sequence[str], directory: str, environ: dict[str, str]) -> Global:
    """``words`` after ``git`` up to the subcommand (git does not abbreviate these). A
    ``--config-env`` value comes from ``environ`` when the command set it, else unknown."""
    import os

    from . import _paths

    def absolute(path: str, base: str) -> str:
        return os.path.normpath(os.path.join(base, _paths.expanduser(path)))

    out = Global(directory=directory)
    index = 0
    while index < len(words) and words[index].startswith("-"):
        word = words[index]
        index += 1
        if word in _GLOBAL_VALUED:  # the value is the next word
            if index >= len(words):
                break
            name, value = word, words[index]
            index += 1
        elif word.startswith("--") and "=" in word and word.partition("=")[0] in _GLOBAL_VALUED:
            name, _, value = word.partition("=")
        else:
            continue  # --bare, -p, --no-pager, --literal-pathspecs...
        if name == "-C":
            out.directory = absolute(value, out.directory)
        elif name == "--git-dir":
            out.git_dir = absolute(value, out.directory)
        elif name == "--work-tree":
            out.work_tree = absolute(value, out.directory)
        elif name == "-c":
            key, has_value, setting = value.partition("=")
            out.config.append((key.lower(), setting if has_value else "true"))
        elif name == "--config-env":
            # git splits at the last "=": a subsection name may hold one, a variable may not.
            key, _, variable = value.rpartition("=")
            out.config.append((key.lower(), environ.get(variable)))
    out.rest = list(words[index:])
    return out
