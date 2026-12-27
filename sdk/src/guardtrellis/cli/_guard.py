"""The guard ``guardtrellis install copilot`` puts around its hook commands.

Copilot has no setting that blocks when a hook fails. A hook that times out lets everything
through, and one that crashes or cannot start lets a prompt or a tool result through
(docs/spec/host-capabilities.md). So the command itself answers for a hook that cannot: the
shell runs ``guardtrellis``, holds its answer back until it ended well, stops it after
``GUARD_SECONDS``, and otherwise prints the safe answer for the event (``hooks/copilot.py``,
``hook_failed``). Copilot still lets an event through if this shell itself is killed, or if
the machine stalls until Copilot's own timeout.

Each guard is a prefix that defines ``g``; the plain command follows as ``g``'s arguments.
"""

from __future__ import annotations

import json

# After the hook's own 20 s deadline and the 3 s its answer may take (cli/hook.py), and
# before the 30 s timeout install writes.
GUARD_SECONDS = 25

# POSIX sh. The hook reads the event from descriptor 3, because a background command's stdin
# is /dev/null. It also gets the host's stdout, as descriptor 4: a shell loses what does not
# fit in a full non-blocking pipe, so the hook makes that pipe blocking (cli/hook.py,
# ``_unblock_guard``). The watchdog holds no descriptor of the host's, and takes its ``sleep``
# with it when the hook ends first. An answer counts only as a whole JSON object. Exit 2 is
# the hook's own deny, which Copilot honours before a tool runs and nowhere else.
_SH = (
    'g() { set +e; exec 3<&0 4>&1; o=$(GUARDTRELLIS_GUARD_STDOUT=4 "$@" <&3 3<&- & p=$!; '
    "(trap 'kill $!; exit' TERM; sleep SECONDS & wait $! && kill -9 $p) "
    ">/dev/null 2>&1 3<&- 4>&- & w=$!; "
    "wait $p; r=$?; kill $w 2>/dev/null; exit $r); r=$?; "
    "case $r$o in STATUSES) printf '%s\\n' \"$o\"; exit $r ;; esac; "
    "printf '%s\\n' 'ANSWER'; exit 0; }; "
)
# Windows PowerShell 5.1 and PowerShell 7. It holds no double quote, so it does not matter how
# the host quotes a -Command argument: ``~`` stands for one in the answer.
_POWERSHELL = (
    "function g { $q = [string][char]34; try { "
    "$i = New-Object Diagnostics.ProcessStartInfo $args[0]; "
    "$i.Arguments = ($args[1..($args.Count - 1)] | ForEach-Object { $q + $_ + $q }) -join ' '; "
    "$i.UseShellExecute = $false; $i.RedirectStandardOutput = $true; "
    "$p = [Diagnostics.Process]::Start($i); $o = $p.StandardOutput.ReadToEndAsync(); "
    "if (-not $p.WaitForExit(SECONDS000)) { "
    "try { $p.Kill($true) } catch { taskkill /T /F /PID $p.Id *> $null } } "
    "elseif (STATUSES -contains $p.ExitCode -and $o.Wait(2000) "
    "-and $o.Result -match '(?s)^\\{.*\\}\\s*$') "
    "{ [Console]::Out.Write($o.Result); exit $p.ExitCode } } catch { }; "
    "[Console]::Out.WriteLine('ANSWER'.Replace('~', $q)); exit 0 }; "
)
_END = "exit 0; }; "
_POWERSHELL_END = "exit 0 }; "


def _answer(event: str) -> str:
    from ..hooks import copilot

    text = json.dumps(copilot.hook_failed(event), separators=(",", ":"))
    if not text.isascii() or "'" in text or "~" in text:
        raise ValueError("the guard's answer must survive both shells' quotes")
    return text


def sh(event: str) -> str:
    """The guard before a ``bash`` command: ``g COMMAND...`` runs it."""
    statuses = '0"{"*"}"|2"{"*"}"' if event == "preToolUse" else '0"{"*"}"'
    text = _SH.replace("SECONDS", str(GUARD_SECONDS)).replace("STATUSES", statuses)
    return text.replace("ANSWER", _answer(event))


def powershell(event: str) -> str:
    """The guard before a ``powershell`` command: ``g 'COMMAND' ...`` runs it."""
    statuses = "0, 2" if event == "preToolUse" else "0"
    text = _POWERSHELL.replace("SECONDS", str(GUARD_SECONDS)).replace("STATUSES", f"@({statuses})")
    return text.replace("ANSWER", _answer(event).replace('"', "~"))


def unguarded(text: str) -> str:
    """The command a guard runs, or ``text`` itself when it has no guard."""
    for start, end in (("g() { ", _END), ("function g { ", _POWERSHELL_END)):
        if text.startswith(start) and end in text:
            rest = text.partition(end)[2]
            return rest.removeprefix("g ")
    return text
