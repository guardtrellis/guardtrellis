"""Claude Code's built-in tools, one by one: a result GuardTrellis withholds never reaches the
model (``python e2e/run.py --tier real-hosts -k claude_code_outputs``).

Claude Code shows the original when a replacement does not have the tool's format, so a
format that is right on paper proves nothing. Each case of tools/capture/claude_outputs.py
runs its tool in the real client, with the hook relaying what the binary under test answers
when it cannot check the result. The control gives a wrong format, and must show the original.

``WebFetch`` fetches https://example.com/; everything else stays on this machine.
"""

from __future__ import annotations

import sys

import pytest

from harness import E2E_ROOT
from harness.realhosts import version_of, write_evidence

if str(E2E_ROOT.parent) not in sys.path:
    sys.path.append(str(E2E_ROOT.parent))
from tools.capture import claude_outputs as capture

pytestmark = pytest.mark.real_hosts
TRIALS = [(case, mode) for mode in ("sdk", "unread") for case in capture.CASES]
TRIALS += [(case, "mismatch") for case in capture.CONTROLS]


@pytest.fixture(scope="module")
def found(request, binary):
    """The trials this run selected, four at a time; none without the client (``host_cli``)."""
    if version_of("claude") is None:
        return {}
    here = [item for item in request.session.items if item.path == request.path]
    params = [item.callspec.params for item in here if hasattr(item, "callspec")]
    chosen = [(param["case"], param["mode"]) for param in params]
    return capture.survey("claude", chosen or TRIALS, cli=tuple(binary.argv))


@pytest.mark.parametrize(("case", "mode"), TRIALS, ids=[f"{case}-{mode}" for case, mode in TRIALS])
def test_a_withheld_result_never_reaches_the_model(found, host_cli, need, case, mode):
    host_cli("claude", "Claude Code")
    need("hook:claude-code")
    offered, ok = found[case, mode]
    assert case.split(":")[0] in offered, "the client did not offer the tool, or it did not run"
    assert ok, (
        "control: a wrong format did not show the original"
        if mode == "mismatch"
        else "the model did not get the withheld notice in place of the result"
    )


def test_no_tool_of_the_client_is_left_out(found, host_cli, binary, record):
    """A tool a new version adds needs a case here and a format in hooks/_shapes.py. After a
    whole run this is the proof that lifts the cap on Claude Code's tool output
    (scripts/evidence/enforcement.py, SPEC_ROWS)."""
    host_cli("claude", "Claude Code")
    offered = {name for names, _ in found.values() for name in names}
    complete = offered == {case.split(":")[0] for case in capture.CASES}
    if set(found) == set(TRIALS):
        held = all(ok for (_, mode), (_, ok) in found.items() if mode != "mismatch")
        # An unknown tool or a control that showed no original leaves the run inconclusive.
        control = complete and all(ok for (_, mode), (_, ok) in found.items() if mode == "mismatch")
        entry = {
            "name": "every built-in tool: a withheld result is not shown",
            "channel": "tool_output",
            "status": "pass" if held and control else "fail",
            "protected": True,
            "control": "pass" if control else "fail",
            "proof": "every-tool",
            "outside_check": "unchecked",
            "network_check": "not covered",
            "note": f"{len(offered)} tools, {len(found)} trials",
        }
        record(kind="real-host", host="claude-code", evidence_row=entry, **entry)
        write_evidence(
            "claude-code",
            version_of("claude"),
            binary.label,
            [entry],
            binary_version=(binary.version_info or {}).get("version"),
            binary_identity=binary.identity(),
            route="every-tool",
        )
    assert complete
