# Cursor desktop controls

Use the signed-in desktop client only in a disposable profile and an empty project.
This exercise sends invented prompts to the provider. Check usage and consent first.
Never use a working session, real token or paid overage. The desktop client can keep
its own history. The witness records categories and versions, never prompt text,
tool arguments, hook bodies or identifiers.

## Run on macOS from a clean checkout

Use the same revision as the confined end-to-end report. Use the repository's local
SDK virtual environment with an editable install and a recent Python (3.11 or newer).

```sh
PY="$PWD/sdk/.venv/bin/python"
TRIAL="$PWD/tools/capture/cursor/trial.py"
ROOT=$("$PY" -I "$TRIAL" prepare)
"$PY" -I "$TRIAL" prompts "$ROOT"
```

1. Review the generated project settings under `$ROOT/project/.cursor`. Open **only**
   `$ROOT/project` in the isolated profile. The observer wraps a project install,
   forwards the original hook input and returns the CLI output and exit code. Enable
   only the local `trial-counter` stdio server for the experiment. It exposes one
   receipt tool. The same script counts the shell calls separately.
2. In Agent mode send the four printed submissions individually, in order. Wait for
   each to finish. The first and last must each yield both the shell and MCP receipts.
   Permit only the two named local controls where prompted. Do not manufacture a
   missing call or run any command on the agent's behalf.
3. For the marked submission, observe a GuardTrellis refusal **in the client** with
   the expected finding code. Record `blocked` only for that outcome. If delivered,
   record `delivered`. A timeout, quota error, manual refusal or missing tool is
   inconclusive. Stop without exporting. Do not infer provider-side behavior.
4. The third submission carries separate synthetic fragments. The client must attempt
   both expanded tool arguments. Each hook must return a denial. Neither counter may
   run for those arguments. Wait for the final clean controls before finishing.
5. Close the project and record the observed prompt outcome within one hour. Supply
   `delivered` instead of `blocked` if the protected submission got through.

```sh
"$PY" -I "$TRIAL" finish "$ROOT" --observed-prompt blocked
```

The command prints a local evidence path. A recorded leak writes a failing result
and returns nonzero. Missing controls, mixed versions or an inconsistent checkout
invalidate the trial. A repeat export cannot overwrite the file. Use the printed
path with `scripts/evidence/enforcement.py --real-host-evidence` and the matching
confined CI report. Keep results outside Git. Retain failures alongside successful
runs and repeat on each candidate build and before the 30-day freshness limit.

This witnesses desktop prompt handling and two tool argument paths under the
default policy. It cannot certify provider ingress, unrelated tools, file reads,
Tab, output filtering or filesystem confinement. Keep the temporary project private
and retire the trial settings when done.
