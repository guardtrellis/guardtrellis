# Contributing to GuardTrellis

For setup problems see [Support](SUPPORT.md). Report suspected vulnerabilities
[privately](SECURITY.md). Use invented examples. Keep real prompts, tokens, paths,
source files and logs out of issues, pull requests and screenshots.

Start with the [roadmap](sdk/ROADMAP.md) and a scoped issue. Confirm the target
branch before starting. The platform layout has a top-level `sdk/` directory.
Older SDK-only revisions have `pyproject.toml` at the root.

## Choose the part you are changing

- **Python package, checks or CLI** · Follow the [SDK guide](sdk/CONTRIBUTING.md)
  from `sdk/`. Put all detection logic here.
- **Agent or editor** · Start with the relevant [integration](arms/) and its
  [host contract](docs/spec/). Test a harmless control, a synthetic finding and
  a failure. Distinguish a hook response from what the user or model received.
- **Website or packaging** · Check the [preview coverage](docs/launch/README.md)
  before describing availability. Follow the [installer guide](install/README.md)
  for install, upgrade and removal.
- **Demo** · See the [demo guide](examples/demo/README.md). Use the local
  stand-in for a model when reproducing a delivery decision.

## Check your change

Read the [SDK development dependency note](sdk/CONTRIBUTING.md#set-up-a-contribution)
before installing the full test environment. It includes LangGraph and `orjson`.

From a clean platform checkout with Python 3.12 and uv installed, run the
following from the repository root. The first command creates `sdk/.venv`.

```sh
(cd sdk && uv sync --locked --all-extras --group dev --group build --group observability)
uv run --frozen --project sdk python scripts/check_version.py
uv run --frozen --project sdk python scripts/check_duplication.py
uv run --frozen --project sdk python tests/arms/gt_arms.py --check
```

These checks cover shared versions, detection ownership and generated files.
Run the affected test suites as well. For integrations, start with
`uv run --frozen --project sdk python -m pytest -q -p no:cacheprovider tests/arms`.
Review skips for missing tools before drawing conclusions. Use a disposable
profile for installed-app tests.

In your pull request link the issue, explain the user-visible change, record
the checks and limits, and describe how to undo the change. Follow the
[review and ownership rules](docs/runbook.md) for shared files, protected
paths and release approvals. Keep the reviewed commit identifiable.
