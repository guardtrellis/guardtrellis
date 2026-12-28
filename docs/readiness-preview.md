# Check an unpublished platform candidate

Use `scripts/release/readiness.py` to answer two questions before a release is available.
Which of the seven release controls have proof on this revision, and how many official
destinations have received this version? The output is a **preview**. It cannot approve a
release or establish that an account is configured incorrectly.

## Inputs

Use the authorised maintainer environment, Python 3.11 or later, `curl` and a GitHub CLI
session that can read the repository and code scanning analyses. Run a reviewed copy of
the checker locally. It uses GET requests only. Never pass publishing credentials.
The GitHub CLI must support `gh api --paginate --slurp`. The checker follows all
analysis pages for the PR, checks for duplicate records and verifies the first page
again when it is full. If the results move during collection, wait for scanning to
finish and rerun the preview against the current test merge.

1. Identify the current GitHub test merge for an open, same-repository pull request.
   Keep a clean detached checkout of that commit. The PR head and the test merge usually
   have different IDs, even when the source trees match.
2. From the same PR revision, obtain `release-manifest.json` from the `release-dry-run`
   artifact and `robustness.json` from `evidence-robustness`. Check each workflow, run,
   PR head, conclusion and artifact SHA-256 against GitHub's metadata before extracting
   the named file. A successful dry-run job can still have an incomplete manifest.
3. Point `--root` at the test merge. Choose a new output directory outside the checkout.
   Both reports must name that checkout, as must GitHub's current test merge.

```sh
python scripts/release/readiness.py --pr "$PR" --root "$CHECKOUT" \
  --manifest "$INPUTS/release-manifest.json" \
  --robustness "$INPUTS/robustness.json" --out-dir "$REPORTS/preview"
```

The output records the input hashes. This makes a comparison repeatable. It does not
authenticate a file supplied by the operator. Keep the original CI metadata and inputs
outside Git. A nonzero exit means discard the result. Missing access, a stale fuzz run,
a changed checkout or an unexpected manifest requires fresh evidence.

## How to read the result

- **Release security** counts a complete run of the named fuzz targets and checks for
  CodeQL analyses of Python, JavaScript/TypeScript and Actions on the test merge.
  This records whether scanning ran. Review findings and dependency alerts separately.
  The checker accepts only the incomplete dry-run state with a stand-in trust root,
  absent macOS packages, absent Windows archive and incomplete inventories. It awards
  no points for those controls, prior-version publisher provenance or configured accounts.
  The oldest input date stays on the security report.
- **Distribution** uses every distinct destination in the dry-run plan, including unbuilt
  files and managed templates. The checker requires the version to be absent from the
  public PyPI project history and the official version tag to be absent from GitHub.
  With no official delivery for this revision, zero destinations have verified receipts.
  This measures verified delivery. It does not search individual stores for unauthorised
  listings, count older releases or treat a test upload as production delivery.

Once a real package, tag, inventory set or trust root replaces the preview inputs,
stop using this checker. Verify the exact published files, provenance, platform
signatures, inventories and store receipts independently. Re-run all measurements
after integration. Keep the [wave thresholds](../gates/thresholds.toml) and
[release procedure](runbook.md) in force.
