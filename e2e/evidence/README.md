# Real-host evidence

The E2E suite's real-host drivers (`python e2e/run.py --tier real-hosts`, or any tier with
`--with-real-hosts`) write one file here per host and route:
`<host>-<route>-<date>-<os>.json`, with the host CLI's version, the OS, the date, the build
it checked (`binary_identity`: the git commit of the SDK the binary runs, or a frozen
binary's SHA-256) and each scenario's result beside its positive control.

When a scenario writes both a matrix result and a route file, its two rows share a
random `observation_id`. The gate counts that result once, with the matrix case's
JUnit outcome. Independent results still count, including a failure on another route
or a different verdict using the same ID. Older evidence without an ID cannot be
matched to a matrix case and is evaluated separately. IDs stay out of the gate report.

These files are never committed (this directory is gitignored but for this README): a
same-day run would rewrite them, and a checkout with changed files cannot produce gate
evidence. CI uploads them as an artifact of the run that wrote them (`e2e-real-hosts` in
`.github/workflows/e2e.yml`).

`scripts/evidence/enforcement.py` reads them from here by default (and from any
`--real-host-evidence` path), and counts a file only when its `binary_identity` is the
checked-out commit's; files from other builds are listed in the evidence's details and
never used. The suite's own readiness file (`--readiness`) applies the same rule.
