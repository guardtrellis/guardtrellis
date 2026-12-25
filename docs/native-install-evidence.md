# Combine native installer results

Measure each operating system on the **same commit**. Use the installer probe with
the clean prompts before and after the block (#187). Earlier single-prompt results
cannot show that the installed hook still accepts a harmless correction.

## Collect one result per operating system

Use clean, disposable checkouts and fresh output paths outside Git. Choose the targets
before running. Keep the native output files and their CI provenance, including failures.
An ARM64 result covers the OS for this metric only. It cannot establish that a separate
x64 package works.

1. On Linux, macOS and Windows x64, use Python 3.12 and the pinned version of uv for the
   **build**. Use PowerShell 7 on Windows. Each runner must build the archive and run the
   probe itself. Preserve its exit status and collect its report even on a product failure.
2. Label each report with its OS and verify the runner, commit and artifact digest
   before bringing it to the combining machine. Report hashes let a reviewer compare
   inputs. They do not establish which runner generated a file.
3. Point the combiner at a clean checkout on that commit. Supply every report from
   this attempt, including any failure. Use a new output path.

```sh
# On each build host, using that host's own destination
python scripts/evidence/install.py --out "$NATIVE_RESULT"

# On the combining host
python scripts/evidence/install_matrix.py --root "$CHECKOUT" \
  --out "$OUT/install.json" \
  "$INPUT/linux.json" "$INPUT/macos.json" "$INPUT/windows.json"
```

The native timer starts after the local build. It covers the Python-free probes,
checksum-pinned offline installation, Claude Code hook setup and the three synthetic
prompts. It excludes public downloads and attestation verification. The hook runs
directly. This does not exercise a live Claude Code client.

## Read the result

- **Exit 0** means the supplied results passed. Inspect `details.not_measured`.
  Partial evidence is useful for diagnosis. Wave 4 still needs all three systems.
- **Exit 1** preserves product failures in the report. A failed system receives no
  timing credit and the combined Python-free check fails. Inspect its original report.
- **Exit 2** rejects invalid input or an existing output path. An incomplete native
  run, stale data, inconsistent controls or multiple results for one OS require
  investigation. Never choose the fastest of several runs.

The report keeps the oldest measurement date. Use the current
[thresholds](../gates/thresholds.toml) and rerun on the actual integration commit.
