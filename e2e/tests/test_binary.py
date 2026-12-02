"""The binary under test: what it offers, and `version --json` (docs/spec/hook-cli.md)."""

from __future__ import annotations

import re

from harness import spec


def test_probe_reports_every_command(binary, record) -> None:
    expected = {"version", "check_protocol", "uninstall", "upgrade", "doctor", "fingerprint", "config", "audit"}
    expected |= {f"{c}:{h}" for c in ("hook", "install") for h in spec.hosts()}
    assert set(binary.features) == expected
    record(
        kind="binary",
        name="features",
        status="pass",
        note=", ".join(k for k, v in sorted(binary.features.items()) if v) or "none",
    )


def test_version_json_matches_the_contract(binary, sandbox, need) -> None:
    need("version")
    result = binary.run(["version", "--json"], sandbox)
    assert result.returncode == 0
    info = result.json_object()
    assert info is not None, "stdout is one JSON object"
    assert re.fullmatch(r"\d+\.\d+\.\d+([.-][0-9A-Za-z.]+)?", info["version"])
    assert 1 in info["protocols"]
    assert sorted(info["hosts"]) == sorted(spec.hosts())
    assert sorted(info["policies"]) == sorted(spec.policies())
    build = info["build"]
    assert isinstance(build["frozen"], bool) and isinstance(build["python"], str) and isinstance(build["platform"], str)
    assert result.stderr == b""
