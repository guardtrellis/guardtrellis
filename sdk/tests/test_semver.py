"""Programs read the version in SemVer form; Python tools read PEP 440 (guardtrellis._semver)."""

import io
import json

import pytest

import guardtrellis
from guardtrellis import _semver, protocol
from guardtrellis.cli import version


@pytest.mark.parametrize(
    ("python", "semver"),
    [
        ("0.3.0", "0.3.0"),
        ("0.3.0rc1", "0.3.0-rc.1"),
        ("0.1.0a12", "0.1.0-alpha.12"),
        ("1.2.3b4", "1.2.3-beta.4"),
    ],
)
def test_a_pre_release_is_written_in_semver(python, semver):
    assert _semver.to_semver(python) == semver


def test_a_release_candidate_reaches_the_editor_and_the_arms_in_semver(monkeypatch):
    monkeypatch.setattr(guardtrellis, "__version__", "0.3.0rc1")
    assert version.info()["version"] == "0.3.0-rc.1"
    out = io.BytesIO()
    protocol.serve(io.BytesIO(b" " * (protocol.MAX_REQUEST_BYTES + 1)), out)
    assert json.loads(out.getvalue())["sdkVersion"] == "0.3.0-rc.1"
