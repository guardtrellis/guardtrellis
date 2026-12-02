"""Published JSON Schemas, pinned by commit and SHA-256, fetched once per pytest cache (WS1.5).

Without network the schema tests skip (GT_REQUIRE_TOOLS=1 fails instead). The structural
tests next to them run either way.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest
from _sandbox import require_tools

_WINGET = "https://raw.githubusercontent.com/microsoft/winget-cli/f311fc21e6dd90a7d5eea6c8ad73a9823d834f1c/schemas/JSON/manifests"
_SCOOP = "https://raw.githubusercontent.com/ScoopInstaller/Scoop/e6aa3b366bdee8ed138c1e0f7b85192ebdd35d0f/schema.json"
_CYCLONEDX = "https://raw.githubusercontent.com/CycloneDX/specification/5fee6af48d43c751dc6a5b31138f06af2b10bac5/schema"

PINNED: dict[str, tuple[str, str]] = {
    "winget-version-1.6.0": (
        f"{_WINGET}/v1.6.0/manifest.version.1.6.0.json",
        "4747c3d5daf7e5844b7f319548b834db55ecc80d5b9760bd2fc0d462e9f1e295",
    ),
    "winget-installer-1.6.0": (
        f"{_WINGET}/v1.6.0/manifest.installer.1.6.0.json",
        "9d96343f8094fee12a767265eacc0a332b0dcfa1aa6431460130da760ae007b3",
    ),
    "winget-defaultLocale-1.6.0": (
        f"{_WINGET}/v1.6.0/manifest.defaultLocale.1.6.0.json",
        "e2c405a3de4074579289b5bd229097e8f1f2c01bd87127b0163d341fb384aa96",
    ),
    "scoop": (_SCOOP, "64ec829c70758d3fba2c8c168a5901a64408a6493efda25f172b0fe4505caac0"),
    "cyclonedx-1.5": (
        f"{_CYCLONEDX}/bom-1.5.schema.json",
        "2d956c1d05c092695457a91f3b5c57c749793c013ec224a0935807cfc8ae4480",
    ),
    "cyclonedx-spdx": (
        f"{_CYCLONEDX}/spdx.schema.json",
        "4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359",
    ),
    "cyclonedx-jsf-0.82": (
        f"{_CYCLONEDX}/jsf-0.82.schema.json",
        "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
    ),
}


def _unavailable(reason: str) -> None:
    if require_tools():
        pytest.fail(f"GT_REQUIRE_TOOLS=1 but {reason}")
    pytest.skip(reason)


def _directory(config: pytest.Config) -> Path:
    cache = getattr(config, "cache", None)  # absent under -p no:cacheprovider
    if cache is not None:
        return Path(cache.mkdir("guardtrellis-schemas"))
    directory = Path(tempfile.gettempdir()) / "guardtrellis-test-schemas"
    directory.mkdir(exist_ok=True)
    return directory


def load(name: str, config: pytest.Config) -> dict[str, Any]:
    url, sha256 = PINNED[name]
    directory = _directory(config)
    path = directory / f"{name}.json"
    if not path.exists():
        try:
            with urllib.request.urlopen(url, timeout=30) as response:  # noqa: S310 (pinned https URL)
                data = response.read()
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            _unavailable(f"cannot fetch the {name} schema: {error}")
        if hashlib.sha256(data).hexdigest() != sha256:
            pytest.fail(f"the {name} schema at {url} does not match its pinned SHA-256")
        path.write_bytes(data)
    data = path.read_bytes()
    assert hashlib.sha256(data).hexdigest() == sha256, f"cached {name} schema was modified"
    schema: dict[str, Any] = json.loads(data)
    return schema


def validator(name: str, config: pytest.Config):  # type: ignore[no-untyped-def]
    try:
        import jsonschema
    except ImportError:
        _unavailable("jsonschema is not installed")
    schema = load(name, config)
    cls = jsonschema.validators.validator_for(schema)
    cls.check_schema(schema)
    return cls(schema)


def cyclonedx_validator(config: pytest.Config):  # type: ignore[no-untyped-def]
    """A CycloneDX 1.5 validator with its two referenced schemas registered."""
    try:
        import jsonschema
        from referencing import Registry, Resource
    except ImportError:
        _unavailable("jsonschema is not installed")
    schema = load("cyclonedx-1.5", config)
    registry: Registry = Registry()
    for name in ("cyclonedx-spdx", "cyclonedx-jsf-0.82"):
        resource = Resource.from_contents(load(name, config))
        registry = registry.with_resource(resource.id(), resource)  # type: ignore[arg-type]
        registry = registry.with_resource(resource.id().rsplit("/", 1)[1], resource)  # type: ignore[union-attr]
    cls = jsonschema.validators.validator_for(schema)
    return cls(schema, registry=registry)
