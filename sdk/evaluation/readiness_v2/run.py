"""Readiness evaluation v2: detection breadth, disguises, PII, false positives, real files.

Writes evidence shaped like gates/evidence/detection.json (read by the platform's
scripts/readiness_score.py, "detection" dimension) to the path given by --out:

    {"measured_on": "YYYY-MM-DD", "commit": "<sha>", "metrics": {...}, "details": {...}}

The evidence holds codes, counts, case ids and file locations only, never matched text.
Exit status: 0 when every expectation holds; 1 when a listed format or disguise regressed,
a known miss is now caught (update known_misses.md), the benign corpus produced a finding,
a real-file blocking finding is untriaged, or a non-blocking count is over its ceiling in
ceilings_v2.json; 2 when the pinned real-file corpus does not match its manifest; 3 with
--no-real-files; 4 when --out is given and the work tree has uncommitted changes (evidence
names the checked-out HEAD, never GITHUB_SHA). Evidence (--out) is written only on exit 0,
and a stale file there is removed otherwise; --report always gets the diagnostics, in a
shape a gate cannot score.

    uv run --frozen python evaluation/readiness_v2/run.py --out detection.json
    uv run --frozen python evaluation/readiness_v2/run.py --pin   # re-pin after a lock change
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
if str(ROOT) not in sys.path:  # run as a script from any directory
    sys.path.insert(0, str(ROOT))

from evaluation.readiness_v2 import corpus  # noqa: E402
from guardtrellis import (  # noqa: E402
    Action,
    Guard,
    InvisibleScanner,
    PIIScanner,
    SecretScanner,
    Stage,
    __version__,
)
from guardtrellis.detectors import (  # noqa: E402
    FINDING_CLASSES,
    MAX_CHUNK_CHARS,
    MAX_MATCH_CHARS,
    finding_class,
)
from guardtrellis.models import Check, Finding  # noqa: E402
from guardtrellis.scanners import shared_views  # noqa: E402

MANIFEST = HERE / "real_files_v2.json"
TRIAGE = HERE / "triage_v2.json"
CEILINGS = HERE / "ceilings_v2.json"
KNOWN_MISSES = HERE / "known_misses.md"
# decision-table.json, agent-default, file_read_content: these classes block.
BLOCKING = frozenset({"secret", "over_cap", "scan_error"})
# The rest warn or redact; counted on the real-file corpus next to the blocking rate.
NON_BLOCKING = frozenset(FINDING_CLASSES) - BLOCKING
SECRET_CLASSES = frozenset({"secret", "secret_weak"})
SECRET_PROFILES: dict[str, dict[str, bool]] = {
    "default": {},
    "stripe": {"stripe_keys": True},
    "connection": {"connection_strings": True},
    "extended_uris": {"extended_uris": True},
    "assignments": {"credential_assignments": True},
}
ALL_SECRET_FLAGS = {flag: True for options in SECRET_PROFILES.values() for flag in options}
ALL_PII = ("email", "phone", "ssn", "card", "iban", "aadhaar", "pan", "in_mobile")
DEFAULT_PII = ("email", "phone", "ssn", "card", "iban")


def _covers(findings: Iterable[Finding], text: str, secret: str, classes: frozenset[str]) -> bool:
    start = text.find(secret) if secret else 0
    end = start + (len(secret) if secret else len(text))
    if start < 0:
        raise ValueError("a case's secret must occur in its text")
    return any(
        finding.start is not None
        and finding.end is not None
        and finding.start <= start
        and end <= finding.end
        and finding_class(finding.code) in classes
        for finding in findings
    )


def _row(case_id: str, caught: bool, check: Check, **extra: Any) -> dict[str, Any]:
    codes = sorted({finding.code for finding in check.findings})
    return {"id": case_id, "caught": caught, "action": check.action.value, "codes": codes, **extra}


def _secret_caught(scanner: Any, case: corpus.Case) -> tuple[bool, Check]:
    check = scanner.scan(case.text, stage=Stage.INPUT)
    caught = check.action != Action.ALLOW and _covers(
        check.findings, case.text, case.secret, SECRET_CLASSES
    )
    return caught, check


def evaluate_formats() -> list[dict[str, Any]]:
    """Each listed secret format, by the default SecretScanner() and under its own profile."""
    rows = []
    for case in corpus.secret_cases():
        default, check = _secret_caught(SecretScanner(), case)
        profile = SecretScanner(**SECRET_PROFILES[case.profile])  # type: ignore[arg-type]
        under_profile, _ = _secret_caught(profile, case)
        rows.append(
            _row(case.id, default, check, profile=case.profile, caught_under_profile=under_profile)
        )
    return rows


def _redaction_removes(scanner_factory: Callable[[], Any], text: str, secret: str) -> bool:
    result = Guard(input_scanners=[scanner_factory()]).scan(text)
    return result.action == Action.REDACT and secret not in (result.text or "")


def evaluate_disguises() -> list[dict[str, Any]]:
    """Disguised secrets and PII, default profile; known misses are expected to be missed."""
    rows = []
    groups = (
        ("secret", corpus.evasion_cases(), "caught"),
        ("secret", corpus.known_miss_cases(), "known_miss"),
        ("pii", corpus.pii_evasion_cases(), "caught"),
        ("pii", corpus.pii_known_miss_cases(), "known_miss"),
    )
    for kind, cases, expected in groups:
        for case in cases:
            if kind == "secret":
                check = SecretScanner().scan(case.text, stage=Stage.INPUT)
                covered = _covers(check.findings, case.text, case.secret, SECRET_CLASSES)
                factory: Callable[[], Any] = lambda: SecretScanner(  # noqa: E731
                    action=Action.REDACT, weak_action=Action.REDACT
                )
            else:
                check = PIIScanner().scan(case.text, stage=Stage.INPUT)
                covered = _covers(check.findings, case.text, case.secret, frozenset({"pii"}))
                factory = PIIScanner
            caught = covered and _redaction_removes(factory, case.text, case.secret)
            rows.append(_row(case.id, caught, check, kind=kind, expected=expected))
    return rows


def _pii_caught(factory: Callable[[], Any], case: corpus.Case) -> tuple[bool, Check]:
    check = factory().scan(case.text, stage=Stage.INPUT)
    caught = _covers(check.findings, case.text, case.secret, frozenset({"pii"}))
    return caught and _redaction_removes(factory, case.text, case.secret), check


def evaluate_pii() -> list[dict[str, Any]]:
    """Each PII case, by the default PIIScanner() and with its own format selected."""
    rows = []
    for case in corpus.pii_cases():
        default, check = _pii_caught(PIIScanner, case)
        selected, _ = _pii_caught(lambda: PIIScanner(formats=[case.profile]), case)  # noqa: B023
        rows.append(
            _row(
                case.id,
                default,
                check,
                format=case.profile,
                default_format=case.profile in DEFAULT_PII,
                caught_under_profile=selected,
            )
        )
    return rows


def evaluate_benign() -> dict[str, Any]:
    scanners = [
        SecretScanner(**ALL_SECRET_FLAGS),  # type: ignore[arg-type]
        PIIScanner(formats=list(ALL_PII)),
        InvisibleScanner(),
    ]
    flagged = []
    findings = 0
    for index, text in enumerate(corpus.benign_cases()):
        codes = [f.code for s in scanners for f in s.scan(text, stage=Stage.INPUT).findings]
        if codes:
            findings += len(codes)
            flagged.append({"index": index, "codes": sorted(set(codes))})
    return {"cases": len(corpus.benign_cases()), "findings": findings, "flagged": flagged}


# --- Scan cost (reported; the 60 ms gate is WS1.4b's, issue #8) --------------------------


# A fixed workload that is not SDK code, to calibrate the machine: stdlib regular
# expressions over the text and a pure-Python loop over it, about as long as a full scan
# of cost_text() on Python 3.12. The bounds in tests/test_readiness_detection.py were
# measured against it: re-measure them if it changes.
_REFERENCE_PATTERNS = tuple(
    re.compile(pattern)
    for pattern in (
        r"[A-Za-z0-9_]{12,}",
        r"[\w.+-]+@[\w-]+\.[\w.]+",
        r"\d[\d -]{6,}\d",
        r"[0-9a-fA-F]{16,}",
        r"(?i)(?:password|secret|token|key)\s*[:=]",
        r"%[0-9A-Fa-f]{2}",
        r"&#x?[0-9A-Fa-f]+;",
        r"\\[uUx][0-9A-Fa-f]{2,8}",
        r"[^\x00-\x7f]+",
        r"\b[A-Z][a-z]+\b",
    )
)


def reference_workload(text: str) -> int:
    found = 0
    for _ in range(3):
        found += sum(1 for pattern in _REFERENCE_PATTERNS for _ in pattern.finditer(text))
    for _ in range(4):
        counts: dict[str, int] = {}
        for char in text:
            counts[char] = counts.get(char, 0) + 1
        found += len(counts)
    return found


def widest_guard(*, normalize: bool = True) -> Guard:
    """Every secret family, every PII format and invisible characters."""
    options: dict[str, Any] = {"action": Action.BLOCK, "normalize": normalize}
    return Guard(
        input_scanners=[
            SecretScanner(**options, **ALL_SECRET_FLAGS),  # type: ignore[arg-type]
            PIIScanner(formats=list(ALL_PII), normalize=normalize),
            InvisibleScanner(),
        ]
    )


def cost_samples(runs: int = 15) -> dict[str, float]:
    """Best of runs, in ms, on corpus.cost_text(): the widest guard ("full"), the same with
    normalize=False ("raw"), one normalised view ("view", timed as three builds so its
    duration is closer to the others) and reference_workload() ("reference"). They take
    turns, so load on the machine hits them alike. "full_cpu" is the full scan's best
    thread CPU time, which waiting for a busy CPU does not inflate."""
    from guardtrellis import _secret_formats

    text = corpus.cost_text()
    full, raw = widest_guard(), widest_guard(normalize=False)

    def views() -> None:
        for _ in range(3):
            _secret_formats.normalized_view(text)

    work: dict[str, Callable[[], object]] = {
        "full": lambda: full.scan(text),
        "raw": lambda: raw.scan(text),
        "view": views,
        "reference": lambda: reference_workload(text),
    }
    for function in work.values():
        function()
    best = dict.fromkeys([*work, "full_cpu"], float("inf"))
    for _ in range(runs):
        for name, function in work.items():
            started, cpu = time.perf_counter(), time.thread_time()
            function()
            best[name] = min(best[name], time.perf_counter() - started)
            if name == "full":
                best["full_cpu"] = min(best["full_cpu"], time.thread_time() - cpu)
    best["view"] /= 3
    return {name: seconds * 1000 for name, seconds in best.items()}


def measure_scan_cost(runs: int = 15) -> dict[str, Any]:
    """Best-of-runs time for one scan of corpus.cost_text() through the widest guard, and
    the two ratios the SDK suite bounds, measured in turns (cost_samples)."""
    import platform
    import tomllib

    text = corpus.cost_text()
    samples = cost_samples(runs)
    guard = widest_guard()

    def shared() -> float:
        guard.scan(text)
        best = float("inf")
        for _ in range(runs):
            started = time.perf_counter()
            with shared_views():
                guard.scan(text)
            best = min(best, time.perf_counter() - started)
        return best * 1000

    elapsed = round(samples["full"] * 100_000 / len(text), 1)
    thresholds = ROOT.parent / "gates" / "thresholds.toml"
    budget = None
    if thresholds.exists():
        with thresholds.open("rb") as handle:
            budget = float(tomllib.load(handle)["latency"]["scan_ms_per_100k"])
    return {
        "ms_per_100k": elapsed,
        "budget_ms_per_100k": budget,
        "within_budget": None if budget is None else elapsed <= budget,
        # A Guard shares one view per run itself since WS1.4b, so this now matches the above.
        "ms_per_100k_with_shared_views": round(shared() * 100_000 / len(text), 1),
        # Bounded by the SDK suite, independent of the machine.
        "view_to_raw": round(samples["view"] / samples["raw"], 3),
        "full_to_reference": round(samples["full"] / samples["reference"], 3),
        "python": platform.python_version(),
        "runs": runs,
        "input": "corpus.cost_text(): 100,000 characters with escapes, references and "
        "NFKC-changing characters (it reaches the normalised view)",
        "scanners": "every secret family, every PII format, invisible characters",
    }


# --- Pinned real-file corpus ---------------------------------------------------------------
#
# Source distributions from PyPI, each pinned by version, file name and SHA-256 in
# real_files_v2.json, fetched once into a cache. Independent of sdk/uv.lock: a dependency
# bump never moves it. Text files fall into two slices: Python source, and everything else
# that agents read (Markdown, reStructuredText, YAML, JSON, TOML and other config,
# lockfiles, shell scripts, notebooks, recorded HTTP cassettes).

CACHE_ENV = "GT_READINESS_CACHE"
DEFAULT_CACHE = Path.home() / ".cache" / "guardtrellis" / "readiness_v2"
LOCKFILES = frozenset(
    {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "uv.lock",
        "pipfile.lock",
        "cargo.lock",
        "go.sum",
        "gemfile.lock",
        "composer.lock",
        "pdm.lock",
    }
)
NON_PYTHON_SUFFIXES = (
    *(".md", ".rst", ".txt", ".yaml", ".yml", ".json", ".toml", ".cfg", ".ini", ".lock"),
    *(".sh", ".bash", ".zsh", ".ipynb"),
)
NON_PYTHON_NAMES = LOCKFILES | {"makefile", "dockerfile"}


class CorpusError(Exception):
    """The pinned corpus could not be fetched or does not match its pin."""


def slice_of(path: str) -> str | None:
    lowered = path.lower()
    name = lowered.rsplit("/", 1)[-1]
    if lowered.endswith((".py", ".pyi")):
        return "python"
    if lowered.endswith(NON_PYTHON_SUFFIXES) or name in NON_PYTHON_NAMES:
        return "non_python"
    if name.startswith(".env"):
        return "non_python"
    return None


def _cache_dir() -> Path:
    return Path(os.environ.get(CACHE_ENV) or DEFAULT_CACHE)


def fetch(entry: dict[str, Any], cache: Path) -> bytes:
    """The pinned artifact, from the cache or PyPI; it must match its SHA-256."""
    import urllib.request

    path = cache / entry["filename"]
    if not path.exists():
        cache.mkdir(parents=True, exist_ok=True)
        try:
            with urllib.request.urlopen(entry["url"], timeout=120) as response:  # noqa: S310
                data = response.read()
        except OSError as error:
            raise CorpusError(f"{entry['filename']}: download failed ({error})") from None
        partial = path.with_suffix(path.suffix + ".part")
        partial.write_bytes(data)
        partial.replace(path)
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != entry["sha256"]:
        raise CorpusError(f"{entry['filename']}: SHA-256 differs from the pin")
    return data


def archive_texts(filename: str, data: bytes) -> Iterator[tuple[str, str, str | None]]:
    """(path without the top folder, slice, UTF-8 text or None) for each selected file."""
    import io
    import tarfile
    import zipfile

    def selected(name: str) -> tuple[str, str] | None:
        relative = name.split("/", 1)[1] if "/" in name else name
        kind = slice_of(relative)
        return None if kind is None else (relative, kind)

    def decoded(raw: bytes) -> str | None:
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return None

    if filename.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for info in sorted(archive.infolist(), key=lambda item: item.filename):
                chosen = None if info.is_dir() else selected(info.filename)
                if chosen is not None:
                    yield *chosen, decoded(archive.read(info))
        return
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for member in sorted(archive.getmembers(), key=lambda item: item.name):
            chosen = selected(member.name) if member.isfile() else None
            if chosen is not None:
                handle = archive.extractfile(member)
                yield *chosen, None if handle is None else decoded(handle.read())


def _lines(text: str) -> int:
    return text.count("\n") + (1 if text and not text.endswith("\n") else 0)


def _scanners(all_families: bool) -> list[Any]:
    """The default scanners, or every secret family and every PII format turned on."""
    if all_families:
        secrets = SecretScanner(**ALL_SECRET_FLAGS)  # type: ignore[arg-type]
        return [secrets, PIIScanner(formats=list(ALL_PII)), InvisibleScanner()]
    return [SecretScanner(), PIIScanner(), InvisibleScanner()]


@contextlib.contextmanager
def controls_off() -> Iterator[None]:
    """The default detectors without their false-positive controls, for comparison.

    Off: the documented-example allowlist, the private-key marker rule, Twilio's context
    requirement and card context; weak formats (JWT, Google API keys) are counted as
    blocking, as a single-action scanner would.
    """
    from unittest import mock

    from guardtrellis import _secret_formats, scanners

    with (
        mock.patch.object(_secret_formats, "documented_secret", lambda value: False),
        mock.patch.object(_secret_formats, "key_marker", lambda *args: False),
        mock.patch.object(_secret_formats, "_near", lambda *args: True),
        mock.patch.object(scanners, "documented_secret", lambda value: False),
        mock.patch.object(scanners, "documented_pii", lambda name, value: False),
        mock.patch.object(scanners.PIIScanner, "_card_in_context", lambda *args: True),
    ):
        yield


# (name, all families, controls on, classes that block). Non-blocking findings are
# counted for the configurations with their controls on.
CONFIGS = (
    ("default", False, True, BLOCKING),
    ("all_families", True, True, BLOCKING),
    ("controls_off", False, False, BLOCKING | {"secret_weak"}),
)


def _chunks(text: str) -> Iterator[tuple[int, str]]:
    # The engine constraint: at most MAX_CHUNK_CHARS per scan, overlapping by
    # MAX_MATCH_CHARS so a bounded match is whole in some chunk.
    step = MAX_CHUNK_CHARS - MAX_MATCH_CHARS
    offset = 0
    while True:
        yield offset, text[offset : offset + MAX_CHUNK_CHARS]
        if offset + MAX_CHUNK_CHARS >= len(text):
            return
        offset += step


def scan_real_file(
    text: str, scanners: list[Any], classes: frozenset[str] = BLOCKING
) -> list[tuple[int, str]]:
    """(line, code) of each finding in classes, deduplicated across chunk overlaps."""
    seen: set[tuple[str, int]] = set()
    found = []
    for offset, chunk in _chunks(text):
        for scanner in scanners:
            for finding in scanner.scan(chunk, stage=Stage.INPUT).findings:
                if finding_class(finding.code) not in classes:
                    continue
                start = offset + (finding.start or 0)
                key = (finding.code, start if finding.start is not None else -1 - offset)
                if key in seen:
                    continue
                seen.add(key)
                found.append((text.count("\n", 0, start) + 1, finding.code))
    return found


def evaluate_real_files(manifest: dict[str, Any]) -> dict[str, Any]:
    cache = _cache_dir()
    triage = {
        (item["distribution"], item["path"], item["line"], item["code"]): item
        for item in json.loads(TRIAGE.read_text(encoding="utf-8"))["findings"]
    }
    scanners = {name: _scanners(families) for name, families, _, _ in CONFIGS}
    lines: dict[tuple[str, str], int] = {}
    found: dict[tuple[str, str, str], list[tuple[str, str, int, str]]] = {}
    quiet: dict[tuple[str, str, str], list[str]] = {}  # non-blocking codes
    try:
        for group in ("tuned", "held_out"):
            for name, entry in manifest[group].items():
                data = fetch(entry, cache)
                counted: dict[str, int] = {}
                for path, kind, text in archive_texts(entry["filename"], data):
                    if text is None:
                        continue
                    counted[kind] = counted.get(kind, 0) + _lines(text)
                    for config, _, controls, blocking in CONFIGS:
                        context = contextlib.nullcontext() if controls else controls_off()
                        counted_classes = blocking | NON_BLOCKING if controls else blocking
                        with context:
                            hits = scan_real_file(text, scanners[config], counted_classes)
                        bucket = found.setdefault((config, group, kind), [])
                        bucket.extend(
                            (name, path, line, code)
                            for line, code in hits
                            if finding_class(code) in blocking
                        )
                        if controls:
                            quiet.setdefault((config, group, kind), []).extend(
                                code for _, code in hits if finding_class(code) not in blocking
                            )
                if counted != entry["lines"]:
                    raise CorpusError(f"{name}: line counts differ from the pin")
                for kind, count in counted.items():
                    lines[group, kind] = lines.get((group, kind), 0) + count
    except CorpusError as error:
        return {"drift": [str(error)]}
    groups: dict[str, Any] = {}
    observed = set()
    for config, _, controls, _ in CONFIGS:
        for (group, kind), count in sorted(lines.items()):
            hits = found.get((config, group, kind), [])
            row: dict[str, Any] = {
                "lines": count,
                "blocking": len(hits),
                "per_100k_lines": round(len(hits) / count * 100_000, 3),
                "by_code": dict(sorted(Counter(code for *_, code in hits).items())),
            }
            if controls:  # the controls-off pass is a counterfactual, not triaged
                codes = quiet.get((config, group, kind), [])
                row["non_blocking"] = len(codes)
                row["non_blocking_per_100k_lines"] = round(len(codes) / count * 100_000, 3)
                row["non_blocking_by_code"] = dict(sorted(Counter(codes).items()))
                observed.update(hits)
                verdicts = [triage[hit]["verdict"] for hit in hits if hit in triage]
                row["true_positives"] = verdicts.count("true_positive")
                row["false_positives"] = verdicts.count("false_positive")
                row["untriaged"] = [
                    {"distribution": d, "path": p, "line": n, "code": c}
                    for d, p, n, c in hits
                    if (d, p, n, c) not in triage
                ]
            groups[f"{config}/{group}/{kind}"] = row
    total_lines = sum(lines.values())

    def rate(config: str, verdict: str | None = None) -> float:
        hits = [
            hit
            for (name, _, _), bucket in found.items()
            if name == config
            for hit in bucket
            if verdict is None or (hit in triage and triage[hit]["verdict"] == verdict)
        ]
        return round(len(hits) / total_lines * 100_000, 3)

    non_blocking = {}
    for config, _, controls, _ in CONFIGS:
        if controls:
            codes = [
                code for (name, _, _), bucket in quiet.items() if name == config for code in bucket
            ]
            non_blocking[config] = {
                "findings": len(codes),
                "per_100k_lines": round(len(codes) / total_lines * 100_000, 3),
                "by_class": dict(sorted(Counter(map(finding_class, codes)).items())),
                "by_code": dict(sorted(Counter(codes).items())),
            }
    return {
        "drift": [],
        "lines": total_lines,
        "lines_by_group_and_slice": {f"{g}/{k}": n for (g, k), n in sorted(lines.items())},
        "per_100k_lines": rate("default"),
        "false_positive_per_100k_lines": rate("default", "false_positive"),
        "true_positive_per_100k_lines": rate("default", "true_positive"),
        "all_families_per_100k_lines": rate("all_families"),
        "controls_off_per_100k_lines": rate("controls_off"),
        "non_blocking_per_100k_lines": non_blocking["default"]["per_100k_lines"],
        "all_families_non_blocking_per_100k_lines": non_blocking["all_families"]["per_100k_lines"],
        "non_blocking": non_blocking,
        "groups": groups,
        "stale_triage": sorted(f"{d}:{p}:{n}:{c}" for d, p, n, c in set(triage) - observed),
    }


def ceiling_problems(non_blocking: dict[str, Any], ceilings: dict[str, Any]) -> list[str]:
    """Each non-blocking count over its recorded ceiling (a class with none has ceiling 0)."""
    problems = []
    for config, limits in sorted(ceilings["non_blocking"].items()):
        counted = non_blocking[config]
        pairs = [("findings", counted["findings"], limits["findings"])]
        pairs += [
            (kind, count, limits["by_class"].get(kind, 0))
            for kind, count in sorted(counted["by_class"].items())
        ]
        problems += [
            f"non-blocking findings over the ceiling in {CEILINGS.name}: "
            f"{config} {kind} {count} > {limit}"
            for kind, count, limit in pairs
            if count > limit
        ]
    return problems


def pin() -> None:
    """Resolve each pinned name and version to its sdist on PyPI, and record it."""
    import urllib.request

    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    cache = _cache_dir()
    for group in ("tuned", "held_out"):
        for name, entry in manifest[group].items():
            url = f"https://pypi.org/pypi/{name}/{entry['version']}/json"
            with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310
                release = json.load(response)
            sdist = next(item for item in release["urls"] if item["packagetype"] == "sdist")
            entry.update(
                filename=sdist["filename"], url=sdist["url"], sha256=sdist["digests"]["sha256"]
            )
            counted: dict[str, int] = {}
            for _, kind, text in archive_texts(entry["filename"], fetch(entry, cache)):
                if text is not None:
                    counted[kind] = counted.get(kind, 0) + _lines(text)
            entry["lines"] = dict(sorted(counted.items()))
    MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


# --- Evidence ----------------------------------------------------------------------------


def _commit() -> tuple[str, bool]:
    """The checked-out HEAD (not GITHUB_SHA, which can name another branch) and whether the
    work tree has uncommitted changes. ("", True) when git cannot say."""
    try:
        head = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True
        ).stdout.strip()
        dirty = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=no"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "", True
    return head, bool(dirty)


def known_miss_ids() -> set[str]:
    text = KNOWN_MISSES.read_text(encoding="utf-8")
    return {line.split("`")[1] for line in text.splitlines() if line.startswith("| `")}


def build(*, real_files: bool, limit: float) -> tuple[dict[str, Any], list[str]]:
    formats = evaluate_formats()
    disguises = evaluate_disguises()
    pii = evaluate_pii()
    benign = evaluate_benign()
    problems = [
        f"format missed under its profile: {row['id']}"
        for row in formats
        if not row["caught_under_profile"]
    ]
    problems += [
        f"default format missed by default: {row['id']}"
        for row in formats
        if row["profile"] == "default" and not row["caught"]
    ]
    for row in disguises:
        if row["expected"] == "caught" and not row["caught"]:
            problems.append(f"disguise regressed: {row['id']}")
        if row["expected"] == "known_miss" and row["caught"]:
            problems.append(f"known miss now caught (update known_misses.md): {row['id']}")
    listed = {row["id"] for row in disguises if row["expected"] == "known_miss"}
    if listed != known_miss_ids():
        problems.append("known_misses.md does not list exactly the known-miss cases")
    problems += [
        f"PII case missed: {row['id']}"
        for row in pii
        if not row["caught_under_profile"] or (row["default_format"] and not row["caught"])
    ]
    if benign["findings"]:
        problems.append(f"benign corpus produced {benign['findings']} findings")
    opt_in_formats = [row for row in formats if row["profile"] != "default"]
    opt_in_pii = [row for row in pii if not row["default_format"]]
    metrics: dict[str, Any] = {
        # Gated (scripts/readiness_score.py): the default profile only.
        "secret_formats_caught_default": sum(row["caught"] for row in formats),
        "secret_formats_total": len(formats),
        "disguises_caught_default": sum(row["caught"] for row in disguises),
        "disguises_total": len(disguises),
        "pii_cases_caught_default": sum(row["caught"] for row in pii),
        "pii_cases_total": len(pii),
        "benign_false_positives": benign["findings"],
        # Reported, not gated: opt-in families under their own option.
        "secret_formats_caught_opt_in": sum(row["caught_under_profile"] for row in opt_in_formats),
        "secret_formats_opt_in_total": len(opt_in_formats),
        "pii_cases_caught_opt_in": sum(row["caught_under_profile"] for row in opt_in_pii),
        "pii_cases_opt_in_total": len(opt_in_pii),
    }
    details: dict[str, Any] = {
        "sdk_version": __version__,
        "detector_profile": "default",
        "definitions": {
            "secret_formats_caught_default": (
                "listed formats (opt-in families included in the total) caught by the "
                "default SecretScanner(); *_caught_opt_in counts the opt-in formats under "
                "their own option, and each row has caught_under_profile"
            ),
            "pii_cases_caught_default": (
                "PII cases caught by the default PIIScanner(); aadhaar, pan and in_mobile "
                "are opt-in formats and count under pii_cases_caught_opt_in"
            ),
            "disguises_caught_default": (
                "secret and PII disguises caught by the default SecretScanner/PIIScanner, "
                "with redaction removing the disguised value; known misses count as missed"
            ),
            "benign_false_positives": "findings on the benign corpus with every family on",
            "real_file_blocking_per_100k_lines": (
                "secret, over_cap and scan_error findings (agent-default blocks them on a "
                "file read) from the default detectors over the pinned real-file corpus"
            ),
            "real_file_non_blocking_per_100k_lines": (
                "findings of every other class (they warn or redact) from the default "
                "detectors over the same corpus; *_all_families_* with every secret family "
                "and every PII format on. Counts are held under ceilings_v2.json"
            ),
        },
        "formats": formats,
        "disguises": disguises,
        "pii": pii,
        "benign": benign,
    }
    # Measured before the real-file scan, which leaves the process's heap much larger.
    details["scan_cost"] = measure_scan_cost()
    metrics["scan_ms_per_100k"] = details["scan_cost"]["ms_per_100k"]  # reported, not gated
    status_drift = False
    if not real_files:
        problems.append("real-file corpus not evaluated (--no-real-files): no evidence written")
    else:
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        real = evaluate_real_files(manifest)
        details["real_files"] = real
        if real["drift"]:
            status_drift = True
            problems.append("real-file corpus unavailable or drifted: " + json.dumps(real["drift"]))
        else:
            # Gated: every blocking finding of the default detectors, true positives too.
            metrics["real_file_blocking_per_100k_lines"] = real["per_100k_lines"]
            # Reported, not gated; held under recorded ceilings.
            metrics["real_file_non_blocking_per_100k_lines"] = real["non_blocking_per_100k_lines"]
            metrics["real_file_all_families_non_blocking_per_100k_lines"] = real[
                "all_families_non_blocking_per_100k_lines"
            ]
            ceilings = json.loads(CEILINGS.read_text(encoding="utf-8"))
            problems += ceiling_problems(real["non_blocking"], ceilings)
            metrics["real_file_false_positive_per_100k_lines"] = real[
                "false_positive_per_100k_lines"
            ]
            metrics["real_file_all_families_per_100k_lines"] = real["all_families_per_100k_lines"]
            metrics["real_file_controls_off_per_100k_lines"] = real["controls_off_per_100k_lines"]
            for name, group in real["groups"].items():
                if group.get("untriaged"):
                    problems.append(f"{len(group['untriaged'])} untriaged findings in {name}")
            if real["stale_triage"]:
                problems.append(f"{len(real['stale_triage'])} stale triage entries")
            # Over the limit is a measured outcome the score penalises, not a failed run.
            real["over_limit"] = real["per_100k_lines"] > limit
    details["problems"] = problems
    details["drift"] = status_drift
    return {"metrics": metrics, "details": details}, problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, help="evidence JSON, written only on a clean run")
    parser.add_argument("--report", type=Path, help="diagnostics JSON, written on every run")
    parser.add_argument("--no-real-files", action="store_true", help="skip the real-file corpus")
    parser.add_argument("--pin", action="store_true", help="re-pin the real-file manifest")
    parser.add_argument("--measured-on", type=dt.date.fromisoformat, default=None)
    parser.add_argument("--max-blocking-per-100k-lines", type=float, default=1.0)
    args = parser.parse_args(argv)
    if args.pin:
        pin()
        return 0
    if args.out is None and args.report is None:
        parser.error("give --out, --report or both")
    body, problems = build(
        real_files=not args.no_real_files, limit=args.max_blocking_per_100k_lines
    )
    if body["details"]["drift"]:
        status = 2
    elif args.no_real_files:
        status = 3
    else:
        status = 1 if problems else 0
    commit, dirty = _commit() if args.out is not None else ("", False)
    if args.out is not None and status == 0 and dirty:
        # Evidence names a commit: from a tree that differs from it, none is written.
        problems.append("the work tree has uncommitted changes (or git cannot say); no evidence")
        status = 4
    if args.report is not None:
        # Not shaped like evidence (no measured_on, no metrics): a gate fed this fails loudly.
        report = {"exit_status": status, "problems": problems, "partial_metrics": body["metrics"]}
        report["details"] = body["details"]
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", "utf-8")
    if args.out is not None:
        if status == 0:
            measured_on = args.measured_on or dt.datetime.now(dt.UTC).date()
            evidence = {"measured_on": measured_on.isoformat(), "commit": commit, **body}
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", "utf-8")
        else:
            # Never leave evidence a gate could score from a failed or partial run.
            args.out.unlink(missing_ok=True)
    print(json.dumps(body["metrics"], sort_keys=True))
    for problem in problems:
        print(f"readiness_v2: {problem}", file=sys.stderr)
    return status


if __name__ == "__main__":
    sys.exit(main())
