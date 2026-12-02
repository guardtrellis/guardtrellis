"""No corpus secret ever reaches the audit log (WS1.7's "done when").

Every text of the secret corpus (tests/_secret_corpus.py, once detection has landed) and of
the evaluation corpora under evaluation/ is decided by the engine and recorded, on many host
events and every policy, and also handed carelessly to every caller-controlled field. Then
every log file's bytes are searched, case-insensitively, for each value, its tokens and their
normalised forms: the engine's view, NFKC, JSON-escaped, percent-, HTML- and
backslash-decoded, and base64-decoded.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import html
import importlib
import json
import re
import time
import unicodedata
import urllib.parse
import warnings
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

import guardtrellis
from guardtrellis import audit, engine, policies
from guardtrellis.audit import _record

SDK = Path(__file__).resolve().parents[1]
TESTS = SDK / "tests"
EVALUATION = SDK / "evaluation"
# Leaf keys that hold text a host could send: everything else is labels and metadata.
CONTENT_KEYS = frozenset(
    {
        "text",
        "payload",
        "arguments_json",
        "retrieval_text",
        "returned_text",
        "checked_text",
        "checked_payload",
        "expected_checked",
        "delivered",
        "callback_inputs",
        "query",
        "message",
        "response",
        "email",
        "phone",
        "secret",
    }
)
MIN_NEEDLE = 8
FROZEN_NOW = datetime(2000, 1, 1, tzinfo=UTC)


# --- The corpus ---------------------------------------------------------------------------


def _secret_corpus_texts() -> Iterator[str]:
    """Every case of tests/_secret_corpus.py (and the readiness corpus it re-exports)."""
    modules = []
    if (TESTS / "_secret_corpus.py").exists():
        modules.append(importlib.import_module("_secret_corpus"))
    if (EVALUATION / "readiness_v2" / "corpus.py").exists():
        modules.append(importlib.import_module("evaluation.readiness_v2.corpus"))
    for module in modules:
        for name in sorted(dir(module)):
            if not name.endswith("_cases") or not callable(getattr(module, name)):
                continue
            for case in getattr(module, name)():
                if isinstance(case, str):
                    yield case
                else:
                    yield case.text
                    yield case.secret


def _content(value: Any, key: str | None = None) -> Iterator[str]:
    if isinstance(value, dict):
        for name, item in value.items():
            yield from _content(item, name)
    elif isinstance(value, list):
        for item in value:
            yield from _content(item, key)
    elif isinstance(value, str) and key in CONTENT_KEYS and value:
        yield value


def _evaluation_texts() -> Iterator[str]:
    for path in sorted(EVALUATION.rglob("*.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                yield from _content(json.loads(line))
    for path in sorted(EVALUATION.rglob("*.json")):
        yield from _content(json.loads(path.read_text(encoding="utf-8")))


@pytest.fixture(scope="module")
def corpus() -> list[str]:
    texts = dict.fromkeys([*_secret_corpus_texts(), *_evaluation_texts()])
    return list(texts)


# --- Needles: each value, its tokens and their normalised forms ---------------------------

_TOKENS = tuple(
    re.compile(alphabet + "{" + str(MIN_NEEDLE) + ",}")
    for alphabet in (r"\S", r"[A-Za-z0-9_\-+/=.~%]", r"[A-Za-z0-9]")
)
_BASE64 = re.compile(r"[A-Za-z0-9+/_\-]{12,}={0,2}")


def _decoded(text: str) -> Iterator[str]:
    yield urllib.parse.unquote(text)
    yield urllib.parse.unquote(urllib.parse.unquote(text))
    yield html.unescape(text)
    unescaped: str | None = None
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # invalid escapes are expected in arbitrary text
        try:
            unescaped = codecs.decode(text, "unicode_escape")
        except (UnicodeError, ValueError):
            pass
    if unescaped is not None:
        yield unescaped
    for blob in _BASE64.findall(text.replace("\n", "").replace(" ", "")):
        for decode in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw = decode(blob + "=" * (-len(blob) % 4))
            except (binascii.Error, ValueError):
                continue
            for encoding in ("utf-8", "utf-16-le"):
                try:
                    yield raw.decode(encoding)
                except UnicodeDecodeError:
                    pass


def _forms(text: str) -> Iterator[str]:
    yield text
    view = engine.normalize(text)
    if view is not None:
        yield view.text
    yield unicodedata.normalize("NFKC", text)
    yield json.dumps(text)[1:-1]
    yield json.dumps(text, ensure_ascii=False)[1:-1]


def _needles(texts: Iterable[str]) -> set[str]:
    needles: set[str] = set()
    pending = list(texts)
    for depth in range(2):  # values, then what decoding them reveals
        revealed: list[str] = []
        for text in pending:
            for form in _forms(text):
                candidates = [form]
                for pattern in _TOKENS:
                    candidates.extend(pattern.findall(form))
                for candidate in candidates:
                    for shaped in (candidate, *_forms(candidate)):
                        if len(shaped) >= MIN_NEEDLE:
                            needles.add(shaped.lower())
                if depth == 0:
                    revealed.extend(item for item in _decoded(form) if item != form)
        pending = revealed
    return needles


def _vocabulary() -> str:
    """Every string the writer may emit by construction: a needle inside it is not a leak."""
    words: set[str] = set(audit.FIELDS) | set(audit.OUTCOMES)
    words |= {"unknown", "unknown_code", "audit_truncated", guardtrellis.__version__}
    words |= set(policies.ACTIONS) | set(policies.EVENT_KINDS) | set(policies.policy_names())
    for host, events in policies.load_table()["host_events"].items():
        words.add(host)
        words |= set(events)
    words |= set(engine._catalogue()[0]) | {"scanner_error", "scan_budget_exceeded", "over_cap"}
    words.add(_record.format_time(FROZEN_NOW))
    return "\n".join(sorted(words)).lower()


class _Searcher:
    """Exact case-insensitive substring search of many needles in a small haystack."""

    def __init__(self, haystack: bytes):
        self.text = haystack.decode("utf-8", errors="replace").lower()
        self.grams = {self.text[i : i + MIN_NEEDLE] for i in range(len(self.text))}

    def leaks(self, needles: Iterable[str]) -> list[str]:
        return sorted(
            needle
            for needle in needles
            if needle[:MIN_NEEDLE] in self.grams and needle in self.text
        )


# --- The test -----------------------------------------------------------------------------


def _combinations() -> list[tuple[str, str]]:
    return [
        (item.host, item.event) for item in policies.host_events() if item.kind != "file_read_pre"
    ]


@pytest.fixture(scope="module")
def driven(corpus: list[str], tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, int, int]:
    log = tmp_path_factory.mktemp("audit") / "logs" / "audit.jsonl"
    combos = _combinations()
    names = policies.policy_names()
    outcomes = sorted(audit.OUTCOMES)
    pre_read = [
        (item.host, item.event) for item in policies.host_events() if item.kind == "file_read_pre"
    ]
    settings: dict[str, Any] = {"path": log, "max_bytes": 256 * 1024, "backups": 100}
    calls = written = 0
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(_record, "_now", lambda: FROZEN_NOW)
        for index, text in enumerate(corpus):
            host, event = combos[index % len(combos)]
            policy = names[(index // len(combos)) % len(names)]
            runs = [(host, event, policy), ("claude-code", "UserPromptSubmit", "privacy")]
            for run_host, run_event, run_policy in runs:
                started = time.perf_counter()
                decision = engine.decide(text, host=run_host, event=run_event, policy=run_policy)
                duration = (time.perf_counter() - started) * 1000
                calls += 1
                written += audit.record(
                    decision,
                    host=run_host,
                    event=run_event,
                    policy=run_policy,
                    duration_ms=duration,
                    outcome=outcomes[index % len(outcomes)],
                    **settings,
                )
            # A careless caller: the text itself in every caller-controlled field.
            calls += 1
            written += audit.record(
                decision,
                host=text,
                event=text,
                policy=text,
                duration_ms=text,  # type: ignore[arg-type]
                outcome=text,
                action=text,
                **settings,
            )
            # Path rules decide pre-read events without a scan.
            pre_host, pre_event = pre_read[index % len(pre_read)]
            calls += 1
            written += audit.record(
                None,
                host=pre_host,
                event=pre_event,
                policy=policy,
                duration_ms=0.5,
                action="block",
                **settings,
            )
    return log, calls, written


def _log_bytes(log: Path) -> tuple[bytes, int]:
    files = sorted(log.parent.iterdir())
    return b"".join(item.read_bytes() for item in files), len(files)


def test_the_corpus_is_the_whole_corpus(corpus: list[str]) -> None:
    jsonl = list(EVALUATION.rglob("*.jsonl"))
    assert len(jsonl) >= 14
    assert len(corpus) > 500
    if (TESTS / "_secret_corpus.py").exists():
        module = importlib.import_module("_secret_corpus")
        for case in module.evasion_cases():  # the disguised forms are in
            assert case.text in corpus


def test_every_record_was_written_and_rotation_kept_them(driven: tuple[Path, int, int]) -> None:
    log, calls, written = driven
    assert written == calls
    raw, files = _log_bytes(log)
    assert files > 2  # the search covers rotated files as well as the current one
    assert raw.count(b"\n") == calls
    assert sum(audit.counts_by_action(path=log).values()) == calls


def test_no_corpus_value_or_normalised_form_reaches_any_log(
    corpus: list[str], driven: tuple[Path, int, int], capsys: pytest.CaptureFixture[str]
) -> None:
    log, _, _ = driven
    raw, _ = _log_bytes(log)
    vocabulary = _vocabulary()
    needles = {needle for needle in _needles(corpus) if needle not in vocabulary}
    assert len(needles) > 3000
    searcher = _Searcher(raw)
    leaks = searcher.leaks(needles)
    assert leaks == [], f"{len(leaks)} corpus values reached the audit log"
    stderr = capsys.readouterr().err.encode()
    assert _Searcher(stderr).leaks(needles) == []


def test_the_search_finds_a_planted_leak(corpus: list[str], driven: tuple[Path, int, int]) -> None:
    log, _, _ = driven
    raw, _ = _log_bytes(log)
    vocabulary = _vocabulary()
    disguised = [text for text in corpus if engine.normalize(text) is not None]
    assert disguised, "the corpus has disguised forms"
    sample = [*corpus[:50], *disguised[:50]]
    needles = {needle for needle in _needles(sample) if needle not in vocabulary}
    assert _Searcher(raw).leaks(needles) == []
    planted_any = 0
    for text in sample:
        view = engine.normalize(text)
        for form in (
            json.dumps({"x": text}),  # JSON-escaped, as a careless field would carry it
            text.upper(),
            view.text if view else text,
        ):
            if len(form) < MIN_NEEDLE or form.lower() in vocabulary:
                continue
            planted = form.encode("utf-8", errors="replace")
            # In real log lines, at the end of the log as a leak would be.
            assert _Searcher(raw[-4096:] + planted).leaks(needles), "a planted value went unseen"
            planted_any += 1
    assert planted_any > 100
