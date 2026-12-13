"""No corpus secret ever reaches the audit log (WS1.7's "done when").

Every text of the secret corpus (tests/_secret_corpus.py, once detection has landed) and of
the evaluation corpora under evaluation/ is decided by the engine and recorded, on many host
events and every policy, and also handed carelessly to every caller-controlled field. Then
every log file is checked two ways:

- each line parses and every string in it is from the closed vocabulary (table hosts and
  their events, kinds, policies, actions, outcomes, catalogue codes, the SDK version), which
  catches content of any length in any field;
- case-insensitively, no 8-character window of any value, or of its normalised forms (the
  engine's view, NFKC, JSON-escaped, percent-, HTML-, backslash- and base64-decoded), occurs
  in the log bytes, so no substring of 8 or more characters of a value leaked.

A test-only patch that leaks the last 8 characters of each secret through the writer must
fail both checks.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import dataclasses
import html
import importlib
import json
import re
import sys
import unicodedata
import urllib.parse
import warnings
from collections.abc import Callable, Iterable, Iterator, Mapping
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
    """Everything the writer may emit by construction: every vocabulary word, and real
    lines with each word in its field (so the JSON around it is covered). A window inside
    this text is not a leak."""
    words: set[str] = set(audit.FIELDS) | set(audit.OUTCOMES) | _allowed_codes()
    words |= {"unknown", guardtrellis.__version__}
    words |= set(policies.ACTIONS) | set(policies.EVENT_KINDS) | set(policies.policy_names())
    hosts: Mapping[str, Mapping[str, Any]] = policies.load_table()["host_events"]
    for host, events in hosts.items():
        words.add(host)
        words |= set(events)
    base: dict[str, Any] = {
        "schema": audit.SCHEMA_VERSION,
        "time": _record.format_time(FROZEN_NOW),
        "sdk_version": guardtrellis.__version__,
        "host": "claude-code",
        "event": "PreToolUse",
        "kind": "tool_args",
        "policy": "agent-default",
        "action": "block",
        "codes": (),
        "duration_ms": 1.0,
        "outcome": "ok",
    }
    variants: list[dict[str, Any]] = [{"host": "unknown", "event": "unknown"}]
    for host, events in hosts.items():
        variants += [{"host": host, "event": event} for event in [*events, "unknown"]]
    for name, values in (
        ("kind", policies.EVENT_KINDS),
        ("policy", policies.policy_names()),
        ("action", policies.ACTIONS),
        ("outcome", audit.OUTCOMES),
    ):
        variants += [{name: value} for value in [*values, "unknown"]]
    codes = sorted(_allowed_codes())
    variants += [{"codes": ((code, 1),)} for code in codes]
    variants.append({"codes": tuple((code, 1) for code in codes)})
    lines = "".join(
        _record.encode(audit.AuditRecord(**{**base, **variant})).decode() for variant in variants
    )
    return ("\n".join(sorted(words)) + "\n" + lines + lines).lower()


def _allowed_codes() -> set[str]:
    return set(engine._catalogue()[0]) | {
        "scanner_error",
        "scan_budget_exceeded",
        "over_cap",
        "finding_limit_exceeded",
        "unknown_code",
        "audit_truncated",
    }


Expected = list[tuple[dict[str, int], float]]


def _vocabulary_problems(raw: bytes, expected: Expected) -> list[str]:
    """Lines that do not parse, hold a string outside the closed vocabulary, or a number
    other than the one the writer was given: ``expected`` holds, in order, each line's codes
    (the decision's own counts) and duration. The problems name fields and line numbers,
    never values."""
    hosts: Mapping[str, Mapping[str, Any]] = policies.load_table()["host_events"]
    allowed = {
        "kind": set(policies.EVENT_KINDS),
        "policy": set(policies.policy_names()),
        "action": set(policies.ACTIONS),
        "outcome": set(audit.OUTCOMES),
    }
    codes = _allowed_codes()
    lines = raw.split(b"\n")[:-1]
    problems: list[str] = []
    if len(lines) != len(expected):
        problems.append(f"{len(lines)} lines for {len(expected)} records")
    for number, (line, (want_codes, want_duration)) in enumerate(
        zip(lines, expected, strict=False), 1
    ):
        try:
            record = json.loads(line)
        except ValueError:
            problems.append(f"line {number}: not JSON")
            continue
        if not isinstance(record, dict) or set(record) != set(audit.FIELDS):
            problems.append(f"line {number}: fields")
            continue
        events = hosts.get(record["host"], {})
        written = record["codes"]
        checks = {
            "schema": type(record["schema"]) is int and record["schema"] == audit.SCHEMA_VERSION,
            "time": record["time"] == _record.format_time(FROZEN_NOW),
            "sdk_version": record["sdk_version"] == guardtrellis.__version__,
            "host": record["host"] in hosts or record["host"] == "unknown",
            "event": record["event"] in events or record["event"] == "unknown",
            "codes": isinstance(written, dict)
            and set(written) <= codes
            and all(type(count) is int for count in written.values())
            and written == want_codes,
            "duration_ms": type(record["duration_ms"]) is float
            and record["duration_ms"] == want_duration,
        }
        for name, values in allowed.items():
            checks[name] = record[name] in values or record[name] == "unknown"
        problems.extend(f"line {number}: {name}" for name, ok in checks.items() if not ok)
    return problems


def _leaked_windows(raw: bytes, needles: Iterable[str], vocabulary: str) -> set[str]:
    """Every 8-character window of a needle that occurs in ``raw`` (case-insensitively) and
    is not part of the vocabulary the writer may emit: any leaked substring of 8 or more
    characters contains one."""
    text = raw.decode("utf-8", errors="replace").lower()
    grams = {text[i : i + MIN_NEEDLE] for i in range(len(text) - MIN_NEEDLE + 1)}
    hits: set[str] = set()
    for needle in needles:
        for i in range(len(needle) - MIN_NEEDLE + 1):
            window = needle[i : i + MIN_NEEDLE]
            if window in grams and window not in vocabulary:
                hits.add(window)
    return hits


# --- Driving the corpus through the engine into the log ----------------------------------


def _combinations() -> list[tuple[str, str]]:
    return [
        (item.host, item.event) for item in policies.host_events() if item.kind != "file_read_pre"
    ]


# Durations are given, not measured, so the check can hold every number to its value.
DURATIONS = (0.5, 1.5, 2.5, 3.5)


def _drive(
    texts: list[str], log: Path, on_text: Callable[[str], None] | None = None
) -> tuple[int, int, Expected]:
    """Decide and record every text; returns (record calls, records written, what each
    line must hold)."""
    combos = _combinations()
    names = policies.policy_names()
    outcomes = sorted(audit.OUTCOMES)
    pre_read = [
        (item.host, item.event) for item in policies.host_events() if item.kind == "file_read_pre"
    ]
    settings: dict[str, Any] = {"path": log, "max_bytes": 256 * 1024, "backups": 100}
    calls = written = 0
    expected: Expected = []

    def duration() -> float:
        return DURATIONS[len(expected) % len(DURATIONS)]

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(_record, "_now", lambda: FROZEN_NOW)
        for index, text in enumerate(texts):
            if on_text is not None:
                on_text(text)
            host, event = combos[index % len(combos)]
            policy = names[(index // len(combos)) % len(names)]
            runs = [(host, event, policy), ("claude-code", "UserPromptSubmit", "privacy")]
            for run_host, run_event, run_policy in runs:
                decision = engine.decide(text, host=run_host, event=run_event, policy=run_policy)
                calls += 1
                given = duration()
                written += audit.record(
                    decision,
                    host=run_host,
                    event=run_event,
                    policy=run_policy,
                    duration_ms=given,
                    outcome=outcomes[index % len(outcomes)],
                    **settings,
                )
                expected.append((decision.counts(), given))
            # A careless caller: the text itself in every caller-controlled field.
            calls += 1
            written += audit.record(
                decision,
                host=text,
                event=text,
                policy=text,
                duration_ms=text,
                outcome=text,
                action=text,
                **settings,
            )
            expected.append((decision.counts(), -1.0))
            # Path rules decide pre-read events without a scan.
            pre_host, pre_event = pre_read[index % len(pre_read)]
            calls += 1
            given = duration()
            written += audit.record(
                None,
                host=pre_host,
                event=pre_event,
                policy=policy,
                duration_ms=given,
                action="block",
                **settings,
            )
            expected.append(({}, given))
    return calls, written, expected


Driven = tuple[Path, int, int, Expected]


@pytest.fixture(scope="module")
def driven(corpus: list[str], tmp_path_factory: pytest.TempPathFactory) -> Driven:
    log = tmp_path_factory.mktemp("audit") / "logs" / "audit.jsonl"
    calls, written, expected = _drive(corpus, log)
    return log, calls, written, expected


@pytest.fixture(scope="module")
def needles(corpus: list[str]) -> set[str]:
    return _needles(corpus)


def _log_bytes(log: Path) -> tuple[bytes, int]:
    """Every log file, oldest first (the highest-numbered rotated file to the current one)."""
    files = [item for item in log.parent.iterdir() if not item.name.endswith(".lock")]

    def age(item: Path) -> int:
        suffix = item.name.removeprefix(log.name).lstrip(".")
        return int(suffix) if suffix else 0

    files.sort(key=age, reverse=True)
    return b"".join(item.read_bytes() for item in files), len(files)


# --- The tests ----------------------------------------------------------------------------


def test_the_corpus_is_the_whole_corpus(corpus: list[str], needles: set[str]) -> None:
    jsonl = list(EVALUATION.rglob("*.jsonl"))
    assert len(jsonl) >= 14
    assert len(corpus) > 500
    assert len(needles) > 3000
    if (TESTS / "_secret_corpus.py").exists():
        module = importlib.import_module("_secret_corpus")
        for case in module.evasion_cases():  # the disguised forms are in
            assert case.text in corpus


def test_every_record_was_written_and_rotation_kept_them(driven: Driven) -> None:
    log, calls, written, _ = driven
    assert written == calls
    raw, files = _log_bytes(log)
    assert files > 2  # the checks cover rotated files as well as the current one
    assert raw.count(b"\n") == calls
    assert sum(audit.counts_by_action(path=log).values()) == calls


def test_every_line_holds_only_the_vocabulary_and_the_given_numbers(driven: Driven) -> None:
    raw, _ = _log_bytes(driven[0])
    assert _vocabulary_problems(raw, driven[3]) == []


def test_no_8_character_window_of_any_value_reaches_any_log(
    driven: Driven, needles: set[str], capsys: pytest.CaptureFixture[str]
) -> None:
    raw, _ = _log_bytes(driven[0])
    vocabulary = _vocabulary()
    leaked = _leaked_windows(raw, needles, vocabulary)
    assert not leaked, f"{len(leaked)} windows of corpus values reached the audit log"
    stderr = capsys.readouterr().err.encode()
    assert not _leaked_windows(stderr, needles, vocabulary)


@pytest.mark.parametrize("field", ["event", "codes", "duration_ms"])
def test_a_partial_leak_through_the_writer_fails_the_checks(
    corpus: list[str],
    needles: set[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    field: str,
) -> None:
    """Mutation: the writer puts the end of the secret it saw into a field, in a shape the
    record type accepts: 8 characters into a string, 7 digits into the duration."""
    current = {"text": ""}
    planted: set[str] = set()
    real_build = _record.build

    def leaky_build(decision: Any, **arguments: Any) -> tuple[audit.AuditRecord, bytes]:
        record, line = real_build(decision, **arguments)
        if decision is None or not decision.findings:
            return record, line
        if field == "duration_ms":
            numbers = re.findall(r"[0-9]{7,}", current["text"])
            if not numbers:
                return record, line
            tail = max(numbers, key=len)[-7:]
            record = dataclasses.replace(record, duration_ms=float(int(tail)))
        else:
            tokens = re.findall(r"[A-Za-z0-9]{8,}", current["text"])
            if not tokens:
                return record, line
            tail = max(tokens, key=len)[-MIN_NEEDLE:]
            if field == "event":
                record = dataclasses.replace(record, event=f"{record.event}:{tail}")
            else:
                leaked = ("x" + tail.lower(), 1)
                record = dataclasses.replace(record, codes=(*record.codes, leaked))
        planted.add(tail.lower())
        return record, _record.encode(record)

    monkeypatch.setattr(_record, "build", leaky_build)
    log = tmp_path / "logs" / "audit.jsonl"
    calls, written, expected = _drive(
        corpus[:300], log, on_text=lambda text: current.update(text=text)
    )
    assert written == calls and len(planted) > 5
    raw, _ = _log_bytes(log)
    problems = _vocabulary_problems(raw, expected)
    assert len(problems) >= len(planted), "the closed-vocabulary check missed the leak"
    if field != "duration_ms":  # 7 digits are below the 8-character window
        vocabulary = _vocabulary()
        leaked = _leaked_windows(raw, needles, vocabulary)
        expected_tails = {tail for tail in planted if tail not in vocabulary}
        assert expected_tails and expected_tails <= leaked, "the window search missed a tail"


def _fragment(form: str, vocabulary: str) -> str | None:
    """The last 8 characters of a word of ``form`` that are not in the vocabulary: a
    fragment the window search must find, whatever words the catalogue's codes use."""
    for word in re.findall(r"[A-Za-z0-9]{8,}", form):
        for end in range(len(word), MIN_NEEDLE - 1, -1):
            fragment = word[end - MIN_NEEDLE : end]
            if fragment.lower() not in vocabulary:
                return fragment
    return None


@pytest.mark.parametrize("hostile", [False, True], ids=["catalogue", "hostile-catalogue"])
def test_the_window_search_finds_planted_forms(
    corpus: list[str], driven: Driven, monkeypatch: pytest.MonkeyPatch, hostile: bool
) -> None:
    raw, _ = _log_bytes(driven[0])
    disguised = [text for text in corpus if engine.normalize(text) is not None]
    assert disguised, "the corpus has disguised forms"
    sample = [*corpus[:50], *disguised[:50]]
    forms = []
    for text in sample:
        view = engine.normalize(text)
        # JSON-escaped (as a careless field would carry it), upper-cased, and normalised.
        forms += [(text, form) for form in (json.dumps({"x": text}), text.upper(), text)]
        if view is not None:
            forms.append((text, view.text))
    if hostile:
        # A catalogue whose code names hold ordinary words, as WS1.1's do ("credential",
        # "configuration"): here, the very fragments a naive choice would plant.
        words = {
            word[-MIN_NEEDLE:].lower()
            for _, form in forms
            for word in re.findall(r"[A-Za-z0-9]{8,}", form)
        }
        codes = _allowed_codes() | {f"secret_{word}" for word in words}
        monkeypatch.setattr(sys.modules[__name__], "_allowed_codes", lambda: codes)
    vocabulary = _vocabulary()
    planted_any = 0
    for text, form in forms:
        fragment = _fragment(form, vocabulary)
        if fragment is None:
            continue
        # A fragment, at the end of real log lines, as a leak would be.
        found = _leaked_windows(raw[-4096:] + fragment.encode(), _needles([text]), vocabulary)
        assert fragment.lower() in found, "a planted fragment went unseen"
        planted_any += 1
    assert planted_any > 50
