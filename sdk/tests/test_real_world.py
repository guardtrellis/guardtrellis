"""The SDK the way its callers use it: the public API only, judged by what the stand-ins for
the model, the tool, the index and the log received, never by the SDK's own answer alone.

What to expect comes from the 0.2.1 README, README.md, docs/api.md, docs/limitations.md,
docs/compatibility_0.3.md and docs/detector_catalogue.md. Every secret is made at run time,
so no credential-shaped value is stored here. Each check has a harmless twin that must get
through and, where a caller can skip the check, the unchecked path that must leak."""

from __future__ import annotations

import asyncio
import base64
import gc
import json
import logging
import multiprocessing
import re
import secrets
import string
import subprocess
import sys
import threading
import time
import traceback
from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import pytest

from guardtrellis import (
    Action,
    Check,
    Guard,
    InvisibleScanner,
    JSONScanner,
    LiteralScanner,
    PIIScanner,
    Rejected,
    SecretScanner,
    Stage,
    ToolGuard,
)

DOCS = Path(__file__).resolve().parents[1] / "docs"
AN = string.ascii_letters + string.digits
DIGITS = string.digits
WINDOW = 8  # this many characters in a row of a secret's random part count as a leak


# --- planted values -------------------------------------------------------------------------------


@dataclass(frozen=True)
class Planted:
    """A made-up secret. Never in a repr, so a failing assertion does not print it."""

    text: str = field(repr=False)
    body: str = field(repr=False)  # the random part


def rand(length: int, alphabet: str = AN) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(length))


def generated(length: int) -> str:
    """Both cases and digits, as a password generator writes them."""
    return rand(length - 3) + "aB3"


def planted(prefix: str, body: str, suffix: str = "") -> Planted:
    return Planted(prefix + body + suffix, body)


def github_token() -> Planted:
    return planted("ghp" + "_", rand(36))


def aws_key_id() -> Planted:
    return planted("AK" + "IA", rand(16, string.ascii_uppercase + DIGITS))


def stripe_key(prefix: str) -> Planted:
    return planted(prefix + "_", rand(32))


def private_key(lines: int = 8) -> Planted:
    label = "RSA PRIVATE" + " KEY-----"
    body = "\n".join(rand(64, AN + "+/") for _ in range(lines))
    return planted(f"-----BEGIN {label}\n", body, f"\n-----END {label}")


def jwt() -> Planted:
    def part(value: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")

    head = part({"alg": "HS256", "typ": "JWT"}) + "." + part({"sub": rand(12), "exp": 1999999999})
    return planted(head + ".", rand(43))


def card() -> Planted:
    """A Visa-shaped number that passes the Luhn check, in groups of four."""
    number = "4" + rand(14, DIGITS)
    total = 0
    for index, digit in enumerate(reversed(number)):
        value = int(digit) * (2 if index % 2 == 0 else 1)
        total += value - 9 if value > 9 else value
    number += str(-total % 10)
    text = " ".join(number[i : i + 4] for i in range(0, 16, 4))
    return Planted(text, text)


def email() -> Planted:
    local = "user" + rand(12, string.ascii_lowercase)
    return Planted(f"{local}@example.org", local)


def leaked(secret: Planted, *seen: object) -> bool:
    """Whether any ``WINDOW`` characters in a row of the secret are in what was seen."""
    text = "\n".join(str(item) for item in seen)
    pieces = range(max(1, len(secret.body) - WINDOW + 1))
    return any(secret.body[i : i + WINDOW] in text for i in pieces)


class Model:
    """Stands in for the provider: records every prompt it receives."""

    def __init__(self, answer: Callable[[str], str] = lambda text: f"Received: {text}") -> None:
        self.seen: list[str] = []
        self.answer = answer

    def __call__(self, text: str) -> str:
        self.seen.append(text)
        return self.answer(text)


# --- code written for 0.2.1 -----------------------------------------------------------------------
# The calls and their results are the 0.2.1 README's (git show v0.2.1:README.md).


def test_the_0_2_1_quickstart_gives_what_its_readme_says() -> None:
    guard = Guard(
        input_scanners=[SecretScanner(), PIIScanner()],
        output_scanners=[SecretScanner(), PIIScanner()],
    )
    model = Model()
    result = guard.run("Contact casey@example.org", model)
    assert model.seen == ["Contact [PII]"]
    assert result.require_text() == "Received: Contact [PII]"
    assert "casey" not in json.dumps(result.diagnostics())
    # The output is checked before the caller sees it, too.
    answer = guard.run("Who do I ask?", lambda _: "Ask casey@example.org")
    assert answer.require_text() == "Ask [PII]"


@pytest.mark.parametrize("kind", ["sync", "async"])
async def test_the_0_2_1_arun_call_takes_sync_and_async_callbacks(kind: str) -> None:
    guard = Guard(input_scanners=[SecretScanner(), PIIScanner()])
    model = Model()

    async def async_model(text: str) -> str:
        await asyncio.sleep(0)
        return model(text)

    result = await guard.arun("Contact casey@example.org", model if kind == "sync" else async_model)
    assert model.seen == ["Contact [PII]"]
    assert result.require_text() == "Received: Contact [PII]"


def test_the_0_2_1_retrieval_json_and_tool_calls_give_what_the_readme_says() -> None:
    guard = Guard(
        retrieval_scanners=[LiteralScanner(["confidential"], action=Action.BLOCK)],
        output_scanners=[JSONScanner({"type": "object", "required": ["answer"]})],
    )
    retrieval = guard.scan("A public reference", stage=Stage.RETRIEVAL)
    assert retrieval.require_text() == "A public reference"
    refused = guard.scan("A confidential reference", stage=Stage.RETRIEVAL)
    assert refused.action is Action.BLOCK and refused.text is None
    with pytest.raises(Rejected):
        refused.require_text()
    assert guard.run("q", lambda _: '{"answer": 1}').require_text() == '{"answer": 1}'
    assert guard.run("q", lambda _: '{"other": 1}').text is None

    tools = ToolGuard(
        {
            "search": {
                "type": "object",
                "properties": {"query": {"type": "string", "maxLength": 200}},
                "required": ["query"],
                "additionalProperties": False,
            },
        }
    )
    call = tools.validate("search", '{"query":"public documentation"}')
    name, arguments = call.require_call()
    assert (name, arguments) == ("search", {"query": "public documentation"})
    for bad in [("delete", "{}"), ("Search", '{"query":"x"}'), ("search", '{"query":1}')]:
        with pytest.raises(Rejected):
            tools.validate(*bad).require_call()


def _uri(scheme: str, tail: str) -> Planted:
    return planted(f"{scheme}://app:", generated(20), tail)


# (id, a 0.2.1 README call, the text, what the README says is done with it). `None` for the
# delivered text means the model must not be called; `[PII]` replaces the planted value.
OLD_CALLS: list[tuple[str, Callable[[], Any], Callable[[], Planted], Action, str | None]] = [
    ("github", SecretScanner, github_token, Action.BLOCK, None),
    ("aws", SecretScanner, aws_key_id, Action.BLOCK, None),
    ("private-key", SecretScanner, private_key, Action.BLOCK, None),
    ("email", PIIScanner, email, Action.REDACT, "[PII]"),
    (
        "phone",
        PIIScanner,
        lambda: planted("+44", "2079" + rand(6, DIGITS)),
        Action.REDACT,
        "[PII]",
    ),
    ("ssn", PIIScanner, lambda: Planted(s := "321-54-9876", s), Action.REDACT, "[PII]"),
    (
        "formatted-phone",
        lambda: PIIScanner(formats=["phone"], phone_mode="formatted"),
        lambda: Planted(p := "+1 (202) 555-0123", p),
        Action.REDACT,
        "[PII]",
    ),
    (
        "postgresql-uri",
        lambda: SecretScanner(connection_strings=True),
        lambda: _uri("postgresql", "@db.internal:5432/prod"),
        Action.BLOCK,
        None,
    ),
    (
        "postgresql-query-password",
        lambda: SecretScanner(connection_strings=True),
        lambda: planted("postgresql://db.internal/prod?password=", generated(20)),
        Action.BLOCK,
        None,
    ),
    (
        "mongodb-uri",
        lambda: SecretScanner(connection_strings=True),
        lambda: _uri("mongodb+srv", "@cluster.internal/prod"),
        Action.BLOCK,
        None,
    ),
    *[
        (
            f"stripe-{prefix}",
            lambda: SecretScanner(stripe_keys=True),
            lambda prefix=prefix: stripe_key(prefix),
            Action.BLOCK,
            None,
        )
        for prefix in ("sk_live", "sk_test", "rk_live", "rk_test")
    ],
    ("literal", lambda: LiteralScanner(["Falcon"]), lambda: planted("", "Falcon"), "block", None),
]


@pytest.mark.parametrize(
    ("scanner", "make", "action", "delivered"),
    [row[1:] for row in OLD_CALLS],
    ids=[row[0] for row in OLD_CALLS],
)
def test_a_0_2_1_call_still_does_what_its_readme_says(
    scanner: Callable[[], Any],
    make: Callable[[], Planted],
    action: Action,
    delivered: str | None,
) -> None:
    secret = make()
    guard, model = Guard(input_scanners=[scanner()]), Model()
    # Control: ordinary text through the same policy reaches the model unchanged.
    assert guard.run("please review item 42 today", model).action is Action.ALLOW
    assert model.seen == ["please review item 42 today"]
    # Control: with no scanners, as documented, nothing is checked and the value gets there.
    Guard().run(f"use {secret.text} today", unchecked := Model())
    assert leaked(secret, *unchecked.seen)

    model.seen.clear()
    result = guard.run(f"use {secret.text} today", model)
    assert result.action == action
    assert model.seen == ([] if delivered is None else [f"use {delivered} today"])
    assert (result.text is None) == (delivered is None)
    assert not leaked(secret, *model.seen, result.text)


@pytest.mark.parametrize(
    ("scanner", "text", "action"),
    [
        (InvisibleScanner, "a\u200bb", Action.WARN),
        (lambda: SecretScanner(stripe_keys=True), "pk_test_" + "k7" * 12, Action.ALLOW),
        (
            lambda: PIIScanner(formats=["phone"], phone_mode="formatted"),
            "+1 (202 555-0123",
            Action.ALLOW,
        ),
    ],
    ids=["invisible-warns", "stripe-publishable", "malformed-formatted-phone"],
)
def test_a_0_2_1_call_still_lets_through_what_its_readme_says(
    scanner: Callable[[], Any], text: str, action: Action
) -> None:
    model = Model()
    result = Guard(input_scanners=[scanner()]).run(text, model)
    assert model.seen == [text]
    assert result.action is action


def test_the_0_2_1_limits_still_hold() -> None:
    model = Model(lambda _: "ok")
    assert Guard().run("x" * 100_000, model).require_text() == "ok"
    refused = Guard().run("x" * 100_001, model)
    assert refused.action is Action.ERROR and refused.text is None
    assert [len(text) for text in model.seen] == [100_000]


# --- defaults that changed since 0.2.1 ------------------------------------------------------------


@dataclass(frozen=True)
class Changed:
    id: str
    scanner: Callable[..., Any]
    make: Callable[[], Planted]
    old: Action  # what 0.2.1 did, and what profile="legacy-0.2" must keep doing
    new: Action  # what README.md and docs/migrating-0.2-to-0.3.md say 0.3.0 does
    listed: str  # how docs/compatibility_0.3.md would name it


CHANGED = [
    Changed(
        "aws-documented-key",
        SecretScanner,
        lambda: planted("AK" + "IA", "IOSFODNN7" + "EXAMPLE"),
        Action.BLOCK,
        Action.ALLOW,
        r"AWS's documented key IDs",
    ),
    Changed(
        "github-placeholder",
        SecretScanner,
        lambda: planted("ghp" + "_", "x" * 36),
        Action.BLOCK,
        Action.ALLOW,
        r"whole variable part is `x`",
    ),
    Changed("jwt", SecretScanner, jwt, Action.ALLOW, Action.WARN, r"JWTs"),
    Changed(
        "openai",
        SecretScanner,
        lambda: planted("sk-" + "proj-", rand(60)),
        Action.ALLOW,
        Action.BLOCK,
        r"OpenAI",
    ),
    Changed("card", PIIScanner, card, Action.ALLOW, Action.REDACT, r"`card`"),
    Changed(
        "escaped-email",
        PIIScanner,
        lambda: planted("", rand(12, string.ascii_lowercase), "\\u0040example.org"),
        Action.ALLOW,
        Action.REDACT,
        r"literal escape left in decoded text",
    ),
    Changed(
        "stripe-live",
        SecretScanner,
        lambda: stripe_key("sk_live"),
        Action.ALLOW,
        Action.BLOCK,
        r"Stripe (secret|live|account)[^|]*key|sk_live_",
    ),
    Changed(
        "generated-uri-password",
        SecretScanner,
        lambda: _uri("postgresql", "@db.internal:5432/prod"),
        Action.ALLOW,
        Action.BLOCK,
        r"URIs?[^|]*generated|generated[^|]*URI",
    ),
    Changed(
        "aws-secret-key",
        SecretScanner,
        lambda: planted("aws_secret_access_key = ", generated(40)),
        Action.ALLOW,
        Action.WARN,
        r"AWS secret (access )?keys|aws_secret_access_key",
    ),
    Changed(
        "datadog",
        SecretScanner,
        lambda: planted("DD_API_KEY=", rand(32, "0123456789abcdef")),
        Action.ALLOW,
        Action.WARN,
        r"Datadog|DD_API_KEY",
    ),
    Changed(
        "environment-name",
        SecretScanner,
        lambda: planted("DB_PASSWORD=", generated(24)),
        Action.ALLOW,
        Action.WARN,
        r"DB_PASSWORD|API_TOKEN|environment-style",
    ),
    Changed(
        "authorization-bearer",
        SecretScanner,
        lambda: planted("Authorization: Bearer ", generated(40)),
        Action.ALLOW,
        Action.WARN,
        r"Authorization: Bearer",
    ),
]


def _received(scanner: Any, text: str) -> tuple[Action, list[str]]:
    model = Model()
    return Guard(input_scanners=[scanner]).run(text, model).action, model.seen


@pytest.mark.parametrize("case", CHANGED, ids=lambda case: case.id)
def test_a_changed_default_does_what_the_docs_say_and_legacy_keeps_0_2_1(case: Changed) -> None:
    secret = case.make()
    text = f"note {secret.text} end"
    for scanner, want in ((case.scanner(), case.new), (case.scanner(profile="legacy-0.2"), None)):
        action, seen = _received(scanner, text)
        want = want or case.old
        assert action is want
        if want is Action.BLOCK:
            assert seen == []
        elif want is Action.REDACT:
            assert len(seen) == 1 and not leaked(secret, *seen)
        else:  # ALLOW and WARN deliver the text as it was, as the docs warn
            assert seen == [text]


def test_the_full_list_of_detection_changes_has_every_changed_default() -> None:
    """docs/migrating-0.2-to-0.3.md: "The full list of detection changes is in What changes
    for callers in 0.3.0", which is compatibility_0.3.md. The test above shows each of these
    defaults did change, so an upgrading caller must find each of them there."""
    guide = " ".join((DOCS / "migrating-0.2-to-0.3.md").read_text(encoding="utf-8").split())
    assert "full list of detection changes is in [What changes for callers in 0.3.0]" in guide
    page = (DOCS / "compatibility_0.3.md").read_text(encoding="utf-8")
    missing = [case.id for case in CHANGED if not re.search(case.listed, page)]
    assert missing == [], f"changed since 0.2.1 but not in compatibility_0.3.md: {missing}"


# --- 64 calls at once, one of them stuck ----------------------------------------------------------

STUCK = "please hang"


class StuckAsync:
    """A scanner whose own lookup never answers for one text."""

    name = "stuck_async"

    def release(self) -> None:
        """Nothing to do: cancelling the wait ends it."""

    async def scan(self, text: str, *, stage: Stage) -> Check:
        if STUCK in text:
            await asyncio.Event().wait()
        return Check()


class StuckThread:
    """The same, blocking its worker thread: cancelling cannot stop it."""

    name = "stuck_thread"

    def __init__(self) -> None:
        self._released = threading.Event()

    def release(self) -> None:
        self._released.set()

    def scan(self, text: str, *, stage: Stage) -> Check:
        if STUCK in text:
            self._released.wait(60)
        return Check()


@pytest.mark.parametrize("kind", [StuckAsync, StuckThread])
async def test_one_stuck_scan_of_64_ends_in_a_timeout_and_the_rest_finish(kind: Any) -> None:
    limit = 3.0
    stuck, model = kind(), Model()
    guard = Guard(
        input_scanners=[SecretScanner(), PIIScanner(), stuck],
        output_scanners=[SecretScanner()],
        timeout_seconds=limit,
    )
    secret = github_token()
    texts = [f"customer {n:02d} asks about order {n + 500}" for n in range(64)]
    texts[17] = f"customer 17 says {STUCK}"
    texts[40] = f"customer 40 pastes {secret.text}"
    ended: dict[int, float] = {}
    start = time.perf_counter()

    async def one(index: int) -> Any:
        result = await guard.arun(texts[index], model)
        ended[index] = time.perf_counter() - start
        return result

    try:
        results = await asyncio.gather(*(one(n) for n in range(64)))
        ordinary = [n for n in range(64) if n not in (17, 40)]
        # The rest got their own answers, and the model saw their texts and nothing else.
        for n in ordinary:
            assert results[n].require_text() == f"Received: {texts[n]}"
        assert sorted(model.seen) == sorted(texts[n] for n in ordinary)
        assert results[40].action is Action.BLOCK
        # The stuck one: the documented code, no text, at its limit; nobody waited for it.
        assert results[17].action is Action.ERROR and results[17].text is None
        assert [f.code for f in results[17].input_result.findings] == ["scanner_timeout"]
        assert limit * 0.9 <= ended[17] < limit + 3
        assert max(ended[n] for n in ordinary) < ended[17]
        # The same guard still works, while the abandoned thread is still blocked.
        model.seen.clear()
        again = await guard.arun("one more question", model)
        assert again.require_text() == "Received: one more question"
        refused = await guard.arun(f"key {secret.text}", model)
        assert refused.action is Action.BLOCK and model.seen == ["one more question"]
    finally:
        stuck.release()


# --- long documents, cut into chunks --------------------------------------------------------------

LINE = "The quarterly report lists open orders by region and due date.\n"


def _document(length: int, at: int, value: str) -> str:
    """``length`` characters of ordinary prose with ``value`` starting at ``at``."""
    prose = LINE * (length // len(LINE) + 1)
    return (prose[: at - 1] + " " + value + " " + prose[at + len(value) + 1 :])[:length]


def _index(chunks: list[str]) -> tuple[list[str], list[Action]]:
    """An indexer that stores each chunk the guard accepts."""
    guard = Guard(retrieval_scanners=[SecretScanner(), PIIScanner()])
    results = [guard.scan(chunk, stage=Stage.RETRIEVAL) for chunk in chunks]
    return [r.require_text() for r in results if r.accepted], [r.action for r in results]


@pytest.mark.parametrize("before", [6, 20, 38])
def test_a_key_cut_by_a_chunk_boundary_is_only_seen_when_the_text_is_whole(before: int) -> None:
    """docs/limitations.md: the checks "inspect the actual characters passed to them". A cut
    key is in no chunk, so cutting first leaks it; the whole text is refused."""
    secret = github_token()
    cut = 10_000
    document = _document(20_000, cut - before, secret.text)
    stored, actions = _index([document[:cut], document[cut:]])
    assert actions == [Action.ALLOW, Action.ALLOW] and secret.text in "".join(stored)
    stored, actions = _index([document])
    assert stored == [] and actions == [Action.BLOCK]
    # The harmless twin is stored as it is, whole or cut.
    clean = _document(20_000, cut - before, "nothing secret")
    assert _index([clean])[0] == [clean]
    assert "".join(_index([clean[:cut], clean[cut:]])[0]) == clean


def test_the_documented_chunk_overlap_keeps_a_cut_key_whole_in_some_chunk() -> None:
    """docs/compatibility_0.3.md: chunks of MAX_CHUNK_CHARS that overlap by MAX_MATCH_CHARS."""
    from guardtrellis.detectors import MAX_CHUNK_CHARS, MAX_MATCH_CHARS

    length, step = 180_000, MAX_CHUNK_CHARS - MAX_MATCH_CHARS

    def overlapping(text: str) -> list[str]:
        last = max(1, len(text) - MAX_MATCH_CHARS)
        return [text[i : i + MAX_CHUNK_CHARS] for i in range(0, last, step)]

    clean = _document(length, 50_000, "nothing secret")
    whole = Guard(retrieval_scanners=[SecretScanner()]).scan(clean, stage=Stage.RETRIEVAL)
    assert whole.action is Action.ERROR and whole.text is None  # over the default 100,000
    stored, actions = _index(overlapping(clean))
    assert stored == overlapping(clean) and len(stored) > 1

    long_key = private_key(lines=240)  # about 15,600 characters, under MAX_MATCH_CHARS
    for secret, at in [
        (github_token(), MAX_CHUNK_CHARS - 20),  # over the end of the first chunk
        (github_token(), step - 20),  # over the start of the second
        (long_key, MAX_CHUNK_CHARS - 200),
        (long_key, step - 200),
    ]:
        document = _document(length, at, secret.text)
        cut = [document[i : i + MAX_CHUNK_CHARS] for i in range(0, length, MAX_CHUNK_CHARS)]
        assert leaked(secret, *cut)  # it is there to be found
        assert Action.BLOCK in _index(overlapping(document))[1], at


# --- streamed answers -----------------------------------------------------------------------------


def test_a_key_split_across_streamed_chunks_is_caught_in_the_complete_text() -> None:
    """There is no streaming API (docs/limitations.md): the callback returns the complete text
    and the caller sends on only what ``require_text`` gives."""
    secret = github_token()
    guard = Guard(output_scanners=[SecretScanner(), PIIScanner()])
    pieces = ["Sure, use ", secret.text[:14], secret.text[14:27], secret.text[27:], " today."]
    screen: list[str] = []

    def answer(stream: Callable[[], Iterator[str]]) -> Action:
        result = guard.run("What is the key?", lambda _: "".join(stream()))
        if result.accepted:
            screen.append(result.require_text())
        return result.action

    # Control, the way not to do it: each chunk alone passes, and the reader gets the key.
    naive = [guard.scan(piece, stage=Stage.OUTPUT) for piece in pieces]
    assert secret.text in "".join(result.require_text() for result in naive)

    assert answer(lambda: iter(pieces)) is Action.BLOCK
    assert screen == []
    assert answer(lambda: iter(["The order ", "ships ", "on Monday."])) is Action.ALLOW
    assert screen == ["The order ships on Monday."]

    def dies_midway() -> Iterator[str]:
        yield from pieces[:3]
        raise ConnectionError(f"stream reset after {secret.text}")

    assert answer(dies_midway) is Action.ERROR
    assert len(screen) == 1  # nothing of a half-finished answer


# --- several worker processes, one policy ---------------------------------------------------------

WORKERS = """
import json
import multiprocessing
import sys

from guardtrellis import Guard, PIIScanner, SecretScanner, ToolGuard

# One policy, made once when the module loads, as a web app's workers share it.
POLICY = Guard(
    input_scanners=[SecretScanner(), PIIScanner()],
    output_scanners=[SecretScanner(), PIIScanner()],
)
TOOLS = ToolGuard({"lookup": {"type": "object", "required": ["id"]}},
                  argument_scanners=[SecretScanner()])


def worker(number, texts, ready, out):
    seen, sent, ran = [], [], []

    def model(text):
        seen.append(text)
        return "echo " + text

    ready.wait(60)  # all of them at once
    for text in texts:
        result = POLICY.run(text, model)
        sent.append(result.text)
        call = TOOLS.validate("lookup", json.dumps({"id": text}))
        if call.accepted:
            ran.append(call.require_call()[1]["id"])
    out.put([number, seen, sent, ran])


def main():
    jobs = json.load(sys.stdin)
    context = multiprocessing.get_context(sys.argv[1])
    POLICY.run("the parent has used it before the workers start", str)
    out, ready = context.Queue(), context.Barrier(len(jobs))
    workers = [context.Process(target=worker, args=(n, texts, ready, out))
               for n, texts in enumerate(jobs)]
    for process in workers:
        process.start()
    answers = [out.get(timeout=60) for _ in workers]
    for process in workers:
        process.join(60)
    print(json.dumps({"answers": sorted(answers), "exits": [p.exitcode for p in workers]}))


if __name__ == "__main__":
    main()
"""


def test_worker_processes_share_one_policy(tmp_path: Path) -> None:
    script = tmp_path / "app_workers.py"
    script.write_text(WORKERS, encoding="utf-8")
    keys = [github_token() for _ in range(4)]
    people = [email() for _ in range(4)]
    jobs = [
        [f"worker {n} item {i}" for i in range(20)]
        + [f"worker {n} key {keys[n].text}", f"worker {n} mail {people[n].text}"]
        for n in range(4)
    ]
    methods = [m for m in ("fork", "spawn") if m in multiprocessing.get_all_start_methods()]
    assert "spawn" in methods  # every platform has it; fork is a server's --preload
    for method in methods:
        done = subprocess.run(
            [sys.executable, str(script), method],
            input=json.dumps(jobs),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
        )
        assert done.returncode == 0, f"{method}: {done.stderr[-500:]}"
        report = json.loads(done.stdout)
        assert report["exits"] == [0] * 4
        for n, seen, sent, ran in report["answers"]:
            ordinary = jobs[n][:20]
            masked = f"worker {n} mail [PII]"
            assert seen == [*ordinary, masked], (method, n)
            assert sent == [*(f"echo {text}" for text in ordinary), None, f"echo {masked}"]
            assert ran == [*ordinary, jobs[n][21]]  # TOOLS checks for keys, not for e-mail
        assert not any(leaked(key, done.stdout, done.stderr) for key in keys), method


# --- what errors, reprs, diagnostics and logs hold ------------------------------------------------


def _app_log(log: logging.Logger, result: Any) -> None:
    """What an app writes about a result: its repr, its diagnostics and the refusal's
    traceback."""
    log.info("result %r %s", result, result)
    log.info("diagnostics %s", json.dumps(result.diagnostics()))
    take = getattr(result, "require_text", None) or result.require_call
    try:
        take()
    except Rejected as error:
        log.exception("refused: %s %r %r", error, error, error.args)


@pytest.fixture
def app_log(caplog: pytest.LogCaptureFixture) -> pytest.LogCaptureFixture:
    caplog.set_level(logging.DEBUG)  # every logger, asyncio's included
    return caplog


def _logged(caplog: pytest.LogCaptureFixture) -> str:
    """The log as a file handler writes it, tracebacks included."""
    formatter = logging.Formatter("%(name)s %(message)s")
    return "\n".join(formatter.format(record) for record in caplog.records)


LOOKUP = {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}


@pytest.mark.parametrize("where", ["input", "output", "retrieval", "tool", "schema", "scanner"])
def test_a_refused_secret_is_in_no_log_repr_or_error(
    where: str, app_log: pytest.LogCaptureFixture, capfd: pytest.CaptureFixture[str]
) -> None:
    class Broken:
        name = "broken"

        def scan(self, text: str, *, stage: Stage) -> Check:
            raise ValueError(f"cannot parse {text}")

    secret = github_token()
    scanners = [SecretScanner(), PIIScanner()]
    guard = Guard(input_scanners=scanners, output_scanners=scanners, retrieval_scanners=scanners)
    text = f"the key is {secret.text}"
    tools = ToolGuard({"lookup": LOOKUP}, argument_scanners=[SecretScanner()])
    result: Any = {
        "input": lambda: guard.run(text, Model()),
        "output": lambda: guard.run("hello", lambda _: text),
        "retrieval": lambda: guard.scan(text, stage=Stage.RETRIEVAL),
        "tool": lambda: tools.validate("lookup", json.dumps({"id": text})),
        "schema": lambda: ToolGuard({"lookup": LOOKUP}).validate(
            "lookup", json.dumps({"id": [text], text: 1})
        ),
        "scanner": lambda: Guard(input_scanners=[Broken()]).scan(text),
    }[where]()
    assert not result.accepted
    _app_log(logging.getLogger("app"), result)
    log = _logged(app_log)
    assert "refused:" in log and "Traceback" in log  # the refusal was logged, with its trace
    assert not leaked(secret, log, *capfd.readouterr())


def test_an_accepted_text_is_in_the_result_but_not_in_its_repr_or_diagnostics(
    app_log: pytest.LogCaptureFixture,
) -> None:
    """A warning delivers the text, so here the secret is in the result object. The control
    is the serialization docs/limitations.md warns about, which does show it."""
    token, person = jwt(), email()
    guard = Guard(input_scanners=[SecretScanner(), PIIScanner()])
    result = guard.scan(f"token {token.text} of {person.text}")
    assert result.accepted and leaked(token, result.require_text())
    assert leaked(token, asdict(result))
    _app_log(logging.getLogger("app"), result)
    log = _logged(app_log)
    assert "pii_email" in log and "secret_jwt" in log
    assert not leaked(token, log) and not leaked(person, log)


def _provider_error(secret: Planted) -> RuntimeError:
    return RuntimeError(f"401 from provider: key {secret.text} is not valid")


@pytest.mark.parametrize("call", ["run", "arun-sync", "arun-async"])
async def test_a_model_exception_holding_the_secret_goes_nowhere(
    call: str, app_log: pytest.LogCaptureFixture, capfd: pytest.CaptureFixture[str]
) -> None:
    secret, model = github_token(), Model()
    guard = Guard(input_scanners=[SecretScanner()], output_scanners=[SecretScanner()])

    def fails(text: str) -> str:
        model(text)
        raise _provider_error(secret)

    async def fails_later(text: str) -> str:
        await asyncio.sleep(0)
        return fails(text)

    # Control: the same callback without the guard puts the key in the app's log.
    try:
        fails("hello")
    except RuntimeError as error:
        assert leaked(secret, "".join(traceback.format_exception(error)))

    if call == "run":
        result = guard.run("hello", fails)
    else:
        result = await guard.arun("hello", fails if call == "arun-sync" else fails_later)
    assert model.seen == ["hello", "hello"]  # the callback did run and did fail
    assert result.action is Action.ERROR and result.text is None
    assert result.output_result is not None
    assert [f.code for f in result.output_result.findings] == ["callback_error"]
    _app_log(logging.getLogger("app"), result)
    assert not leaked(secret, _logged(app_log), *capfd.readouterr())


@pytest.mark.parametrize("kind", ["async", "thread"])
async def test_a_model_that_fails_after_its_timeout_leaves_no_secret_in_asyncio_logs(
    kind: str, app_log: pytest.LogCaptureFixture, capfd: pytest.CaptureFixture[str]
) -> None:
    """The late exception belongs to nobody, and asyncio logs an exception nobody took."""
    secret = github_token()
    guard = Guard(output_scanners=[SecretScanner()], timeout_seconds=0.2)
    release, failed = threading.Event(), threading.Event()

    async def slow(text: str) -> str:
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            failed.set()
            raise _provider_error(secret) from None
        return text

    def slow_thread(text: str) -> str:
        release.wait(30)
        failed.set()
        raise _provider_error(secret)

    async def nobody_takes_it() -> None:
        raise _provider_error(secret)

    async def settle() -> None:
        for _ in range(5):
            await asyncio.sleep(0.02)
            gc.collect()

    # Control: a task whose error nobody takes does put the key in the log.
    task = asyncio.create_task(nobody_takes_it())
    await asyncio.sleep(0)
    del task
    await settle()
    assert leaked(secret, _logged(app_log))
    app_log.clear()

    result = await guard.arun("hello", slow if kind == "async" else slow_thread)
    release.set()
    assert result.action is Action.ERROR and result.output_result is not None
    assert [f.code for f in result.output_result.findings] == ["callback_timeout"]
    assert await asyncio.to_thread(failed.wait, 10)
    await settle()
    _app_log(logging.getLogger("app"), result)
    assert not leaked(secret, _logged(app_log), *capfd.readouterr())
