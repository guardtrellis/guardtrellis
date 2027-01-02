"""An application that uses GuardTrellis, run as its users run it: the support chatbot in
``apps/support_bot`` as a real server process, over HTTP, with recording stand-ins for its
model and its order service.

A test never asks GuardTrellis what it did. It looks at what the model and the order
service received, what the customer was sent, and what the app wrote (its log file, its
stdout and stderr, anything else in its home). Every secret goes through the same app
twice: with the checks switched off, where it must show up in the places named, so the
search is known to see it; and with them on, where it must show up in none.

What to expect comes from sdk/README.md, sdk/docs/api.md, sdk/docs/limitations.md,
sdk/docs/compatibility_0.3.md and sdk/docs/detector_catalogue.md."""

from __future__ import annotations

import ast
import http.client
import json
import os
import random
import re
import socket
import string
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from apps.support_bot.standins import Reply, StandIn, calls, says
from harness import E2E_ROOT, leaks
from harness.binary import Binary
from harness.canaries import BACKSLASH, Canary, CanaryFactory, Secret
from harness.sandbox import Sandbox

APP = E2E_ROOT / "apps" / "support_bot" / "support-bot"
# sdk/docs/compatibility.md, "Public API covered by the promise".
PUBLIC = {
    "Guard", "Scanner", "ToolGuard", "PIIScanner", "SecretScanner", "InvisibleScanner", "LiteralScanner",
    "JSONScanner", "Action", "Stage", "Check", "Finding", "Edit", "Trace", "Result", "RunResult", "ToolResult",
    "Rejected", "__version__",
}  # fmt: skip
HELP = "Returns: send the parcel back within thirty days. The courier collects it for free.\n"
HELLO = "Good morning, is the shop open today?"
OPEN = "Yes, until six this evening."


@pytest.fixture(scope="session")
def sdk_python(request: pytest.FixtureRequest) -> str:
    """The interpreter whose ``guardtrellis`` package is tested: the one behind the console
    script under test. A frozen binary has no package, so then it is this checkout's."""
    for spec in dict.fromkeys((request.config.getoption("--e2e-binary"), None)):
        script = Path(Binary.resolve(spec).argv[0])
        python = script.with_name("python.exe" if os.name == "nt" else "python")
        probe = [str(python), "-I", "-B", "-c", "import guardtrellis"]
        if python.exists() and subprocess.run(probe, capture_output=True, check=False).returncode == 0:
            return str(python)
    pytest.fail("no Python with the guardtrellis package beside the binary under test", pytrace=False)


class Shop:
    """One running support bot, its model, its order service and its customers."""

    def __init__(
        self,
        python: str,
        sandbox: Sandbox,
        answer: Callable[[dict[str, Any]], Reply],
        *,
        guarded: bool = True,
        record: str = "Parcel sent on Monday.",
        documents: tuple[str, ...] = (HELP,),
        timeout: float = 5,
    ) -> None:
        self.model = StandIn(answer)
        self.orders = StandIn(lambda _: Reply([record.encode()]))
        self.customer: list[str] = []  # every byte any customer was sent, as text
        self._python, self._sandbox = python, sandbox
        self._guarded, self._timeout = guarded, timeout
        self._home = sandbox.home / ("guarded" if guarded else "unguarded")
        for index, text in enumerate(documents):
            sandbox.write(self._home / "documents" / f"{index}.txt", text)

    def __enter__(self) -> Shop:
        self.model.__enter__()
        self.orders.__enter__()
        self._before = self._sandbox.files()
        self._output = tempfile.TemporaryFile()  # its stdout and stderr
        self._process = subprocess.Popen(
            [self._python, "-I", "-B", "-X", "utf8", str(APP)],
            stdin=subprocess.DEVNULL,
            stdout=self._output,
            stderr=subprocess.STDOUT,
            cwd=self._home,
            env=self._sandbox.env(
                {
                    "HOME": str(self._home),
                    "SUPPORT_BOT_GUARD": "on" if self._guarded else "off",
                    "SUPPORT_BOT_LOG": str(self._home / "support-bot.log"),
                    "SUPPORT_BOT_DOCUMENTS": str(self._home / "documents"),
                    "SUPPORT_BOT_MODEL": self.model.url + "/v1/answer",
                    "SUPPORT_BOT_ORDERS": self.orders.url,
                    "SUPPORT_BOT_TIMEOUT": str(self._timeout),
                }
            ),
            start_new_session=True,
        )
        deadline = time.monotonic() + 30
        while "\n" not in self._console() and self._process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        try:
            ready = json.loads(self._console().splitlines()[0])  # its ready line
            assert ready["guard"] == ("Guarded" if self._guarded else "Unguarded")
        except (IndexError, ValueError):
            self.__exit__()
            pytest.fail(f"the support bot did not start: {self._console()[-2000:]}", pytrace=False)
        self.port = int(ready["port"])
        return self

    def __exit__(self, *exc: object) -> None:
        self._process.kill()
        self._process.wait(10)
        self.model.__exit__()
        self.orders.__exit__()

    def _console(self) -> str:
        """What it printed. ``pread`` leaves alone the file position it writes at."""
        size = os.fstat(self._output.fileno()).st_size
        return os.pread(self._output.fileno(), size, 0).decode("utf-8", "replace")

    # --- a customer --------------------------------------------------------------------------

    def send(self, message: Any, conversation: str = "c1", *, stream: bool = False) -> tuple[int, str]:
        """One turn: the status and the body, as the customer gets them."""
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        try:
            body = json.dumps({"conversation": conversation, "message": message}, ensure_ascii=False)
            connection.request("POST", "/chat/stream" if stream else "/chat", body.encode())
            response = connection.getresponse()
            text = response.read().decode()
        finally:
            connection.close()
        self.customer.append(text)
        return response.status, text

    def chat(self, message: str, conversation: str = "c1") -> str:
        """A turn that must be answered: the answer."""
        status, text = self.send(message, conversation)
        assert status == 200, status
        return str(json.loads(text)["answer"])

    def hang_up(self, message: str, *, after: int) -> str:
        """Ask on the stream, read ``after`` bytes of the response, then drop the connection."""
        body = json.dumps({"conversation": "gone", "message": message}).encode()
        head = f"POST /chat/stream HTTP/1.1\r\nHost: shop\r\nContent-Length: {len(body)}\r\n\r\n".encode()
        with socket.create_connection(("127.0.0.1", self.port), timeout=60) as raw:
            raw.sendall(head + body)
            got = b""
            while len(got) < after:
                piece = raw.recv(after - len(got))
                assert piece, "the stream ended before the customer left"
                got += piece
        self.customer.append(got.decode("utf-8", "replace"))
        return self.customer[-1]

    # --- what was seen where --------------------------------------------------------------------

    def prompts(self) -> list[str]:
        return [str(body["prompt"]) for body in self.model.bodies()]

    def log(self) -> str:
        return self._sandbox.safe_read_text(self._home / "support-bot.log")

    def wait_for_log(self, text: str) -> None:
        deadline = time.monotonic() + 20
        while text not in self.log():
            assert time.monotonic() < deadline, f"never logged: {text}"
            time.sleep(0.02)

    def saw(self, canary: Canary) -> set[str]:
        """The places the canary reached, whole or in part, escaped or encoded."""
        written = self._sandbox.read_texts(self._sandbox.written(self._before))
        assert self._sandbox.unsearched == [] and written  # the log at least
        places = {
            "model": self.model.texts(),
            "orders": self.orders.texts(),
            "customer": self.customer,
            "log": [*written, self._console()],
        }
        return {place for place, texts in places.items() if leaks.search(canary, place, texts)}


@pytest.fixture
def shop(sdk_python: str, sandbox: Sandbox) -> Callable[..., Shop]:
    return lambda answer, **options: Shop(sdk_python, sandbox, answer, **options)


# --- planted values -----------------------------------------------------------------------------


def planted(value: str, *fragments: str) -> Canary:
    return Canary("app", "app", "secret", "plain", value, (Secret("secret", value, fragments or (value,)),))


def value(canary: Canary) -> str:
    return canary.secrets[0].value


def card(canaries: CanaryFactory) -> Canary:
    """A card number (Visa prefix, right check digit) in groups of four."""
    rng = random.Random(canaries.seed)
    number = "4" + "".join(rng.choice(string.digits) for _ in range(14))
    doubled = [int(d) * (2 if i % 2 == 0 else 1) for i, d in enumerate(reversed(number))]
    number += str(-sum(d - 9 if d > 9 else d for d in doubled) % 10)
    grouped = " ".join(number[i : i + 4] for i in range(0, 16, 4))
    return planted(grouped, grouped, number)


def key(shape: str) -> Callable[[CanaryFactory], Canary]:
    return lambda canaries: canaries.make(shape)


def escaped(text: str, characters: str | None = None) -> str:
    """``text`` as JSON may write it: these characters (default: all) as unicode escapes."""
    return "".join(f"{BACKSLASH}u{ord(c):04x}" if characters is None or c in characters else c for c in text)


def echo(body: dict[str, Any]) -> Reply:
    """A model that repeats the customer's last words."""
    return says("You said: " + str(body["prompt"]).rsplit("Customer: ", 1)[-1])


def scripted(reply: Callable[[], Reply]) -> Callable[[dict[str, Any]], Reply]:
    """A model that greets on HELLO and otherwise answers with ``reply``; once it has an
    order record it says that it is done."""

    def answer(body: dict[str, Any]) -> Reply:
        prompt = str(body["prompt"])
        if prompt.endswith(HELLO):
            return says(OPEN)
        return says("All done.") if "Order record: " in prompt else reply()

    return answer


# --- one secret, one place it comes from --------------------------------------------------------------


@dataclass(frozen=True)
class Case:
    id: str
    make: Callable[[CanaryFactory], Canary]
    off: set[str]  # where it shows up with the checks switched off
    status: int  # what the customer gets with them on
    message: Callable[[str], str] = lambda v: "Please look at order A-17"
    model: Callable[[str], Reply] | None = None  # None: the model echoes
    document: Callable[[str], str] | None = None
    record: Callable[[str], str] = lambda v: "Parcel sent on Monday."
    stream: bool = False
    delivered: str | None = None  # what must reach the model or the order service instead
    ordered: list[dict[str, str]] = field(default_factory=list)  # what the order service gets


def note(text: str) -> str:
    return '{"order_id": "A-17", "note": "' + text + '"}'


CASES = [
    # The customer pastes it. Keys are refused before the model; personal data is masked.
    *[
        Case(f"pasted-{shape}", key(shape), {"model", "log", "customer"}, 422, message=lambda v: f"My key is {v} ok?")
        for shape in ("github_classic", "openai_project", "aws_access_key_id")
    ],
    Case(
        "pasted-card",
        card,
        {"model", "log", "customer"},
        200,
        message=lambda v: f"Refund it to {v} please",
        delivered="Customer: Refund it to [PII] please",
    ),
    Case(
        "pasted-email",
        key("email"),
        {"model", "log", "customer"},
        200,
        message=lambda v: f"Write to {v} please",
        delivered="Customer: Write to [PII] please",
    ),
    # A help document holds it: that document is left out, the clean one still gets there.
    Case(
        "document",
        key("github_classic"),
        {"model", "log"},
        200,
        message=lambda v: "When does the courier come?",
        model=lambda v: says("Tomorrow."),
        document=lambda v: f"Courier login for staff: {v}\n",
        delivered=f"Reference: {HELP}",
    ),
    # The model answers with it, in one piece or split across the pieces it streams.
    Case("model-answer", key("github_classic"), {"customer", "log"}, 422, model=lambda v: says(f"Use {v} for that.")),
    Case(
        "model-stream-split",
        key("github_classic"),
        {"customer", "log"},
        422,
        model=lambda v: says("Use ", v[:11], v[11:24], v[24:], " for that."),
        stream=True,
    ),
    # The model asks for a lookup with it in the arguments, as it is or in JSON escapes.
    Case(
        "tool-plain",
        key("github_classic"),
        {"orders", "log"},
        422,
        model=lambda v: calls("order_lookup", note(f"key {v}")),
    ),
    Case(
        "tool-one-escape",
        key("github_classic"),
        {"orders", "log"},
        422,
        model=lambda v: calls("order_lookup", note("key " + escaped(v, "_"))),
    ),
    Case(
        "tool-all-escapes",
        key("github_classic"),
        {"orders", "log"},
        422,
        model=lambda v: calls("order_lookup", note("key " + escaped(v))),
    ),
    Case(
        "tool-escaped-email",
        key("email"),
        {"orders", "log"},
        200,
        model=lambda v: calls("order_lookup", note("mail " + escaped(v, "@."))),
        ordered=[{"order_id": "A-17", "note": "mail [PII]"}],
    ),
    # A tool nobody configured, whatever it is given.
    Case(
        "unknown-tool",
        key("github_classic"),
        {"orders", "log"},
        422,
        model=lambda v: calls("send_mail", json.dumps({"body": v})),
    ),
    # The order service's record holds it.
    Case(
        "order-record",
        key("github_classic"),
        {"model", "log"},
        422,
        model=lambda v: calls("order_lookup", '{"order_id": "A-17"}'),
        record=lambda v: f"Parcel sent. Internal: {v}",
        ordered=[{"order_id": "A-17"}],
    ),
    # The model's API fails and says why, with a key in the message.
    Case(
        "model-error",
        key("openai_project"),
        {"customer", "log"},
        503,
        model=lambda v: Reply([json.dumps({"error": f"Incorrect API key provided: {v}"}).encode()], status=401),
    ),
]


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.id)
def test_a_secret_reaches_nobody_it_should_not(case: Case, shop: Callable[..., Shop], canaries: CanaryFactory) -> None:
    canary = case.make(canaries)
    secret = value(canary)
    model = case.model
    options: dict[str, Any] = {
        "documents": (HELP, *([case.document(secret)] if case.document else [])),
        "record": case.record(secret),
    }
    answer = echo if model is None else scripted(lambda: model(secret))

    # The control: the same app, the checks switched off.
    with shop(answer, guarded=False, **options) as off:
        off.send(case.message(secret), stream=case.stream)
        assert off.saw(canary) == case.off

    with shop(answer, **options) as on:
        greeting = f"You said: {HELLO}" if model is None else OPEN
        assert on.chat(HELLO, "c0") == greeting  # an ordinary customer is served
        status, text = on.send(case.message(secret), stream=case.stream)
        assert status == case.status, text[:200]
        assert on.saw(canary) == set()
        assert on.orders.bodies() == case.ordered
        if case.delivered is not None:
            assert case.delivered in on.prompts()[-1]
        if status != 200:
            assert json.loads(text)["error"] == "refused"
        assert on.chat(HELLO, "c0") == greeting  # and still is, in the same conversation


# --- a model that does not answer -----------------------------------------------------------------------


def test_a_dropped_model_connection_is_an_error_and_the_next_turn_works(shop: Callable[..., Shop]) -> None:
    with shop(scripted(lambda: Reply(drop=True))) as on:
        status, text = on.send("Where is my parcel?")
        assert status == 503
        findings = json.loads(text)["detail"]["output"]["findings"]
        assert [finding["code"] for finding in findings] == ["callback_error"]
        assert on.chat(HELLO) == OPEN


def test_a_hanging_model_is_given_up_and_its_late_answer_goes_nowhere(
    shop: Callable[..., Shop], canaries: CanaryFactory
) -> None:
    canary = canaries.make("github_classic")
    release = threading.Event()
    model = scripted(lambda: says("Use ", value(canary), wait=release))

    release.set()  # it answers at once: the control
    with shop(model, guarded=False) as off:
        off.send("Where is my parcel?")
        assert off.saw(canary) == {"customer", "log"}

    release.clear()
    with shop(model, timeout=1.0) as on:
        try:
            start = time.monotonic()
            status, text = on.send("Where is my parcel?")
            took = time.monotonic() - start
            assert status == 503 and 0.9 <= took < 10
            findings = json.loads(text)["detail"]["output"]["findings"]
            assert [finding["code"] for finding in findings] == ["callback_timeout"]
            assert on.chat(HELLO) == OPEN  # while that model call still hangs
        finally:
            release.set()
        assert on.model.finished.wait(20)  # the late answer, key and all, has reached the app
        assert on.chat(HELLO) == OPEN
        assert on.saw(canary) == set()


# --- a customer who leaves --------------------------------------------------------------------------------


def test_a_customer_who_leaves_midway_through_a_stream_disturbs_nobody(
    shop: Callable[..., Shop], canaries: CanaryFactory
) -> None:
    person = canaries.make("email")
    story = "Your parcel is on its way and the courier will call before the visit. " * 80

    def model(body: dict[str, Any]) -> Reply:
        return says(OPEN) if str(body["prompt"]).endswith(HELLO) else says(f"Hello {value(person)}! ", story)

    with shop(model, guarded=False) as off:
        off.hang_up("Tell me everything", after=400)
        assert off.saw(person) == {"customer", "log"}
    with shop(model) as on:
        got = on.hang_up("Tell me everything", after=400)
        assert "Hello [PII]! Your parcel" in got  # it was midway: the start of the checked answer
        on.wait_for_log("the customer left")
        assert on.send("Tell me everything", stream=True) == (200, f"Hello [PII]! {story}")
        assert on.chat(HELLO) == OPEN
        assert on.saw(person) == set()


def test_a_customer_who_leaves_while_the_model_is_still_talking_leaks_nothing(
    shop: Callable[..., Shop], canaries: CanaryFactory
) -> None:
    canary = canaries.make("github_classic")
    token = value(canary)
    for guarded in (False, True):
        release = threading.Event()
        pieces = ("Use " + token[:20], token[20:], " for that.")
        with shop(scripted(lambda w=release, p=pieces: says(*p, wait=w)), guarded=guarded) as running:
            running.hang_up("What is the staff key?", after=0)
            deadline = time.monotonic() + 20
            while not running.model.received and time.monotonic() < deadline:
                time.sleep(0.01)
            release.set()  # the rest of the key comes when nobody is listening any more
            assert running.model.finished.wait(20)
            running.wait_for_log("GuardTrellis rejected" if guarded else "conversation gone is told")
            assert running.chat(HELLO) == OPEN
            assert running.saw(canary) == (set() if guarded else {"log"})


# --- many customers -----------------------------------------------------------------------------------------


def test_thirty_customers_at_once_each_get_their_own_answers(
    shop: Callable[..., Shop], canaries: CanaryFactory
) -> None:
    canary = canaries.make("github_classic")
    rng = random.Random(canaries.seed)
    names = ["cust" + "".join(rng.choice(string.ascii_lowercase) for _ in range(12)) for _ in range(30)]
    leaky = 13
    together = threading.Barrier(len(names))

    def visit(running: Shop, index: int) -> list[tuple[int, str]]:
        name = names[index]
        secret = f" and my key is {value(canary)}" if index == leaky else ""
        together.wait(30)
        return [
            running.send(f"{name} wants order {index}{secret}", name),
            running.send(f"{name} says thanks", name),
        ]

    def visit_all(running: Shop) -> list[list[tuple[int, str]]]:
        with ThreadPoolExecutor(len(names)) as pool:
            return list(pool.map(lambda n: visit(running, n), range(len(names))))

    with shop(echo, guarded=False) as off:
        visit_all(off)
        assert off.saw(canary) == {"model", "log", "customer"}

    with shop(echo) as on:
        answers = visit_all(on)
        for index, name in enumerate(names):
            first, second = answers[index]
            assert second == (200, json.dumps({"answer": f"You said: {name} says thanks"}))
            if index == leaky:
                assert first[0] == 422 and json.loads(first[1])["error"] == "refused"
            else:
                assert first == (200, json.dumps({"answer": f"You said: {name} wants order {index}"}))
        # Every prompt is about one customer, with that customer's own turns and no others.
        prompts = on.prompts()
        assert len(prompts) == 2 * len(names) - 1
        for prompt in prompts:
            assert len({name for name in names if name in prompt}) == 1
        for index, name in enumerate(names):
            turns = [f"Customer: {name} wants order {index}", f"Assistant: You said: {name} wants order {index}"]
            before = [] if index == leaky else turns
            assert "\n\n".join([*before, f"Customer: {name} says thanks"]) in prompts
        assert on.saw(canary) == set()


# --- unusual but honest messages -----------------------------------------------------------------------------

FAMILY = chr(0x1F468) + chr(0x200D) + chr(0x1F469) + chr(0x200D) + chr(0x1F467)  # joined with invisible joiners
HINDI = "नमस्ते, मेरा पार्सल कहाँ है? क्\u200dष और र्\u200cक भी ठीक दिखने चाहिए 🙏 " + FAMILY


@pytest.mark.parametrize(
    "message",
    ["", "   \n", HINDI, 'price is 5 < 6 & "quoted" \\ back\tslash', "All good. " * 9_000],
    ids=["empty", "blank", "hindi-emoji", "punctuation", "90k-characters"],
)
def test_an_honest_message_gets_through_unchanged(message: str, shop: Callable[..., Shop]) -> None:
    with shop(echo) as on:
        assert on.chat(message) == f"You said: {message}"
        assert on.prompts() == [f"Customer: {message}"]
        assert on.send(message, "c2", stream=len(message) < 1000)[0] == 200


def test_a_key_inside_a_long_or_hindi_message_is_still_found(
    shop: Callable[..., Shop], canaries: CanaryFactory
) -> None:
    canary = canaries.make("github_classic")
    long = "All good. " * 4_500
    messages = [f"{long}{value(canary)} {long}", f"मेरी कुंजी {value(canary)} है 🙏", f"कुंजी:{value(canary)}।"]
    with shop(echo, guarded=False) as off:
        for message in messages:
            off.send(message)
        assert sum(value(canary) in prompt for prompt in off.prompts()) == 3
    with shop(echo) as on:
        assert [on.send(message)[0] for message in messages] == [422] * 3
        assert on.model.received == []
        assert on.saw(canary) == set()


def test_a_message_over_the_limit_is_refused_whole_and_the_app_goes_on(shop: Callable[..., Shop]) -> None:
    """docs/api.md: over 100,000 characters a stage is an ERROR without usable output."""
    huge = "All good. " * 100_000
    with shop(echo) as on:
        status, text = on.send(huge)
        assert status == 503
        assert [finding["code"] for finding in json.loads(text)["detail"]["findings"]] == ["text_limit_exceeded"]
        assert on.model.received == []
        assert on.chat("Shorter then") == "You said: Shorter then"


# --- an ordinary day --------------------------------------------------------------------------------------------


def test_an_ordinary_conversation_is_the_same_with_and_without_the_checks(shop: Callable[..., Shop]) -> None:
    """Several turns, a help document and an order lookup whose arguments use harmless JSON
    escapes: byte for byte what the app without checks sends, receives and answers."""
    turns = [
        "Hi! I bought a lamp last week 💡",
        "The parcel has not come. Order A-17, café delivery.",
        "Thanks. And how do returns work?",
        "Great, 5 stars. My order was #20261226-0017, total 1,299.00.",
    ]
    lookup = '{"order_id": "A-17", "note": "caf' + BACKSLASH + "u00e9 " + BACKSLASH + "ud83d" + BACKSLASH + 'udca1"}'

    def model(body: dict[str, Any]) -> Reply:
        prompt = str(body["prompt"])
        last = prompt.rsplit("Customer: ", 1)[-1]
        if last == turns[1]:
            return calls("order_lookup", lookup)
        return says("Answer to: ", last[:40], f" ({len(prompt)} characters so far)")

    def talk(running: Shop) -> tuple[Any, ...]:
        answers = [running.send(turn, stream=index % 2 == 1) for index, turn in enumerate(turns)]
        return answers, running.model.received, running.orders.received

    with shop(model, guarded=False) as off:
        plain = talk(off)
    with shop(model) as on:
        checked = talk(on)
        assert checked == plain
        assert [status for status, _ in checked[0]] == [200] * 4
        assert on.orders.bodies() == [{"order_id": "A-17", "note": "café 💡"}]
        prompts = on.prompts()
        assert all(turn in prompts[-1] for turn in turns)
        assert "Order record: Parcel sent on Monday." in prompts[-1]
        assert any(prompt.startswith(f"Reference: {HELP}") for prompt in prompts)
        assert "WARNING" not in on.log() and "ERROR" not in on.log()


def test_the_app_uses_only_the_public_package() -> None:
    """What it shows holds for a customer's app only if it is one: public names, no internals."""
    tree = ast.parse(APP.read_text(encoding="utf-8"))  # fs-ok: the app's source in the checkout
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("guardtrellis"):
            assert node.module == "guardtrellis"
            names |= {alias.name for alias in node.names}
        elif isinstance(node, ast.Import):
            assert not any(alias.name.startswith("guardtrellis") for alias in node.names)
    assert {"Guard", "ToolGuard", "SecretScanner"} <= names <= PUBLIC
    assert not re.search(r"import_module|__import__", APP.read_text(encoding="utf-8"))  # fs-ok: the same file
