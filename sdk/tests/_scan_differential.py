"""Byte-identical detection across a speed-up (WS1.4b): corpora, configurations, and a
canonical form of every result.

Every text is run through every configuration in ``CONFIGS`` (each scanner and profile, a
widest and a redacting Guard, the engine for several policies and event kinds, both
normalised views and the encoded pass), and each result is written as one canonical JSON
line: enum values, dataclass fields in order, offsets, edits and masked text. Two builds
detect identically on a corpus when their lines are equal.

Two uses:

- ``tests/test_scan_differential.py`` hashes the lines for fixed corpora and compares them
  with ``scan_differential_v1.json``, recorded with ``--reference`` from the integrated code
  just before the speed-up (a407091; first recorded from WS1.3's 8743877). A detection
  change, intended or not, shows up there; regenerate the file with ``--record`` only for
  an intended one.
- ``python tests/_scan_differential.py --reference DIR`` compares the package under test
  with another copy of the package (``DIR`` holds its ``__init__.py``, for example from
  ``git archive 8743877 sdk/src/guardtrellis``), line by line, on the same corpora and a
  large random one. It prints corpus, case number and configuration of a mismatch, never
  text.

Every credential-shaped value is generated here from a fixed seed.
"""

from __future__ import annotations

import argparse
import array
import base64
import dataclasses
import enum
import hashlib
import importlib
import importlib.util
import json
import random
import string
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from types import ModuleType
from typing import Any

SDK = Path(__file__).resolve().parents[1]
if str(SDK) not in sys.path:
    sys.path.insert(0, str(SDK))

from evaluation.readiness_v2 import corpus as readiness  # noqa: E402

AN = string.ascii_letters + string.digits
HEX = "0123456789abcdef"
UP = string.ascii_uppercase + string.digits
URLSAFE = AN + "-_"
RECORD = Path(__file__).with_name("scan_differential_v1.json")

# --- Canonical form ------------------------------------------------------------------------


def canon(value: Any) -> Any:
    if isinstance(value, enum.Enum):
        return value.value
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        fields = [canon(getattr(value, item.name)) for item in dataclasses.fields(value)]
        return [type(value).__name__, *fields]
    if isinstance(value, (list, tuple)):
        return [canon(item) for item in value]
    if isinstance(value, (array.array, bytes, bytearray)):
        return list(value)
    if isinstance(value, dict):
        return {str(key): canon(item) for key, item in sorted(value.items())}
    return value


def line(value: Any) -> str:
    return json.dumps(canon(value), ensure_ascii=True, separators=(",", ":"))


# --- Configurations ------------------------------------------------------------------------

Runner = Callable[[str], Any]


def _configs(gt: ModuleType) -> dict[str, Runner]:
    """Each configuration as a function of the text, for the package ``gt``."""
    name = gt.__name__
    scanners = importlib.import_module(f"{name}.scanners")
    guard = importlib.import_module(f"{name}.guard")
    models = importlib.import_module(f"{name}.models")
    engine = importlib.import_module(f"{name}.engine")
    views = importlib.import_module(f"{name}._secret_formats")
    patterns = importlib.import_module(f"{name}.detectors.secrets")
    pii = importlib.import_module(f"{name}.detectors.pii")
    Action, Stage = models.Action, models.Stage
    secret, pii_scanner = scanners.SecretScanner, scanners.PIIScanner
    every_pii = list(pii.PATTERNS)
    opt_ins = {
        "connection_strings": True,
        "stripe_keys": True,
        "extended_uris": True,
        "credential_assignments": True,
    }

    def scan(scanner: Any) -> Runner:
        return lambda text: scanner.scan(text, stage=Stage.INPUT)

    def capped(runner: Runner) -> Runner:
        def run(text: str) -> Any:
            with guard.capped_findings():
                return runner(text)

        return run

    widest = guard.Guard(
        input_scanners=[
            secret(action=Action.BLOCK, **opt_ins),
            pii_scanner(formats=every_pii, normalize=True),
            scanners.InvisibleScanner(),
        ]
    )
    redacting = guard.Guard(
        input_scanners=[
            secret(action=Action.REDACT, stripe_keys=True, credential_assignments=True),
            pii_scanner(formats=every_pii),
            scanners.InvisibleScanner(action=Action.REDACT),
        ],
        output_scanners=[
            scanners.InvisibleScanner(action=Action.REDACT),
            pii_scanner(phone_mode="formatted"),
            secret(weak_action=Action.BLOCK),
        ],
    )

    def decide(policy: str, kind: str) -> Runner:
        return lambda text: engine.decide(text, policy=policy, kind=kind)

    return {
        "secret.default": scan(secret()),
        "secret.all": scan(secret(**opt_ins)),
        "secret.all.capped": capped(scan(secret(**opt_ins))),
        "secret.redact": scan(secret(action=Action.REDACT, stripe_keys=True)),
        "secret.raw": scan(secret(normalize=False, credential_assignments=True)),
        "secret.legacy": scan(
            secret(profile="legacy-0.2", connection_strings=True, stripe_keys=True)
        ),
        "secret.legacy.plain": scan(secret(profile="legacy-0.2")),
        "pii.default": scan(pii_scanner()),
        "pii.all": scan(pii_scanner(formats=every_pii)),
        "pii.all.capped": capped(scan(pii_scanner(formats=every_pii))),
        "pii.formatted": scan(pii_scanner(formats=every_pii, phone_mode="formatted")),
        "pii.raw": scan(pii_scanner(formats=every_pii, normalize=False)),
        "pii.legacy": scan(pii_scanner(profile="legacy-0.2")),
        "invisible": scan(scanners.InvisibleScanner()),
        "guard.widest": lambda text: widest.scan(text),
        "guard.redact": lambda text: redacting.scan(text),
        "guard.redact.output": lambda text: redacting.scan(text, stage=Stage.OUTPUT),
        "engine.privacy.tool_output": decide("privacy", "tool_output"),
        "engine.agent-default.prompt": decide("agent-default", "prompt"),
        "engine.secrets.file_read_content": decide("secrets", "file_read_content"),
        "engine.audit.tool_args": decide("audit", "tool_args"),
        "view.scanner": views.normalized_view,
        "view.engine": engine.normalize,
        "encoded": lambda text: list(views.find_encoded(text, legacy=patterns.CORE)),
        "needs_view": views.needs_view,
    }


def results(gt: ModuleType, texts: list[str], only: list[str] | None = None) -> Iterator[str]:
    """One canonical line per (text, configuration), texts outermost."""
    configs = _configs(gt)
    names = only or list(configs)
    for text in texts:
        for name in names:
            try:
                value = configs[name](text)
            except Exception as error:  # a raise is a result too, by type only
                value = ["raised", type(error).__name__]
            yield f"{name} {line(value)}"


def python_version() -> str:
    return "{}.{}".format(*sys.version_info[:2])


def digest(gt: ModuleType, texts: list[str]) -> str:
    hasher = hashlib.sha256()
    for item in results(gt, texts):
        hasher.update(item.encode("ascii"))
        hasher.update(b"\n")
    return hasher.hexdigest()


# --- Corpora -------------------------------------------------------------------------------


def readiness_corpus() -> list[str]:
    """Every readiness case (formats, disguises, known misses, PII, benign) and cost_text."""
    cases = (
        readiness.secret_cases()
        + readiness.evasion_cases()
        + readiness.known_miss_cases()
        + readiness.regression_cases()
        + readiness.pii_cases()
        + readiness.pii_evasion_cases()
        + readiness.pii_known_miss_cases()
    )
    return [case.text for case in cases] + readiness.benign_cases() + [readiness.cost_text()]


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def evaluation_corpus() -> list[str]:
    """Every string in the frozen evaluations' JSON and JSONL inputs, once each, in order."""
    seen: dict[str, None] = {}
    for path in sorted((SDK / "evaluation").rglob("*.json*")):
        if "baseline" in path.parts[-2] or path.name.startswith(("results", "freeze")):
            continue
        raw = path.read_text(encoding="utf-8")
        documents = (
            [json.loads(item) for item in raw.splitlines() if item.strip()]
            if path.suffix == ".jsonl"
            else [json.loads(raw)]
        )
        for document in documents:
            for text in _strings(document):
                seen.setdefault(text, None)
    return list(seen)


# Characters that sit right before or after a match: word characters in and out of ASCII,
# the token alphabets' punctuation, characters the views fold, remove or decode.
_EDGES = [
    "",
    " ",
    "\n",
    "\t",
    "\r\n",
    "x",
    "Z",
    "0",
    "9",
    "_",
    "-",
    ".",
    "+",
    "@",
    "/",
    ":",
    "=",
    "'",
    '"',
    "`",
    ",",
    ";",
    "(",
    ")",
    "<",
    ">",
    "#",
    "&",
    "%",
    "\\",
    "é",
    "ß",
    "中",
    "²",
    "Ａ",
    "ｋ",
    "\u00a0",
    "\u200b",
    "\u00ad",
    "\u0301",
    "\ufeff",
    "…",
    "™",
    "\U000e0041",
    "\x1b[31m",
    "\x00",
    "\x7f",
    "\ud800",
]
_NOISE = (
    AN
    + " \n\t.,;:=-_+/@#&%'\"()[]{}<>\\"
    + "éèüöß中文字日本Ωπ€—“”…™ﬁ²³\u00a0\u200b\u200d\u00ad\u0301\u20dd\ufeff\u202e"
    + "ＡＢｋ０１\U0001f600\U0001d400\U000e0041\U000e0067\u3164\u115f\x1b\x07\x00"
)


def _r(rng: random.Random, n: int, alphabet: str = AN) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


def _luhn(rng: random.Random, prefix: str, length: int) -> str:
    return readiness._luhn_number(rng, prefix, length)


def _token(rng: random.Random) -> str:
    """A credential, PII value or near miss of a random format; lengths straddle the limits."""
    d = rng.choice((-1, 0, 0, 0, 1))
    kind = rng.randrange(44)
    if kind == 0:
        return rng.choice("gh") + rng.choice("hpousrx") + "_" + _r(rng, 36 + d)
    if kind == 1:
        return "github_pat_" + _r(rng, 82 + d, AN + "_")
    if kind == 2:
        return rng.choice(("AKIA", "ASIA", "AKIB", "akia")) + _r(rng, 16 + d, UP)
    if kind == 3:
        middle = rng.choice(("proj", "svcacct", "admin", "test"))
        return f"sk-{middle}-" + _r(rng, rng.choice((39, 40, 120, 250, 251)), URLSAFE)
    if kind == 4:
        return "sk-" + _r(rng, 20 + d) + "T3BlbkFJ" + _r(rng, 20)
    if kind == 5:
        part = rng.choice(("api", "admin", "sid", "xyz"))
        return f"sk-ant-{part}{_r(rng, 2, string.digits)}-" + _r(rng, 32 + 2 * d, URLSAFE)
    if kind == 6:
        return "hf_" + _r(rng, rng.choice((33, 34, 40, 41)))
    if kind == 7:
        return f"xox{rng.choice('abeoprsz')}-{_r(rng, 11, string.digits)}-" + _r(rng, 24, AN + "-")
    if kind == 8:
        return f"xapp-{rng.randrange(10)}-{_r(rng, 11, UP)}-{_r(rng, 13, string.digits)}-" + _r(
            rng, 64, string.ascii_lowercase + string.digits
        )
    if kind == 9:
        return f"https://hooks.slack.com/{rng.choice(('services', 'workflows'))}/" + _r(
            rng, 30, URLSAFE + "+/"
        )
    if kind == 10:
        return rng.choice(("glpat-", "gldt-", "glptt-", "glxx-")) + _r(rng, 20 + d, URLSAFE)
    if kind == 11:
        return "glptt-" + _r(rng, 40, HEX)
    if kind == 12:
        return "npm_" + _r(rng, 36 + d)
    if kind == 13:
        return "pypi-AgEIcHlwaS5vcmc" + _r(rng, 50 + d, URLSAFE)
    if kind == 14:
        return "SG." + _r(rng, 22 + d, URLSAFE) + "." + _r(rng, 43, URLSAFE)
    if kind == 15:
        return _r(rng, rng.choice((7, 8, 10, 11)), string.digits) + ":AA" + _r(rng, 33, URLSAFE)
    if kind == 16:
        return "do" + rng.choice("oprx") + "_v1_" + _r(rng, 64 + d, HEX)
    if kind == 17:
        return "shp" + rng.choice(("at", "ss", "ca", "pa", "xx")) + "_" + _r(rng, 32 + d, HEX)
    if kind == 18:
        return rng.choice(("AccountKey=", "accountkey=")) + _r(rng, 86, AN + "+/") + "=="
    if kind == 19:
        return rng.choice(("twilio ", "TWILIO_", "")) + "SK" + _r(rng, 32 + d, HEX + "ABCDEF")
    if kind == 20:
        return "AIza" + _r(rng, 35 + d, URLSAFE)
    if kind == 21:
        head = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
        body = base64.urlsafe_b64encode(b'{"sub":"' + _r(rng, 8).encode() + b'"}').decode()
        return head + "." + body.rstrip("=") + "." + _r(rng, 43, URLSAFE)
    if kind == 22:
        label = rng.choice(("RSA ", "EC ", "OPENSSH ", "", "ENCRYPTED ", "FOO BAR "))
        body = "\n".join(_r(rng, 64, AN + "+/") for _ in range(rng.randrange(0, 4)))
        footer = f"\n-----END {label}PRIVATE KEY-----" if rng.random() < 0.7 else ""
        return f"-----BEGIN {label}PRIVATE KEY-----\n{body}{footer}"
    if kind == 23:
        return rng.choice(("sk", "rk")) + "_" + rng.choice(("test", "live")) + "_" + _r(rng, 24)
    if kind == 24:
        scheme = rng.choice(
            (
                "postgresql",
                "postgres",
                "PostgreSQL",
                "mongodb",
                "mongodb+srv",
                "mysql",
                "mariadb",
                "redis",
                "rediss",
                "amqp",
                "AMQPS",
                "http",
            )
        )
        auth = rng.choice((f"app:{_r(rng, 12)}@", ":pw@", "", "user@"))
        return f"{scheme}://{auth}db.internal:5432/app" + rng.choice(("", "?password=x", "?a=1"))
    if kind == 25:
        key = rng.choice(
            (
                "password",
                "PASSWD",
                "pwd",
                "secret",
                "secret_key",
                "client_secret",
                "api_key",
                "apikey",
                "access_token",
                "auth_token",
                "private_token",
                "aws_secret_access_key",
                "dd_api_key",
                "datadog_api_key",
            )
        )
        value = rng.choice(
            (
                _r(rng, 20),
                _r(rng, 40, AN + "/+"),
                _r(rng, 32, HEX),
                "your-key-here",
                "correct-horse-battery-staple",
                "${SECRET}",
                "Summer2024!",
                "x" * 12,
            )
        )
        quote = rng.choice(("", "'", '"'))
        return f"{key}{rng.choice(('=', ': ', ' = ', '='))}{quote}{value}{quote}"
    if kind == 26:
        return f"Authorization: {rng.choice(('Bearer', 'bearer'))} " + _r(rng, 40, URLSAFE + ".")
    if kind == 27:
        local = _r(rng, rng.choice((1, 5, 63, 64, 65)), AN + ".!#$%&'*+/=?^_`{|}~-")
        labels = ".".join(
            _r(rng, rng.randrange(1, 12), AN + "-") for _ in range(rng.randrange(1, 4))
        )
        return f"{local}@{labels}.{_r(rng, rng.choice((1, 2, 3, 6)), string.ascii_letters)}"
    if kind == 28:
        return "+" + _r(rng, rng.choice((6, 7, 8, 12, 14, 15, 16)), string.digits)
    if kind == 29:
        area = rng.choice(("000", "666", "900", "123", "899", _r(rng, 3, string.digits)))
        group = rng.choice(("00", "45", _r(rng, 2, string.digits)))
        serial = rng.choice(("0000", "6789", _r(rng, 4, string.digits)))
        return f"{area}-{group}-{serial}"
    if kind == 30:
        number = _luhn(rng, rng.choice(("4", "51", "37", "6011", "35", "62")), rng.choice((15, 16)))
        separator = rng.choice(("", " ", "-"))
        grouped = separator.join(number[i : i + 4] for i in range(0, len(number), 4))
        return rng.choice(("card ", "visa: ", "", "id ")) + grouped
    if kind == 31:
        country = rng.choice(("GB", "DE", "FR", "NL", "XX"))
        iban = readiness._iban(rng, country, _r(rng, 18, string.digits))
        return " ".join(iban[i : i + 4] for i in range(0, len(iban), 4)) if d else iban
    if kind == 32:
        digits = _r(rng, 11, "23456789")
        number = digits + readiness._verhoeff_check_digit(digits)
        return f"{number[:4]} {number[4:8]} {number[8:]}" if d else number
    if kind == 33:
        return _r(rng, 3, string.ascii_uppercase) + rng.choice("PCHFATBLJGX") + "E1234F"
    if kind == 34:
        return (
            rng.choice("6789")
            + _r(rng, 4, string.digits)
            + rng.choice((" ", "-", ""))
            + _r(rng, 5, string.digits)
        )
    if kind == 35:
        inner = _token(rng)
        encoded = base64.b64encode(inner.encode()).decode()
        if rng.random() < 0.3:
            width = rng.choice((64, 76))
            return "\n".join(encoded[i : i + width] for i in range(0, len(encoded), width))
        return encoded if rng.random() < 0.7 else base64.urlsafe_b64encode(inner.encode()).decode()
    if kind == 36:
        return _r(rng, rng.choice((24, 40, 64, 100)), AN + "+/") + rng.choice(("", "=", "=="))
    if kind == 37:
        return _r(rng, rng.choice((16, 32, 40, 64)), HEX)
    if kind == 38:
        return (
            "-----BEGIN PRIVATE KEY-----\\n"
            + _r(rng, 64, AN + "+/")
            + "\\n-----END PRIVATE KEY-----"
        )
    return _r(rng, rng.randrange(1, 30), _NOISE)


def _disguise(rng: random.Random, text: str) -> str:
    """Rewrite some characters the ways the views undo: escapes, references, folds,
    invisible and combining characters, terminal sequences."""
    out = []
    for char in text:
        roll = rng.random()
        if roll > 0.12:
            out.append(char)
            continue
        way = rng.randrange(9)
        code = ord(char)
        if way == 0:
            out.append(f"\\u{code:04x}" if code < 0x10000 else char)
        elif way == 1 and code < 0x80:
            out.append(f"%{code:02X}")
        elif way == 2:
            out.append(f"&#{code};")
        elif way == 3:
            out.append(f"&#x{code:x};")
        elif way == 4 and 0x21 <= code <= 0x7E:
            out.append(chr(code + 0xFEE0))  # fullwidth
        elif way == 5:
            out.append(char + rng.choice("\u200b\u00ad\u0301\u2060\ufeff\u200d"))
        elif way == 6 and 0x20 <= code <= 0x7E:
            out.append(chr(0xE0000 + code))  # tag character
        elif way == 7:
            out.append("\x1b[0m" + char)
        else:
            out.append(f"\\x{code:02x}" if code < 0x100 else char)
    return "".join(out)


def random_corpus(seed: int, count: int, *, long_every: int = 50) -> list[str]:
    """``count`` texts of fragments joined at edge characters; every ``long_every``-th one
    is long (up to about 120,000 characters, past the Guard and chunk limits)."""
    rng = random.Random(seed)
    texts = []
    for index in range(count):
        pieces = []
        size = rng.choice((1, 2, 3, 5, 8, 13, 30, 60))
        for _ in range(size):
            piece = _token(rng) if rng.random() < 0.6 else _r(rng, rng.randrange(1, 40), _NOISE)
            if rng.random() < 0.2:
                piece = _disguise(rng, piece)
            pieces.append(rng.choice(_EDGES) + piece + rng.choice(_EDGES))
        text = rng.choice(_EDGES).join(pieces)
        if long_every and index % long_every == long_every - 1:
            target = rng.choice((20_000, 99_999, 100_000, 100_001, 120_000))
            text = (text * (target // max(1, len(text)) + 1))[:target]
        texts.append(text)
    return texts


def boundary_values() -> list[str]:
    """The exact value of every secret and PII format in the readiness corpus: one valid
    match of each, independent of the code under test."""
    cases = readiness.secret_cases() + readiness.pii_cases()
    return list(dict.fromkeys(case.secret for case in cases))


def boundary_corpus() -> list[str]:
    """Every edge character just before, and just after, every format's value (review nit
    9: the random corpus rarely put a non-ASCII word character right before a token, so a
    word boundary narrowed to ASCII passed the other corpora)."""
    texts = []
    for value in boundary_values():
        for edge in _EDGES:
            texts.append(edge + value)
            texts.append(value + edge)
    return texts


CORPORA: dict[str, Callable[[], list[str]]] = {
    "readiness": readiness_corpus,
    "evaluations": evaluation_corpus,
    "random_seed_1": lambda: random_corpus(1, 300),
    "boundaries": boundary_corpus,
}


# --- Comparing two packages ----------------------------------------------------------------


def load_package(src: Path, name: str) -> ModuleType:
    """Import the package whose ``__init__.py`` is in ``src`` under the name ``name``."""
    spec = importlib.util.spec_from_file_location(
        name, src / "__init__.py", submodule_search_locations=[str(src)]
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def compare(reference: ModuleType, current: ModuleType, texts: list[str]) -> tuple[int, str]:
    """(lines compared, first mismatch or "") for the same texts under two packages."""
    count = 0
    for index, (old, new) in enumerate(
        zip(results(reference, texts), results(current, texts), strict=True)
    ):
        count += 1
        if old != new:
            config = old.split(" ", 1)[0]
            return count, f"case {index // len(_configs(current))} config {config}"
    return count, ""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--reference", type=Path, help="directory of another guardtrellis")
    parser.add_argument("--random", type=int, default=0, help="extra random texts to compare")
    parser.add_argument("--seed", type=int, default=20261202)
    parser.add_argument("--record", action="store_true", help=f"rewrite {RECORD.name}")
    parser.add_argument("--source", default="", help="with --record: what was recorded")
    args = parser.parse_args(argv)
    import guardtrellis

    reference = None
    if args.reference is not None:
        reference = load_package(args.reference, "guardtrellis_reference")
    if args.record:
        # From --reference when given: record what the code before a change detects. Each
        # Python version has its own entry: Unicode data differ between versions.
        source = reference or guardtrellis
        record = json.loads(RECORD.read_text(encoding="utf-8")) if RECORD.exists() else {}
        digests = {name: digest(source, build()) for name, build in CORPORA.items()}
        record.setdefault("digests", {})[python_version()] = digests
        record["recorded_from"] = args.source or record.get("recorded_from", "")
        RECORD.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(python_version(), json.dumps(digests, indent=2))
        return 0
    if reference is None:
        parser.error("give --reference or --record")
    corpora = dict(CORPORA)
    if args.random:
        corpora[f"random_seed_{args.seed}"] = lambda: random_corpus(args.seed, args.random)
    failed = False
    for name, build in corpora.items():
        texts = build()
        started = time.perf_counter()
        count, mismatch = compare(reference, guardtrellis, texts)
        chars = sum(len(text) for text in texts)
        status = f"MISMATCH at {mismatch}" if mismatch else "identical"
        print(
            f"{name}: {len(texts)} texts, {chars:,} characters, {count:,} results: {status} "
            f"({time.perf_counter() - started:.0f} s)"
        )
        failed |= bool(mismatch)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
