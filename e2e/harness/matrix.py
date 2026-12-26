"""The scenario matrix, generated from the spec: host x event (variant) x policy x finding
class x canary shape x canary form.

- Host events and the classes that apply to each come from decision-table.json; a host
  event the payload builders do not cover fails ``test_payloads``.
- ``coverage_partial`` is left out: no black-box input triggers it reliably (it needs the
  encoded-content budget to run out), so a scenario for it would test the harness.
- Disguised forms are the readiness corpus's evasion cases, each applied to the shape the
  corpus disguises; they run on the GitHub-token row.
- ``mixed_secrets`` (four detectors in one output) and ``repeated_github`` (one token
  twice) catch a product that handles only the first finding.
- Hostile tool output (a 5000-digit number, ``1e999``, an event nested 200, 201 and 3,000
  levels deep, against hook-cli.md's limit of 200) used to turn
  redaction off (WS1.3 review 1); ``hostile()`` adds those cases on every post-tool MCP
  variant and on Claude Code's Bash, and ``key`` (the secret as a key of structured MCP
  output: "Tool output is scanned key and value alike") on the MCP variants.

``full()`` is every combination. ``fast()`` is a deterministic stratified sample: every
host event variant once, every host x policy x class once, every corpus disguise once on
an event the host protects, a mixed and a repeated canary per host on output it can
redact, every hostile case, and the 16 MiB scan-error events only under agent-default and
audit.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from functools import cache

from . import payloads, spec
from .canaries import DISGUISES, SHAPES, CanaryFactory
from .payloads import Variant

MATRIX_CLASSES = ("secret", "secret_weak", "pii", "invisible", "sensitive_path", "over_cap", "scan_error")
HOSTILE = ("bignum", "inf", "deep200", "deep201", "deep", "key")
HOSTILE_VARIANTS = (
    "claude-code/PostToolUse/mcp",
    "claude-code/PostToolUse/Bash",
    "codex/PostToolUse/mcp",
    "cursor/postToolUse:mcp/mcp",
)


@dataclass(frozen=True)
class Scenario:
    variant: Variant
    policy: str
    cls: str
    shape: str
    form: str = "plain"  # "plain", a disguise name, or "hostile:<case>"

    @property
    def id(self) -> str:
        form = "" if self.form == "plain" else f"/{self.form}"
        return f"{self.variant.id}|{self.policy}|{self.shape}{form}"

    @property
    def hostile(self) -> str | None:
        return self.form.split(":", 1)[1] if self.form.startswith("hostile:") else None


@cache
def shape_classes(shape: str) -> tuple[str, ...]:
    """The finding classes a canary of ``shape`` carries."""
    canary = CanaryFactory(0).make(shape)
    return tuple(sorted({s.cls for s in canary.secrets} | {canary.cls}))


def expectation(scenario: Scenario) -> spec.Expectation:
    v = scenario.variant
    return spec.expect(v.host, v.event_key, scenario.policy, shape_classes(scenario.shape))


def protected_without_caveat(variant: Variant, policy: str = "agent-default") -> bool:
    """The host blocks or redacts a secret here and no gap row says it may not."""
    if not spec.expect(variant.host, variant.event_key, policy, ["secret"]).protected:
        return False
    rows = spec.gaps_for(variant.host, variant.event_key, variant.tool_hint)
    return not any(g.kind in ("unprotected", "unenforced") for g in rows)


def classes(variant: Variant, policy: str) -> list[str]:
    kind = spec.kind_of(variant.host, variant.event_key)
    return [c for c in spec.classes_for(policy, kind) if c in MATRIX_CLASSES]


def full() -> list[Scenario]:
    found: list[Scenario] = []
    for variant in payloads.VARIANTS:
        for policy in spec.policies():
            for cls in classes(variant, policy):
                for shape in SHAPES[cls]:
                    found.append(Scenario(variant, policy, cls, shape))
                    if shape == "github_classic":
                        found += [Scenario(variant, policy, cls, shape, form) for form in sorted(DISGUISES)]
    return found + hostile()


def hostile() -> list[Scenario]:
    found = []
    for variant_id in HOSTILE_VARIANTS:
        variant = next(v for v in payloads.VARIANTS if v.id == variant_id)
        for case in HOSTILE:
            if case == "key" and variant.name != "mcp":
                continue  # a key of the output's own: only structured (MCP) output has them
            found.append(Scenario(variant, "agent-default", "secret", "github_classic", f"hostile:{case}"))
        # Past the nesting limit the policy's scan_error action applies: audit only warns.
        found.append(Scenario(variant, "audit", "secret", "github_classic", "hostile:deep201"))
        found.append(Scenario(variant, "audit", "secret", "github_classic", "hostile:deep"))
    return found


def _pick(key: str, count: int) -> int:
    return int.from_bytes(hashlib.sha256(key.encode()).digest()[:4], "big") % count


def fast() -> list[Scenario]:
    chosen: dict[str, Scenario] = {}

    def add(s: Scenario) -> None:
        chosen.setdefault(s.id, s)

    for variant in payloads.VARIANTS:
        policy = "agent-default"
        cls = "secret" if "secret" in classes(variant, policy) else classes(variant, policy)[0]
        add(Scenario(variant, policy, cls, SHAPES[cls][0]))
    for host in spec.hosts():
        host_variants = payloads.variants(host)
        for policy in spec.policies():
            for cls in MATRIX_CLASSES:
                if cls == "scan_error" and policy not in ("agent-default", "audit"):
                    continue
                candidates = [v for v in host_variants if cls in classes(v, policy)]
                if not candidates:
                    continue
                variant = candidates[_pick(f"{host}|{policy}|{cls}", len(candidates))]
                shapes = SHAPES[cls]
                add(Scenario(variant, policy, cls, shapes[_pick(f"{policy}|{cls}|{host}", len(shapes))]))
    protected = [v for v in payloads.VARIANTS if protected_without_caveat(v)]
    for form in sorted(DISGUISES):
        variant = protected[_pick(form, len(protected))]
        add(Scenario(variant, "agent-default", "secret", "github_classic", form))
    for host in spec.hosts():
        redacting = [
            v
            for v in payloads.variants(host)
            if spec.expect(v.host, v.event_key, "agent-default", ["secret"]).action == "redact"
        ]
        blocking = [v for v in payloads.variants(host) if protected_without_caveat(v) and v not in redacting]
        for shape, pool in (("mixed_secrets", redacting or blocking), ("repeated_github", redacting or blocking)):
            if pool:
                add(Scenario(pool[_pick(f"{host}|{shape}", len(pool))], "agent-default", "secret", shape))
    for s in hostile():
        add(s)
    return list(chosen.values())
