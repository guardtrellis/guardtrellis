"""The scenario matrix, generated from the spec: host x event (variant) x policy x finding
class x canary shape x canary form.

- Host events and the classes that apply to each come from decision-table.json; a host
  event the payload builders do not cover fails ``test_payloads``.
- ``coverage_partial`` is left out: no black-box input triggers it reliably (it needs the
  encoded-content budget to run out), so a scenario for it would test the harness.
- Disguised forms (the readiness corpus's evasion cases) apply to the GitHub token shape.
- Hostile tool output (a 5000-digit number, ``1e999``, nesting 3,000 deep) used to turn
  redaction off (WS1.3 review 1); ``hostile()`` adds those cases on every post-tool MCP
  variant and on Claude Code's Bash.

``full()`` is every combination. ``fast()`` is a deterministic stratified sample: every
host event variant once, every host x policy x class once, every disguise once, every
hostile case, with the 1 MB past-the-budget events only under agent-default and audit.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from . import payloads, spec
from .canaries import DISGUISES, SHAPES
from .payloads import Variant

MATRIX_CLASSES = ("secret", "secret_weak", "pii", "invisible", "sensitive_path", "over_cap", "scan_error")
HOSTILE = ("bignum", "inf", "deep")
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
            found.append(Scenario(variant, "agent-default", "secret", "github_classic", f"hostile:{case}"))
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
    cheap = [v for v in payloads.VARIANTS if v.surface in ("prompt", "tool args", "tool output")]
    for form in sorted(DISGUISES):
        variant = cheap[_pick(form, len(cheap))]
        add(Scenario(variant, "agent-default", "secret", "github_classic", form))
    for s in hostile():
        add(s)
    return list(chosen.values())
