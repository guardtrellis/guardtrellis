"""GuardTrellis: explicit, local boundaries around model and tool calls.

The public names are loaded on first use (PEP 562), so ``import guardtrellis`` stays cheap
and a ``guardtrellis hook`` process, started once per agent event, never loads
``jsonschema`` or ``asyncio``. Every 0.2.1 name imports and resolves as before.
"""

import typing as _typing
from importlib import import_module as _import_module

__version__ = "0.3.0rc1"

__all__ = [
    "Action",
    "Check",
    "Edit",
    "Finding",
    "Guard",
    "InvisibleScanner",
    "JSONScanner",
    "LiteralScanner",
    "PIIScanner",
    "Rejected",
    "Result",
    "RunResult",
    "Scanner",
    "SecretScanner",
    "Stage",
    "ToolGuard",
    "ToolResult",
    "Trace",
    "__version__",
]

# Public name -> the submodule that defines it.
_EXPORTS = {
    "Guard": "guard",
    "Scanner": "guard",
    "JSONScanner": "json_check",
    "Action": "models",
    "Check": "models",
    "Edit": "models",
    "Finding": "models",
    "Rejected": "models",
    "Result": "models",
    "RunResult": "models",
    "Stage": "models",
    "Trace": "models",
    "InvisibleScanner": "scanners",
    "LiteralScanner": "scanners",
    "PIIScanner": "scanners",
    "SecretScanner": "scanners",
    "ToolGuard": "tools",
    "ToolResult": "tools",
}
# Submodules that 0.2.1's eager imports left on the package after a bare
# ``import guardtrellis`` (``guardtrellis.models.Action``); they still resolve on use.
_SUBMODULES = frozenset(
    {"guard", "json_check", "models", "scanners", "tools", "_connection_strings", "_stripe_keys"}
)

if _typing.TYPE_CHECKING:
    from .guard import Guard, Scanner
    from .json_check import JSONScanner
    from .models import Action, Check, Edit, Finding, Rejected, Result, RunResult, Stage, Trace
    from .scanners import InvisibleScanner, LiteralScanner, PIIScanner, SecretScanner
    from .tools import ToolGuard, ToolResult


if not _typing.TYPE_CHECKING:  # type checkers see the imports above and nothing dynamic

    def __getattr__(name: str) -> _typing.Any:
        if name in _SUBMODULES:
            return _import_module(f"{__name__}.{name}")  # importing also sets the attribute
        module = _EXPORTS.get(name)
        if module is None:
            raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
        value = getattr(_import_module(f"{__name__}.{module}"), name)
        globals()[name] = value  # later lookups no longer come here
        return value

    def __dir__() -> list[str]:
        # What a 0.2.1 package showed: its names, loaded or not, without this file's helpers.
        loaded = [name for name in globals() if not name.startswith("_") or name.endswith("__")]
        return sorted({*loaded, *__all__, *_SUBMODULES})
