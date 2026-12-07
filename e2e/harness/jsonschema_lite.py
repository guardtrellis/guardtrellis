"""A small JSON Schema (2020-12) validator, standard library only, for the keywords the spec
files use: $ref (local), type, const, enum, required, properties, additionalProperties,
items, minItems, maxItems, minLength, maxLength, pattern, minimum, maximum, oneOf, anyOf,
allOf, not (title, description and examples are annotations). Errors name the location and
the keyword, never the value (values may be canaries).
"""

from __future__ import annotations

import re
from typing import Any

_TYPES = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "boolean": lambda v: isinstance(v, bool),
    "null": lambda v: v is None,
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
}
_SUPPORTED = {
    "$schema", "$id", "$defs", "$ref", "title", "description", "examples", "type", "const", "enum",
    "required", "properties", "additionalProperties", "items", "minItems", "maxItems",
    "minLength", "maxLength", "pattern", "minimum", "maximum", "oneOf", "anyOf", "allOf", "not",
}  # fmt: skip


class SchemaError(Exception):
    """The schema uses a keyword this validator does not implement."""


def _resolve(root: dict[str, Any], ref: str) -> dict[str, Any]:
    if not ref.startswith("#/"):
        raise SchemaError(f"only local $ref is supported: {ref}")
    node: Any = root
    for part in ref[2:].split("/"):
        node = node[part.replace("~1", "/").replace("~0", "~")]
    return node


def errors(instance: Any, schema: dict[str, Any], root: dict[str, Any] | None = None, at: str = "$") -> list[str]:
    root = schema if root is None else root
    unknown = set(schema) - _SUPPORTED
    if unknown:
        raise SchemaError(f"unsupported keywords at {at}: {sorted(unknown)}")
    found: list[str] = []
    if "$ref" in schema:
        found += errors(instance, _resolve(root, schema["$ref"]), root, at)
    if "type" in schema:
        types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_TYPES[t](instance) for t in types):
            return [*found, f"{at}: type is not {types}"]
    if "const" in schema and not _equal(instance, schema["const"]):
        found.append(f"{at}: const mismatch")
    if "enum" in schema and not any(_equal(instance, option) for option in schema["enum"]):
        found.append(f"{at}: not in enum")
    if isinstance(instance, dict):
        for key in schema.get("required", []):
            if key not in instance:
                found.append(f"{at}: missing required {key!r}")
        properties = schema.get("properties", {})
        for key, value in instance.items():
            if key in properties:
                found += errors(value, properties[key], root, f"{at}.{key}")
            elif "additionalProperties" in schema:
                extra = schema["additionalProperties"]
                if extra is False:
                    found.append(f"{at}: unexpected property {key!r}")
                elif isinstance(extra, dict):
                    found += errors(value, extra, root, f"{at}.{key}")
    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            found.append(f"{at}: fewer than minItems")
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            found.append(f"{at}: more than maxItems")
        if "items" in schema:
            for index, item in enumerate(instance):
                found += errors(item, schema["items"], root, f"{at}[{index}]")
    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            found.append(f"{at}: shorter than minLength")
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            found.append(f"{at}: longer than maxLength")
        if "pattern" in schema and not re.search(schema["pattern"], instance):
            found.append(f"{at}: does not match pattern")
    if _TYPES["number"](instance):
        if "minimum" in schema and instance < schema["minimum"]:
            found.append(f"{at}: below minimum")
        if "maximum" in schema and instance > schema["maximum"]:
            found.append(f"{at}: above maximum")
    if "allOf" in schema:
        for sub in schema["allOf"]:
            found += errors(instance, sub, root, at)
    if "anyOf" in schema and not any(not errors(instance, s, root, at) for s in schema["anyOf"]):
        found.append(f"{at}: matches no anyOf branch")
    if "oneOf" in schema:
        matching = sum(1 for s in schema["oneOf"] if not errors(instance, s, root, at))
        if matching != 1:
            found.append(f"{at}: matches {matching} oneOf branches, not exactly one")
    if "not" in schema and not errors(instance, schema["not"], root, at):
        found.append(f"{at}: matches a not schema")
    return found


def _equal(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return a is b
    return bool(a == b)


def validate(instance: Any, schema: dict[str, Any]) -> None:
    problems = errors(instance, schema)
    if problems:
        raise AssertionError("schema violations: " + "; ".join(problems[:10]))
