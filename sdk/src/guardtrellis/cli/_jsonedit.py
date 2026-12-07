"""Edit JSON text in place: add and remove object members and array items without touching
any other byte, so ``uninstall`` can leave a host config byte-identical to before
``install`` without keeping a copy of it (settings files can hold credentials).

Each insertion has an exact inverse: an item appended after a sibling is ``,`` + newline +
indent + text, and removing it deletes from the end of the sibling to its own end; the
first item of an empty container is newline + indent + text + newline + closing indent, and
removing the only item empties the container again. New text follows the file's own
indentation (two spaces when there is none to copy); a file on one line gets compact text.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

__all__ = ["Node", "append_item", "dumps", "find", "insert_member", "parse", "remove"]

_WS = " \t\n\r"
_NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
_LITERALS = ("true", "false", "null")


@dataclass
class Node:
    """A JSON value's span ``[start, end)``; members (key, key start, value) for objects,
    items for arrays."""

    kind: str
    start: int
    end: int
    members: list[tuple[str, int, Node]] = field(default_factory=list)
    items: list[Node] = field(default_factory=list)

    def children(self) -> list[tuple[int, int]]:
        """(start, end) of each member (from its key) or item."""
        if self.kind == "object":
            return [(key_start, value.end) for _, key_start, value in self.members]
        return [(item.start, item.end) for item in self.items]


class _Parser:
    def __init__(self, text: str):
        self.text = text
        self.at = 0

    def fail(self) -> ValueError:
        return ValueError(f"invalid JSON at character {self.at}")

    def space(self) -> None:
        while self.at < len(self.text) and self.text[self.at] in _WS:
            self.at += 1

    def string(self) -> str:
        start = self.at
        if self.text[self.at : self.at + 1] != '"':
            raise self.fail()
        self.at += 1
        while self.at < len(self.text):
            char = self.text[self.at]
            if char == "\\":
                self.at += 2
                continue
            self.at += 1
            if char == '"':
                value: str = json.loads(self.text[start : self.at])
                return value
            if ord(char) < 0x20:
                raise self.fail()
        raise self.fail()

    def value(self, depth: int = 0) -> Node:
        if depth > 200:
            raise self.fail()
        self.space()
        start = self.at
        char = self.text[self.at : self.at + 1]
        if char == "{":
            node = Node("object", start, start)
            self.at += 1
            self.space()
            if self.text[self.at : self.at + 1] == "}":
                self.at += 1
            else:
                while True:
                    self.space()
                    key_start = self.at
                    key = self.string()
                    self.space()
                    if self.text[self.at : self.at + 1] != ":":
                        raise self.fail()
                    self.at += 1
                    node.members.append((key, key_start, self.value(depth + 1)))
                    self.space()
                    char = self.text[self.at : self.at + 1]
                    self.at += 1
                    if char == "}":
                        break
                    if char != ",":
                        raise self.fail()
            node.end = self.at
            return node
        if char == "[":
            node = Node("array", start, start)
            self.at += 1
            self.space()
            if self.text[self.at : self.at + 1] == "]":
                self.at += 1
            else:
                while True:
                    node.items.append(self.value(depth + 1))
                    self.space()
                    char = self.text[self.at : self.at + 1]
                    self.at += 1
                    if char == "]":
                        break
                    if char != ",":
                        raise self.fail()
            node.end = self.at
            return node
        if char == '"':
            self.string()
            return Node("scalar", start, self.at)
        for literal in _LITERALS:
            if self.text.startswith(literal, self.at):
                self.at += len(literal)
                return Node("scalar", start, self.at)
        match = _NUMBER.match(self.text, self.at)
        if match is None:
            raise self.fail()
        self.at = match.end()
        return Node("scalar", start, self.at)


def parse(text: str) -> Node:
    """The span tree of a JSON document. ValueError when it is not strict JSON."""
    parser = _Parser(text)
    root = parser.value()
    parser.space()
    if parser.at != len(text):
        raise parser.fail()
    json.loads(text)  # The standard parser must agree.
    return root


def find(root: Node, path: Sequence[str | int]) -> Node | None:
    """The node at ``path`` (keys and indexes); the last member wins for repeated keys."""
    node: Node | None = root
    for step in path:
        if node is None:
            return None
        if isinstance(step, str):
            if node.kind != "object":
                return None
            found = [value for key, _, value in node.members if key == step]
            node = found[-1] if found else None
        else:
            if node.kind != "array" or not 0 <= step < len(node.items):
                return None
            node = node.items[step]
    return node


def _line_indent(text: str, position: int) -> str:
    line_start = text.rfind("\n", 0, position) + 1
    match = re.match(r"[ \t]*", text[line_start:position])
    return match.group() if match else ""


def _unit(text: str) -> str:
    match = re.search(r"\n([ \t]+)[^\s]", text)
    if match is None:
        return "  "
    found = match.group(1)
    return "\t" if found.startswith("\t") else " " * min(len(found), 8)


def _one_line(text: str) -> bool:
    return "\n" not in text.strip()


def dumps(value: Any, indent: str, unit: str, compact: bool) -> str:
    """``value`` as JSON text that starts at a line indented ``indent``."""
    if compact:
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    text = json.dumps(value, ensure_ascii=False, indent=unit)
    return text.replace("\n", "\n" + indent)


Piece = Callable[[str, str, bool], str]


def _insert(text: str, container: Node, make: Piece) -> str:
    """Append ``piece`` (a callable taking (indent, unit, compact) and returning text) as the
    last child of ``container``. Line breaks follow the file's (CRLF or LF)."""
    newline = "\r\n" if "\r\n" in text else "\n"

    def piece(indent: str, unit: str, compact: bool) -> str:
        made: str = make(indent, unit, compact)
        return made.replace("\n", newline) if newline != "\n" else made

    compact = _one_line(text)
    unit = _unit(text)
    closing = container.end - 1
    children = container.children()
    if children:
        last_end = children[-1][1]
        if compact:
            return text[:last_end] + "," + piece("", unit, True) + text[last_end:]
        first_start = children[0][0]
        indent = _line_indent(text, first_start)
        if text.rfind("\n", container.start, first_start) == -1:
            indent = _line_indent(text, container.start) + unit
        return (
            text[:last_end] + "," + newline + indent + piece(indent, unit, False) + text[last_end:]
        )
    if compact:
        return text[: container.start + 1] + piece("", unit, True) + text[closing:]
    outer = _line_indent(text, container.start)
    indent = outer + unit
    return (
        text[: container.start + 1]
        + newline
        + indent
        + piece(indent, unit, False)
        + newline
        + outer
        + text[closing:]
    )


def insert_member(text: str, obj: Node, key: str, value: Any) -> str:
    """Add ``"key": value`` as the last member of ``obj``."""
    assert obj.kind == "object"

    def piece(indent: str, unit: str, compact: bool) -> str:
        separator = ":" if compact else ": "
        return json.dumps(key, ensure_ascii=False) + separator + dumps(value, indent, unit, compact)

    return _insert(text, obj, piece)


def append_item(text: str, array: Node, value: Any) -> str:
    """Add ``value`` as the last item of ``array``."""
    assert array.kind == "array"
    return _insert(text, array, lambda indent, unit, compact: dumps(value, indent, unit, compact))


def remove(text: str, container: Node, index: int) -> str:
    """Remove the ``index``-th member or item of ``container``, the inverse of adding it."""
    children = container.children()
    start, end = children[index]
    if index > 0:
        return text[: children[index - 1][1]] + text[end:]
    if len(children) > 1:
        return text[:start] + text[children[1][0] :]
    return text[: container.start + 1] + text[container.end - 1 :]
