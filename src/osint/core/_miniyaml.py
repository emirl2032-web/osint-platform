"""A dependency-free YAML *subset* loader/dumper.

This is deliberately small: it supports the block mappings, block sequences,
inline ``[a, b]`` lists and scalars used by the workflow file format — enough
that ``osint workflow run pipeline.yaml`` works with zero dependencies. If the
real :mod:`yaml` package is installed, the workflow loader prefers it.

Not a general YAML implementation; no anchors, multi-doc, or folded scalars.
"""
from __future__ import annotations

from typing import Any


def _strip_comment(line: str) -> str:
    out, quote = [], None
    for ch in line:
        if quote:
            out.append(ch)
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
            out.append(ch)
        elif ch == "#":
            break
        else:
            out.append(ch)
    return "".join(out).rstrip()


def _scalar(token: str) -> Any:
    t = token.strip()
    if t == "" or t in ("null", "~", "None"):
        return None
    if t in ("true", "True"):
        return True
    if t in ("false", "False"):
        return False
    if len(t) >= 2 and t[0] in "\"'" and t[-1] == t[0]:
        return t[1:-1]
    if t.startswith("[") and t.endswith("]"):
        inner = t[1:-1].strip()
        return [_scalar(x) for x in _split_top(inner)] if inner else []
    if t.startswith("{") and t.endswith("}"):
        inner = t[1:-1].strip()
        d: dict[str, Any] = {}
        for pair in _split_top(inner):
            k, _, v = pair.partition(":")
            d[k.strip()] = _scalar(v)
        return d
    try:
        return int(t)
    except ValueError:
        pass
    try:
        return float(t)
    except ValueError:
        pass
    return t


def _split_top(s: str) -> list[str]:
    """Split on top-level commas (ignoring those inside [] {} or quotes)."""
    parts, depth, quote, buf = [], 0, None, []
    for ch in s:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
            buf.append(ch)
        elif ch in "[{":
            depth += 1
            buf.append(ch)
        elif ch in "]}":
            depth -= 1
            buf.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf))
    return [p.strip() for p in parts]


class _Lines:
    def __init__(self, text: str) -> None:
        self.rows: list[list[Any]] = []  # [indent, content]
        for raw in text.splitlines():
            stripped = _strip_comment(raw)
            if not stripped.strip():
                continue
            indent = len(stripped) - len(stripped.lstrip(" "))
            self.rows.append([indent, stripped.strip()])
        self.i = 0

    def peek(self) -> list[Any] | None:
        return self.rows[self.i] if self.i < len(self.rows) else None


def _parse_block(lines: _Lines, indent: int) -> Any:
    row = lines.peek()
    if row is None:
        return None
    if row[1].startswith("- "):
        return _parse_seq(lines, indent)
    return _parse_map(lines, indent)


def _parse_map(lines: _Lines, indent: int) -> dict[str, Any]:
    result: dict[str, Any] = {}
    while True:
        row = lines.peek()
        if row is None or row[0] != indent or row[1].startswith("- "):
            break
        key, _, val = row[1].partition(":")
        key = _scalar(key.strip())
        val = val.strip()
        lines.i += 1
        if val == "":
            child = lines.peek()
            if child is not None and child[0] > indent:
                result[key] = _parse_block(lines, child[0])
            else:
                result[key] = None
        else:
            result[key] = _scalar(val)
    return result


def _parse_seq(lines: _Lines, indent: int) -> list[Any]:
    items: list[Any] = []
    while True:
        row = lines.peek()
        if row is None or row[0] != indent or not row[1].startswith("- "):
            break
        content = row[1][2:].strip()
        if content == "":
            lines.i += 1
            child = lines.peek()
            items.append(_parse_block(lines, child[0]) if child else None)
        elif ":" in content and content[0] not in "[{\"'":
            # "- key: val" → a mapping item beginning at this column
            row[0] = indent + 2
            row[1] = content
            items.append(_parse_map(lines, indent + 2))
        else:
            items.append(_scalar(content))
            lines.i += 1
    return items


def loads(text: str) -> Any:
    lines = _Lines(text)
    if lines.peek() is None:
        return None
    return _parse_block(lines, lines.peek()[0])


def _dump(value: Any, indent: int = 0) -> list[str]:
    pad = " " * indent
    out: list[str] = []
    if isinstance(value, dict):
        for k, v in value.items():
            if isinstance(v, (dict, list)) and v:
                out.append(f"{pad}{k}:")
                out.extend(_dump(v, indent + 2))
            else:
                out.append(f"{pad}{k}: {_dump_scalar(v)}")
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, dict) and item:
                first = True
                for k, v in item.items():
                    prefix = f"{pad}- " if first else f"{pad}  "
                    first = False
                    if isinstance(v, (dict, list)) and v:
                        out.append(f"{prefix}{k}:")
                        out.extend(_dump(v, indent + 4))
                    else:
                        out.append(f"{prefix}{k}: {_dump_scalar(v)}")
            else:
                out.append(f"{pad}- {_dump_scalar(item)}")
    else:
        out.append(f"{pad}{_dump_scalar(value)}")
    return out


def _dump_scalar(v: Any) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, list):
        return "[" + ", ".join(_dump_scalar(x) for x in v) + "]"
    if isinstance(v, str) and (":" in v or v.strip() != v or v == ""):
        return f'"{v}"'
    return str(v)


def dumps(value: Any) -> str:
    return "\n".join(_dump(value)) + "\n"
