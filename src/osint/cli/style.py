"""Terminal styling — dependency-free ANSI colour, tables, and progress.

Honours ``NO_COLOR`` and non-TTY output (so piping to a file stays clean). If the
optional ``rich`` extra is installed the CLI still works identically; these
helpers are intentionally self-sufficient so a clean Python install gets a
pleasant CLI with zero packages.
"""
from __future__ import annotations

import os
import sys
import time
from collections.abc import Iterable, Sequence

_COLORS = {
    "reset": "\033[0m", "bold": "\033[1m", "dim": "\033[2m",
    "red": "\033[31m", "green": "\033[32m", "yellow": "\033[33m",
    "blue": "\033[34m", "magenta": "\033[35m", "cyan": "\033[36m",
    "grey": "\033[90m", "white": "\033[97m",
}


def supports_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return sys.stdout.isatty()


_USE = supports_color()


def c(text: str, *styles: str) -> str:
    if not _USE or not styles:
        return text
    prefix = "".join(_COLORS.get(s, "") for s in styles)
    return f"{prefix}{text}{_COLORS['reset']}"


def header(text: str) -> str:
    bar = "─" * (len(text) + 2)
    return c(f"\n┌{bar}┐\n│ {text} │\n└{bar}┘", "cyan", "bold")


def rule(text: str = "") -> str:
    width = 60
    if text:
        pad = "─" * max(0, width - len(text) - 3)
        return c(f"── {text} {pad}", "grey")
    return c("─" * width, "grey")


def kv(label: str, value: str, width: int = 16) -> str:
    return f"  {c(label.ljust(width), 'grey')} {value}"


def table(headers: Sequence[str], rows: Iterable[Sequence[str]]) -> str:
    rows = [[str(x) for x in r] for r in rows]
    widths = [len(h) for h in headers]
    for r in rows:
        for i, cell in enumerate(r):
            widths[i] = max(widths[i], len(cell))
    line = "  " + "  ".join(c(h.ljust(widths[i]), "bold", "white")
                            for i, h in enumerate(headers))
    sep = "  " + "  ".join(c("─" * widths[i], "grey") for i in range(len(headers)))
    out = [line, sep]
    for r in rows:
        out.append("  " + "  ".join(r[i].ljust(widths[i]) for i in range(len(r))))
    return "\n".join(out)


def ok(text: str = "") -> str:
    return c("✓", "green") + (f" {text}" if text else "")


def fail(text: str = "") -> str:
    return c("✗", "red") + (f" {text}" if text else "")


def warn(text: str = "") -> str:
    return c("!", "yellow") + (f" {text}" if text else "")


class Progress:
    """Minimal live progress for concurrent plugin runs.

    Plugins finish out of order, so we print a tidy completion line per plugin
    with a status glyph and timing — readable and honest about what ran.
    """

    GLYPHS = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self, label: str = "investigating") -> None:
        self.label = label
        self.done = 0
        self.start = time.perf_counter()
        self._active = sys.stderr.isatty()

    def event(self, kind: str, data: dict) -> None:
        if kind == "plugin_start" and self._active:
            sys.stderr.write(c(f"  … {data['plugin']}\r", "grey"))
            sys.stderr.flush()
        elif kind in ("plugin_done", "plugin_skip"):
            self.done += 1
            name = data.get("plugin", "?")
            if kind == "plugin_skip":
                glyph, extra = warn(), c(f"skipped: {data.get('reason','')}", "grey")
            elif data.get("errors"):
                glyph = fail()
                extra = c(f"{len(data['errors'])} error(s)", "yellow")
            else:
                glyph = ok()
                extra = c(f"{data.get('entities',0)} entities · "
                          f"{data.get('duration_ms',0)}ms", "grey")
            sys.stderr.write("\033[2K")  # clear line
            print(f"  {glyph} {name.ljust(18)} {extra}")

    def finish(self) -> None:
        elapsed = time.perf_counter() - self.start
        print(c(f"  done in {elapsed:.2f}s", "grey"))
