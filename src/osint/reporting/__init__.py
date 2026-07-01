"""Reporting engine — turn an investigation into JSON, CSV, Markdown or a
self-contained HTML report (with an inline, dependency-free graph)."""
from __future__ import annotations

from .report import FORMATS, render, write_report

__all__ = ["render", "write_report", "FORMATS"]
