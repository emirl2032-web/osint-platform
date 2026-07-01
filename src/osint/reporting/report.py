"""Render investigations to JSON / CSV / Markdown / HTML.

The HTML report is fully self-contained: a small Fruchterman-Reingold layout is
computed in pure Python and emitted as inline SVG, so reports open offline with
no CDN, no JavaScript and no network — important for air-gapped DFIR and for
attaching to case files.

PDF output is produced by rendering the HTML and (optionally) running it through
``weasyprint`` if installed; otherwise we tell the user how to enable it.
"""
from __future__ import annotations

import csv
import html
import io
import json
import math
import random
from pathlib import Path
from typing import Any

from osint.core.graph import Graph

FORMATS = ["json", "csv", "md", "markdown", "html", "pdf"]

_PALETTE = [
    "#6366f1", "#ec4899", "#10b981", "#f59e0b", "#06b6d4", "#ef4444",
    "#8b5cf6", "#84cc16", "#f97316", "#14b8a6", "#a855f7", "#eab308",
]


def _result_dict(result: Any) -> dict[str, Any]:
    """Accept an InvestigationResult, WorkflowRun, or a plain dict."""
    if isinstance(result, dict):
        return result
    if hasattr(result, "to_dict"):
        return result.to_dict()
    raise TypeError(f"cannot render {type(result)!r}")


def render(result: Any, fmt: str = "json", *, title: str = "OSINT Investigation") -> str:
    data = _result_dict(result)
    fmt = fmt.lower()
    if fmt == "json":
        return json.dumps(data, indent=2, default=str)
    if fmt == "csv":
        return _csv(data)
    if fmt in ("md", "markdown"):
        return _markdown(data, title)
    if fmt in ("html", "pdf"):
        return _html(data, title)
    raise ValueError(f"unknown format '{fmt}' (choose from {FORMATS})")


def write_report(result: Any, path: str | Path, *, title: str = "OSINT Investigation") -> Path:
    path = Path(path)
    fmt = path.suffix.lstrip(".") or "json"
    if fmt == "pdf":
        return _write_pdf(result, path, title)
    path.write_text(render(result, fmt, title=title))
    return path


# --------------------------------------------------------------------------- #
# CSV
# --------------------------------------------------------------------------- #
def _csv(data: dict[str, Any]) -> str:
    graph = data.get("graph", data)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["kind", "type", "value", "label", "confidence", "tags", "source"])
    for e in graph.get("entities", []):
        w.writerow(["entity", e.get("type"), e.get("value"), e.get("label"),
                    e.get("confidence"), "|".join(e.get("tags", [])), e.get("source")])
    for ed in graph.get("edges", []):
        w.writerow(["edge", ed.get("type"), ed.get("source_id"),
                    ed.get("target_id"), ed.get("confidence"), "", ed.get("source")])
    return buf.getvalue()


# --------------------------------------------------------------------------- #
# Markdown
# --------------------------------------------------------------------------- #
def _markdown(data: dict[str, Any], title: str) -> str:
    graph = data.get("graph", data)
    stats = data.get("stats") or graph.get("stats", {})
    target = data.get("target", {})
    lines = [f"# {title}", ""]
    if target:
        lines += [f"**Target:** `{target.get('value', '')}` "
                  f"({target.get('type', '')})", ""]
    lines += [
        "## Summary", "",
        f"- Entities: **{stats.get('entities', 0)}**",
        f"- Relationships: **{stats.get('edges', 0)}**",
        f"- Evidence items: **{stats.get('evidence', 0)}**",
        f"- Graph components: **{stats.get('components', '?')}**",
        f"- Duration: **{data.get('duration_ms', 0)} ms**",
        "",
    ]
    by_type = stats.get("by_type", {})
    if by_type:
        lines += ["### Entities by type", ""]
        for t, n in sorted(by_type.items(), key=lambda kv: -kv[1]):
            lines.append(f"- `{t}`: {n}")
        lines.append("")

    ents = graph.get("entities", [])
    if ents:
        lines += ["## Entities", "", "| Type | Value | Confidence | Source |",
                  "|------|-------|-----------|--------|"]
        for e in sorted(ents, key=lambda e: (e.get("type", ""), e.get("value", ""))):
            lines.append(f"| {e.get('type')} | `{e.get('value')}` | "
                         f"{e.get('confidence')} | {e.get('source', '')} |")
        lines.append("")

    ev = graph.get("evidence", [])
    if ev:
        lines += ["## Evidence", ""]
        for item in ev:
            url = f" — <{item['url']}>" if item.get("url") else ""
            lines.append(f"- **[{item.get('source_plugin', '?')}]** "
                         f"{item.get('summary', '')}{url}")
        lines.append("")

    plugins = data.get("plugins", [])
    if plugins:
        lines += ["## Plugin runs", "", "| Plugin | Entities | Edges | Errors |",
                  "|--------|----------|-------|--------|"]
        for p in plugins:
            c = p.get("counts", {})
            lines.append(f"| {p.get('plugin')} | {c.get('entities', 0)} | "
                         f"{c.get('edges', 0)} | {len(p.get('errors', []))} |")
        lines.append("")
    lines += ["---", "", "_Generated by osint-platform. Default posture: passive "
              "collection of public data. Verify all findings independently._"]
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# HTML (with inline SVG graph)
# --------------------------------------------------------------------------- #
def _layout(graph: dict[str, Any], width: int = 900, height: int = 560,
            iterations: int = 220) -> dict[str, tuple[float, float]]:
    """A tiny deterministic Fruchterman-Reingold force layout (pure Python)."""
    nodes = [n["id"] for n in graph.get("entities", [])]
    if not nodes:
        return {}
    rng = random.Random(42)
    pos = {n: [rng.uniform(0, width), rng.uniform(0, height)] for n in nodes}
    adj = [(e["source_id"], e["target_id"]) for e in graph.get("edges", [])
           if e["source_id"] in pos and e["target_id"] in pos]
    area = width * height
    k = math.sqrt(area / max(len(nodes), 1))
    temp = width / 10.0
    for _ in range(iterations):
        disp = {n: [0.0, 0.0] for n in nodes}
        for i, a in enumerate(nodes):           # repulsion
            for b in nodes[i + 1:]:
                dx = pos[a][0] - pos[b][0]
                dy = pos[a][1] - pos[b][1]
                dist = math.hypot(dx, dy) or 0.01
                force = k * k / dist
                ux, uy = dx / dist, dy / dist
                disp[a][0] += ux * force
                disp[a][1] += uy * force
                disp[b][0] -= ux * force
                disp[b][1] -= uy * force
        for a, b in adj:                        # attraction
            dx = pos[a][0] - pos[b][0]
            dy = pos[a][1] - pos[b][1]
            dist = math.hypot(dx, dy) or 0.01
            force = dist * dist / k
            ux, uy = dx / dist, dy / dist
            disp[a][0] -= ux * force
            disp[a][1] -= uy * force
            disp[b][0] += ux * force
            disp[b][1] += uy * force
        for n in nodes:                         # apply, bounded by temperature
            dx, dy = disp[n]
            d = math.hypot(dx, dy) or 0.01
            pos[n][0] += dx / d * min(d, temp)
            pos[n][1] += dy / d * min(d, temp)
            pos[n][0] = min(width - 30, max(30, pos[n][0]))
            pos[n][1] = min(height - 30, max(30, pos[n][1]))
        temp *= 0.97
    return {n: (round(p[0], 1), round(p[1], 1)) for n, p in pos.items()}


def _svg_graph(graph: dict[str, Any]) -> str:
    width, height = 900, 560
    pos = _layout(graph, width, height)
    if not pos:
        return "<p><em>No graph data.</em></p>"
    g = Graph.from_dict(graph)
    clusters = g.clusters()
    parts = [f'<svg viewBox="0 0 {width} {height}" class="graph" '
             f'xmlns="http://www.w3.org/2000/svg">']
    for e in graph.get("edges", []):
        a, b = pos.get(e["source_id"]), pos.get(e["target_id"])
        if a and b:
            parts.append(f'<line x1="{a[0]}" y1="{a[1]}" x2="{b[0]}" y2="{b[1]}" '
                         f'class="edge"/>')
    for n in graph.get("entities", []):
        p = pos.get(n["id"])
        if not p:
            continue
        color = _PALETTE[clusters.get(n["id"], 0) % len(_PALETTE)]
        r = 6 + min(g.degree(n["id"]), 8)
        label = html.escape(str(n.get("value", ""))[:28])
        parts.append(
            f'<g class="node"><title>{html.escape(n.get("type",""))}: '
            f'{html.escape(str(n.get("value","")))}</title>'
            f'<circle cx="{p[0]}" cy="{p[1]}" r="{r}" fill="{color}"/>'
            f'<text x="{p[0]+r+2}" y="{p[1]+4}">{label}</text></g>'
        )
    parts.append("</svg>")
    return "".join(parts)


def _html(data: dict[str, Any], title: str) -> str:
    graph = data.get("graph", data)
    stats = data.get("stats") or graph.get("stats", {})
    target = data.get("target", {})
    rows = "".join(
        f"<tr><td><span class='pill'>{html.escape(e.get('type',''))}</span></td>"
        f"<td class='mono'>{html.escape(str(e.get('value','')))}</td>"
        f"<td>{e.get('confidence','')}</td>"
        f"<td>{html.escape(e.get('source',''))}</td></tr>"
        for e in sorted(graph.get("entities", []),
                        key=lambda e: (e.get("type", ""), e.get("value", "")))
    )
    evidence = "".join(
        f"<li><b>{html.escape(i.get('source_plugin','?'))}</b> "
        f"{html.escape(i.get('summary',''))}"
        + (f" — <a href='{html.escape(i['url'])}'>source</a>" if i.get("url") else "")
        + "</li>"
        for i in graph.get("evidence", [])
    )
    chips = "".join(
        f"<div class='stat'><div class='n'>{n}</div><div class='l'>{html.escape(t)}</div></div>"
        for t, n in sorted(stats.get("by_type", {}).items(), key=lambda kv: -kv[1])
    )
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<style>
  :root {{ --bg:#0b1020; --card:#141a2e; --ink:#e6e9f2; --muted:#9aa3b7;
          --line:#26304d; --accent:#6366f1; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; background:var(--bg); color:var(--ink);
         font:15px/1.55 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif; }}
  .wrap {{ max-width:1000px; margin:0 auto; padding:32px 20px 80px; }}
  h1 {{ font-size:26px; margin:0 0 4px; }}
  .sub {{ color:var(--muted); margin-bottom:24px; }}
  .mono {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(120px,1fr));
          gap:12px; margin:20px 0; }}
  .stat {{ background:var(--card); border:1px solid var(--line); border-radius:12px;
          padding:14px; text-align:center; }}
  .stat .n {{ font-size:24px; font-weight:700; }}
  .stat .l {{ color:var(--muted); font-size:12px; text-transform:uppercase;
             letter-spacing:.04em; }}
  .card {{ background:var(--card); border:1px solid var(--line); border-radius:14px;
          padding:18px 20px; margin:18px 0; }}
  h2 {{ font-size:16px; text-transform:uppercase; letter-spacing:.06em;
        color:var(--muted); margin:0 0 12px; }}
  table {{ width:100%; border-collapse:collapse; font-size:14px; }}
  th,td {{ text-align:left; padding:8px 10px; border-bottom:1px solid var(--line); }}
  th {{ color:var(--muted); font-weight:600; }}
  .pill {{ background:#1d2742; border:1px solid var(--line); border-radius:999px;
          padding:2px 9px; font-size:12px; }}
  svg.graph {{ width:100%; height:auto; background:#0e1426; border-radius:12px; }}
  svg.graph .edge {{ stroke:#2c385c; stroke-width:1; }}
  svg.graph text {{ fill:#c7cfe3; font-size:9px; font-family:ui-monospace,monospace; }}
  a {{ color:#8ea2ff; }}
  ul {{ margin:0; padding-left:18px; }}
  .foot {{ color:var(--muted); font-size:12px; margin-top:30px; }}
</style></head><body><div class="wrap">
  <h1>{html.escape(title)}</h1>
  <div class="sub">Target: <span class="mono">{html.escape(str(target.get('value','—')))}</span>
    · {stats.get('entities',0)} entities · {stats.get('edges',0)} relationships
    · {data.get('duration_ms',0)} ms</div>
  <div class="grid">{chips}</div>
  <div class="card"><h2>Relationship graph</h2>{_svg_graph(graph)}</div>
  <div class="card"><h2>Entities</h2><table>
    <tr><th>Type</th><th>Value</th><th>Conf.</th><th>Source</th></tr>{rows}</table></div>
  <div class="card"><h2>Evidence &amp; sources</h2><ul>{evidence or '<li>None</li>'}</ul></div>
  <div class="foot">Generated by <b>osint-platform</b> · default posture: passive
    collection of publicly available information · verify findings independently.</div>
</div></body></html>"""


def _write_pdf(result: Any, path: Path, title: str) -> Path:
    html_str = render(result, "html", title=title)
    try:
        from weasyprint import HTML  # type: ignore
        HTML(string=html_str).write_pdf(str(path))
        return path
    except ImportError as e:
        fallback = path.with_suffix(".html")
        fallback.write_text(html_str)
        raise RuntimeError(
            f"PDF rendering needs weasyprint (`pip install weasyprint`). "
            f"Wrote HTML to {fallback} instead — open it and 'Print to PDF'."
        ) from e
