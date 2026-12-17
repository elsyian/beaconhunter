"""Self-contained HTML report: ranked table plus inline SVG charts per top hit.

The output is a single file with inline CSS and SVG - no scripts, fonts or
external assets - so it can be attached to a ticket or opened offline. Every
value that came from a log is HTML-escaped, and a restrictive
Content-Security-Policy is set in case a future change forgets to.
"""

from __future__ import annotations

import html
import statistics
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from . import __version__
from . import features as F
from .models import Connection, PairKey
from .render import fmt_duration, fmt_ts, histogram_bins, timeline_counts
from .scoring import PairScore

CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:"

SEVERITY_COLOURS = {"HIGH": "#c0392b", "MEDIUM": "#b9770e", "LOW": "#6c7a89"}

CSS = """
:root { color-scheme: light dark; --fg:#1d2330; --muted:#5f6b7a; --bg:#ffffff; --card:#f5f7fa;
  --line:#d9dee5; --accent:#2f6fde; }
@media (prefers-color-scheme: dark) { :root { --fg:#e6e9ef; --muted:#9aa5b4; --bg:#12161d;
  --card:#1a2029; --line:#2c3440; --accent:#6ea0ff; } }
* { box-sizing: border-box; }
body { margin:0; font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
  color:var(--fg); background:var(--bg); }
main { max-width:1000px; margin:0 auto; padding:24px 20px 48px; }
h1 { font-size:1.6rem; margin:0 0 4px; } h2 { font-size:1.2rem; margin:32px 0 8px; }
h3 { font-size:1.05rem; margin:0 0 6px; font-family:ui-monospace,Consolas,monospace; }
.muted { color:var(--muted); } a { color:var(--accent); }
.intro { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:12px 16px;
  margin:16px 0; }
.stats { display:flex; flex-wrap:wrap; gap:12px; margin:16px 0; }
.stat { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:8px 14px; }
.stat b { display:block; font-size:1.3rem; }
table { border-collapse:collapse; width:100%; font-size:14px; }
th, td { padding:6px 8px; border-bottom:1px solid var(--line); text-align:left; white-space:nowrap; }
th { color:var(--muted); font-weight:600; }
td.num { text-align:right; font-variant-numeric:tabular-nums; }
td.mono, .mono { font-family:ui-monospace,Consolas,monospace; }
.bar { display:inline-block; width:80px; height:8px; background:var(--line); border-radius:4px;
  vertical-align:middle; overflow:hidden; } .bar i { display:block; height:100%; }
.sev { font-weight:700; font-size:12px; padding:1px 6px; border-radius:4px; color:#fff; }
.scroll { overflow-x:auto; }
.hit { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:14px 16px;
  margin:16px 0; }
.feats { display:grid; grid-template-columns:repeat(auto-fill,minmax(170px,1fr)); gap:4px 16px;
  margin:8px 0 12px; font-size:14px; }
svg { display:block; width:100%; height:auto; margin:6px 0; }
svg text { fill:var(--muted); font:11px system-ui,sans-serif; }
footer { margin-top:32px; font-size:13px; }
"""


@dataclass(frozen=True)
class ReportInfo:
    """Context printed in the report header."""

    source: str
    connections: int
    channels_scored: int
    window_start: float
    window_end: float
    skipped_lines: int = 0
    title: str = "beaconhunter report"


def _e(value: object) -> str:
    return html.escape(str(value), quote=True)


def _sev_badge(severity: str) -> str:
    colour = SEVERITY_COLOURS.get(severity, "#6c7a89")
    return f'<span class="sev" style="background:{colour}">{_e(severity)}</span>'


def _score_bar(value: float, colour: str) -> str:
    pct = max(0.0, min(100.0, value))
    return f'<span class="bar"><i style="width:{pct:.0f}%;background:{colour}"></i></span>'


def timeline_svg(conns: Sequence[Connection], start: float, end: float, columns: int = 240) -> str:
    """Bar strip of connections over the whole observation window."""
    width, height, top = 720, 64, 6
    counts = timeline_counts(conns, start, end, columns)
    peak = max(counts) or 1
    col_w = width / columns
    bars = []
    for i, n in enumerate(counts):
        if n:
            h = max(2.0, n / peak * (height - 22))
            x, y = i * col_w, top + (height - 22) - h
            bars.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{col_w * 0.8:.2f}" height="{h:.1f}"/>')
    label = f"Connections over time, {len(conns)} total, {fmt_ts(start)} to {fmt_ts(end)} UTC"
    return (
        f'<svg viewBox="0 0 {width} {height}" role="img" aria-label="{_e(label)}">'
        f'<line x1="0" y1="{height - 16}" x2="{width}" y2="{height - 16}" stroke="currentColor" '
        f'stroke-opacity="0.25"/>'
        f'<g fill="#2f6fde">{"".join(bars)}</g>'
        f'<text x="0" y="{height - 3}">{_e(fmt_ts(start))}</text>'
        f'<text x="{width}" y="{height - 3}" text-anchor="end">{_e(fmt_ts(end))} UTC</text>'
        "</svg>"
    )


def histogram_svg(gaps: Sequence[float], bins: int = 24) -> str:
    """Column chart of inter-arrival times (clipped at the 95th percentile)."""
    hist = histogram_bins(gaps, bins)
    if hist is None:
        return '<p class="muted">Not enough connections for a histogram.</p>'
    width, height, plot_h = 720, 150, 112
    peak = max(hist.counts) or 1
    col_w = width / bins
    bars = []
    for i, n in enumerate(hist.counts):
        if n:
            h = max(2.0, n / peak * plot_h)
            a, b = hist.lo + i * hist.step, hist.lo + (i + 1) * hist.step
            bars.append(
                f'<rect x="{i * col_w + 1:.1f}" y="{4 + plot_h - h:.1f}" width="{col_w - 2:.1f}" '
                f'height="{h:.1f}"><title>{_e(fmt_duration(a))} - {_e(fmt_duration(b))}: {n}</title></rect>'
            )
    mid = hist.lo + (hist.hi - hist.lo) / 2
    note = f" ({hist.overflow} longer gaps not shown)" if hist.overflow else ""
    label = (
        f"Histogram of {len(gaps)} gaps between connections, from {fmt_duration(hist.lo)} "
        f"to {fmt_duration(hist.hi)}{note}"
    )
    return (
        f'<svg viewBox="0 0 {width} {height}" role="img" aria-label="{_e(label)}">'
        f'<g fill="#7d5fd3">{"".join(bars)}</g>'
        f'<line x1="0" y1="{4 + plot_h}" x2="{width}" y2="{4 + plot_h}" stroke="currentColor" '
        f'stroke-opacity="0.25"/>'
        f'<text x="0" y="{height - 16}">{_e(fmt_duration(hist.lo))}</text>'
        f'<text x="{width / 2}" y="{height - 16}" text-anchor="middle">{_e(fmt_duration(mid))}</text>'
        f'<text x="{width}" y="{height - 16}" text-anchor="end">{_e(fmt_duration(hist.hi))}</text>'
        f'<text x="{width}" y="{height - 2}" text-anchor="end">gap between connections{_e(note)}</text>'
        "</svg>"
    )


def _results_table(results: Sequence[PairScore]) -> str:
    if not results:
        return '<p class="muted">No channels met the minimum connection count.</p>'
    rows = []
    for i, r in enumerate(results, 1):
        colour = SEVERITY_COLOURS.get(r.severity, "#6c7a89")
        anchor = f"hit-{i}"
        rows.append(
            "<tr>"
            f'<td class="num">{i}</td>'
            f'<td class="num">{r.score:.1f}</td>'
            f"<td>{_score_bar(r.score, colour)}</td>"
            f"<td>{_sev_badge(r.severity)}</td>"
            f'<td class="mono"><a href="#{anchor}">{_e(r.key.src)}</a></td>'
            f'<td class="mono">{_e(_dst(r.key))}</td>'
            f'<td class="num">{r.conn_count}</td>'
            f'<td class="num">{_e(fmt_duration(r.period))}</td>'
            f'<td class="num">{min(r.jitter, 9.99) * 100:.0f}%</td>'
            f'<td class="num">{r.median_bytes:.0f}</td>'
            "</tr>"
        )
    head = "".join(
        f"<th>{h}</th>"
        for h in ("#", "Score", "", "Severity", "Source", "Destination", "Conns", "Period", "Jitter", "Bytes")
    )
    body = "".join(rows)
    return f'<div class="scroll"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def _dst(key: PairKey) -> str:
    return f"[{key.dst}]:{key.port}" if ":" in key.dst else f"{key.dst}:{key.port}"


def _hit_section(rank: int, r: PairScore, conns: Sequence[Connection], info: ReportInfo) -> str:
    gaps = F.intervals([c.ts for c in conns])
    feats = "".join(
        f"<div>{_e(name)} <b>{value:.2f}</b> {_score_bar(value * 100, '#2f6fde')}</div>"
        for name, value in r.features.items()
    )
    gap_line = ""
    if gaps:
        gap_line = (
            f" &middot; gaps min {_e(fmt_duration(min(gaps)))}, median "
            f"{_e(fmt_duration(statistics.median(gaps)))}, max {_e(fmt_duration(max(gaps)))}"
        )
    proto = conns[0].proto if conns else "?"
    return (
        f'<section class="hit" id="hit-{rank}">'
        f"<h3>#{rank} {_e(r.key.src)} &rarr; {_e(_dst(r.key))} ({_e(proto)}) {_sev_badge(r.severity)}</h3>"
        f'<div class="muted">score {r.score:.1f}/100 &middot; {r.conn_count} connections &middot; '
        f"period ~{_e(fmt_duration(r.period))} &middot; jitter {min(r.jitter, 9.99) * 100:.0f}%"
        f"{gap_line}</div>"
        f'<div class="feats">{feats}</div>'
        f"<div><b>Timeline</b></div>{timeline_svg(conns, info.window_start, info.window_end)}"
        f"<div><b>Inter-arrival histogram</b></div>{histogram_svg(gaps)}"
        "</section>"
    )


def render_html(
    results: Sequence[PairScore],
    conns_by_key: Mapping[PairKey, Sequence[Connection]],
    info: ReportInfo,
    detail_count: int = 5,
    intro_html: str | None = None,
) -> str:
    """Build the full report.

    ``results`` are the rows to show (already filtered/truncated), and
    ``conns_by_key`` must hold the time-sorted connections for at least the
    first ``detail_count`` of them. ``intro_html`` is trusted markup inserted
    verbatim (used by the GitHub Pages demo); never pass log data through it.
    """
    detail = [
        _hit_section(i, r, conns_by_key.get(r.key, []), info) for i, r in enumerate(results[:detail_count], 1)
    ]
    high = sum(1 for r in results if r.severity == "HIGH")
    stats = [
        ("Connections", f"{info.connections:,}"),
        ("Channels scored", f"{info.channels_scored:,}"),
        ("HIGH in view", str(high)),
        ("Window", f"{fmt_duration(max(0.0, info.window_end - info.window_start))}"),
    ]
    if info.skipped_lines:
        stats.append(("Skipped lines", f"{info.skipped_lines:,}"))
    stat_html = "".join(
        f'<div class="stat"><span class="muted">{_e(k)}</span><b>{_e(v)}</b></div>' for k, v in stats
    )
    detail_html = "".join(detail) or '<p class="muted">Nothing to show.</p>'
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en"><head><meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{CSP}">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta name="referrer" content="no-referrer">'
        f"<title>{_e(info.title)}</title><style>{CSS}</style></head><body><main>"
        f"<h1>{_e(info.title)}</h1>"
        f'<div class="muted">Source <span class="mono">{_e(info.source)}</span> &middot; '
        f"{_e(fmt_ts(info.window_start))} to {_e(fmt_ts(info.window_end))} UTC</div>"
        + (f'<div class="intro">{intro_html}</div>' if intro_html else "")
        + f'<div class="stats">{stat_html}</div>'
        f"<h2>Ranked channels</h2>{_results_table(results)}"
        f"<h2>Top {len(detail)} in detail</h2>{detail_html}"
        f'<footer class="muted">Generated by beaconhunter {_e(__version__)}. Scores are leads for '
        "investigation, not verdicts: check allowlisted software, then look at the host.</footer>"
        "</main></body></html>\n"
    )
