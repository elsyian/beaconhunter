"""Plain-text rendering: results table, ASCII timeline and interval histogram."""

from __future__ import annotations

import statistics
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone

from . import features as F
from .models import Connection
from .scoring import PairScore

# Density ramp for the timeline, from empty to busiest.
RAMP = " .:-=+*#%@"


def fmt_duration(seconds: float) -> str:
    """Human-friendly duration: 45s, 15m00s, 2h05m."""
    seconds = float(seconds)
    if seconds < 10:
        return f"{seconds:.1f}s"
    if round(seconds) < 60:
        return f"{seconds:.0f}s"
    if seconds < 3600:
        m, s = divmod(int(round(seconds)), 60)
        return f"{m}m{s:02d}s"
    h, rem = divmod(int(round(seconds)), 3600)
    return f"{h}h{rem // 60:02d}m"


def fmt_ts(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def score_bar(score: float, width: int = 10) -> str:
    filled = int(round(score / 100 * width))
    return "#" * filled + "." * (width - filled)


def results_table(results: Sequence[PairScore]) -> str:
    """Render ranked results as an aligned text table."""
    if not results:
        return "No channels met the minimum connection count."
    headers = ["#", "SCORE", "", "SEV", "SOURCE", "DESTINATION", "CONNS", "PERIOD", "JITTER", "BYTES"]
    rows: list[list[str]] = []
    for i, r in enumerate(results, 1):
        rows.append(
            [
                str(i),
                f"{r.score:5.1f}",
                score_bar(r.score),
                r.severity,
                r.key.src,
                f"{r.key.dst}:{r.key.port}",
                str(r.conn_count),
                fmt_duration(r.period),
                f"{min(r.jitter, 9.99) * 100:.0f}%",
                f"{r.median_bytes:.0f}",
            ]
        )
    widths = [max(len(h), *(len(row[i]) for row in rows)) for i, h in enumerate(headers)]
    right = {0, 1, 6, 7, 8, 9}

    def line(cells: Sequence[str]) -> str:
        return "  ".join(
            c.rjust(w) if i in right else c.ljust(w)
            for i, (c, w) in enumerate(zip(cells, widths, strict=False))
        ).rstrip()

    out = [line(headers), line(["-" * w for w in widths])]
    out.extend(line(row) for row in rows)
    return "\n".join(out)


def timeline(conns: Sequence[Connection], start: float, end: float, width: int = 64) -> str:
    """One-line density strip of when connections happened across the window."""
    counts = timeline_counts(conns, start, end, width)
    peak = max(counts) or 1
    strip = "".join(RAMP[0] if n == 0 else RAMP[max(1, round(n / peak * (len(RAMP) - 1)))] for n in counts)
    return "|" + strip + "|"


@dataclass(frozen=True)
class Histogram:
    """Equal-width bins of inter-arrival times between ``lo`` and ``hi``."""

    lo: float
    hi: float
    step: float
    counts: list[int]
    overflow: int  # gaps longer than ``hi`` (not binned)


def histogram_bins(gaps: Sequence[float], bins: int = 12) -> Histogram | None:
    """Bin gaps for display, clipping the range at the 95th percentile.

    Clipping means one long outage does not squash every other bar into the
    first bucket; the clipped gaps are reported as ``overflow``.
    """
    if not gaps:
        return None
    data = sorted(gaps)
    lo = data[0]
    hi = data[min(len(data) - 1, int(len(data) * 0.95))]
    if hi <= lo:
        hi = lo + 1.0
    step = (hi - lo) / bins
    counts = [0] * bins
    overflow = 0
    for g in data:
        if g > hi:
            overflow += 1
            continue
        counts[min(int((g - lo) / step), bins - 1)] += 1
    return Histogram(lo, hi, step, counts, overflow)


def timeline_counts(conns: Sequence[Connection], start: float, end: float, width: int) -> list[int]:
    """Connections per equal time slice of ``[start, end]``."""
    if end <= start:
        end = start + 1
    counts = [0] * width
    for c in conns:
        idx = int((c.ts - start) / (end - start) * width)
        counts[min(max(idx, 0), width - 1)] += 1
    return counts


def interval_histogram(gaps: Sequence[float], bins: int = 12, width: int = 40) -> str:
    """Horizontal-bar text histogram of inter-arrival times."""
    hist = histogram_bins(gaps, bins)
    if hist is None:
        return "(not enough connections for a histogram)"
    peak = max(hist.counts) or 1
    lines = []
    for i, n in enumerate(hist.counts):
        a, b = hist.lo + i * hist.step, hist.lo + (i + 1) * hist.step
        label = f"{fmt_duration(a):>7} - {fmt_duration(b):<7}"
        bar = "#" * max(1 if n else 0, round(n / peak * width))
        lines.append(f"  {label} | {bar} {n}")
    if hist.overflow:
        lines.append(f"  {'> ' + fmt_duration(hist.hi):>17} | ({hist.overflow} longer gaps not shown)")
    return "\n".join(lines)


def detail_report(
    result: PairScore, conns: Sequence[Connection], window_start: float, window_end: float
) -> str:
    """Full drill-down for one channel, used by ``beaconhunter show``."""
    gaps = F.intervals([c.ts for c in conns])
    out = [
        f"Channel   {result.key}  ({conns[0].proto})",
        f"Score     {result.score:.1f}/100  [{score_bar(result.score, 20)}]  {result.severity}",
        f"Seen      {fmt_ts(result.first_seen)}  ->  {fmt_ts(result.last_seen)} UTC",
        f"Conns     {result.conn_count}   period ~{fmt_duration(result.period)}   "
        f"jitter {min(result.jitter, 9.99) * 100:.0f}%   median bytes {result.median_bytes:.0f}",
    ]
    if gaps:
        out.append(
            f"Gaps      min {fmt_duration(min(gaps))}  median {fmt_duration(statistics.median(gaps))}  "
            f"max {fmt_duration(max(gaps))}"
        )
    out.append("")
    out.append("Feature breakdown")
    for name, value in result.features.items():
        out.append(f"  {name:<12} {value:5.2f}  {score_bar(value * 100, 20)}")
    out.append("")
    out.append(f"Timeline  {fmt_ts(window_start)} .. {fmt_ts(window_end)}")
    out.append("  " + timeline(conns, window_start, window_end))
    out.append("")
    out.append("Inter-arrival histogram")
    out.append(interval_histogram(gaps))
    return "\n".join(out)
