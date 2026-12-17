"""Group connections into channels and score each one for beaconing.

Final score (0-100)::

    shape    = 0.35*regularity + 0.30*periodicity + 0.20*size + 0.15*skew
    score    = 100 * shape * (0.5 + 0.5*coverage)

The four "shape" features describe *how* a channel talks; coverage describes
*how persistently* it talks. Coverage is applied as a multiplier rather than
another additive term so that a channel which is merely busy all day (e.g. a
chatty but random app) cannot score highly on persistence alone, while a
perfectly periodic channel seen only briefly is discounted by up to half.
"""

from __future__ import annotations

import statistics
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from typing import Any

from . import features as F
from .allowlist import Allowlist
from .models import Connection, PairKey

WEIGHTS: dict[str, float] = {
    "regularity": 0.35,
    "periodicity": 0.30,
    "size": 0.20,
    "skew": 0.15,
}


@dataclass
class PairScore:
    """Beaconing assessment for a single (src, dst, port) channel."""

    key: PairKey
    score: float
    conn_count: int
    first_seen: float
    last_seen: float
    period: float
    jitter: float
    median_bytes: float
    features: dict[str, float] = field(default_factory=dict)

    @property
    def severity(self) -> str:
        if self.score >= 80:
            return "HIGH"
        if self.score >= 60:
            return "MEDIUM"
        return "LOW"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data.pop("key")
        return {
            "src": self.key.src,
            "dst": self.key.dst,
            "port": self.key.port,
            "severity": self.severity,
            **{k: (round(v, 4) if isinstance(v, float) else v) for k, v in data.items() if k != "features"},
            "features": {k: round(v, 4) for k, v in self.features.items()},
        }


def group_by_pair(conns: Iterable[Connection]) -> dict[PairKey, list[Connection]]:
    """Bucket connections by channel, each bucket sorted by timestamp."""
    groups: dict[PairKey, list[Connection]] = defaultdict(list)
    for c in conns:
        groups[c.key].append(c)
    for bucket in groups.values():
        bucket.sort(key=lambda c: c.ts)
    return dict(groups)


def score_pair(
    key: PairKey,
    conns: list[Connection],
    window_start: float,
    window_end: float,
) -> PairScore:
    """Compute all features and the combined score for one channel.

    ``conns`` must be sorted by timestamp (as :func:`group_by_pair` returns them).
    """
    if not conns:
        raise ValueError(f"no connections to score for {key}")
    ts = [c.ts for c in conns]
    gaps = F.intervals(ts)
    sizes = [float(c.total_bytes) for c in conns]

    feats = {
        "regularity": F.regularity_score(gaps),
        "periodicity": F.periodicity_score(gaps),
        "size": F.size_score(sizes),
        "skew": F.skew_score(gaps),
        "coverage": F.coverage_score(ts, window_start, window_end),
    }
    shape = sum(WEIGHTS[name] * feats[name] for name in WEIGHTS)
    score = 100.0 * shape * (0.5 + 0.5 * feats["coverage"])

    period, _ = F.dominant_period(gaps) if gaps else (0.0, 0.0)
    jitter = F.robust_cv(gaps) if len(gaps) >= 2 else 0.0
    return PairScore(
        key=key,
        score=round(score, 1),
        conn_count=len(conns),
        first_seen=ts[0],
        last_seen=ts[-1],
        period=period,
        jitter=jitter if jitter != float("inf") else 99.0,
        median_bytes=statistics.median(sizes) if sizes else 0.0,
        features=feats,
    )


def score_connections(
    conns: Iterable[Connection],
    min_conns: int = 8,
    allowlist: Allowlist | None = None,
) -> list[PairScore]:
    """Score every channel with at least ``min_conns`` connections, best first.

    The observation window (used for the coverage feature) is the time span
    of the *whole* log, not of each channel, so a channel that only lives for
    ten minutes of a 24-hour capture is correctly seen as non-persistent.
    """
    conns = list(conns)
    if not conns:
        return []
    window_start = min(c.ts for c in conns)
    window_end = max(c.ts for c in conns)
    results: list[PairScore] = []
    for key, bucket in group_by_pair(conns).items():
        if len(bucket) < max(min_conns, 3):
            continue
        if allowlist is not None and allowlist.matches(key):
            continue
        results.append(score_pair(key, bucket, window_start, window_end))
    results.sort(key=lambda r: (-r.score, -r.conn_count, r.key))
    return results
