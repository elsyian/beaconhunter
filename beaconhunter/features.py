"""Statistical features used to recognise beaconing.

Every ``*_score`` function returns a float in ``[0, 1]`` where 1 means
"looks exactly like a machine checking in on a timer". The helpers are pure
functions over plain lists so they are easy to test and reason about.

Why robust statistics?  Real implants add *jitter* (for example Cobalt
Strike's ``sleep 60 20`` randomises each 60 s sleep by up to 20 %) precisely
to defeat naive "standard deviation is ~0" detectors. A single missed check-in (laptop lid closed,
proxy hiccup) produces one huge interval that wrecks a mean/stdev but barely
moves a median/MAD. So the timing features below lean on medians, quartiles
and histograms rather than means.
"""

from __future__ import annotations

import bisect
import math
import statistics
from collections.abc import Sequence

# Scale factor that makes the MAD a consistent estimator of the standard
# deviation for normally distributed data.
MAD_TO_SIGMA = 1.4826

# Score used when a feature has no information either way.
NEUTRAL = 0.5


def clamp01(x: float) -> float:
    """Clamp ``x`` into the closed interval [0, 1]."""
    return 0.0 if x < 0 else 1.0 if x > 1 else x


def intervals(timestamps: Sequence[float]) -> list[float]:
    """Return the gaps between consecutive (sorted) timestamps, in seconds."""
    ts = sorted(timestamps)
    return [b - a for a, b in zip(ts, ts[1:], strict=False)]


def mad(values: Sequence[float]) -> float:
    """Median absolute deviation from the median."""
    med = statistics.median(values)
    return statistics.median(abs(v - med) for v in values)


def robust_cv(values: Sequence[float]) -> float:
    """Robust coefficient of variation: ``1.4826 * MAD / median``.

    Behaves like stdev/mean on well-behaved data but ignores a handful of
    outliers. Returns ``inf`` when the median is zero and the data varies.
    """
    if not values:
        return math.inf
    med = statistics.median(values)
    spread = MAD_TO_SIGMA * mad(values)
    if med <= 0:
        return 0.0 if spread == 0 else math.inf
    return spread / med


def regularity_score(gaps: Sequence[float]) -> float:
    """Feature 1 - inter-arrival regularity.

    A timer-driven implant produces intervals clustered tightly around its
    sleep time. We map the robust CV of the intervals to a score with
    ``1 - rcv``: a perfect beacon has rcv = 0 (score 1); a +/-20 % uniform
    jitter gives rcv ~= 0.15 (score ~0.85); a memoryless (Poisson) process
    such as human browsing has rcv ~= 1 (score ~0).
    """
    if len(gaps) < 2 or statistics.median(gaps) <= 0:
        # A median gap of zero means most connections share a timestamp: a
        # burst (parallel connections, duplicated log lines), not a timer.
        return 0.0
    return clamp01(1.0 - robust_cv(gaps))


def bowley_skewness(values: Sequence[float]) -> float:
    """Bowley (quartile) skewness: ``(Q3 + Q1 - 2*Q2) / (Q3 - Q1)``.

    Bounded to [-1, 1] and, unlike moment skewness, insensitive to outliers.
    Returns 0 when the inter-quartile range is zero (perfectly symmetric).
    """
    if len(values) < 3:
        return 0.0
    q1, q2, q3 = statistics.quantiles(values, n=4, method="inclusive")
    iqr = q3 - q1
    if iqr <= 0:
        return 0.0
    return (q3 + q1 - 2 * q2) / iqr


def skew_score(gaps: Sequence[float]) -> float:
    """Feature 2 - symmetry of the interval distribution.

    Most implants draw their jitter uniformly (either ``sleep * uniform(1-j, 1+j)``
    or ``sleep - uniform(0, j*sleep)``); a uniform distribution is symmetric
    about its median, so a beacon's intervals have Bowley skewness ~ 0. Human
    activity is heavily right-skewed: lots of short gaps, a long tail of
    long ones. Score = ``1 - |bowley|``.
    """
    if len(gaps) < 3 or statistics.median(gaps) <= 0:
        return 0.0
    return clamp01(1.0 - abs(bowley_skewness(gaps)))


def size_score(sizes: Sequence[float]) -> float:
    """Feature 3 - data-size consistency.

    A check-in that finds no tasking sends the same small request and gets
    the same small response every time. We use the robust CV of total bytes
    per connection, so the occasional large tasking/exfil response does not
    hide an otherwise identical stream of heartbeats.
    """
    if len(sizes) < 2:
        return 0.0
    if statistics.median(sizes) <= 0:
        # Mostly zero bytes usually means "unknown" (Zeek writes ``-`` for
        # unset byte counts, e.g. failed handshakes). That is no evidence
        # either way, so return a neutral score rather than a perfect one.
        return NEUTRAL
    return clamp01(1.0 - robust_cv(sizes))


def coverage_score(
    timestamps: Sequence[float],
    window_start: float,
    window_end: float,
    buckets: int = 24,
    min_conns: int = 20,
) -> float:
    """Feature 4 - connection count and duration coverage.

    Beacons are *persistent*: they keep calling home for as long as the host
    is up. We split the observation window into ``buckets`` equal slices and
    measure the fraction that contain at least one connection, then scale by
    a count factor so that a handful of connections cannot look persistent.
    A burst of browsing at 09:00 and again at 14:00 covers 2/24 of a day;
    a 15-minute beacon covers all 24.
    """
    n = len(timestamps)
    if n == 0:
        return 0.0
    span = window_end - window_start
    if span <= 0:
        return clamp01(n / min_conns)
    filled = set()
    for t in timestamps:
        idx = int((t - window_start) / span * buckets)
        filled.add(min(max(idx, 0), buckets - 1))
    fraction = len(filled) / buckets
    count_factor = clamp01(n / min_conns)
    return clamp01(fraction * count_factor)


def dominant_period(
    gaps: Sequence[float], tolerance: float = 0.25, bin_fraction: float = 0.05
) -> tuple[float, float]:
    """Find the most popular interval using a jitter-tolerant histogram.

    Intervals are dropped into fine bins (width = ``bin_fraction`` x median
    interval). We then slide a window covering +/- ``tolerance`` around each
    bin centre and pick the window holding the most intervals. Returns
    ``(period_estimate, mass_fraction)`` where the period is the median of the
    intervals inside the winning window.
    """
    positive = sorted(g for g in gaps if g > 0)
    if not positive:
        return 0.0, 0.0
    width = max(statistics.median(positive) * bin_fraction, 0.5)
    occupied_bins = sorted({int(g / width) for g in positive})

    best_centre, best_mass = 0.0, -1
    for b in occupied_bins:
        centre = (b + 0.5) * width
        lo = bisect.bisect_left(positive, centre * (1 - tolerance))
        hi = bisect.bisect_right(positive, centre * (1 + tolerance))
        mass = hi - lo
        if mass >= best_mass:  # ties go to the longer period
            best_centre, best_mass = centre, mass

    lo = bisect.bisect_left(positive, best_centre * (1 - tolerance))
    hi = bisect.bisect_right(positive, best_centre * (1 + tolerance))
    inside = positive[lo:hi]
    period = statistics.median(inside) if inside else best_centre
    return period, len(inside) / len(gaps)


def periodicity_score(gaps: Sequence[float], tolerance: float = 0.25) -> float:
    """Feature 5 - jitter-tolerant periodicity.

    Uses :func:`dominant_period` to estimate the sleep time ``P`` and then
    counts how many intervals are "explained" by it: intervals within
    +/- tolerance of P count fully, and intervals near 2P or 3P (a missed
    check-in or two) count half. Bursty or random traffic has no single
    dominant interval, so most of its gaps are unexplained.
    """
    if len(gaps) < 3:
        return 0.0
    period, _ = dominant_period(gaps, tolerance)
    if period <= 0:
        return 0.0
    explained = 0.0
    for g in gaps:
        ratio = g / period
        k = round(ratio)
        if k < 1:
            continue
        if k <= 3 and abs(ratio - k) <= tolerance:
            explained += 1.0 if k == 1 else 0.5
    return clamp01(explained / len(gaps))
