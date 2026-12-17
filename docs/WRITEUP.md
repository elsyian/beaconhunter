# Finding beacons hiding in jitter

*How beaconhunter scores command-and-control beaconing from connection metadata alone, why the obvious approach fails, and where this one fails too.*

## What beaconing is

Most implants do not hold a connection open to their operator. They sleep, wake up, make a short outbound request ("any tasks for me?"), and go back to sleep. That check-in loop is called **beaconing**. It is attractive for attackers because each check-in looks like an ordinary short HTTPS request, and it survives proxies, NAT and flaky networks.

For defenders, the loop is also the weakness. Even when the payload is encrypted and the destination is a fresh, clean-looking IP, the *timing* of the connections is produced by a `sleep()` call, and people do not browse like a `sleep()` call. A Zeek `conn.log` already records what is needed to see it: timestamp, source, destination, port and bytes for every connection.

beaconhunter groups connections into **channels**, keyed by `(source, destination, destination port)`, and computes the gaps between consecutive connections on each channel:

```text
10.0.0.23 -> 203.0.113.50:443   gaps: 58s 63s 55s 61s 49s 66s 60s ...   <- a timer
10.0.0.23 -> 203.0.113.80:443   gaps: 3s 0.4s 412s 9s 1s 1s 740s ...    <- a person or an app
```

## Why naive periodicity fails

The textbook detector computes the coefficient of variation (CV), standard deviation divided by mean, of those gaps and flags anything close to zero. A perfect timer has a CV of 0; random (Poisson) traffic has a CV of about 1.

Implant authors know this, so frameworks add **jitter**: each sleep is randomised by up to some percentage. Cobalt Strike, Sliver, Mythic agents and most others expose it as a single setting. Real networks then add a second kind of noise: a laptop lid closes, a proxy drops a request, and one check-in is missed, producing a gap two or three times the usual length.

Both hurt the mean-and-standard-deviation approach, but in different ways. On 1,000 simulated gaps from a 60 s beacon:

| Gaps | Naive CV (stdev / mean) | Robust CV (1.4826 x MAD / median) |
|---|---|---|
| no jitter | 0.000 | 0.000 |
| no jitter, 2% of gaps tripled (missed check-ins) | **0.269** | 0.000 |
| 20% jitter | 0.115 | 0.145 |
| 20% jitter, 2% of gaps tripled | **0.286** | 0.151 |
| Poisson (random) traffic | 1.026 | 1.037 |

Jitter itself is not the real problem: uniform jitter of +/-20% only moves the CV to about 0.12. The killer is the outliers. Twenty missed check-ins in a thousand more than double the naive CV, because the standard deviation squares every deviation and a 120 s gap dominates. A threshold tight enough to reject random traffic now also rejects a real beacon with a few hiccups. A second failure mode is that a single "period" estimate from the mean is dragged towards the outliers too.

## The statistics beaconhunter uses

The answer is to use statistics built from medians and quantiles, which ignore a few extreme values by construction. Every channel gets five features in `[0, 1]`.

**1. Regularity: robust CV.** Replace the mean with the median and the standard deviation with the *median absolute deviation* (MAD), scaled by 1.4826 so it estimates sigma for normal data:

```python
def robust_cv(values):
    med = statistics.median(values)
    mad = statistics.median(abs(v - med) for v in values)
    return 1.4826 * mad / med


regularity = clamp01(1 - robust_cv(gaps))
```

As the table shows, the missed check-ins barely register. The median and MAD have a 50% breakdown point: up to half the gaps can be outliers before the estimate is ruined.

**2. Skew: Bowley's quartile skewness.** Jitter is drawn uniformly, so a beacon's gaps are *symmetric* about their median. Human and application activity is strongly right-skewed: many short gaps and a long tail. Bowley skewness measures that using only quartiles, so it is bounded and outlier-proof:

```text
bowley = (Q3 + Q1 - 2*Q2) / (Q3 - Q1)       skew score = 1 - |bowley|
```

A uniform jitter scores close to 0 (perfectly symmetric); Poisson gaps score about +0.25.

**3. Periodicity: a jitter-tolerant histogram.** A spectral method would be natural, but jitter smears a beacon's frequency peak. Instead, gaps go into fine bins (5% of the median gap wide), and a window of +/-25% slides across them; the window holding the most gaps gives the dominant period `P`. The score is then the fraction of gaps "explained" by `P`:

```text
gap within +/-25% of P          -> 1.0   (a normal check-in)
gap within +/-25% of 2P or 3P   -> 0.5   (one or two missed check-ins)
anything else                   -> 0.0
```

Half credit for multiples of `P` means missed check-ins are evidence *for* periodicity rather than against it.

**4. Size consistency.** A check-in with no tasking sends the same request and gets the same answer. The robust CV of bytes per connection captures that, and because it is median-based, the occasional large tasking response does not hide the stream of identical heartbeats.

**5. Coverage.** Beacons persist. The log window is split into 24 slices and coverage is the fraction of slices in which the channel appears, discounted when there are fewer than 20 connections.

The features combine as:

```text
shape = 0.35*regularity + 0.30*periodicity + 0.20*size + 0.15*skew
score = 100 * shape * (0.5 + 0.5*coverage)
```

Coverage is a multiplier, not another term, so a channel cannot score highly just for being busy all day. It also has to look machine-timed.

## Evaluation on simulated data

beaconhunter ships a traffic simulator: office-hours web browsing in short bursts, a Poisson DNS stream, a chat client with random check-ins, genuinely periodic NTP, and a few update checks per day. Into that I planted a 60 s beacon and swept the jitter, running ten 24-hour simulations (different seeds) at each level, with NTP allowlisted:

| Jitter | Mean beacon score | Lowest beacon score | Worst rank | Highest benign score (all runs) |
|---|---|---|---|---|
| 0% | 99.4 | 99.4 | 1 | 33.1 |
| 10% | 96.4 | 95.8 | 1 | 33.1 |
| 20% | 93.8 | 93.4 | 1 | 33.1 |
| 30% | 86.8 | 86.0 | 1 | 33.1 |
| 50% | 74.0 | 73.0 | 1 | 33.1 |
| 70% | 65.4 | 63.8 | 1 | 33.1 |
| 90% | 58.2 | 56.2 | 1 | 33.1 |

The beacon ranked first in all 70 runs. Up to 30% jitter it stays in the HIGH band (80 or more). At 50% it drops to MEDIUM, and the feature breakdown shows why: regularity falls to about 0.63 and periodicity to about 0.60, while skew (about 1.00) and size (about 0.97) hold up. Symmetric jitter does not hide symmetry, and jitter on *time* does nothing to the *size* of the heartbeat.

This is simulated data, and the benign traffic is my model of an office, not a real one. The numbers show the method behaves as designed. They are not a measured false-positive rate. Tuning weights and thresholds for a real network would need labelled data.

## How attackers evade it

Knowing where a detector is blind matters as much as knowing where it works:

- **Non-uniform sleep distributions.** Drawing each sleep from an exponential distribution makes the timing statistically identical to random traffic. In the same simulation, an exponential-sleep beacon with a 60 s mean scored only about 38, barely above the benign ceiling of about 33. Only the constant payload size still stands out. The cost to the attacker is unpredictable latency.
- **Long sleeps.** A beacon that checks in every 6 hours produces 4 connections a day, below the default minimum of 8. Analysing longer windows helps, at the cost of memory.
- **Spreading across destinations.** Domain fronting, CDNs, rotating infrastructure and abuse of legitimate web services (ATT&CK T1090.004, T1102) split one logical channel across many IPs, and beaconhunter keys on destination IP. Grouping on TLS SNI or the HTTP Host header from Zeek's `ssl.log` and `http.log` is the obvious next step.
- **Blending with real periodic software.** NTP, update agents and telemetry are periodic too, so they need an allowlist. An attacker who hides behind an allowlisted destination is invisible to this tool by design.
- **Padding and working hours.** Randomising payload sizes defeats the size feature, and only beaconing during office hours reduces coverage.

None of these is free for the attacker: each one adds latency, complexity or infrastructure. That is a reasonable goal for a metadata detector. It cannot catch every implant, but it makes the cheap, default configurations stand out.

## Try it

```bash
beaconhunter simulate --jitter 0.5 -o demo.csv
beaconhunter scan demo.csv --allowlist samples/allowlist.txt --html report.html
```

The code behind every number above is in [`beaconhunter/features.py`](../beaconhunter/features.py) and [`beaconhunter/scoring.py`](../beaconhunter/scoring.py); each function's docstring explains its reasoning.
