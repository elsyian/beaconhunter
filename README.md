# beaconhunter

**Find the implant that phones home on a timer.** A zero-dependency Python CLI that scores every channel in your Zeek `conn.log` for command-and-control beaconing, even when the attacker adds jitter.

[![CI](https://github.com/elsyian/beaconhunter/actions/workflows/ci.yml/badge.svg)](https://github.com/elsyian/beaconhunter/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

```
#  SCORE              SEV   SOURCE     DESTINATION         CONNS  PERIOD  JITTER  BYTES
-  -----  ----------  ----  ---------  ------------------  -----  ------  ------  -----
1   95.7  ##########  HIGH  10.0.0.41  198.51.100.77:8443     91  15m09s      6%    786
2   93.0  #########.  HIGH  10.0.0.23  203.0.113.50:443     1439   1m00s     15%    679
3   28.3  ###.......  LOW   10.0.0.35  198.51.100.108:443      9    1.7s     29%  29127
```

---

## Why I built this

I spent several years as a consulting engineer working with network detection & response and NetFlow analytics platforms. Beacon detection was always the feature customers asked about first, and the one that was hardest to explain: the commercial tools showed a score, but not *why*.

This is my attempt to rebuild the core idea from first principles, in plain Python I can read top to bottom: take connection metadata, group it into channels, and ask "does this look like a person, or a `sleep()` loop?" It is a learning project and a hunting aid, not a replacement for a production NDR, but every number it prints can be traced back to a few lines of commented code.

## Features

- **Zeek `conn.log` support** - native TSV (columns read from the `#fields` header, so custom layouts work) and Zeek JSON logs, plus a simple CSV format.
- **Five explainable features** combined into a 0-100 score: interval regularity (robust CV), Bowley skewness, payload size consistency, time coverage, and a jitter-tolerant periodicity histogram.
- **Jitter-aware** - built on medians, MAD and quartiles, so `sleep 60 20`-style jitter and the odd missed check-in don't hide a beacon.
- **Terminal drill-down** - `beaconhunter show` draws an ASCII timeline and an inter-arrival histogram for any channel.
- **Allowlist** - suppress NTP, update servers, resolvers by IP, CIDR, `ip:port`, `*:port` or `src=`.
- **JSON output** for piping into a SIEM, `jq`, or a notebook.
- **Built-in traffic simulator** - generates a realistic day of office traffic with planted beacons, so you can demo it without real data.
- **No dependencies** - standard library only; runs anywhere with Python 3.9+.

## Quick start

```bash
git clone https://github.com/elsyian/beaconhunter.git
cd beaconhunter
pip install .            # or skip this and use `python -m beaconhunter`

# 1. Generate a day of traffic with two planted beacons
beaconhunter simulate -o demo.csv

# 2. Rank every channel
beaconhunter scan demo.csv --allowlist samples/allowlist.txt

# 3. Drill into the top hit
beaconhunter show demo.csv 10.0.0.23 203.0.113.50 --port 443
```

Against real Zeek data:

```bash
beaconhunter scan /opt/zeek/logs/current/conn.log --min-conns 20 --top 25
beaconhunter scan conn.log --json | jq '.results[] | select(.score > 80)'
```

### CLI reference

| Command | Purpose |
|---|---|
| `scan <log> [--min-conns N] [--top K] [--min-score S] [--allowlist FILE] [--allow RULE] [--json]` | Score and rank every (src, dst, port) channel |
| `show <log> <src> <dst> [--port P]` | Feature breakdown, timeline and histogram for one channel |
| `simulate [-o FILE] [--format csv\|zeek] [--hours H] [--hosts N] [--interval S] [--jitter J] [--slow-interval S] [--no-beacons]` | Generate demo traffic |

The CSV format is: `ts,src_ip,dst_ip,dst_port,proto,bytes_out,bytes_in` (epoch seconds).

## Example output

Real output from the shipped sample (`samples/sample.csv`, 24h, 6 hosts, 9,450 connections). Without an allowlist, the first thing you notice is NTP - genuinely periodic, genuinely benign:

```
$ beaconhunter scan samples/sample.csv --top 10
beaconhunter 0.4.0  |  9450 connections, 152 channels with >= 8 conns

 #  SCORE              SEV   SOURCE     DESTINATION         CONNS  PERIOD  JITTER  BYTES
--  -----  ----------  ----  ---------  ------------------  -----  ------  ------  -----
 1   97.4  ##########  HIGH  10.0.0.11  192.0.2.123:123        84  17m04s      2%     95
 2   97.2  ##########  HIGH  10.0.0.23  192.0.2.123:123        84  17m03s      1%     95
 3   96.9  ##########  HIGH  10.0.0.35  192.0.2.123:123        84  17m03s      2%     94
 4   96.4  ##########  HIGH  10.0.0.29  192.0.2.123:123        84  17m09s      1%     95
 5   95.7  ##########  HIGH  10.0.0.41  198.51.100.77:8443     91  15m09s      6%    786
 6   94.2  #########.  HIGH  10.0.0.17  192.0.2.123:123        84  17m06s      2%     95
 7   93.5  #########.  HIGH  10.0.0.41  192.0.2.123:123        85  16m57s      1%     95
 8   93.0  #########.  HIGH  10.0.0.23  203.0.113.50:443     1439   1m00s     15%    679
 9   28.3  ###.......  LOW   10.0.0.35  198.51.100.108:443      9    1.7s     29%  29127
10   27.7  ###.......  LOW   10.0.0.29  192.0.2.51:80          10    5.2s     54%  43656
```

Add the allowlist and only the two planted beacons remain above the noise floor - a gap of ~65 points:

```
$ beaconhunter scan samples/sample.csv --allowlist samples/allowlist.txt --top 8
beaconhunter 0.4.0  |  9450 connections, 140 channels with >= 8 conns

#  SCORE              SEV   SOURCE     DESTINATION         CONNS  PERIOD  JITTER  BYTES
-  -----  ----------  ----  ---------  ------------------  -----  ------  ------  -----
1   95.7  ##########  HIGH  10.0.0.41  198.51.100.77:8443     91  15m09s      6%    786
2   93.0  #########.  HIGH  10.0.0.23  203.0.113.50:443     1439   1m00s     15%    679
3   28.3  ###.......  LOW   10.0.0.35  198.51.100.108:443      9    1.7s     29%  29127
4   27.7  ###.......  LOW   10.0.0.29  192.0.2.51:80          10    5.2s     54%  43656
5   27.5  ###.......  LOW   10.0.0.23  203.0.113.80:443      609   2m09s    105%   1585
6   26.8  ###.......  LOW   10.0.0.11  203.0.113.80:443      568   1m36s    101%   1762
7   26.5  ###.......  LOW   10.0.0.35  203.0.113.80:443      539   2m53s    102%   1666
8   26.2  ###.......  LOW   10.0.0.41  192.0.2.30:443          8    3.4s     27%  30312

Drill down:  beaconhunter show samples/sample.csv 10.0.0.41 198.51.100.77 --port 8443
```

Note row 5-7: a chat client that connects ~600 times a day to the same server still scores low, because its timing is random (jitter ~100%). Volume alone is not suspicious.

Drilling into the slow beacon - 15 minutes, +/-10% jitter, and a few missed check-ins (the gaps in the timeline):

```
$ beaconhunter show samples/sample.csv 10.0.0.41 198.51.100.77
Channel   10.0.0.41 -> 198.51.100.77:8443  (tcp)
Score     95.7/100  [###################.]  HIGH
Seen      2026-03-02 00:01:57  ->  2026-03-02 23:55:55 UTC
Conns     91   period ~15m09s   jitter 6%   median bytes 786
Gaps      min 13m34s  median 15m16s  max 43m48s

Feature breakdown
  regularity    0.94  ###################.
  periodicity   0.98  ####################
  size          0.96  ###################.
  skew          0.94  ###################.
  coverage      1.00  ####################

Timeline  2026-03-02 00:00:15 .. 2026-03-02 23:59:22
  |@=@=@ ==@=@@=@==@=@=@=@=@=@=@=@=@=@=@==@=@=@=@=@=====@=@=@=@ @=@|

Inter-arrival histogram
   13m34s - 13m48s  | ########################### 10
   13m48s - 14m02s  | ########### 4
   14m02s - 14m17s  | ########### 4
   14m17s - 14m31s  | ######## 3
   14m31s - 14m46s  | ################### 7
   14m46s - 15m00s  | ##################### 8
   15m00s - 15m14s  | ######################## 9
   15m14s - 15m29s  | ################### 7
   15m29s - 15m43s  | ################ 6
   15m43s - 15m58s  | ######################################## 15
   15m58s - 16m12s  | ########### 4
   16m12s - 16m26s  | ######################## 9
           > 16m26s | (4 longer gaps not shown)
```

JSON mode (`--json`) emits the same data per channel:

```json
{
  "src": "10.0.0.41", "dst": "198.51.100.77", "port": 8443, "severity": "HIGH",
  "score": 95.7, "conn_count": 91, "period": 908.717, "jitter": 0.0593, "median_bytes": 786.0,
  "features": {"regularity": 0.9407, "periodicity": 0.9778, "size": 0.9642, "skew": 0.9438, "coverage": 1.0}
}
```

`samples/conn.log` is a 12-hour Zeek-format capture from a different seed, if you want to try the Zeek parser.

## How the scoring works

Connections are grouped into **channels** keyed by `(src, dst, dst_port)`. Channels with fewer than `--min-conns` connections (default 8) are skipped. For each channel we compute the inter-arrival times (gaps) between consecutive connections and five features, each in `[0, 1]`:

| Feature | What it measures | Why it works |
|---|---|---|
| **Regularity** | `1 - robust CV` of gaps, where robust CV = `1.4826 * MAD / median` | Timers produce tight gaps. +/-20% jitter gives CV ~0.15 (score ~0.85); human/Poisson traffic has CV ~1 (score ~0). Median/MAD ignore a few missed check-ins. |
| **Periodicity** | Fraction of gaps explained by the dominant period found with a sliding +/-25% histogram window. Gaps near 2P/3P (missed check-ins) earn half credit. | Jitter blurs the period but doesn't remove it - the histogram still has one tall cluster. Bursty traffic has none. |
| **Skew** | `1 - |Bowley skewness|` of gaps, `(Q3 + Q1 - 2*Q2) / (Q3 - Q1)` | Implant jitter is symmetric about the sleep time; human activity is right-skewed (many short gaps, long tail). Quartile-based, so robust. |
| **Size** | `1 - robust CV` of bytes per connection | Heartbeats with no tasking are near-identical in size. Median-based, so occasional tasking responses don't mask it. |
| **Coverage** | Fraction of 24 equal time slices of the whole log in which the channel appears, scaled down if it has < 20 connections | Beacons persist all day; browsing comes in a few bursts. |

These combine as:

```
shape = 0.35*regularity + 0.30*periodicity + 0.20*size + 0.15*skew
score = 100 * shape * (0.5 + 0.5*coverage)
```

Coverage is a **multiplier**, not an additive term, so a channel can't score highly just for being busy all day - it has to look machine-timed too. Scores >= 80 are `HIGH`, >= 60 `MEDIUM`, everything else `LOW`.

The implementation is in [`beaconhunter/features.py`](beaconhunter/features.py) (each function has a docstring explaining the reasoning) and [`beaconhunter/scoring.py`](beaconhunter/scoring.py).

## MITRE ATT&CK mapping

| Technique | How beaconhunter helps |
|---|---|
| [T1071 - Application Layer Protocol](https://attack.mitre.org/techniques/T1071/) (incl. .001 Web Protocols) | C2 over HTTP(S) is still periodic at the connection level, even when the payload is encrypted. |
| [T1029 - Scheduled Transfer](https://attack.mitre.org/techniques/T1029/) | Exfiltration on a fixed schedule shows up as a regular, persistent channel. |
| [T1573 - Encrypted Channel](https://attack.mitre.org/techniques/T1573/) | Detection uses only metadata (timing, sizes), so TLS doesn't blind it. |
| [T1095 - Non-Application Layer Protocol](https://attack.mitre.org/techniques/T1095/) | Works for any protocol Zeek logs, including raw TCP/UDP C2. |
| [T1571 - Non-Standard Port](https://attack.mitre.org/techniques/T1571/) | Ports are part of the channel key, so a beacon on `:8443` stands alone rather than blending with `:443` traffic. |

Tactic: [TA0011 - Command and Control](https://attack.mitre.org/tactics/TA0011/).

## Limitations

- **Keyed on destination IP.** C2 behind a CDN or domain fronting spreads across many IPs; grouping by Zeek's `ssl.log` SNI / `http.log` host would fix this (see roadmap).
- **Benign software beacons too.** NTP, AV updates, telemetry and heartbeats look exactly like C2 by timing - that's what the allowlist is for. Expect to tune it.
- **Very high jitter erodes timing features.** On simulated data a 60 s beacon scores ~86 at +/-30% jitter, ~73 (MEDIUM) at +/-50% and ~64 at +/-70% - still well above benign traffic (~30), but no longer HIGH. Non-uniform sleep distributions (e.g. exponential) would hide much better.
- **Needs enough data.** A 6-hour beacon in a 1-day log is only 4 connections. Run it over longer windows for slow beacons.
- **In-memory.** The whole log is loaded at once; fine for days of a small network, not for a month of a data centre.
- **Validated on simulated data only.** The tests and samples use generated traffic; real-world tuning of weights and thresholds would need labelled data.

## Roadmap

- [ ] Group by SNI / HTTP host / JA3 from Zeek `ssl.log` and `http.log`
- [ ] Streaming mode for very large logs
- [ ] Per-source "fan-out" view (one host beaconing to many IPs)
- [ ] Export to Sigma-style alert JSON / ECS fields
- [ ] Optional DNS-based beacon detection from `dns.log`

## Running the tests

```bash
python -m unittest discover -s tests -v
```

The test-suite uses fixed random seeds and never touches the network. It checks that planted beacons outrank all benign traffic, that beacons with up to 40% jitter and missed check-ins are still found, that random traffic scores LOW, and that Zeek TSV/JSON and CSV parsing round-trips.

## License

[MIT](LICENSE) (c) 2026 Benjamin Norris

All IP addresses in this repository are from RFC 5737 documentation ranges or RFC 1918 private space.
