# beaconhunter

**Find the implant that phones home on a timer.** A zero-dependency Python CLI that scores every channel in a Zeek `conn.log` (or CSV flow export) for command-and-control beaconing, using robust statistics that survive jitter and missed check-ins.

[![CI](https://github.com/elsyian/beaconhunter/actions/workflows/ci.yml/badge.svg)](https://github.com/elsyian/beaconhunter/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![type checked: mypy](https://img.shields.io/badge/type%20checked-mypy-blue)](https://mypy-lang.org/)
![coverage ≥ 95%](https://img.shields.io/badge/coverage-%E2%89%A595%25-brightgreen)

![beaconhunter scan ranking two planted beacons far above all other traffic in the shipped sample](docs/img/scan.svg)

**[Live demo](https://elsyian.github.io/beaconhunter/)** (the HTML report for the shipped sample) · **[Read the write-up: finding beacons hiding in jitter](docs/WRITEUP.md)**

---

## Why I built this

Beacon detection sounds simple: implants call home on a timer, so look for regular connections. When I tried it, the obvious approach (standard deviation of the gaps between connections) fell apart as soon as I added realistic jitter and a few missed check-ins. Real software that is genuinely periodic, such as NTP, scored higher than anything malicious.

I wanted to understand why, and to see how far I could get from first principles with nothing but connection metadata and plain Python I can read top to bottom. beaconhunter is the result: group connections into channels and ask "does this look like a person, or a `sleep()` loop?" It is a learning project and a hunting aid, not a replacement for a production detection platform, but every number it prints can be traced back to a few lines of commented code.

## Features

- **Zeek `conn.log` support**: native TSV (columns read from the `#fields` header, so custom layouts work), Zeek JSON (epoch or ISO-8601 timestamps), plus a simple CSV format. Reads `.gz` files and stdin (`-`).
- **Five explainable features** combined into a 0-100 score: interval regularity (robust CV), Bowley skewness, payload size consistency, time coverage, and a jitter-tolerant periodicity histogram.
- **Jitter-aware**: built on medians, MAD and quartiles, so jitter and the odd missed check-in don't hide a beacon.
- **Terminal drill-down**: `beaconhunter show` draws an ASCII timeline and an inter-arrival histogram for any channel.
- **HTML report**: `scan --html report.html` writes one self-contained file (inline CSS and SVG, no scripts, no external assets) with the ranked table and charts for the top hits.
- **Allowlist**: suppress NTP, update servers and resolvers by IP, CIDR, `ip:port`, `*:port`, `[IPv6]:port` or `src=`.
- **JSON output** for piping into a SIEM, `jq` or a notebook.
- **Defensive parsing**: every row is validated (timestamps, IP addresses, ports, byte counts). Malformed lines are skipped and counted, or rejected with `--strict`.
- **Built-in traffic simulator**: generates a realistic day of office traffic with planted beacons, so you can try it without real data.
- **No dependencies**: standard library only; Python 3.10+.

## Install

beaconhunter is not on PyPI yet. Install from GitHub:

```bash
pip install git+https://github.com/elsyian/beaconhunter.git
```

or from a clone (or skip installing and run `python -m beaconhunter`):

```bash
git clone https://github.com/elsyian/beaconhunter.git
cd beaconhunter
pip install .
```

## Quick start

```bash
# 1. Generate a day of traffic with two planted beacons
beaconhunter simulate -o demo.csv

# 2. Rank every channel, and write an HTML report too
beaconhunter scan demo.csv --allowlist samples/allowlist.txt --html report.html

# 3. Drill into the top hit
beaconhunter show demo.csv 10.0.0.23 203.0.113.50 --port 443
```

Against real Zeek data:

```bash
beaconhunter scan /opt/zeek/logs/current/conn.log --min-conns 20 --top 25
beaconhunter scan conn.2026-03-02.log.gz --allowlist allowlist.txt --html report.html
zcat conn.*.log.gz | beaconhunter scan - --json | jq '.results[] | select(.score > 80)'
```

## Usage

| Command | Purpose |
|---|---|
| `scan <log> [--min-conns N] [--top K] [--min-score S] [--allowlist FILE] [--allow RULE] [--json] [--html FILE] [--strict]` | Score and rank every (src, dst, port) channel |
| `show <log> <src> <dst> [--port P] [--strict]` | Feature breakdown, timeline and histogram for one channel |
| `simulate [-o FILE] [--format csv\|zeek] [--hours H] [--hosts N] [--interval S] [--jitter J] [--slow-interval S] [--slow-jitter J] [--no-beacons]` | Generate demo traffic |

`scan` and `show` accept `--format auto|zeek|zeek-json|csv` (default: auto-detect). `<log>` can be a file, a `.gz` file, or `-` for stdin.

The CSV format is `ts,src_ip,dst_ip,dst_port,proto,bytes_out,bytes_in` (epoch seconds).

If some lines can't be parsed, beaconhunter skips them, prints a warning with the first few reasons to stderr, and reports `skipped_lines` in JSON output. Use `--strict` to stop at the first bad line instead.

### Allowlist format

```text
192.0.2.123            # a single IP, any port
198.51.100.0/24        # a CIDR range, any port
192.0.2.10:443         # IP (or CIDR) on one port
*:123                  # any destination on port 123
[2001:db8::1]:443      # IPv6 with a port needs brackets
src=10.0.0.5           # ignore everything from one source (e.g. a scanner)
```

A bare `*` is rejected, because it would suppress every result.

## Example output

Real output from the shipped sample (`samples/sample.csv`, 24h, 6 hosts, 9,450 connections). Without an allowlist, the first thing you notice is NTP, which is genuinely periodic and genuinely benign:

```
$ beaconhunter scan samples/sample.csv --top 10
beaconhunter 0.5.0  |  9450 connections, 152 channels with >= 8 conns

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

Add the allowlist and only the two planted beacons remain above the noise floor, with a gap of about 65 points (screenshot at the top). In that table, rows 5-7 are a chat client that connects about 600 times a day to the same server. It still scores low because its timing is random (jitter about 100%). Volume alone is not suspicious.

Drilling into the slow beacon (15 minutes, +/-10% jitter, and a few missed check-ins, which show as gaps in the timeline):

![beaconhunter show: feature breakdown, timeline and inter-arrival histogram for the 15-minute beacon](docs/img/show.svg)

JSON mode (`--json`) emits the same data per channel:

```json
{
  "src": "10.0.0.41", "dst": "198.51.100.77", "port": 8443, "severity": "HIGH",
  "score": 95.7, "conn_count": 91, "period": 908.717, "jitter": 0.0593, "median_bytes": 786.0,
  "features": {"regularity": 0.9407, "periodicity": 0.9778, "size": 0.9642, "skew": 0.9438, "coverage": 1.0}
}
```

`samples/conn.log` is a 12-hour Zeek-format capture from a different seed, if you want to try the Zeek parser.

## How it works

Connections are grouped into **channels** keyed by `(src, dst, dst_port)`. Channels with fewer than `--min-conns` connections (default 8) are skipped. For each channel we compute the inter-arrival times (gaps) between consecutive connections and five features, each in `[0, 1]`:

| Feature | What it measures | Why it works |
|---|---|---|
| **Regularity** | `1 - robust CV` of gaps, where robust CV = `1.4826 * MAD / median` | Timers produce tight gaps. +/-20% jitter gives a robust CV of about 0.15 (score about 0.85); human or Poisson traffic is about 1 (score about 0). Median and MAD ignore a few missed check-ins. |
| **Periodicity** | Fraction of gaps explained by the dominant period found with a sliding +/-25% histogram window. Gaps near 2P/3P (missed check-ins) earn half credit. | Jitter blurs the period but doesn't remove it: the histogram still has one tall cluster. Bursty traffic has none. |
| **Skew** | `1 - abs(Bowley skewness)` of gaps, `(Q3 + Q1 - 2*Q2) / (Q3 - Q1)` | Uniformly drawn jitter is symmetric about its median; human activity is right-skewed (many short gaps, long tail). Quartile-based, so robust. |
| **Size** | `1 - robust CV` of bytes per connection | Heartbeats with no tasking are near-identical in size. Median-based, so occasional tasking responses don't mask it. All-zero (unknown) sizes score a neutral 0.5. |
| **Coverage** | Fraction of 24 equal time slices of the whole log in which the channel appears, scaled down if it has fewer than 20 connections | Beacons persist all day; browsing comes in a few bursts. |

These combine as:

```
shape = 0.35*regularity + 0.30*periodicity + 0.20*size + 0.15*skew
score = 100 * shape * (0.5 + 0.5*coverage)
```

Coverage is a **multiplier**, not an additive term, so a channel can't score highly just for being busy all day. It has to look machine-timed too. Scores of 80 or more are `HIGH`, 60 or more `MEDIUM`, and everything else `LOW`.

The implementation is in [`beaconhunter/features.py`](beaconhunter/features.py) (each function has a docstring explaining the reasoning) and [`beaconhunter/scoring.py`](beaconhunter/scoring.py). For the full story, including why mean and standard deviation fail and an evaluation across jitter levels, **[read the write-up](docs/WRITEUP.md)**.

## MITRE ATT&CK mapping

beaconhunter looks at connection *behaviour*, so it can surface these techniques when they are used for periodic check-ins. It does not identify the technique itself.

| Technique | How beaconhunter helps |
|---|---|
| [T1071 Application Layer Protocol](https://attack.mitre.org/techniques/T1071/) (incl. [.001 Web Protocols](https://attack.mitre.org/techniques/T1071/001/)) | C2 over HTTP(S) or other application protocols is still periodic at the connection level. |
| [T1573 Encrypted Channel](https://attack.mitre.org/techniques/T1573/) | Only metadata (timing, sizes) is used, so TLS does not blind it. |
| [T1095 Non-Application Layer Protocol](https://attack.mitre.org/techniques/T1095/) | Channels are built from any TCP, UDP or ICMP flow that Zeek records, not only HTTP. |
| [T1029 Scheduled Transfer](https://attack.mitre.org/techniques/T1029/) | Exfiltration on a fixed schedule appears as a regular, persistent channel (Exfiltration tactic). |

Tactic: [TA0011 Command and Control](https://attack.mitre.org/tactics/TA0011/).

**Known blind spots**: [T1090.004 Domain Fronting](https://attack.mitre.org/techniques/T1090/004/), [T1102 Web Service](https://attack.mitre.org/techniques/T1102/) and [T1568 Dynamic Resolution](https://attack.mitre.org/techniques/T1568/) spread one logical channel across many IPs or shared infrastructure, which a destination-IP key cannot follow.

## Limitations

- **Keyed on destination IP.** C2 behind a CDN or domain fronting spreads across many IPs. Grouping by Zeek's `ssl.log` SNI or `http.log` host would fix this (see the roadmap).
- **Benign software beacons too.** NTP, AV updates, telemetry and heartbeats look exactly like C2 by timing. That's what the allowlist is for; expect to tune it.
- **Very high jitter erodes timing features.** On simulated data a 60 s beacon averages about 87 at +/-30% jitter, about 74 (MEDIUM) at +/-50% and about 65 at +/-70%. That is still well above benign traffic (about 33 at most), but no longer HIGH. Non-uniform sleep distributions hide much better: an exponential-sleep beacon scores about 38.
- **Needs enough data.** A 6-hour beacon in a 1-day log is only 4 connections. Run it over longer windows for slow beacons.
- **In-memory.** Input is streamed line by line, but all parsed connections are held in memory. That is fine for days of a small network, not for a month of a data centre.
- **Validated on simulated data only.** The tests and samples use generated traffic; real-world tuning of weights and thresholds would need labelled data.

## Roadmap

- [ ] Group by SNI / HTTP host / JA3 from Zeek `ssl.log` and `http.log`
- [ ] Streaming mode for very large logs
- [ ] Per-source "fan-out" view (one host beaconing to many IPs)
- [ ] Export to Sigma-style alert JSON / ECS fields
- [ ] Optional DNS-based beacon detection from `dns.log`

## Contributing

Issues and pull requests are welcome; please use the issue templates and **never attach real network logs**. Reproduce problems with `beaconhunter simulate` or a few anonymised lines instead.

Development setup:

```bash
pip install -e . ruff mypy coverage
python -m ruff check . && python -m ruff format --check .
python -m mypy
python -m coverage run -m unittest discover -s tests && python -m coverage report
python scripts/build_site.py   # builds the Pages demo into site/
```

The test suite uses fixed random seeds and never touches the network. It checks that planted beacons outrank all benign traffic, that beacons with up to 40% jitter and missed check-ins are still found, that random traffic scores LOW, that Zeek TSV/JSON and CSV parsing round-trips, that malformed and hostile input is rejected cleanly, and that the HTML report escapes everything it renders. CI runs lint, type checks, tests on Python 3.10 and 3.12 with a 95% coverage floor, and a package build.

## Security

See [SECURITY.md](SECURITY.md). Please report vulnerabilities privately through GitHub's private vulnerability reporting, not in public issues.

## Releasing

Releases are built and published by [`.github/workflows/release.yml`](.github/workflows/release.yml) when a `v*` tag is pushed:

1. Update `__version__` in `beaconhunter/__init__.py` and add a `CHANGELOG.md` entry.
2. Tag and push: `git tag v0.5.0 && git push origin v0.5.0`.
3. The workflow checks the tag matches the version, builds the sdist and wheel, runs `twine check`, creates a GitHub Release with the files attached, and publishes to PyPI.

PyPI publishing uses [trusted publishing](https://docs.pypi.org/trusted-publishers/), so no API token is stored in the repository. Before the first release, the owner must configure a trusted publisher on pypi.org for project `beaconhunter`, repository `elsyian/beaconhunter`, workflow `release.yml` and environment `pypi`, and create a `pypi` environment in the GitHub repository settings.

## License

[MIT](LICENSE) (c) 2026 Benjamin Norris

All IP addresses in this repository are from RFC 5737 documentation ranges or RFC 1918 private space.
