"""Simulated traffic generator so anyone can demo beaconhunter without a SOC.

Produces a day (by default) of plausible small-office traffic from several
hosts and plants C2 beacons inside it. All addresses are from the RFC 5737
documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) or
RFC 1918 private space, so nothing here points at a real system.

Benign behaviour modelled:

* **Web browsing** - office-hours sessions; each session hits a handful of
  sites in short bursts with log-normal response sizes.
* **DNS** - a Poisson process to the internal resolver, busier by day.
* **Chat / sync client** - random (memoryless) check-ins all day long.
* **NTP** - genuinely periodic, which is why the allowlist exists.
* **Update checks** - a few connections a day (below the scan threshold).

Malicious behaviour planted:

* A fast beacon (default 60 s +/- 20 % jitter) with near-constant sizes and
  the occasional larger "tasking" response.
* A slow beacon (default 15 min +/- 10 %) that occasionally misses a check-in.
"""

from __future__ import annotations

import csv
import math
import random
import string
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import TextIO

from .models import Connection
from .parsers import CSV_FIELDS

DEFAULT_START = datetime(2026, 3, 2, 0, 0, tzinfo=timezone.utc).timestamp()

DNS_SERVER = "10.0.0.2"
NTP_SERVER = "192.0.2.123"
UPDATE_SERVER = "198.51.100.20"
CHAT_SERVER = "203.0.113.80"
# host_ips() hands out 10.0.0.11, .17, .23, ... so this keeps them inside the /24.
MAX_HOSTS = 40
WEB_POOL = [f"192.0.2.{n}" for n in range(30, 60)] + [f"198.51.100.{n}" for n in range(100, 115)]


@dataclass
class BeaconSpec:
    """Parameters of one planted beacon."""

    src: str
    dst: str
    port: int
    interval: float
    jitter: float = 0.0
    bytes_out: int = 420
    bytes_in: int = 260
    miss_rate: float = 0.0
    task_rate: float = 0.02
    proto: str = "tcp"

    def __post_init__(self) -> None:
        # A zero/negative interval or jitter >= 100% would make gen_beacon loop
        # forever (or go backwards in time), so reject them up front.
        if not (self.interval > 0 and math.isfinite(self.interval)):
            raise ValueError(f"beacon interval must be a positive number, got {self.interval}")
        if not 0 <= self.jitter < 1:
            raise ValueError(f"beacon jitter must be in [0, 1), got {self.jitter}")
        for name in ("miss_rate", "task_rate"):
            if not 0 <= getattr(self, name) < 1:
                raise ValueError(f"beacon {name} must be in [0, 1), got {getattr(self, name)}")
        if self.bytes_out < 1 or self.bytes_in < 1:
            raise ValueError("beacon byte sizes must be positive")


def default_beacons(
    interval: float = 60.0, jitter: float = 0.2, slow_interval: float = 900.0, slow_jitter: float = 0.1
) -> list[BeaconSpec]:
    """The two beacons planted in the shipped sample."""
    return [
        BeaconSpec("10.0.0.23", "203.0.113.50", 443, interval, jitter),
        BeaconSpec(
            "10.0.0.41",
            "198.51.100.77",
            8443,
            slow_interval,
            slow_jitter,
            bytes_out=610,
            bytes_in=180,
            miss_rate=0.05,
        ),
    ]


def host_ips(n: int) -> list[str]:
    """Internal client addresses; with n=6 these include .23 and .41."""
    if not 1 <= n <= MAX_HOSTS:
        raise ValueError(f"hosts must be between 1 and {MAX_HOSTS}, got {n}")
    return [f"10.0.0.{11 + 6 * i}" for i in range(n)]


def _jittered_size(rng: random.Random, base: int, spread: float = 0.04) -> int:
    return max(1, int(rng.gauss(base, base * spread)))


def gen_beacon(rng: random.Random, spec: BeaconSpec, start: float, end: float) -> list[Connection]:
    """Timer-driven check-ins: sleep * uniform(1-j, 1+j), with optional misses."""
    out: list[Connection] = []
    t = start + rng.uniform(0, spec.interval)
    while t < end:
        if rng.random() >= spec.miss_rate:
            tasked = rng.random() < spec.task_rate
            out.append(
                Connection(
                    ts=round(t, 6),
                    src=spec.src,
                    dst=spec.dst,
                    port=spec.port,
                    proto=spec.proto,
                    bytes_out=_jittered_size(rng, spec.bytes_out),
                    bytes_in=_jittered_size(rng, spec.bytes_in) * (rng.randint(20, 200) if tasked else 1),
                )
            )
        t += spec.interval * rng.uniform(1 - spec.jitter, 1 + spec.jitter)
    return out


def gen_poisson(
    rng: random.Random,
    src: str,
    dst: str,
    port: int,
    proto: str,
    start: float,
    end: float,
    mean_gap_fn: Callable[[float], float],
    out_size: int,
    in_size: int,
) -> list[Connection]:
    """Memoryless traffic whose mean gap may depend on time of day."""
    out: list[Connection] = []
    t = start
    while True:
        t += rng.expovariate(1.0 / mean_gap_fn(t))
        if t >= end:
            return out
        out.append(
            Connection(
                ts=round(t, 6),
                src=src,
                dst=dst,
                port=port,
                proto=proto,
                bytes_out=int(rng.lognormvariate(math.log(out_size), 0.6)),
                bytes_in=int(rng.lognormvariate(math.log(in_size), 0.9)),
            )
        )


def _hour(ts: float) -> int:
    return datetime.fromtimestamp(ts, tz=timezone.utc).hour


def gen_browsing(rng: random.Random, src: str, start: float, end: float) -> list[Connection]:
    """Office-hours browsing sessions made of short bursts to several sites."""
    out: list[Connection] = []
    day = start - (start % 86400)  # midnight UTC of the first day
    while day < end:
        for _ in range(rng.randint(5, 12)):
            session = day + rng.uniform(8, 18) * 3600
            if not start <= session < end:
                continue
            for site in rng.sample(WEB_POOL, rng.randint(2, 6)):
                t = session + rng.uniform(0, 300)
                for _ in range(rng.randint(2, 25)):
                    t += rng.expovariate(1 / 1.5)
                    out.append(
                        Connection(
                            ts=round(t, 6),
                            src=src,
                            dst=site,
                            port=rng.choice((443, 443, 443, 80)),
                            proto="tcp",
                            bytes_out=int(rng.lognormvariate(math.log(900), 0.7)),
                            bytes_in=int(rng.lognormvariate(math.log(40_000), 1.4)),
                        )
                    )
        day += 86400
    return out


def simulate(
    hours: float = 24.0,
    hosts: int = 6,
    seed: int = 1337,
    start: float = DEFAULT_START,
    beacons: Sequence[BeaconSpec] | None = None,
) -> list[Connection]:
    """Generate benign traffic plus the given beacons, sorted by time."""
    if not (hours > 0 and math.isfinite(hours)):
        raise ValueError(f"hours must be a positive number, got {hours}")
    if not (math.isfinite(start) and 0 <= start < 253402300800 - hours * 3600):
        raise ValueError(f"start must be a Unix timestamp, got {start}")
    rng = random.Random(seed)
    end = start + hours * 3600
    beacons = default_beacons() if beacons is None else beacons
    conns: list[Connection] = []
    for i, src in enumerate(host_ips(hosts)):
        conns += gen_browsing(rng, src, start, end)
        conns += gen_poisson(
            rng,
            src,
            DNS_SERVER,
            53,
            "udp",
            start,
            end,
            lambda t: 90.0 if 8 <= _hour(t) < 18 else 600.0,
            70,
            140,
        )
        # NTP: every 1024 s with tiny drift - periodic but benign.
        conns += gen_beacon(
            rng, BeaconSpec(src, NTP_SERVER, 123, 1024, 0.02, 48, 48, task_rate=0, proto="udp"), start, end
        )
        # A few update checks a day, well below --min-conns.
        conns += gen_beacon(
            rng, BeaconSpec(src, UPDATE_SERVER, 443, 4 * 3600, 0.3, 1500, 9000, task_rate=0), start, end
        )
        if i % 2 == 0:
            conns += gen_poisson(rng, src, CHAT_SERVER, 443, "tcp", start, end, lambda t: 150.0, 600, 900)
    for spec in beacons:
        conns += gen_beacon(rng, spec, start, end)
    conns.sort(key=lambda c: (c.ts, c.src, c.dst))
    return conns


def write_csv(conns: Sequence[Connection], fh: TextIO) -> None:
    """Write connections in beaconhunter's simple CSV format."""
    w = csv.writer(fh, lineterminator="\n")
    w.writerow(CSV_FIELDS)
    for c in conns:
        w.writerow([f"{c.ts:.6f}", c.src, c.dst, c.port, c.proto, c.bytes_out, c.bytes_in])


def write_zeek(conns: Sequence[Connection], fh: TextIO, seed: int = 0) -> None:
    """Write connections as a minimal but valid Zeek conn.log (TSV)."""
    rng = random.Random(seed)
    alphabet = string.ascii_letters + string.digits
    fields = [
        "ts",
        "uid",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "proto",
        "service",
        "duration",
        "orig_bytes",
        "resp_bytes",
        "conn_state",
    ]
    types = [
        "time",
        "string",
        "addr",
        "port",
        "addr",
        "port",
        "enum",
        "string",
        "interval",
        "count",
        "count",
        "string",
    ]
    fh.write("#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n")

    def stamp(ts: float) -> str:
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d-%H-%M-%S")

    first = conns[0].ts if conns else DEFAULT_START
    last = conns[-1].ts if conns else DEFAULT_START
    fh.write("#path\tconn\n#open\t" + stamp(first) + "\n")
    fh.write("#fields\t" + "\t".join(fields) + "\n")
    fh.write("#types\t" + "\t".join(types) + "\n")
    services = {53: "dns", 80: "http", 123: "ntp", 443: "ssl", 8443: "ssl"}
    for c in conns:
        uid = "C" + "".join(rng.choice(alphabet) for _ in range(17))
        row = [
            f"{c.ts:.6f}",
            uid,
            c.src,
            str(rng.randint(49152, 65535)),
            c.dst,
            str(c.port),
            c.proto,
            services.get(c.port, "-"),
            f"{rng.uniform(0.01, 2.0):.6f}",
            str(c.bytes_out),
            str(c.bytes_in),
            "SF",
        ]
        fh.write("\t".join(row) + "\n")
    fh.write("#close\t" + stamp(last) + "\n")
