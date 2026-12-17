"""Command-line interface: ``beaconhunter scan | show | simulate``."""

from __future__ import annotations

import argparse
import ipaddress
import json
import math
import sys
from typing import TextIO

from . import __version__
from .allowlist import Allowlist
from .htmlreport import ReportInfo, render_html
from .models import Connection
from .parsers import LogFormatError, ParseStats, load_log
from .render import detail_report, results_table
from .scoring import PairScore, group_by_pair, score_connections, score_pair
from .simulate import DEFAULT_START, MAX_HOSTS, default_beacons, simulate, write_csv, write_zeek


def _load_allowlist(args: argparse.Namespace) -> Allowlist | None:
    al = Allowlist()
    if getattr(args, "allowlist", None):
        al = Allowlist.from_file(args.allowlist)
    for entry in getattr(args, "allow", None) or []:
        al.add(entry)
    return al if len(al) else None


# How many top channels get charts in the HTML report.
HTML_DETAIL = 5


def _load(args: argparse.Namespace) -> tuple[list[Connection], ParseStats]:
    """Load the log and warn (on stderr) about any rows that were skipped."""
    stats = ParseStats()
    conns = load_log(args.log, args.format, stats=stats, strict=args.strict)
    if stats.skipped:
        print(
            f"beaconhunter: warning: skipped {stats.skipped} malformed line(s) "
            f"(first: {stats.errors[0]}); use --strict to fail instead",
            file=sys.stderr,
        )
    return conns, stats


def _shell_arg(text: str) -> str:
    """Quote a path for the copy-paste drill-down hint if it contains spaces."""
    return f'"{text}"' if any(c.isspace() for c in text) else text


def _write_html(
    args: argparse.Namespace,
    conns: list[Connection],
    results: list[PairScore],
    shown: list[PairScore],
    stats: ParseStats,
) -> None:
    detail_keys = {r.key for r in shown[:HTML_DETAIL]}
    by_key = group_by_pair(c for c in conns if c.key in detail_keys)
    info = ReportInfo(
        source=str(args.log),
        connections=len(conns),
        channels_scored=len(results),
        window_start=min((c.ts for c in conns), default=0.0),
        window_end=max((c.ts for c in conns), default=0.0),
        skipped_lines=stats.skipped,
    )
    with open(args.html, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(render_html(shown, by_key, info, detail_count=HTML_DETAIL))
    print(f"beaconhunter: wrote HTML report to {args.html}", file=sys.stderr)


def cmd_scan(args: argparse.Namespace) -> int:
    conns, stats = _load(args)
    results = score_connections(conns, min_conns=args.min_conns, allowlist=_load_allowlist(args))
    shown = [r for r in results if r.score >= args.min_score][: args.top]
    if args.html:
        _write_html(args, conns, results, shown, stats)
    if args.json:
        payload = {
            "log": str(args.log),
            "connections": len(conns),
            "skipped_lines": stats.skipped,
            "channels_scored": len(results),
            "results": [r.to_dict() for r in shown],
        }
        print(json.dumps(payload, indent=2))
        return 0
    print(
        f"beaconhunter {__version__}  |  {len(conns)} connections, "
        f"{len(results)} channels with >= {args.min_conns} conns\n"
    )
    print(results_table(shown))
    if shown and shown[0].score >= 60:
        top = shown[0].key
        print(
            f"\nDrill down:  beaconhunter show {_shell_arg(str(args.log))} "
            f"{top.src} {top.dst} --port {top.port}"
        )
    return 0


def _normalise_host(text: str) -> str:
    """Accept the same address in any spelling the parser might have normalised."""
    try:
        return str(ipaddress.ip_address(text.strip()))
    except ValueError:
        raise ValueError(f"not an IP address: {text!r}") from None


def cmd_show(args: argparse.Namespace) -> int:
    src, dst = _normalise_host(args.src), _normalise_host(args.dst)
    conns, _ = _load(args)
    if not conns:
        print("log is empty", file=sys.stderr)
        return 1
    start, end = min(c.ts for c in conns), max(c.ts for c in conns)
    groups = group_by_pair(c for c in conns if c.src == src and c.dst == dst)
    if args.port is not None:
        groups = {k: v for k, v in groups.items() if k.port == args.port}
    if not groups:
        print(
            f"no connections from {args.src} to {args.dst}"
            + (f" on port {args.port}" if args.port is not None else ""),
            file=sys.stderr,
        )
        return 1
    scored = [score_pair(k, v, start, end) for k, v in groups.items() if len(v) >= 2]
    if not scored:
        print("fewer than 2 connections on this channel - nothing to analyse", file=sys.stderr)
        return 1
    best = max(scored, key=lambda r: r.score)
    print(detail_report(best, groups[best.key], start, end))
    others = sorted(r.key.port for r in scored if r is not best)
    if others:
        print(f"\nOther ports between these hosts: {', '.join(map(str, others))} (use --port)")
    return 0


def _write_sim(conns: list[Connection], out: TextIO, args: argparse.Namespace) -> None:
    if args.format == "zeek":
        write_zeek(conns, out, seed=args.seed)
    else:
        write_csv(conns, out)


def cmd_simulate(args: argparse.Namespace) -> int:
    beacons = (
        []
        if args.no_beacons
        else default_beacons(args.interval, args.jitter, args.slow_interval, args.slow_jitter)
    )
    conns = simulate(hours=args.hours, hosts=args.hosts, seed=args.seed, start=args.start, beacons=beacons)
    if args.output == "-":
        _write_sim(conns, sys.stdout, args)
    else:
        with open(args.output, "w", encoding="utf-8", newline="") as fh:
            _write_sim(conns, fh, args)
    if args.output != "-":
        print(
            f"wrote {len(conns)} connections from {args.hosts} hosts over {args.hours:g}h to {args.output}",
            file=sys.stderr,
        )
        for b in beacons:
            print(
                f"  planted beacon: {b.src} -> {b.dst}:{b.port} every {b.interval:g}s "
                f"+/- {b.jitter * 100:.0f}%",
                file=sys.stderr,
            )
    return 0


def _positive_int(text: str) -> int:
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError(f"must be a positive integer, got {text}")
    return value


def _port(text: str) -> int:
    value = int(text)
    if not 0 <= value <= 65535:
        raise argparse.ArgumentTypeError(f"port must be 0-65535, got {text}")
    return value


def _positive_float(text: str) -> float:
    value = float(text)
    if not (value > 0 and math.isfinite(value)):
        raise argparse.ArgumentTypeError(f"must be a positive number, got {text}")
    return value


def _fraction(text: str) -> float:
    value = float(text)
    if not 0 <= value < 1:
        raise argparse.ArgumentTypeError(f"must be in [0, 1), got {text}")
    return value


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="beaconhunter",
        description="Find command-and-control beaconing in Zeek conn.log / CSV connection logs.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    fmt_help = "input format (default: auto-detect)"
    fmts = ["auto", "zeek", "zeek-json", "csv"]

    s = sub.add_parser("scan", help="score every channel in a log and rank suspects")
    s.add_argument("log", help="Zeek conn.log or CSV file")
    s.add_argument("--format", choices=fmts, default="auto", help=fmt_help)
    s.add_argument(
        "--min-conns",
        type=_positive_int,
        default=8,
        metavar="N",
        help="ignore channels with fewer connections (default: 8)",
    )
    s.add_argument(
        "--top", type=_positive_int, default=15, metavar="K", help="show the top K channels (default: 15)"
    )
    s.add_argument("--min-score", type=float, default=0.0, help="hide results scoring below this")
    s.add_argument("--allowlist", metavar="FILE", help="file of known-good destinations to suppress")
    s.add_argument(
        "--allow",
        action="append",
        metavar="RULE",
        help="extra allowlist rule, e.g. '*:123' or '192.0.2.0/24' (repeatable)",
    )
    s.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    s.add_argument(
        "--html",
        metavar="FILE",
        help=f"also write a self-contained HTML report (table + charts for the top {HTML_DETAIL})",
    )
    s.add_argument(
        "--strict", action="store_true", help="fail on the first malformed line instead of skipping it"
    )
    s.set_defaults(func=cmd_scan)

    sh = sub.add_parser("show", help="drill into one src -> dst channel with ASCII charts")
    sh.add_argument("log")
    sh.add_argument("src")
    sh.add_argument("dst")
    sh.add_argument("--port", type=_port, help="destination port (default: highest-scoring port)")
    sh.add_argument("--format", choices=fmts, default="auto", help=fmt_help)
    sh.add_argument(
        "--strict", action="store_true", help="fail on the first malformed line instead of skipping it"
    )
    sh.set_defaults(func=cmd_show)

    sim = sub.add_parser("simulate", help="generate demo traffic with planted beacons")
    sim.add_argument("-o", "--output", default="-", help="output file (default: stdout)")
    sim.add_argument("--format", choices=["csv", "zeek"], default="csv")
    sim.add_argument("--hours", type=_positive_float, default=24.0)
    sim.add_argument(
        "--hosts", type=_positive_int, default=6, help=f"internal hosts, 1-{MAX_HOSTS} (default: 6)"
    )
    sim.add_argument("--seed", type=int, default=1337)
    sim.add_argument("--start", type=float, default=DEFAULT_START, help="start time (unix epoch)")
    sim.add_argument("--interval", type=_positive_float, default=60.0, help="fast beacon sleep in seconds")
    sim.add_argument("--jitter", type=_fraction, default=0.2, help="fast beacon jitter fraction (0.2 = 20%%)")
    sim.add_argument(
        "--slow-interval", type=_positive_float, default=900.0, help="slow beacon sleep in seconds"
    )
    sim.add_argument("--slow-jitter", type=_fraction, default=0.1, help="slow beacon jitter fraction")
    sim.add_argument("--no-beacons", action="store_true", help="benign traffic only")
    sim.set_defaults(func=cmd_simulate)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        status: int = args.func(args)
        return status
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:  # e.g. piped into `head`
        return 0
    except (OSError, LogFormatError, ValueError) as exc:
        print(f"beaconhunter: error: {exc}", file=sys.stderr)
        return 2
