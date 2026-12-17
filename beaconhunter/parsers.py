"""Log parsers: Zeek conn.log (TSV or JSON lines) and a simple CSV format.

Every parser yields :class:`~beaconhunter.models.Connection` objects so the
scoring code never needs to know where the data came from.

Input is treated as untrusted. Each row is validated before it becomes a
``Connection``: timestamps must be finite and in a sane range, addresses must
be real IPv4/IPv6 addresses (normalised to their canonical text form), ports
must be 0-65535 and byte counts non-negative. By default a malformed row is
skipped and counted in :class:`ParseStats`; pass ``strict=True`` to fail on
the first bad row instead. Problems with the file as a whole (no Zeek
``#fields`` header, missing CSV columns, undetectable format) always raise
:class:`LogFormatError`.
"""

from __future__ import annotations

import csv
import functools
import gzip
import io
import ipaddress
import itertools
import json
import math
import re
import sys
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TextIO

from .models import Connection

CSV_FIELDS = ["ts", "src_ip", "dst_ip", "dst_port", "proto", "bytes_out", "bytes_in"]

# Zeek writes "-" for unset values and "(empty)" for empty containers.
_ZEEK_UNSET = {"-", "(empty)", ""}

# Timestamps outside [1970, 10000) cannot be rendered by ``datetime`` and are
# certainly corrupt for a connection log.
_MAX_TS = 253402300800.0

_PROTO_RE = re.compile(r"[a-z0-9_-]{1,16}")

# How many example error messages ParseStats keeps for the user.
MAX_ERROR_SAMPLES = 5


class LogFormatError(ValueError):
    """Raised when a log file (or, in strict mode, a row) cannot be understood."""


class _BadRow(ValueError):
    """Internal: one row failed validation."""


@dataclass
class ParseStats:
    """Counters filled in while parsing, so callers can report data quality."""

    parsed: int = 0
    skipped: int = 0
    errors: list[str] = field(default_factory=list)

    def record(self, lineno: int, reason: str) -> None:
        self.skipped += 1
        if len(self.errors) < MAX_ERROR_SAMPLES:
            self.errors.append(f"line {lineno}: {reason}")


def _reject(stats: ParseStats | None, strict: bool, lineno: int, reason: str) -> None:
    if strict:
        raise LogFormatError(f"line {lineno}: {reason}")
    if stats is not None:
        stats.record(lineno, reason)


# --------------------------------------------------------------------------
# Field validation
# --------------------------------------------------------------------------


def _parse_ts(value: Any) -> float:
    """Epoch seconds, or an ISO-8601 string as written by Zeek's JSON::TS_ISO8601."""
    if value is None or (isinstance(value, str) and value.strip() in _ZEEK_UNSET):
        raise _BadRow("missing timestamp")
    try:
        ts = float(value)
    except (TypeError, ValueError):
        text = str(value).strip()
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            raise _BadRow(f"bad timestamp {str(value)[:40]!r}") from None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        ts = dt.timestamp()
    if not math.isfinite(ts) or not 0 <= ts < _MAX_TS:
        raise _BadRow(f"timestamp out of range: {str(value)[:40]!r}")
    return ts


@functools.lru_cache(maxsize=65536)
def _normalise_ip(text: str) -> str:
    """Canonical text form of an IP address (cached: logs repeat addresses a lot)."""
    return str(ipaddress.ip_address(text.strip()))


def _parse_ip(value: Any, what: str) -> str:
    if not isinstance(value, str):
        raise _BadRow(f"missing {what} address")
    try:
        return _normalise_ip(value)
    except ValueError:
        raise _BadRow(f"bad {what} address {value[:45]!r}") from None


def _parse_count(value: Any, what: str, *, required: bool = False, maximum: int | None = None) -> int:
    """Non-negative integer field. Unset values are 0 unless ``required``."""
    if value is None or (isinstance(value, str) and value.strip() in _ZEEK_UNSET):
        if required:
            raise _BadRow(f"missing {what}")
        return 0
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise _BadRow(f"bad {what} {str(value)[:20]!r}") from None
    if not math.isfinite(number) or number < 0 or (maximum is not None and number > maximum):
        raise _BadRow(f"{what} out of range: {str(value)[:20]!r}")
    return int(number)


def _parse_proto(value: Any) -> str:
    if value is None:
        return "tcp"
    text = str(value).strip().lower()
    if text in _ZEEK_UNSET:
        return "tcp"
    return text if _PROTO_RE.fullmatch(text) else "unknown"


def _make_connection(
    ts: Any, src: Any, dst: Any, port: Any, proto: Any, bytes_out: Any, bytes_in: Any
) -> Connection:
    return Connection(
        ts=_parse_ts(ts),
        src=_parse_ip(src, "source"),
        dst=_parse_ip(dst, "destination"),
        port=_parse_count(port, "port", required=True, maximum=65535),
        proto=_parse_proto(proto),
        bytes_out=_parse_count(bytes_out, "bytes_out"),
        bytes_in=_parse_count(bytes_in, "bytes_in"),
    )


def _zeek_row_to_connection(row: Mapping[str, Any]) -> Connection:
    # Some JSON exporters nest the 4-tuple as {"id": {"orig_h": ...}}.
    ident = row.get("id")
    if isinstance(ident, Mapping):
        row = {**row, **{f"id.{k}": v for k, v in ident.items()}}
    return _make_connection(
        row.get("ts"),
        row.get("id.orig_h"),
        row.get("id.resp_h"),
        row.get("id.resp_p"),
        row.get("proto"),
        row.get("orig_bytes"),
        row.get("resp_bytes"),
    )


# --------------------------------------------------------------------------
# Parsers
# --------------------------------------------------------------------------


def parse_zeek_tsv(
    lines: Iterable[str], stats: ParseStats | None = None, strict: bool = False
) -> Iterator[Connection]:
    """Parse a Zeek ``conn.log`` in its native TSV format.

    The column layout is taken from the ``#fields`` header, so logs with extra
    or reordered columns (e.g. custom Zeek scripts) still parse correctly. A
    new ``#fields`` header part-way through (concatenated logs) is honoured.
    """
    fields: list[str] | None = None
    sep = "\t"
    for lineno, raw in enumerate(lines, 1):
        line = raw.rstrip("\r\n")
        if not line:
            continue
        if line.startswith("#"):
            if line.startswith("#separator"):
                parts = line.split(" ", 1)
                token = parts[1].strip() if len(parts) == 2 else ""
                sep = token.encode().decode("unicode_escape") if token.startswith("\\x") else token
                if not sep:
                    raise LogFormatError(f"line {lineno}: malformed #separator header")
            elif line.startswith("#fields"):
                fields = line.split(sep)[1:]
            continue
        if fields is None:
            raise LogFormatError("Zeek log has no #fields header")
        values = line.split(sep)
        if len(values) != len(fields):
            _reject(stats, strict, lineno, f"expected {len(fields)} columns, got {len(values)}")
            continue
        try:
            conn = _zeek_row_to_connection(dict(zip(fields, values, strict=True)))
        except _BadRow as exc:
            _reject(stats, strict, lineno, str(exc))
            continue
        if stats is not None:
            stats.parsed += 1
        yield conn


def parse_zeek_json(
    lines: Iterable[str], stats: ParseStats | None = None, strict: bool = False
) -> Iterator[Connection]:
    """Parse Zeek ``conn.log`` written with the JSON writer (one object per line)."""
    for lineno, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except (json.JSONDecodeError, RecursionError) as exc:
            msg = exc.msg if isinstance(exc, json.JSONDecodeError) else "nested too deeply"
            _reject(stats, strict, lineno, f"invalid JSON ({msg})")
            continue
        if not isinstance(obj, dict):
            _reject(stats, strict, lineno, "JSON value is not an object")
            continue
        try:
            conn = _zeek_row_to_connection(obj)
        except _BadRow as exc:
            _reject(stats, strict, lineno, str(exc))
            continue
        if stats is not None:
            stats.parsed += 1
        yield conn


def parse_csv(
    lines: Iterable[str], stats: ParseStats | None = None, strict: bool = False
) -> Iterator[Connection]:
    """Parse the simple CSV format (header: ts,src_ip,dst_ip,dst_port,proto,bytes_out,bytes_in)."""
    reader = csv.DictReader(lines)
    try:
        fieldnames = reader.fieldnames
    except csv.Error as exc:
        raise LogFormatError(f"CSV header: {exc}") from exc
    if fieldnames is None:
        return
    missing = {"ts", "src_ip", "dst_ip", "dst_port"} - {f.strip() for f in fieldnames}
    if missing:
        raise LogFormatError(f"CSV is missing required columns: {', '.join(sorted(missing))}")
    while True:
        try:
            row = next(reader)
        except StopIteration:
            return
        except csv.Error as exc:  # e.g. a field over csv.field_size_limit()
            _reject(stats, strict, reader.line_num, str(exc))
            continue
        row = {(k or "").strip(): v for k, v in row.items()}
        try:
            conn = _make_connection(
                row.get("ts"),
                row.get("src_ip"),
                row.get("dst_ip"),
                row.get("dst_port"),
                row.get("proto"),
                row.get("bytes_out"),
                row.get("bytes_in"),
            )
        except _BadRow as exc:
            _reject(stats, strict, reader.line_num, str(exc))
            continue
        if stats is not None:
            stats.parsed += 1
        yield conn


def detect_format(head: str) -> str:
    """Guess the log format from the first chunk of the file."""
    stripped = head.lstrip("﻿ \t\r\n")
    if stripped.startswith(("#separator", "#fields")):
        return "zeek"
    if stripped.startswith("{"):
        return "zeek-json"
    first_line = stripped.splitlines()[0] if stripped else ""
    if "src_ip" in first_line and "," in first_line:
        return "csv"
    if not stripped:
        raise LogFormatError("log is empty")
    raise LogFormatError("could not detect log format (expected Zeek conn.log or CSV)")


_PARSERS = {"zeek": parse_zeek_tsv, "zeek-json": parse_zeek_json, "csv": parse_csv}


def read_connections(
    stream: TextIO, fmt: str = "auto", stats: ParseStats | None = None, strict: bool = False
) -> list[Connection]:
    """Read every connection from an open text stream.

    The stream is consumed line by line; only the first few KiB are buffered
    for format detection, so the raw text of a large log is never held in
    memory all at once.
    """
    if fmt != "auto" and fmt not in _PARSERS:
        raise LogFormatError(f"unknown format: {fmt}")
    head = stream.read(4096).removeprefix("\ufeff")
    if fmt == "auto":
        fmt = detect_format(head)
    # Complete the partial last line of ``head`` before chaining the rest.
    lines = itertools.chain(io.StringIO(head + stream.readline()), stream)
    return list(_PARSERS[fmt](lines, stats, strict))


def load_log(
    path: str | Path, fmt: str = "auto", stats: ParseStats | None = None, strict: bool = False
) -> list[Connection]:
    """Load connections from a file on disk.

    ``-`` reads standard input and a ``.gz`` suffix is decompressed on the fly
    (Zeek's log rotation gzips old logs). Undecodable bytes are replaced rather
    than aborting the whole file; the affected row then fails validation.
    """
    if str(path) == "-":
        return read_connections(sys.stdin, fmt, stats, strict)
    try:
        if str(path).endswith(".gz"):
            with gzip.open(path, "rt", encoding="utf-8-sig", errors="replace", newline="") as gz:
                return read_connections(gz, fmt, stats, strict)
        with open(path, encoding="utf-8-sig", errors="replace", newline="") as fh:
            return read_connections(fh, fmt, stats, strict)
    except EOFError as exc:  # truncated .gz
        raise LogFormatError(f"{path}: compressed file is truncated") from exc
