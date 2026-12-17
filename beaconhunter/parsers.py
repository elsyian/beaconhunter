"""Log parsers: Zeek conn.log (TSV or JSON lines) and a simple CSV format.

Every parser yields :class:`~beaconhunter.models.Connection` objects so the
scoring code never needs to know where the data came from.
"""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Iterable, Iterator, List, Optional, TextIO, Union

from .models import Connection

CSV_FIELDS = ["ts", "src_ip", "dst_ip", "dst_port", "proto", "bytes_out", "bytes_in"]

# Zeek writes "-" for unset values and "(empty)" for empty containers.
_ZEEK_UNSET = {"-", "(empty)", ""}


class LogFormatError(ValueError):
    """Raised when a log file cannot be understood."""


def _to_int(value: Optional[str]) -> int:
    if value is None or value in _ZEEK_UNSET:
        return 0
    try:
        return int(float(value))
    except ValueError:
        return 0


def parse_zeek_tsv(lines: Iterable[str]) -> Iterator[Connection]:
    """Parse a Zeek ``conn.log`` in its native TSV format.

    The column layout is taken from the ``#fields`` header, so logs with extra
    or reordered columns (e.g. custom Zeek scripts) still parse correctly.
    """
    fields: Optional[List[str]] = None
    sep = "\t"
    for raw in lines:
        line = raw.rstrip("\r\n")
        if not line:
            continue
        if line.startswith("#"):
            if line.startswith("#separator"):
                token = line.split(" ", 1)[1].strip()
                sep = token.encode().decode("unicode_escape") if token.startswith("\\x") else token
            elif line.startswith("#fields"):
                fields = line.split(sep)[1:]
            continue
        if fields is None:
            raise LogFormatError("Zeek log has no #fields header")
        row = dict(zip(fields, line.split(sep)))
        conn = _zeek_row_to_connection(row)
        if conn is not None:
            yield conn


def parse_zeek_json(lines: Iterable[str]) -> Iterator[Connection]:
    """Parse Zeek ``conn.log`` written with the JSON writer (one object per line)."""
    for lineno, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise LogFormatError(f"line {lineno}: invalid JSON ({exc.msg})") from exc
        conn = _zeek_row_to_connection({k: (None if v is None else str(v)) for k, v in obj.items()})
        if conn is not None:
            yield conn


def _zeek_row_to_connection(row: dict) -> Optional[Connection]:
    try:
        ts = float(row["ts"])
        src = row["id.orig_h"]
        dst = row["id.resp_h"]
        port = _to_int(row["id.resp_p"])
    except (KeyError, TypeError, ValueError):
        return None
    return Connection(
        ts=ts,
        src=src,
        dst=dst,
        port=port,
        proto=(row.get("proto") or "tcp").lower(),
        bytes_out=_to_int(row.get("orig_bytes")),
        bytes_in=_to_int(row.get("resp_bytes")),
    )


def parse_csv(lines: Iterable[str]) -> Iterator[Connection]:
    """Parse the simple CSV format (header: ts,src_ip,dst_ip,dst_port,proto,bytes_out,bytes_in)."""
    reader = csv.DictReader(lines)
    if reader.fieldnames is None:
        return
    missing = {"ts", "src_ip", "dst_ip", "dst_port"} - set(reader.fieldnames)
    if missing:
        raise LogFormatError(f"CSV is missing required columns: {', '.join(sorted(missing))}")
    for lineno, row in enumerate(reader, 2):
        try:
            yield Connection(
                ts=float(row["ts"]),
                src=row["src_ip"].strip(),
                dst=row["dst_ip"].strip(),
                port=_to_int(row["dst_port"]),
                proto=(row.get("proto") or "tcp").strip().lower(),
                bytes_out=_to_int(row.get("bytes_out")),
                bytes_in=_to_int(row.get("bytes_in")),
            )
        except (TypeError, ValueError, AttributeError) as exc:
            raise LogFormatError(f"line {lineno}: {exc}") from exc


def detect_format(head: str) -> str:
    """Guess the log format from the first chunk of the file."""
    stripped = head.lstrip()
    if stripped.startswith("#separator") or stripped.startswith("#fields"):
        return "zeek"
    if stripped.startswith("{"):
        return "zeek-json"
    first_line = stripped.splitlines()[0] if stripped else ""
    if "src_ip" in first_line and "," in first_line:
        return "csv"
    raise LogFormatError("could not detect log format (expected Zeek conn.log or CSV)")


def read_connections(stream: TextIO, fmt: str = "auto") -> List[Connection]:
    """Read every connection from an open text stream."""
    text = stream.read()
    if fmt == "auto":
        fmt = detect_format(text[:4096])
    lines = io.StringIO(text)
    if fmt == "zeek":
        return list(parse_zeek_tsv(lines))
    if fmt == "zeek-json":
        return list(parse_zeek_json(lines))
    if fmt == "csv":
        return list(parse_csv(lines))
    raise LogFormatError(f"unknown format: {fmt}")


def load_log(path: Union[str, Path], fmt: str = "auto") -> List[Connection]:
    """Load connections from a file on disk."""
    with open(path, "r", encoding="utf-8", newline="") as fh:
        return read_connections(fh, fmt)
