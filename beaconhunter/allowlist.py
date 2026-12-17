"""Allowlist of known-good periodic destinations (NTP, update servers, ...).

File format - one entry per line, ``#`` starts a comment::

    192.0.2.123            # a single IP, any port
    198.51.100.0/24        # a CIDR range, any port
    192.0.2.10:443         # IP (or CIDR) on one port
    *:123                  # any destination on port 123
    [2001:db8::1]:443      # IPv6 with a port needs brackets
    src=10.0.0.5           # ignore everything from one source (e.g. a scanner)
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TypeAlias

from .models import PairKey

Network: TypeAlias = ipaddress.IPv4Network | ipaddress.IPv6Network


def _parse_net(text: str) -> Network:
    return ipaddress.ip_network(text.strip(), strict=False)


def _in(addr: str, net: Network) -> bool:
    try:
        return ipaddress.ip_address(addr) in net
    except ValueError:
        return False


def _parse_port(text: str) -> int:
    if not text.strip().isdigit() or not 0 <= int(text) <= 65535:
        raise ValueError(f"invalid port {text!r}")
    return int(text)


def _split_port(entry: str) -> tuple[str, int | None]:
    """Split ``host[:port]``; IPv6 needs brackets to carry a port (``[2001:db8::1]:443``)."""
    if entry.startswith("["):
        host, sep, rest = entry[1:].partition("]")
        if not sep:
            raise ValueError(f"unclosed '[' in {entry!r}")
        if not rest:
            return host, None
        if not rest.startswith(":"):
            raise ValueError(f"expected ':port' after ']' in {entry!r}")
        return host, _parse_port(rest[1:])
    if entry.count(":") == 1:  # IPv4/CIDR/* with a port; bare IPv6 has several colons
        host, _, port_text = entry.partition(":")
        return host.strip(), _parse_port(port_text)
    return entry, None


@dataclass
class Allowlist:
    """A set of destination / source rules that suppress results."""

    dst_rules: list[tuple[Network | None, int | None]] = field(default_factory=list)
    src_rules: list[Network] = field(default_factory=list)

    def add(self, entry: str) -> None:
        """Add one textual rule (see module docstring for syntax)."""
        entry = entry.split("#", 1)[0].strip()
        if not entry:
            return
        if entry.startswith("src="):
            self.src_rules.append(_parse_net(entry[4:]))
            return
        host, port = _split_port(entry)
        if host == "*":
            if port is None:
                # A bare "*" would silently suppress every result.
                raise ValueError("'*' needs a port (e.g. '*:123'); refusing to allowlist everything")
            net = None
        else:
            net = _parse_net(host)
        self.dst_rules.append((net, port))

    def matches(self, key: PairKey) -> bool:
        """True if the channel is covered by any rule."""
        if any(_in(key.src, net) for net in self.src_rules):
            return True
        for net, port in self.dst_rules:
            if port is not None and port != key.port:
                continue
            if net is None or _in(key.dst, net):
                return True
        return False

    def __len__(self) -> int:
        return len(self.dst_rules) + len(self.src_rules)

    @classmethod
    def from_lines(cls, lines: Iterable[str]) -> Allowlist:
        al = cls()
        for lineno, line in enumerate(lines, 1):
            try:
                al.add(line)
            except ValueError as exc:
                raise ValueError(f"allowlist line {lineno}: {exc}") from exc
        return al

    @classmethod
    def from_file(cls, path: str | Path) -> Allowlist:
        with open(path, encoding="utf-8") as fh:
            return cls.from_lines(fh)
