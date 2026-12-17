"""Allowlist of known-good periodic destinations (NTP, update servers, ...).

File format - one entry per line, ``#`` starts a comment::

    192.0.2.123            # a single IP, any port
    198.51.100.0/24        # a CIDR range, any port
    192.0.2.10:443         # IP (or CIDR) on one port
    *:123                  # any destination on port 123
    src=10.0.0.5           # ignore everything from one source (e.g. a scanner)
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, List, Optional, Tuple, Union

from .models import PairKey

Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


def _parse_net(text: str) -> Network:
    return ipaddress.ip_network(text.strip(), strict=False)


def _in(addr: str, net: Network) -> bool:
    try:
        return ipaddress.ip_address(addr) in net
    except ValueError:
        return False


@dataclass
class Allowlist:
    """A set of destination / source rules that suppress results."""

    dst_rules: List[Tuple[Optional[Network], Optional[int]]] = field(default_factory=list)
    src_rules: List[Network] = field(default_factory=list)

    def add(self, entry: str) -> None:
        """Add one textual rule (see module docstring for syntax)."""
        entry = entry.split("#", 1)[0].strip()
        if not entry:
            return
        if entry.startswith("src="):
            self.src_rules.append(_parse_net(entry[4:]))
            return
        port: Optional[int] = None
        host = entry
        # Split a trailing :port, but leave bare IPv6 addresses alone.
        if entry.count(":") == 1 or entry.startswith("["):
            host, _, port_text = entry.rpartition(":")
            host = host.strip("[]")
            port = int(port_text)
        net = None if host in ("*", "") else _parse_net(host)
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
    def from_lines(cls, lines: Iterable[str]) -> "Allowlist":
        al = cls()
        for lineno, line in enumerate(lines, 1):
            try:
                al.add(line)
            except ValueError as exc:
                raise ValueError(f"allowlist line {lineno}: {exc}") from exc
        return al

    @classmethod
    def from_file(cls, path: Union[str, Path]) -> "Allowlist":
        with open(path, "r", encoding="utf-8") as fh:
            return cls.from_lines(fh)
