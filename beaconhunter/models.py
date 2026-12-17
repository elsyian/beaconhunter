"""Core data types shared across the package."""

from __future__ import annotations

from dataclasses import dataclass
from typing import NamedTuple


class PairKey(NamedTuple):
    """A communication channel: who talked to whom, on which port."""

    src: str
    dst: str
    port: int

    def __str__(self) -> str:
        dst = f"[{self.dst}]" if ":" in self.dst else self.dst  # bracket IPv6
        return f"{self.src} -> {dst}:{self.port}"


@dataclass(frozen=True, slots=True)
class Connection:
    """One network connection, normalised from any supported log format.

    ``slots=True`` keeps per-connection memory small, which matters because a
    day of Zeek data from a busy network is millions of rows.
    """

    ts: float
    src: str
    dst: str
    port: int
    proto: str = "tcp"
    bytes_out: int = 0
    bytes_in: int = 0

    @property
    def key(self) -> PairKey:
        return PairKey(self.src, self.dst, self.port)

    @property
    def total_bytes(self) -> int:
        return self.bytes_out + self.bytes_in
