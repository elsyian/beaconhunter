"""beaconhunter - find command-and-control beaconing in connection logs."""

__version__ = "0.4.0"

from .models import Connection, PairKey  # noqa: E402
from .scoring import PairScore, score_connections  # noqa: E402

__all__ = ["Connection", "PairKey", "PairScore", "score_connections", "__version__"]
