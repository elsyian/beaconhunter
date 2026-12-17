"""Allow ``python -m beaconhunter``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
