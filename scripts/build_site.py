"""Build the GitHub Pages demo: an HTML report of the shipped sample plus a short intro.

Usage::

    python scripts/build_site.py            # writes site/index.html
    python scripts/build_site.py -o out/    # somewhere else

Runs from a source checkout without installing the package.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from beaconhunter.allowlist import Allowlist  # noqa: E402
from beaconhunter.htmlreport import ReportInfo, render_html  # noqa: E402
from beaconhunter.parsers import load_log  # noqa: E402
from beaconhunter.scoring import group_by_pair, score_connections  # noqa: E402

REPO = "https://github.com/elsyian/beaconhunter"
SAMPLE = ROOT / "samples" / "sample.csv"
ALLOWLIST = ROOT / "samples" / "allowlist.txt"
TOP = 12
DETAIL = 4

INTRO = f"""
<p><b>beaconhunter</b> scores every channel in a Zeek <code>conn.log</code> (or CSV flow export)
for command-and-control beaconing, using robust statistics that survive jitter and missed
check-ins. This page is the real HTML report for the shipped 24-hour sample
(<code>samples/sample.csv</code>): simulated office traffic from six hosts with two planted beacons,
a 60&nbsp;s beacon with &plusmn;20% jitter and a 15&nbsp;min beacon that sometimes misses a check-in,
scanned with the sample allowlist.</p>
<p>Generate your own with
<code>beaconhunter scan conn.log --html report.html</code>.
<a href="{REPO}">Source code</a> &middot;
<a href="{REPO}/blob/main/docs/WRITEUP.md">Write-up: finding beacons hiding in jitter</a></p>
"""


def build(out_dir: Path) -> Path:
    conns = load_log(SAMPLE)
    results = score_connections(conns, allowlist=Allowlist.from_file(ALLOWLIST))
    shown = results[:TOP]
    keys = {r.key for r in shown[:DETAIL]}
    info = ReportInfo(
        source="samples/sample.csv",
        connections=len(conns),
        channels_scored=len(results),
        window_start=min(c.ts for c in conns),
        window_end=max(c.ts for c in conns),
        title="beaconhunter live demo",
    )
    page = render_html(
        shown,
        group_by_pair(c for c in conns if c.key in keys),
        info,
        detail_count=DETAIL,
        intro_html=INTRO,
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / "index.html"
    target.write_text(page, encoding="utf-8", newline="\n")
    (out_dir / ".nojekyll").write_text("", encoding="utf-8")
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("-o", "--output", type=Path, default=ROOT / "site", help="output directory")
    args = parser.parse_args(argv)
    target = build(args.output)
    print(f"wrote {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
