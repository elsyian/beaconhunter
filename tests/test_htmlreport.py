"""Tests for the self-contained HTML report."""

import contextlib
import io
import os
import re
import tempfile
import unittest

from beaconhunter.cli import main
from beaconhunter.htmlreport import ReportInfo, histogram_svg, render_html, timeline_svg
from beaconhunter.models import Connection, PairKey
from beaconhunter.scoring import group_by_pair, score_connections


def run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class HtmlReportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.conns = [
            Connection(1000.0 + 60 * i, "10.0.0.5", "192.0.2.9", 443, bytes_out=300) for i in range(50)
        ]
        self.results = score_connections(self.conns)
        self.info = ReportInfo(
            source='<img src=x onerror="alert(1)">.csv',
            connections=len(self.conns),
            channels_scored=len(self.results),
            window_start=1000.0,
            window_end=1000.0 + 60 * 49,
            skipped_lines=3,
        )

    def test_report_is_self_contained(self) -> None:
        page = render_html(self.results, group_by_pair(self.conns), self.info)
        self.assertTrue(page.startswith("<!DOCTYPE html>"))
        self.assertIn("Content-Security-Policy", page)
        self.assertIn("<svg", page)
        self.assertNotIn("<script", page)
        # No external resources: every src/href is a same-page anchor.
        for ref in re.findall(r'(?:src|href)="([^"]*)"', page):
            self.assertTrue(ref.startswith("#"), ref)
        self.assertIn("192.0.2.9:443", page)
        self.assertIn("Skipped lines", page)

    def test_untrusted_values_are_escaped(self) -> None:
        page = render_html(self.results, group_by_pair(self.conns), self.info)
        self.assertNotIn("<img", page)
        self.assertIn("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;", page)

    def test_empty_results_and_missing_detail(self) -> None:
        page = render_html([], {}, self.info)
        self.assertIn("No channels met", page)
        page = render_html(self.results, {}, self.info)  # no connections for detail
        self.assertIn("Not enough connections", page)

    def test_ipv6_destination_is_bracketed(self) -> None:
        conns = [Connection(60.0 * i, "2001:db8::5", "2001:db8::9", 443) for i in range(20)]
        results = score_connections(conns)
        info = ReportInfo("x", 20, 1, 0.0, 60.0 * 19)
        self.assertIn("[2001:db8::9]:443", render_html(results, group_by_pair(conns), info))

    def test_svg_helpers(self) -> None:
        self.assertIn("<rect", timeline_svg(self.conns, 1000.0, 4000.0))
        self.assertIn("<rect", timeline_svg(self.conns, 1000.0, 1000.0))  # zero-length window
        svg = histogram_svg([60.0] * 30 + [5000.0])
        self.assertIn("1 longer gaps not shown", svg)
        self.assertIn("Not enough", histogram_svg([]))
        self.assertEqual(PairKey("a", "b", 1).port, 1)


class HtmlCliTests(unittest.TestCase):
    def test_scan_writes_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "demo.csv")
            report = os.path.join(tmp, "report.html")
            self.assertEqual(run("simulate", "-o", log, "--hours", "6", "--seed", "21")[0], 0)
            code, out, err = run("scan", log, "--allow", "*:123", "--html", report, "--json")
            self.assertEqual(code, 0)
            self.assertIn("wrote HTML report", err)
            with open(report, encoding="utf-8") as fh:
                page = fh.read()
            self.assertIn("203.0.113.50:443", page)
            self.assertEqual(page.count('class="hit"'), 5)


if __name__ == "__main__":
    unittest.main()
