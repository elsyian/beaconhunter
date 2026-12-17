import contextlib
import io
import json
import os
import tempfile
import unittest

from beaconhunter.allowlist import Allowlist
from beaconhunter.cli import main
from beaconhunter.models import PairKey
from beaconhunter.render import fmt_duration, interval_histogram, timeline


def run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    tmp: tempfile.TemporaryDirectory[str]
    log: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        cls.log = os.path.join(cls.tmp.name, "demo.csv")
        code, _, _ = run("simulate", "-o", cls.log, "--hours", "6", "--seed", "21")
        assert code == 0

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmp.cleanup()

    def test_scan_table(self) -> None:
        code, out, _ = run("scan", self.log, "--allow", "*:123", "--top", "5")
        self.assertEqual(code, 0)
        self.assertIn("203.0.113.50:443", out)
        self.assertIn("HIGH", out)

    def test_scan_json(self) -> None:
        code, out, _ = run("scan", self.log, "--json", "--allow", "*:123", "--top", "3")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(len(data["results"]), 3)
        top_two = {r["dst"] for r in data["results"][:2]}
        self.assertEqual(top_two, {"203.0.113.50", "198.51.100.77"})
        self.assertIn("regularity", data["results"][0]["features"])
        self.assertEqual(data["results"][0]["severity"], "HIGH")

    def test_show(self) -> None:
        code, out, _ = run("show", self.log, "10.0.0.23", "203.0.113.50")
        self.assertEqual(code, 0)
        self.assertIn("Inter-arrival histogram", out)
        self.assertIn("Timeline", out)

    def test_show_unknown_pair(self) -> None:
        code, _, err = run("show", self.log, "10.9.9.9", "192.0.2.1")
        self.assertEqual(code, 1)
        self.assertIn("no connections", err)

    def test_missing_file(self) -> None:
        code, _, err = run("scan", os.path.join(self.tmp.name, "nope.log"))
        self.assertEqual(code, 2)
        self.assertIn("error", err)


class AllowlistTests(unittest.TestCase):
    def test_rule_types(self) -> None:
        al = Allowlist.from_lines(["192.0.2.123  # ntp", "198.51.100.0/24:443", "*:53", "src=10.0.0.99", ""])
        self.assertTrue(al.matches(PairKey("10.0.0.1", "192.0.2.123", 9999)))
        self.assertTrue(al.matches(PairKey("10.0.0.1", "198.51.100.7", 443)))
        self.assertFalse(al.matches(PairKey("10.0.0.1", "198.51.100.7", 80)))
        self.assertTrue(al.matches(PairKey("10.0.0.1", "203.0.113.1", 53)))
        self.assertTrue(al.matches(PairKey("10.0.0.99", "203.0.113.1", 443)))
        self.assertFalse(al.matches(PairKey("10.0.0.1", "203.0.113.1", 443)))

    def test_bad_rule(self) -> None:
        with self.assertRaises(ValueError):
            Allowlist.from_lines(["not-an-ip"])


class RenderTests(unittest.TestCase):
    def test_fmt_duration(self) -> None:
        self.assertEqual(fmt_duration(5), "5.0s")
        self.assertEqual(fmt_duration(59.7), "1m00s")
        self.assertEqual(fmt_duration(900), "15m00s")
        self.assertEqual(fmt_duration(7500), "2h05m")

    def test_histogram_and_timeline(self) -> None:
        self.assertIn("#", interval_histogram([60, 61, 59, 60, 62]))
        from beaconhunter.models import Connection

        strip = timeline([Connection(t, "a", "b", 1) for t in range(0, 100, 10)], 0, 100, width=10)
        self.assertEqual(len(strip), 12)
        self.assertNotIn(" ", strip)


if __name__ == "__main__":
    unittest.main()
