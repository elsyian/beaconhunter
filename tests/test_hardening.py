"""Regression tests for malformed, hostile and edge-case input."""

import contextlib
import gzip
import io
import json
import os
import tempfile
import unittest
from unittest import mock

from beaconhunter import features as F
from beaconhunter.allowlist import Allowlist
from beaconhunter.cli import main
from beaconhunter.models import Connection, PairKey
from beaconhunter.parsers import LogFormatError, ParseStats, load_log, read_connections
from beaconhunter.scoring import score_connections, score_pair
from beaconhunter.simulate import BeaconSpec, host_ips, simulate, write_csv

HEADER = "ts,src_ip,dst_ip,dst_port,proto,bytes_out,bytes_in\n"
GOOD = "100.0,10.0.0.1,192.0.2.1,443,tcp,10,20\n"


def run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class MalformedCsvTests(unittest.TestCase):
    BAD_ROWS = {
        "nan timestamp": "nan,10.0.0.1,192.0.2.1,443,tcp,1,1\n",
        "inf timestamp": "inf,10.0.0.1,192.0.2.1,443,tcp,1,1\n",
        "huge timestamp": "1e300,10.0.0.1,192.0.2.1,443,tcp,1,1\n",
        "negative timestamp": "-5,10.0.0.1,192.0.2.1,443,tcp,1,1\n",
        "overflowing bytes": "100,10.0.0.1,192.0.2.1,443,tcp,1e400,1\n",
        "negative bytes": "100,10.0.0.1,192.0.2.1,443,tcp,-1,1\n",
        "port out of range": "100,10.0.0.1,192.0.2.1,70000,tcp,1,1\n",
        "missing port": "100,10.0.0.1,192.0.2.1,,tcp,1,1\n",
        "not an ip": "100,not-an-ip,192.0.2.1,443,tcp,1,1\n",
        "escape sequence in address": "100,\x1b[31m10.0.0.1,192.0.2.1,443,tcp,1,1\n",
        "html in address": "100,10.0.0.1,<script>,443,tcp,1,1\n",
        "truncated row": "100,10.0.0.1\n",
    }

    def test_bad_rows_are_skipped_and_counted(self) -> None:
        for name, row in self.BAD_ROWS.items():
            with self.subTest(name):
                stats = ParseStats()
                conns = read_connections(io.StringIO(HEADER + GOOD + row + GOOD), stats=stats)
                self.assertEqual(len(conns), 2)
                self.assertEqual(stats.skipped, 1)
                self.assertEqual(stats.parsed, 2)
                self.assertIn("line 3", stats.errors[0])

    def test_strict_mode_raises(self) -> None:
        for name, row in self.BAD_ROWS.items():
            with self.subTest(name), self.assertRaises(LogFormatError):
                read_connections(io.StringIO(HEADER + row), strict=True)

    def test_error_samples_are_capped(self) -> None:
        stats = ParseStats()
        read_connections(io.StringIO(HEADER + "x,y,z,1\n" * 50), stats=stats)
        self.assertEqual(stats.skipped, 50)
        self.assertEqual(len(stats.errors), 5)

    def test_utf8_bom_header(self) -> None:
        conns = read_connections(io.StringIO("\ufeff" + HEADER + GOOD))
        self.assertEqual(len(conns), 1)

    def test_oversized_field_does_not_crash(self) -> None:
        stats = ParseStats()
        big = '100,10.0.0.1,192.0.2.1,443,"' + "A" * 200_000 + '",1,1\n'
        conns = read_connections(io.StringIO(HEADER + big + GOOD), stats=stats)
        self.assertEqual(stats.skipped, 1)
        self.assertEqual(len(conns), 1)

    def test_ipv6_addresses_are_normalised(self) -> None:
        row = "100,2001:DB8:0:0::1,2001:db8::0:2,443,tcp,1,1\n"
        (conn,) = read_connections(io.StringIO(HEADER + row))
        self.assertEqual((conn.src, conn.dst), ("2001:db8::1", "2001:db8::2"))
        self.assertEqual(str(conn.key), "2001:db8::1 -> [2001:db8::2]:443")

    def test_weird_proto_is_neutralised(self) -> None:
        (conn,) = read_connections(io.StringIO(HEADER + "100,10.0.0.1,192.0.2.1,443,<b>x</b>,1,1\n"))
        self.assertEqual(conn.proto, "unknown")

    def test_empty_file(self) -> None:
        with self.assertRaises(LogFormatError):
            read_connections(io.StringIO(""))
        self.assertEqual(read_connections(io.StringIO(HEADER)), [])

    def test_unknown_format_name(self) -> None:
        with self.assertRaises(LogFormatError):
            read_connections(io.StringIO(HEADER), "pcap")


class MalformedZeekTests(unittest.TestCase):
    HEAD = "#separator \\x09\n#fields\tts\tid.orig_h\tid.resp_h\tid.resp_p\tproto\n"

    def test_wrong_column_count_skipped(self) -> None:
        stats = ParseStats()
        text = self.HEAD + "1\t10.0.0.1\t192.0.2.1\t443\ttcp\n" + "2\t10.0.0.1\t192.0.2.1\n"
        conns = read_connections(io.StringIO(text), stats=stats)
        self.assertEqual(len(conns), 1)
        self.assertIn("expected 5 columns", stats.errors[0])

    def test_missing_fields_header(self) -> None:
        with self.assertRaises(LogFormatError):
            read_connections(io.StringIO("#separator \\x09\n1\t2\n"), "zeek")

    def test_malformed_separator_header(self) -> None:
        with self.assertRaises(LogFormatError):
            read_connections(io.StringIO("#separator\n#fields\tts\n"), "zeek")

    def test_json_non_object_and_garbage_lines(self) -> None:
        good = json.dumps({"ts": 1, "id.orig_h": "10.0.0.1", "id.resp_h": "192.0.2.1", "id.resp_p": 53})
        text = "\n".join([good, "[1, 2]", "42", "{not json", "[" * 100_000, good])
        stats = ParseStats()
        conns = read_connections(io.StringIO(text), "zeek-json", stats=stats)
        self.assertEqual(len(conns), 2)
        self.assertEqual(stats.skipped, 4)

    def test_json_iso8601_and_nested_id(self) -> None:
        rows = [
            {
                "ts": "2026-03-02T00:00:00.500000Z",
                "id.orig_h": "10.0.0.1",
                "id.resp_h": "192.0.2.1",
                "id.resp_p": 1,
            },
            {"ts": "2026-03-02T00:01:00", "id": {"orig_h": "10.0.0.1", "resp_h": "192.0.2.1", "resp_p": 1}},
        ]
        conns = read_connections(io.StringIO("\n".join(json.dumps(r) for r in rows)))
        self.assertEqual([c.ts for c in conns], [1772409600.5, 1772409660.0])
        self.assertEqual(conns[1].key, PairKey("10.0.0.1", "192.0.2.1", 1))


class LoadLogTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.conns = simulate(hours=1, hosts=2, seed=4)

    def test_gzip_round_trip(self) -> None:
        path = os.path.join(self.tmp.name, "conn.csv.gz")
        with gzip.open(path, "wt", encoding="utf-8", newline="") as fh:
            write_csv(self.conns, fh)
        self.assertEqual(load_log(path), self.conns)

    def test_truncated_gzip(self) -> None:
        path = os.path.join(self.tmp.name, "conn.csv.gz")
        buf = io.BytesIO()
        with gzip.open(buf, "wt", encoding="utf-8") as fh:
            write_csv(self.conns, fh)
        with open(path, "wb") as out:
            out.write(buf.getvalue()[:-20])
        with self.assertRaises(LogFormatError):
            load_log(path)

    def test_stdin(self) -> None:
        buf = io.StringIO()
        write_csv(self.conns, buf)
        buf.seek(0)
        with mock.patch("sys.stdin", buf):
            self.assertEqual(load_log("-"), self.conns)

    def test_invalid_utf8_bytes_only_affect_their_row(self) -> None:
        path = os.path.join(self.tmp.name, "bad.csv")
        with open(path, "wb") as fh:
            fh.write((HEADER + GOOD).encode() + b"100,10.0.0.\xff,192.0.2.1,443,tcp,1,1\n" + GOOD.encode())
        stats = ParseStats()
        self.assertEqual(len(load_log(path, stats=stats)), 2)
        self.assertEqual(stats.skipped, 1)


class FeatureEdgeCaseTests(unittest.TestCase):
    def test_simultaneous_burst_is_not_regular(self) -> None:
        gaps = [0.0] * 20
        self.assertEqual(F.regularity_score(gaps), 0.0)
        self.assertEqual(F.skew_score(gaps), 0.0)
        self.assertEqual(F.periodicity_score(gaps), 0.0)

    def test_identical_timestamps_score_low(self) -> None:
        conns = [Connection(1000.0, "10.0.0.1", "192.0.2.1", 80, bytes_out=5) for _ in range(30)]
        (result,) = score_connections(conns)
        self.assertLessEqual(result.score, 20)

    def test_unknown_sizes_are_neutral(self) -> None:
        self.assertEqual(F.size_score([0.0] * 10), F.NEUTRAL)

    def test_score_pair_rejects_empty(self) -> None:
        with self.assertRaises(ValueError):
            score_pair(PairKey("a", "b", 1), [], 0, 1)


class AllowlistHardeningTests(unittest.TestCase):
    def test_bare_wildcard_rejected(self) -> None:
        with self.assertRaises(ValueError):
            Allowlist.from_lines(["*"])

    def test_bad_ports_rejected(self) -> None:
        for rule in ("*:99999", "*:abc", "192.0.2.1:", "[2001:db8::1", "[2001:db8::1]x"):
            with self.subTest(rule), self.assertRaises(ValueError):
                Allowlist.from_lines([rule])

    def test_ipv6_rules(self) -> None:
        al = Allowlist.from_lines(["[2001:db8::1]:443", "2001:db8:1::/48", "[2001:db8:2::1]"])
        self.assertTrue(al.matches(PairKey("10.0.0.1", "2001:db8::1", 443)))
        self.assertFalse(al.matches(PairKey("10.0.0.1", "2001:db8::1", 80)))
        self.assertTrue(al.matches(PairKey("10.0.0.1", "2001:db8:1::99", 80)))
        self.assertTrue(al.matches(PairKey("10.0.0.1", "2001:db8:2::1", 22)))


class SimulatorValidationTests(unittest.TestCase):
    def test_bad_beacon_specs(self) -> None:
        bad = [
            (0.0, 0.0, 0.0),
            (-1.0, 0.0, 0.0),
            (60.0, 1.0, 0.0),
            (60.0, 0.1, 1.0),
            (float("inf"), 0.0, 0.0),
        ]
        for interval, jitter, miss in bad:
            with self.subTest(interval=interval, jitter=jitter, miss=miss), self.assertRaises(ValueError):
                BeaconSpec("10.0.0.1", "192.0.2.1", 1, interval, jitter, miss_rate=miss)

    def test_bad_simulate_args(self) -> None:
        with self.assertRaises(ValueError):
            simulate(hours=0)
        with self.assertRaises(ValueError):
            simulate(hours=1, start=float("nan"))
        with self.assertRaises(ValueError):
            host_ips(41)
        self.assertEqual(host_ips(40)[-1], "10.0.0.245")


class CliHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.log = os.path.join(self.tmp.name, "demo log.csv")
        self.assertEqual(run("simulate", "-o", self.log, "--hours", "4", "--seed", "8")[0], 0)

    def test_invalid_numeric_args_rejected(self) -> None:
        for argv in (
            ["scan", self.log, "--top", "0"],
            ["scan", self.log, "--min-conns", "-3"],
            ["show", self.log, "10.0.0.23", "203.0.113.50", "--port", "70000"],
            ["simulate", "--interval", "0"],
            ["simulate", "--jitter", "1.5"],
            ["simulate", "--hours", "nan"],
        ):
            with self.subTest(argv), self.assertRaises(SystemExit):
                run(*argv)

    def test_too_many_hosts_is_a_clean_error(self) -> None:
        code, _, err = run("simulate", "--hosts", "500", "-o", os.path.join(self.tmp.name, "x.csv"))
        self.assertEqual(code, 2)
        self.assertIn("hosts must be between", err)

    def test_skipped_lines_warning_and_strict(self) -> None:
        with open(self.log, "a", encoding="utf-8") as fh:
            fh.write("garbage,row\n")
        code, out, err = run("scan", self.log, "--json")
        self.assertEqual(code, 0)
        self.assertIn("skipped 1 malformed", err)
        self.assertEqual(json.loads(out)["skipped_lines"], 1)
        code, _, err = run("scan", self.log, "--strict")
        self.assertEqual(code, 2)
        self.assertIn("error", err)

    def test_drill_down_hint_quotes_paths_with_spaces(self) -> None:
        _, out, _ = run("scan", self.log, "--allow", "*:123")
        self.assertIn(f'show "{self.log}"', out)

    def test_show_validates_addresses(self) -> None:
        code, out, _ = run("show", self.log, "10.0.0.23", " 203.0.113.50 ")
        self.assertEqual(code, 0)
        code, _, err = run("show", self.log, "not-an-ip", "203.0.113.50")
        self.assertEqual(code, 2)
        self.assertIn("not an IP address", err)

    def test_keyboard_interrupt(self) -> None:
        with mock.patch("beaconhunter.cli.cmd_scan", side_effect=KeyboardInterrupt):
            code, _, _ = run("scan", self.log)
        self.assertEqual(code, 130)


if __name__ == "__main__":
    unittest.main()
