import io
import json
import unittest

from beaconhunter.parsers import LogFormatError, detect_format, read_connections
from beaconhunter.simulate import simulate, write_csv, write_zeek

ZEEK_SAMPLE = """#separator \\x09
#set_separator\t,
#empty_field\t(empty)
#unset_field\t-
#path\tconn
#open\t2026-03-02-00-00-00
#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state
#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring
1772409600.123456\tCabc123\t10.0.0.5\t51000\t203.0.113.7\t443\ttcp\tssl\t0.5\t517\t3021\tSF
1772409660.000001\tCdef456\t10.0.0.5\t51001\t203.0.113.7\t443\ttcp\tssl\t-\t-\t-\tS0
1772409700.5\tCghi789\t10.0.0.6\t40000\t192.0.2.53\t53\tudp\tdns\t0.01\t40\t90\tSF
#close\t2026-03-02-00-10-00
"""


class ZeekParsingTests(unittest.TestCase):
    def test_parses_tsv_conn_log(self) -> None:
        conns = read_connections(io.StringIO(ZEEK_SAMPLE))
        self.assertEqual(len(conns), 3)
        first = conns[0]
        self.assertAlmostEqual(first.ts, 1772409600.123456)
        self.assertEqual(
            (first.src, first.dst, first.port, first.proto), ("10.0.0.5", "203.0.113.7", 443, "tcp")
        )
        self.assertEqual((first.bytes_out, first.bytes_in), (517, 3021))

    def test_unset_fields_become_zero(self) -> None:
        conns = read_connections(io.StringIO(ZEEK_SAMPLE))
        self.assertEqual((conns[1].bytes_out, conns[1].bytes_in), (0, 0))
        self.assertEqual(conns[2].proto, "udp")

    def test_reordered_columns(self) -> None:
        text = (
            "#separator \\x09\n#fields\tid.resp_p\tid.resp_h\tid.orig_h\tts\tproto\n"
            "8443\t198.51.100.77\t10.0.0.41\t100.0\ttcp\n"
        )
        (conn,) = read_connections(io.StringIO(text))
        self.assertEqual(
            (conn.src, conn.dst, conn.port, conn.ts), ("10.0.0.41", "198.51.100.77", 8443, 100.0)
        )

    def test_zeek_json(self) -> None:
        rows = [
            {
                "ts": 1.5,
                "id.orig_h": "10.0.0.1",
                "id.orig_p": 5000,
                "id.resp_h": "192.0.2.9",
                "id.resp_p": 443,
                "proto": "tcp",
                "orig_bytes": 10,
                "resp_bytes": 20,
            }
        ]
        conns = read_connections(io.StringIO("\n".join(json.dumps(r) for r in rows)))
        self.assertEqual(conns[0].dst, "192.0.2.9")
        self.assertEqual(conns[0].total_bytes, 30)

    def test_simulator_round_trip_zeek(self) -> None:
        original = simulate(hours=2, hosts=2, seed=11)
        buf = io.StringIO()
        write_zeek(original, buf)
        buf.seek(0)
        parsed = read_connections(buf, "zeek")
        self.assertEqual(len(parsed), len(original))
        self.assertEqual([c.key for c in parsed], [c.key for c in original])


class CsvParsingTests(unittest.TestCase):
    def test_round_trip(self) -> None:
        original = simulate(hours=1, hosts=2, seed=3)
        buf = io.StringIO()
        write_csv(original, buf)
        buf.seek(0)
        self.assertEqual(read_connections(buf), original)

    def test_missing_columns(self) -> None:
        with self.assertRaises(LogFormatError):
            read_connections(io.StringIO("ts,src_ip,foo\n1,10.0.0.1,x\n"), "csv")

    def test_detect_format(self) -> None:
        self.assertEqual(detect_format(ZEEK_SAMPLE), "zeek")
        self.assertEqual(detect_format("ts,src_ip,dst_ip,dst_port\n"), "csv")
        self.assertEqual(detect_format('{"ts": 1}'), "zeek-json")
        with self.assertRaises(LogFormatError):
            detect_format("hello world")


if __name__ == "__main__":
    unittest.main()
