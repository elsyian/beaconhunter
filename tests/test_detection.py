"""End-to-end detection tests on simulated traffic (fixed seeds, no network)."""

import random
import unittest

from beaconhunter.allowlist import Allowlist
from beaconhunter.models import Connection, PairKey
from beaconhunter.scoring import PairScore, score_connections
from beaconhunter.simulate import (
    DEFAULT_START,
    NTP_SERVER,
    BeaconSpec,
    default_beacons,
    gen_poisson,
    simulate,
)

FAST = PairKey("10.0.0.23", "203.0.113.50", 443)
SLOW = PairKey("10.0.0.41", "198.51.100.77", 8443)


class SimulatedDetectionTests(unittest.TestCase):
    conns: list[Connection]
    allow: Allowlist
    results: list[PairScore]
    by_key: dict[PairKey, PairScore]

    @classmethod
    def setUpClass(cls) -> None:
        cls.conns = simulate(hours=24, hosts=6, seed=1337)
        cls.allow = Allowlist.from_lines([f"{NTP_SERVER}:123"])
        cls.results = score_connections(cls.conns, min_conns=8, allowlist=cls.allow)
        cls.by_key = {r.key: r for r in cls.results}

    def test_planted_beacons_rank_first(self) -> None:
        top_two = {r.key for r in self.results[:2]}
        self.assertEqual(top_two, {FAST, SLOW})

    def test_planted_beacons_beat_all_benign(self) -> None:
        benign = [r.score for r in self.results if r.key not in (FAST, SLOW)]
        self.assertGreater(min(self.by_key[FAST].score, self.by_key[SLOW].score), max(benign) + 30)

    def test_beacons_are_high_severity(self) -> None:
        self.assertEqual(self.by_key[FAST].severity, "HIGH")
        self.assertEqual(self.by_key[SLOW].severity, "HIGH")

    def test_period_estimates(self) -> None:
        self.assertAlmostEqual(self.by_key[FAST].period, 60, delta=5)
        self.assertAlmostEqual(self.by_key[SLOW].period, 900, delta=60)

    def test_allowlist_suppresses_ntp(self) -> None:
        self.assertFalse(any(k.dst == NTP_SERVER for k in self.by_key))
        unfiltered = score_connections(self.conns, min_conns=8)
        self.assertTrue(any(r.key.dst == NTP_SERVER for r in unfiltered))

    def test_min_conns_filters_update_checks(self) -> None:
        self.assertFalse(any(k.dst == "198.51.100.20" for k in self.by_key))


class JitterRobustnessTests(unittest.TestCase):
    def test_heavily_jittered_beacon_still_detected(self) -> None:
        for jitter in (0.2, 0.3, 0.4):
            with self.subTest(jitter=jitter):
                beacons = [BeaconSpec("10.0.0.23", "203.0.113.50", 443, 120, jitter)]
                results = score_connections(
                    simulate(hours=12, seed=99, beacons=beacons),
                    allowlist=Allowlist.from_lines([f"{NTP_SERVER}:123"]),
                )
                self.assertEqual(results[0].key, FAST)
                self.assertGreaterEqual(results[0].score, 70)

    def test_slow_beacon_with_missed_checkins(self) -> None:
        beacons = [BeaconSpec("10.0.0.41", "198.51.100.77", 8443, 900, 0.1, miss_rate=0.15)]
        results = score_connections(
            simulate(hours=24, seed=5, beacons=beacons), allowlist=Allowlist.from_lines([f"{NTP_SERVER}:123"])
        )
        self.assertEqual(results[0].key, SLOW)


class RandomTrafficTests(unittest.TestCase):
    def test_poisson_channel_scores_low(self) -> None:
        rng = random.Random(42)
        conns = gen_poisson(
            rng,
            "10.0.0.9",
            "203.0.113.9",
            443,
            "tcp",
            DEFAULT_START,
            DEFAULT_START + 86400,
            lambda t: 120.0,
            500,
            2000,
        )
        results = score_connections(conns)
        self.assertEqual(len(results), 1)
        self.assertLess(results[0].score, 40)
        self.assertEqual(results[0].severity, "LOW")

    def test_benign_only_simulation_has_no_high_hits(self) -> None:
        results = score_connections(
            simulate(hours=24, seed=2024, beacons=[]), allowlist=Allowlist.from_lines([f"{NTP_SERVER}:123"])
        )
        self.assertTrue(results)
        self.assertLess(max(r.score for r in results), 60)

    def test_empty_input(self) -> None:
        self.assertEqual(score_connections([]), [])

    def test_identical_timestamps_do_not_crash(self) -> None:
        conns = [Connection(1000.0, "10.0.0.1", "192.0.2.1", 80) for _ in range(10)]
        results = score_connections(conns)
        self.assertEqual(len(results), 1)

    def test_default_beacons_shape(self) -> None:
        self.assertEqual([b.interval for b in default_beacons()], [60.0, 900.0])


if __name__ == "__main__":
    unittest.main()
