import random
import unittest

from beaconhunter import features as F


def beacon_gaps(n, interval, jitter, seed=1):
    rng = random.Random(seed)
    return [interval * rng.uniform(1 - jitter, 1 + jitter) for _ in range(n)]


def poisson_gaps(n, mean, seed=2):
    rng = random.Random(seed)
    return [rng.expovariate(1 / mean) for _ in range(n)]


class RobustStatsTests(unittest.TestCase):
    def test_intervals_sorts_input(self):
        self.assertEqual(F.intervals([30, 10, 20]), [10, 10])

    def test_robust_cv_zero_for_constant(self):
        self.assertEqual(F.robust_cv([60, 60, 60, 60]), 0.0)

    def test_robust_cv_ignores_single_outlier(self):
        gaps = [60.0] * 50 + [3600.0]
        self.assertLess(F.robust_cv(gaps), 0.01)

    def test_bowley_symmetric_and_skewed(self):
        self.assertAlmostEqual(F.bowley_skewness([1, 2, 3, 4, 5]), 0.0)
        self.assertGreater(F.bowley_skewness(poisson_gaps(2000, 60)), 0.15)


class FeatureScoreTests(unittest.TestCase):
    def test_perfect_beacon_scores_one(self):
        gaps = [60.0] * 100
        self.assertEqual(F.regularity_score(gaps), 1.0)
        self.assertEqual(F.periodicity_score(gaps), 1.0)
        self.assertEqual(F.skew_score(gaps), 1.0)

    def test_jittered_beacon_regularity(self):
        gaps = beacon_gaps(500, 60, 0.2)
        self.assertGreater(F.regularity_score(gaps), 0.75)
        self.assertGreater(F.periodicity_score(gaps), 0.9)

    def test_random_traffic_irregular(self):
        gaps = poisson_gaps(500, 60)
        self.assertLess(F.regularity_score(gaps), 0.2)
        self.assertLess(F.periodicity_score(gaps), 0.5)

    def test_dominant_period_estimates_sleep(self):
        period, mass = F.dominant_period(beacon_gaps(400, 900, 0.1))
        self.assertAlmostEqual(period, 900, delta=30)
        self.assertGreater(mass, 0.95)

    def test_missed_checkins_get_partial_credit(self):
        gaps = [60.0] * 80 + [120.0] * 20
        self.assertAlmostEqual(F.periodicity_score(gaps), 0.9)

    def test_size_score(self):
        self.assertEqual(F.size_score([512] * 30), 1.0)
        rng = random.Random(3)
        self.assertLess(F.size_score([rng.lognormvariate(9, 1.4) for _ in range(300)]), 0.3)

    def test_coverage_persistent_vs_burst(self):
        day = 86400
        persistent = [i * 900.0 for i in range(96)]
        burst = [9 * 3600 + i for i in range(50)]
        self.assertEqual(F.coverage_score(persistent, 0, day), 1.0)
        self.assertLess(F.coverage_score(burst, 0, day), 0.1)

    def test_coverage_penalises_low_counts(self):
        sparse = [i * 21600.0 for i in range(4)]
        self.assertLess(F.coverage_score(sparse, 0, 86400), 0.1)

    def test_short_inputs_are_safe(self):
        for fn in (F.regularity_score, F.periodicity_score, F.skew_score, F.size_score):
            self.assertEqual(fn([]), 0.0)
            self.assertEqual(fn([5.0]), 0.0)


if __name__ == "__main__":
    unittest.main()
