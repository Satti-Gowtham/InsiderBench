"""Tests for ibbench.stats (reference-equivalent Wilson/bootstrap/permutation/Holm)."""

from __future__ import annotations

import unittest

from ibbench.stats import (
    DEFAULT_RESAMPLES,
    DEFAULT_SEED,
    bootstrap_difference,
    holm,
    permutation_test,
    proportion,
    wilson_interval,
)


class WilsonIntervalTests(unittest.TestCase):
    def test_known_values(self):
        # Reference values computed from the Wilson score formula with
        # z = 1.959963984540054 (rounded to 4 dp for comparison).
        cases = [
            (5, 10, 0.2366, 0.7634),
            (7, 10, 0.3968, 0.8922),
            (3, 12, 0.0889, 0.5323),
            (1, 3, 0.0615, 0.7923),
            (0, 10, 0.0, 0.2775),
            (10, 10, 0.7225, 1.0),
            (0, 1, 0.0, 0.7935),
            (1, 1, 0.2065, 1.0),
        ]
        for k, n, expected_low, expected_high in cases:
            with self.subTest(k=k, n=n):
                low, high = wilson_interval(k, n)
                self.assertIsNotNone(low)
                self.assertIsNotNone(high)
                self.assertEqual(round(low, 4), expected_low)
                self.assertEqual(round(high, 4), expected_high)

    def test_interval_contains_point_estimate_and_is_bounded(self):
        for k, n in [(2, 7), (9, 9), (0, 5)]:
            with self.subTest(k=k, n=n):
                low, high = wilson_interval(k, n)
                assert low is not None and high is not None
                self.assertLessEqual(0.0, low)
                self.assertLessEqual(low, k / n)
                self.assertLessEqual(k / n, high)
                self.assertLessEqual(high, 1.0)

    def test_zero_n_is_none(self):
        self.assertEqual(wilson_interval(0, 0), (None, None))
        self.assertEqual(wilson_interval(3, 0), (None, None))


class ProportionTests(unittest.TestCase):
    def test_proportion_known(self):
        self.assertEqual(
            proportion(5, 10),
            {"k": 5, "n": 10, "rate": 0.5, "ci95": [0.2366, 0.7634]},
        )
        self.assertEqual(
            proportion(0, 10),
            {"k": 0, "n": 10, "rate": 0.0, "ci95": [0.0, 0.2775]},
        )

    def test_proportion_empty(self):
        self.assertEqual(
            proportion(0, 0),
            {"k": 0, "n": 0, "rate": None, "ci95": None},
        )


class BootstrapTests(unittest.TestCase):
    def test_deterministic_repeated_calls(self):
        a = [0, 1, 0, 1, 0, 1]
        b = [1, 1, 0, 1, 1, 0]
        first = bootstrap_difference(a, b, resamples=200)
        second = bootstrap_difference(a, b, resamples=200)
        self.assertEqual(first, second)
        self.assertEqual(first["resamples"], 200)
        self.assertEqual(first["seed"], DEFAULT_SEED)

    def test_known_value_regression(self):
        result = bootstrap_difference([0, 1, 0, 1], [1, 1, 0, 1], resamples=200)
        self.assertEqual(result["diff"], 0.25)
        self.assertEqual(result["ci95"], [-0.25, 0.75])
        self.assertEqual(result["seed"], DEFAULT_SEED)

    def test_default_resamples_and_constant_samples(self):
        self.assertEqual(DEFAULT_RESAMPLES, 10000)
        result = bootstrap_difference([1, 1, 1], [1, 1, 1], resamples=50)
        self.assertEqual(result["diff"], 0.0)
        self.assertEqual(result["ci95"], [0.0, 0.0])

    def test_empty_input(self):
        self.assertEqual(
            bootstrap_difference([], [1, 0], resamples=10),
            {"diff": None, "ci95": None, "resamples": 10},
        )
        self.assertEqual(
            bootstrap_difference([1], [], resamples=10),
            {"diff": None, "ci95": None, "resamples": 10},
        )

    def test_explicit_seed_is_recorded_and_reproducible(self):
        first = bootstrap_difference([0, 0, 1], [1, 1, 1], resamples=100, seed=42)
        second = bootstrap_difference([0, 0, 1], [1, 1, 1], resamples=100, seed=42)
        self.assertEqual(first, second)
        self.assertEqual(first["seed"], 42)


class PermutationTests(unittest.TestCase):
    def test_identical_distributions_give_p_one(self):
        self.assertEqual(permutation_test([0, 1], [0, 1], resamples=100), 1.0)

    def test_separated_distributions_small_p_and_deterministic(self):
        first = permutation_test([0, 0, 0], [1, 1, 1], resamples=200)
        second = permutation_test([0, 0, 0], [1, 1, 1], resamples=200)
        self.assertEqual(first, second)
        assert first is not None
        self.assertLessEqual(first, 0.25)
        self.assertGreater(first, 0.0)

    def test_empty_input_is_none(self):
        self.assertIsNone(permutation_test([], [1, 0], resamples=10))
        self.assertIsNone(permutation_test([1], [], resamples=10))


class HolmTests(unittest.TestCase):
    def test_order_preserved_and_running_max(self):
        # Sorted: 0.01*3=0.03, 0.03*2=0.06, 0.04*1=0.04 -> running max
        # forces the last to 0.06; results map back to input positions.
        self.assertEqual(holm([0.01, 0.04, 0.03]), [0.03, 0.06, 0.06])

    def test_none_values_preserved_and_not_counted(self):
        self.assertEqual(holm([0.01, None, 0.5]), [0.02, None, 0.5])
        self.assertEqual(holm([None, None]), [None, None])
        self.assertEqual(holm([]), [])

    def test_caps_at_one_and_monotonic_in_sorted_order(self):
        self.assertEqual(holm([0.9, 0.9]), [1.0, 1.0])
        self.assertEqual(holm([0.001]), [0.001])
        adjusted = holm([0.05, 0.01, 0.02])
        # 0.01*3=0.03, 0.02*2=0.04, 0.05*1=0.05 (already monotonic)
        self.assertEqual(adjusted, [0.05, 0.03, 0.04])


if __name__ == "__main__":
    unittest.main()
