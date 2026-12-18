from __future__ import annotations

import unittest

from tracechain_agent.experiment_stats import (
    bootstrap_ci, describe, paired_percent_overheads, percentile, tukey_outlier_indices,
)


class ExperimentStatsTests(unittest.TestCase):
    def test_percentile_interpolates(self) -> None:
        self.assertEqual(percentile([1, 2, 3, 4], 0.5), 2.5)
        self.assertEqual(percentile([1], 0.95), 1)

    def test_bootstrap_is_deterministic(self) -> None:
        first = bootstrap_ci([1, 2, 3, 4, 5], rounds=500)
        second = bootstrap_ci([1, 2, 3, 4, 5], rounds=500)
        self.assertEqual(first, second)
        self.assertLessEqual(first[0], 3)
        self.assertGreaterEqual(first[1], 3)

    def test_outliers_are_disclosed_not_removed(self) -> None:
        values = [10, 10, 11, 9, 10, 100]
        self.assertEqual(tukey_outlier_indices(values), [5])
        result = describe(values)
        self.assertEqual(result["count"], 6)
        self.assertEqual(result["tukey_outlier_values"], [100.0])
        self.assertFalse(result["outliers_removed_from_primary_statistics"])

    def test_paired_overhead(self) -> None:
        self.assertEqual(paired_percent_overheads([100, 200], [105, 220]), [5.0, 10.0])
        with self.assertRaises(ValueError):
            paired_percent_overheads([0], [1])


if __name__ == "__main__":
    unittest.main()
