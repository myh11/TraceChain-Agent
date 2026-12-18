"""性能门禁应保留非零退出的 GNU time 计量结果。"""

from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tests.run_agent_performance_matrix import _run_sample, _time_metrics


class PerformanceMatrixTimeTests(unittest.TestCase):
    def test_nonzero_child_exit_keeps_measurement(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "time.tsv"
            path.write_text(
                "Command exited with non-zero status 2\n5.18\t0.14\t4.79\t23472\t2\n",
                encoding="utf-8",
            )
            metrics = _time_metrics(path)
            self.assertEqual(metrics["time_exit_code"], 2.0)
            self.assertEqual(metrics["wall_ms"], 5180.0)

    def test_negative_gnu_wall_is_preserved_but_not_used_for_primary_measurement(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            with (
                patch("tests.run_agent_performance_matrix.subprocess.run", return_value=SimpleNamespace(returncode=0, stderr="")),
                patch("tests.run_agent_performance_matrix.time.monotonic_ns", side_effect=[1_000_000_000, 2_000_000_000]),
                patch("tests.run_agent_performance_matrix._time_metrics", return_value={
                    "wall_ms": -2940.0, "user_cpu_s": 0.5, "system_cpu_s": 0.1,
                    "max_rss_kb": 1024.0, "time_exit_code": 0.0,
                }),
            ):
                sample = _run_sample("time", root / "script.py", "baseline", root / "sample", root, root / "policy.json")
            self.assertGreater(sample["wall_ms"], 0)
            self.assertEqual(sample["gnu_time_wall_ms"], -2940.0)
            self.assertTrue(sample["time_source_issue"])


if __name__ == "__main__":
    unittest.main()
