from __future__ import annotations

import unittest

from tracechain_fd.kernel_index_model import KernelIndexModel, run_model_check


class KernelIndexModelTests(unittest.TestCase):
    def test_witness_loss_falls_back_and_keeps_real_fd_evidence(self) -> None:
        model = KernelIndexModel(resource_limit=1)
        model.open_fd(3, 0)
        model.dup_fd(3, 4)
        model.dup_fd(3, 5)
        model.close_fd(4)
        model.close_fd(3)
        decision = model.decide({0})
        self.assertEqual((decision.outcome, decision.path), ("VIOLATION", "bounded_scan"))
        self.assertEqual((decision.reason, decision.witness_fd), ("witness_lost", 5))

    def test_map_pressure_never_passes_a_real_exposure(self) -> None:
        model = KernelIndexModel(resource_limit=2, fd_state_capacity=1)
        model.open_fd(3, 0)
        model.open_fd(4, 1)
        decision = model.decide({1})
        self.assertEqual(decision.outcome, "VIOLATION")
        self.assertEqual(model.stats["map_update_failures"], 1)

    def test_high_fd_gap_is_inconclusive_and_fail_closed(self) -> None:
        model = KernelIndexModel(resource_limit=2, fd_state_capacity=1, scan_limit=256)
        model.open_fd(3, 0)
        model.open_fd(400, 1)
        decision = model.decide({1})
        self.assertEqual(decision.outcome, "INCONCLUSIVE")
        self.assertEqual(decision.oracle_fds, (400,))
        self.assertTrue(decision.enforce_blocked)

    def test_randomized_check_is_deterministic_and_has_zero_false_negatives(self) -> None:
        first = run_model_check(seeds=8, steps_per_seed=500)
        second = run_model_check(seeds=8, steps_per_seed=500)
        self.assertEqual(first["status"], "PASS")
        self.assertEqual(first["metrics"]["false_negatives"], 0)
        self.assertEqual(first["metrics"]["false_positives"], 0)
        self.assertEqual(first["deterministic_trace_sha256"], second["deterministic_trace_sha256"])


if __name__ == "__main__":
    unittest.main()
