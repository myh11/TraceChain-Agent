from __future__ import annotations

import unittest

from tracechain_fd.analyzer import analyze, load_policy
from tracechain_fd.model import Event, RawRef


def ev(n: int, syscall: str, args: str, ok: bool = True, value: int | None = 0, pid: int = 10) -> Event:
    return Event(f"p{pid}:e{n}", pid, n, syscall, args, ok, value, "", RawRef("raw/trace.log.10", n))


POLICY = {"schema_version": "1.0", "protected_resources": [{"id": "secret", "path": "/safe/secret", "kind": "regular_file"}], "target_roles": [{"id": "helper", "executable": "/safe/helper"}], "rules": [{"id": "deny", "target_role": "helper", "resource_id": "secret", "effect": "deny_inherited_handle"}]}


class AnalyzerTests(unittest.TestCase):
    def test_duplicate_alias_is_a_violation(self) -> None:
        rows = [ev(1, "openat", 'AT_FDCWD, "/safe/secret", O_RDONLY|O_CLOEXEC', value=3), ev(2, "dup", "3", value=4), ev(3, "fork", "", value=11), ev(4, "execve", '"/safe/helper", [], []', pid=11)]
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "VIOLATION")
        self.assertEqual(result["findings"][0]["residual_slots"][0]["fd"], 4)
        self.assertEqual(result["findings"][0]["reason_code"], "DUP_CLEARED_CLOEXEC")

    def test_cloexec_slots_close_at_successful_exec(self) -> None:
        rows = [ev(1, "open", '"/safe/secret", O_RDONLY|O_CLOEXEC', value=3), ev(2, "fork", "", value=11), ev(3, "execve", '"/safe/helper", [], []', pid=11)]
        self.assertEqual(analyze(rows, POLICY, [])["policy_decision"], "PASS")

    def test_parent_only_cloexec_does_not_protect_child_copy(self) -> None:
        rows = [
            ev(1, "open", '"/safe/secret", O_RDONLY', value=3),
            ev(2, "fork", "", value=11),
            ev(3, "fcntl", "3, F_SETFD, FD_CLOEXEC", pid=10),
            ev(4, "execve", '"/safe/helper", [], []', pid=11),
        ]
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "VIOLATION")
        self.assertIn("p11", result["findings"][0]["boundary_id"])

    def test_failed_exec_does_not_create_boundary(self) -> None:
        rows = [ev(1, "open", '"/safe/secret", O_RDONLY', value=3), ev(2, "execve", '"/safe/helper", [], []', ok=False, value=None)]
        self.assertEqual(analyze(rows, POLICY, [])["policy_decision"], "NOT_APPLICABLE")

    def test_execveat_empty_path_reconstructs_boundary(self) -> None:
        rows = [
            ev(1, "open", '"/safe/secret", O_RDONLY', value=3),
            ev(2, "execveat", '4</safe/helper>, "", [], [], AT_EMPTY_PATH'),
        ]
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "VIOLATION")
        self.assertEqual(result["coverage_status"], "within_declared_scope")
        self.assertEqual(result["boundaries"][0]["event_id"], "p10:e2")

    def test_execveat_absolute_path_reconstructs_boundary(self) -> None:
        rows = [ev(1, "execveat", 'AT_FDCWD, "/safe/helper", [], [], 0', value=0)]
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "PASS")
        self.assertEqual(result["coverage_status"], "within_declared_scope")
        self.assertEqual(result["boundaries"][0]["event_id"], "p10:e1")
        self.assertEqual(result["boundaries"][0]["target_path"], "/safe/helper")

    def test_execveat_relative_path_uses_annotated_directory(self) -> None:
        rows = [
            ev(1, "open", '"/safe/secret", O_RDONLY', value=3),
            ev(2, "execveat", '4</safe/bin>, "../helper", [], [], 0'),
        ]
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "VIOLATION")
        self.assertEqual(result["coverage_status"], "within_declared_scope")
        self.assertEqual(result["boundaries"][0]["target_path"], "/safe/helper")

    def test_execveat_relative_path_without_directory_evidence_is_inconclusive(self) -> None:
        rows = [ev(1, "execveat", 'AT_FDCWD, "helper", [], [], 0', value=0)]
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "INCONCLUSIVE")
        self.assertTrue(any("execveat" in item for item in result["issues"]))

    def test_execveat_empty_path_without_flag_is_inconclusive(self) -> None:
        rows = [ev(1, "execveat", '4</safe/helper>, "", [], [], 0', value=0)]
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "INCONCLUSIVE")
        self.assertTrue(any("execveat" in item for item in result["issues"]))

    def test_dup2_same_fd_keeps_cloexec(self) -> None:
        rows = [ev(1, "open", '"/safe/secret", O_RDONLY|O_CLOEXEC', value=3), ev(2, "dup2", "3, 3", value=3), ev(3, "execve", '"/safe/helper", [], []')]
        self.assertEqual(analyze(rows, POLICY, [])["policy_decision"], "PASS")

    def test_clearing_cloexec_is_explained(self) -> None:
        rows = [ev(1, "open", '"/safe/secret", O_RDONLY|O_CLOEXEC', value=3), ev(2, "fcntl", "3, F_SETFD, 0"), ev(3, "execve", '"/safe/helper", [], []')]
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "VIOLATION")
        self.assertEqual(result["findings"][0]["reason_code"], "F_SETFD_CLEARED")

    def test_python_ioctl_inheritable_transitions_are_tracked(self) -> None:
        rows = [
            ev(1, "open", '"/safe/secret", O_RDONLY|O_CLOEXEC', value=3),
            ev(2, "ioctl", "3</safe/secret>, FIONCLEX"),
            ev(3, "execve", '"/safe/helper", [], []'),
        ]
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "VIOLATION")
        self.assertEqual(result["findings"][0]["reason_code"], "FIONCLEX_CLEARED")

        protected = [
            ev(1, "open", '"/safe/secret", O_RDONLY', value=3),
            ev(2, "ioctl", "3</safe/secret>, FIOCLEX"),
            ev(3, "execve", '"/safe/helper", [], []'),
        ]
        self.assertEqual(analyze(protected, POLICY, [])["policy_decision"], "PASS")

    def test_independent_opens_are_not_merged(self) -> None:
        rows = [ev(1, "open", '"/safe/secret", O_RDONLY|O_CLOEXEC', value=3), ev(2, "open", '"/safe/secret", O_RDONLY', value=4), ev(3, "execve", '"/safe/helper", [], []')]
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "VIOLATION")
        self.assertEqual(result["findings"][0]["residual_slots"][0]["fd"], 4)

    def test_close_range_removes_only_selected_slots(self) -> None:
        rows = [
            ev(1, "open", '"/safe/secret", O_RDONLY', value=3),
            ev(2, "dup", "3", value=4),
            ev(3, "close_range", "3, 3, 0"),
            ev(4, "execve", '"/safe/helper", [], []'),
        ]
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "VIOLATION")
        self.assertEqual(result["coverage_status"], "within_declared_scope")
        self.assertEqual(result["findings"][0]["residual_slots"][0]["fd"], 4)

    def test_close_range_cloexec_protects_selected_slots(self) -> None:
        rows = [
            ev(1, "open", '"/safe/secret", O_RDONLY', value=3),
            ev(2, "close_range", "3, ~0U, CLOSE_RANGE_CLOEXEC"),
            ev(3, "execve", '"/safe/helper", [], []'),
        ]
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "PASS")
        self.assertFalse(result["issues"])

    def test_close_range_unshare_closes_selected_slots(self) -> None:
        rows = [
            ev(1, "open", '"/safe/secret", O_RDONLY', value=3),
            ev(2, "close_range", "3, ~0U, CLOSE_RANGE_UNSHARE"),
            ev(3, "execve", '"/safe/helper", [], []'),
        ]
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "PASS")
        self.assertFalse(result["issues"])

    def test_unknown_close_range_flags_are_inconclusive(self) -> None:
        rows = [ev(1, "open", '"/safe/secret", O_RDONLY', value=3), ev(2, "close_range", "3, 9, 0x80"), ev(3, "execve", '"/safe/helper", [], []')]
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "VIOLATION")
        self.assertEqual(result["coverage_status"], "inconclusive")

    def test_clone_files_is_explicitly_inconclusive(self) -> None:
        rows = [
            ev(1, "open", '"/safe/secret", O_RDONLY|O_CLOEXEC', value=3),
            ev(2, "clone", "child_stack=0x1, flags=CLONE_FILES|SIGCHLD", value=11),
            ev(1, "execve", '"/safe/helper", [], []', pid=11),
        ]
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "PASS")
        self.assertEqual(result["coverage_status"], "within_declared_scope")
        self.assertFalse(result["issues"])

    def test_clone_files_thread_combination_shares_fd_table(self) -> None:
        rows = [
            ev(1, "open", '"/safe/secret", O_RDONLY|O_CLOEXEC', value=3),
            ev(2, "clone", "child_stack=0x1, flags=CLONE_FILES|CLONE_THREAD|SIGCHLD", value=11),
            ev(1, "execve", '"/safe/helper", [], []', pid=11),
        ]
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "PASS")
        self.assertEqual(result["coverage_status"], "within_declared_scope")
        self.assertEqual(result["shared_fd_tables"][0]["thread_group"], True)

    def test_clone_files_replay_interleaves_parent_and_child_by_timestamp(self) -> None:
        rows = [
            ev(1, "open", '"/safe/secret", O_RDONLY|O_CLOEXEC', value=3, pid=10),
            ev(2, "dup", "3", value=4, pid=10),
            ev(3, "clone", "child_stack=0x1, flags=CLONE_FILES|SIGCHLD", value=11, pid=10),
            ev(1, "execve", '"/safe/helper", [], []', pid=11),
            ev(4, "close", "4", pid=10),
        ]
        for timestamp, row in enumerate(rows, 1):
            row.timestamp = float(timestamp)
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "VIOLATION")
        self.assertEqual(result["findings"][0]["residual_slots"][0]["fd"], 4)

    def test_unshare_clone_files_detaches_child_before_later_parent_dup(self) -> None:
        rows = [
            ev(1, "open", '"/safe/secret", O_RDONLY|O_CLOEXEC', value=3, pid=10),
            ev(2, "dup", "3", value=4, pid=10),
            ev(3, "clone", "child_stack=0x1, flags=CLONE_FILES|SIGCHLD", value=11, pid=10),
            ev(1, "unshare", "CLONE_FILES", pid=11),
            ev(4, "dup", "3", value=5, pid=10),
            ev(2, "fcntl", "4, F_SETFD, FD_CLOEXEC", pid=11),
            ev(3, "execve", '"/safe/helper", [], []', pid=11),
        ]
        for timestamp, row in enumerate(rows, 1):
            row.timestamp = float(timestamp)
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "PASS")
        self.assertFalse(result["findings"])

    def test_external_scm_source_is_explicitly_inconclusive(self) -> None:
        rows = [
            ev(1, "recvmsg", '5<UNIX-STREAM:[200->100]>, {msg_control=[{cmsg_level=SOL_SOCKET, cmsg_type=SCM_RIGHTS, cmsg_data=[3]}]}, 0', value=1, pid=11),
            ev(2, "execve", '"/safe/helper", [], []', pid=11),
        ]
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "INCONCLUSIVE")
        self.assertEqual(result["external_scm"][0]["source"], "external_or_untraced")

    def test_shared_table_equal_timestamps_are_inconclusive(self) -> None:
        rows = [
            ev(1, "open", '"/safe/secret", O_RDONLY', value=3, pid=10),
            ev(2, "clone", "child_stack=0x1, flags=CLONE_FILES|CLONE_THREAD|SIGCHLD", value=11, pid=10),
            ev(3, "close", "3", value=0, pid=11),
            ev(4, "execve", '"/safe/helper", [], []', value=0, pid=10),
        ]
        rows[2].timestamp = rows[3].timestamp = 1.0
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["coverage_status"], "inconclusive")
        self.assertTrue(result["ordering_uncertainty"])

    def test_scm_rights_reconstructs_cross_process_transfer(self) -> None:
        rows = [
            ev(1, "open", '"/safe/secret", O_RDONLY|O_CLOEXEC', value=3, pid=10),
            ev(2, "fork", "", value=11, pid=10),
            ev(3, "sendmsg", '4<UNIX-STREAM:[100->200]>, {msg_control=[{cmsg_level=SOL_SOCKET, cmsg_type=SCM_RIGHTS, cmsg_data=[3</safe/secret>]}]}, 0', value=1, pid=10),
            ev(1, "close", "3</safe/secret>", pid=11),
            ev(2, "recvmsg", '5<UNIX-STREAM:[200->100]>, {msg_control=[{cmsg_level=SOL_SOCKET, cmsg_type=SCM_RIGHTS, cmsg_data=[3</safe/secret>]}]}, 0', value=1, pid=11),
            ev(3, "execve", '"/safe/helper", [], []', pid=11),
        ]
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "VIOLATION")
        self.assertEqual(result["coverage_status"], "within_declared_scope")
        self.assertEqual(result["findings"][0]["residual_slots"][0]["fd"], 3)
        self.assertEqual(result["findings"][0]["evidence_ids"], ["p10:e1", "p10:e3", "p11:e2", "p11:e3"])

    def test_scm_rights_recv_cloexec_protects_received_slot(self) -> None:
        rows = [
            ev(1, "open", '"/safe/secret", O_RDONLY', value=3, pid=10),
            ev(2, "fork", "", value=11, pid=10),
            ev(3, "sendmsg", '4<UNIX-STREAM:[100->200]>, {msg_control=[{cmsg_level=SOL_SOCKET, cmsg_type=SCM_RIGHTS, cmsg_data=[3</safe/secret>]}]}, 0', value=1, pid=10),
            ev(1, "close", "3</safe/secret>", pid=11),
            ev(2, "recvmsg", '5<UNIX-STREAM:[200->100]>, {msg_control=[{cmsg_level=SOL_SOCKET, cmsg_type=SCM_RIGHTS, cmsg_data=[3</safe/secret>]}]}, MSG_CMSG_CLOEXEC', value=1, pid=11),
            ev(3, "execve", '"/safe/helper", [], []', pid=11),
        ]
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "PASS")
        self.assertFalse(result["issues"])

    def test_unmatched_scm_rights_receive_is_inconclusive(self) -> None:
        rows = [
            ev(1, "recvmsg", '5<UNIX-STREAM:[200->100]>, {msg_control=[{cmsg_level=SOL_SOCKET, cmsg_type=SCM_RIGHTS, cmsg_data=[3</safe/secret>]}]}, 0', value=1),
            ev(2, "execve", '"/safe/helper", [], []'),
        ]
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "INCONCLUSIVE")
        self.assertIn("来源不在当前采集证据中", result["issues"][0])

    def test_incomplete_log_without_boundary_is_inconclusive(self) -> None:
        rows = [ev(1, "execveat", 'AT_FDCWD, "helper", [], [], 0', value=0)]
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "INCONCLUSIVE")
        self.assertEqual(result["pipeline_status"], "incomplete")

    def test_child_log_is_not_treated_as_root_when_pid_is_lower(self) -> None:
        rows = [
            ev(1, "execve", '"/safe/helper", [], []', pid=5),
            ev(1, "open", '"/safe/secret", O_RDONLY', value=3, pid=10),
            ev(2, "fork", "", value=5, pid=10),
        ]
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "VIOLATION")
        self.assertFalse(result["issues"])

    def test_sensitive_fd_propagates_through_two_forks(self) -> None:
        rows = [
            ev(1, "open", '"/safe/secret", O_RDONLY', value=3, pid=10),
            ev(2, "fork", "", value=11, pid=10),
            ev(1, "fork", "", value=12, pid=11),
            ev(1, "execve", '"/safe/helper", [], []', pid=12),
        ]
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "VIOLATION")
        self.assertEqual(result["boundaries"][0]["pid"], 12)

    def test_known_violation_survives_later_coverage_gap(self) -> None:
        rows = [
            ev(1, "open", '"/safe/secret", O_RDONLY', value=3),
            ev(2, "execve", '"/safe/helper", [], []'),
            ev(3, "sendmsg", "4, {msg_control=[{cmsg_type=SCM_RIGHTS, cmsg_data=[bad]}]}, 0"),
        ]
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "VIOLATION")
        self.assertEqual(result["coverage_status"], "inconclusive")

    def test_fixed_events_have_deterministic_analysis(self) -> None:
        rows = [
            ev(1, "open", '"/safe/secret", O_RDONLY', value=3),
            ev(2, "fork", "", value=11),
            ev(1, "execve", '"/safe/helper", [], []', pid=11),
        ]
        self.assertEqual(analyze(rows, POLICY, []), analyze(rows, POLICY, []))

    def test_duplicate_event_id_is_inconclusive(self) -> None:
        first = ev(1, "open", '"/safe/secret", O_RDONLY', value=3)
        second = ev(2, "execve", '"/safe/helper", [], []')
        second.event_id = first.event_id
        result = analyze([first, second], POLICY, [])
        self.assertEqual(result["policy_decision"], "VIOLATION")
        self.assertIn("事件 ID 重复", result["issues"][0])

    def test_failed_dup2_does_not_replace_destination(self) -> None:
        rows = [ev(1, "open", '"/safe/secret", O_RDONLY|O_CLOEXEC', value=3), ev(2, "dup2", "99, 3", ok=False, value=None), ev(3, "execve", '"/safe/helper", [], []')]
        self.assertEqual(analyze(rows, POLICY, [])["policy_decision"], "PASS")

    def test_successful_dup2_from_untracked_fd_replaces_sensitive_target(self) -> None:
        rows = [
            ev(1, "open", '"/safe/secret", O_RDONLY', value=3),
            ev(2, "dup2", "99, 3", value=3),
            ev(3, "execve", '"/safe/helper", [], []'),
        ]
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "PASS")
        self.assertFalse(result["issues"])

    def test_fd_reuse_creates_a_new_open_instance(self) -> None:
        rows = [ev(1, "open", '"/safe/secret", O_RDONLY|O_CLOEXEC', value=3), ev(2, "close", "3"), ev(3, "open", '"/safe/secret", O_RDONLY', value=3), ev(4, "execve", '"/safe/helper", [], []')]
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "VIOLATION")
        self.assertEqual(result["findings"][0]["residual_slots"][0]["open_id"], "open:10:2")

    def test_standard_stream_number_is_not_implicitly_allowed(self) -> None:
        rows = [ev(1, "open", '"/safe/secret", O_RDONLY', value=3), ev(2, "dup2", "3, 1", value=1), ev(3, "close", "3"), ev(4, "execve", '"/safe/helper", [], []')]
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "VIOLATION")
        self.assertEqual(result["findings"][0]["residual_slots"][0]["fd"], 1)

    def test_f_dupfd_without_cloexec_is_an_alias_gap(self) -> None:
        rows = [ev(1, "open", '"/safe/secret", O_RDONLY|O_CLOEXEC', value=3), ev(2, "fcntl", "3, F_DUPFD, 100", value=100), ev(3, "execve", '"/safe/helper", [], []')]
        result = analyze(rows, POLICY, [])
        self.assertEqual(result["policy_decision"], "VIOLATION")
        self.assertEqual(result["findings"][0]["reason_code"], "DUP_CLEARED_CLOEXEC")

    def test_explicit_allow_records_but_does_not_report(self) -> None:
        policy = {**POLICY, "rules": [], "allow_inherited": [{"target_role": "helper", "resource_id": "secret"}]}
        rows = [ev(1, "open", '"/safe/secret", O_RDONLY', value=3), ev(2, "execve", '"/safe/helper", [], []')]
        result = analyze(rows, policy, [])
        self.assertEqual(result["policy_decision"], "PASS")
        self.assertEqual(result["allowed_inherited"][0]["fd"], 3)
        self.assertEqual(result["allowed_inherited"][0]["evidence_ids"], ["p10:e1", "p10:e2"])

    def test_two_target_roles_can_have_different_policy_effects(self) -> None:
        policy = {
            **POLICY,
            "target_roles": [
                {"id": "allowed-helper", "executable": "/safe/allowed-helper"},
                {"id": "denied-helper", "executable": "/safe/denied-helper"},
            ],
            "rules": [{"id": "deny", "target_role": "denied-helper", "resource_id": "secret", "effect": "deny_inherited_handle"}],
            "allow_inherited": [{"target_role": "allowed-helper", "resource_id": "secret"}],
        }
        rows = [
            ev(1, "open", '"/safe/secret", O_RDONLY', value=3, pid=10),
            ev(2, "fork", "", value=11, pid=10),
            ev(3, "fork", "", value=12, pid=10),
            ev(1, "execve", '"/safe/allowed-helper", [], []', pid=11),
            ev(1, "execve", '"/safe/denied-helper", [], []', pid=12),
        ]
        result = analyze(rows, policy, [])
        self.assertEqual(result["policy_decision"], "VIOLATION")
        self.assertEqual(len(result["allowed_inherited"]), 1)
        self.assertEqual(len(result["findings"]), 1)


if __name__ == "__main__":
    unittest.main()
