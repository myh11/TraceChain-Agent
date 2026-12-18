from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from tracechain_fd.trace_parser import int_arg, parse_trace_directory, quoted_first, split_args


class TraceParserTests(unittest.TestCase):
    def test_nested_commas_do_not_split_arguments(self) -> None:
        self.assertEqual(split_args('AT_FDCWD, "/a,b", O_RDONLY|O_CLOEXEC'), ["AT_FDCWD", '"/a,b"', "O_RDONLY|O_CLOEXEC"])

    def test_utf8_path_is_not_corrupted(self) -> None:
        self.assertEqual(quoted_first('"/mnt/d/大三上/秘密.txt"'), "/mnt/d/大三上/秘密.txt")

    def test_strace_octal_utf8_path_matches_policy_path(self) -> None:
        self.assertEqual(quoted_first('"/mnt/d/\\345\\244\\247\\344\\270\\211\\344\\270\\212.txt"'), "/mnt/d/大三上.txt")

    def test_fd_annotation_uses_the_numeric_prefix(self) -> None:
        self.assertEqual(int_arg("4</tmp/fake_secret.txt>"), 4)

    def test_hexadecimal_integer_is_not_truncated_to_zero(self) -> None:
        self.assertEqual(int_arg("0x80"), 128)

    def test_unfinished_resumed_is_merged_with_raw_reference(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw)
            (base / "trace.log.42").write_text('1.0 openat(AT_FDCWD, "/safe/secret", O_RDONLY <unfinished ...>\n<... openat resumed> ) = 3</safe/secret> <0.0001>\n', encoding="utf-8")
            events, issues = parse_trace_directory(base)
        self.assertEqual(issues, [])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].syscall, "openat")
        self.assertEqual(events[0].value, 3)
        self.assertEqual(events[0].ref.line, 1)

    def test_missing_resumed_is_an_explicit_issue(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw)
            (base / "trace.log.42").write_text('open("/safe/secret", O_RDONLY <unfinished ...>\n', encoding="utf-8")
            _, issues = parse_trace_directory(base)
        self.assertEqual(len(issues), 1)
        self.assertIn("缺少 resumed", issues[0])

    def test_combined_trace_keeps_pending_calls_separate_by_pid(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw)
            (base / "trace.log").write_text(
                '100 1.0 openat(AT_FDCWD, "/safe/a,b\\\"c", O_RDONLY <unfinished ...>\n'
                '101 1.1 getpid() = 101 <0.0001>\n'
                '100 1.2 <... openat resumed> ) = 3</safe/a,b> <0.1000>\n',
                encoding="utf-8",
            )
            events, issues = parse_trace_directory(base)
        self.assertEqual(issues, [])
        self.assertEqual([(item.pid, item.event_id) for item in events], [(101, "p101:e1"), (100, "p100:e1")])
        self.assertEqual(events[1].value, 3)
        self.assertIn("\n", events[1].raw)
        self.assertEqual(events[1].ref.line, 1)


if __name__ == "__main__":
    unittest.main()
