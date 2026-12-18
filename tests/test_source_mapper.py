from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tracechain_fd.source_mapper import build_source_map
from tracechain_fd.trace_parser import parse_trace_directory


class SourceMapperTests(unittest.TestCase):
    def test_strace_stack_lines_do_not_damage_syscall_parser(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            run = Path(temporary)
            raw = run / "raw"
            raw.mkdir()
            (raw / "trace.log.10").write_text(
                '1.000000 openat(AT_FDCWD, "/safe/secret", O_RDONLY|O_CLOEXEC) = 3 <0.001>\n'
                ' > /safe/app(main+0x10) [0x2010]\n'
                '1.100000 dup(3) = 4 <0.001>\n'
                ' > /safe/app(copy_fd+0x8) [0x2028]\n', encoding="utf-8",
            )
            events, issues = parse_trace_directory(raw)
        self.assertEqual([event.syscall for event in events], ["openat", "dup"])
        self.assertEqual(issues, [])

    def test_source_map_associates_frames_with_bounded_event_index(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            run = Path(temporary)
            raw = run / "raw"
            raw.mkdir()
            (raw / "trace.log.10").write_text(
                '1.000000 openat(AT_FDCWD, "/safe/secret", O_RDONLY) = 3\n'
                ' > /safe/app(main+0x10) [0x2010]\n'
                '1.100000 dup(3) = 4\n'
                ' > /safe/app(copy_fd+0x8) [0x2028]\n', encoding="utf-8",
            )
            event_index = {
                "p10:e1": {"file": "raw/trace.log.10", "line": 1},
                "p10:e2": {"file": "raw/trace.log.10", "line": 3},
            }
            def resolved(module, address, source_root, base_cache, location_cache):
                return {"resolved": True, "function": "copy_fd", "source_file": str(run / "src" / "main.c"), "source_line": 42, "project_frame": True}
            with patch("tracechain_fd.source_mapper._resolve_address", side_effect=resolved):
                mapping = build_source_map(raw, event_index, run)
        self.assertEqual(mapping["status"], "COMPLETE")
        self.assertEqual(mapping["summary"]["project_event_count"], 2)
        self.assertEqual(mapping["summary"]["project_coverage_rate"], 100.0)
        self.assertEqual(mapping["event_locations"]["p10:e2"]["primary"]["source_line"], 42)

    def test_unindexed_syscall_breaks_previous_stack_association(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            run = Path(temporary)
            raw = run / "raw"
            raw.mkdir()
            (raw / "trace.log.10").write_text(
                '1.000000 dup(3) = 4\n'
                ' > /safe/app(target_copy+0x8) [0x2028]\n'
                '1.100000 close(9) = 0\n'
                ' > /safe/app(unrelated_close+0x8) [0x2048]\n', encoding="utf-8",
            )
            event_index = {"p10:e1": {"file": "raw/trace.log.10", "line": 1}}

            def resolved(module, address, source_root, base_cache, location_cache):
                return {"resolved": True, "function": address, "source_file": str(run / "main.c"), "source_line": 10, "project_frame": True}

            with patch("tracechain_fd.source_mapper._resolve_address", side_effect=resolved):
                mapping = build_source_map(raw, event_index, run)
        frames = mapping["event_locations"]["p10:e1"]["frames"]
        self.assertEqual([frame["address"] for frame in frames], ["0x2028"])


if __name__ == "__main__":
    unittest.main()
