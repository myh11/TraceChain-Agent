from __future__ import annotations

import hashlib
from pathlib import Path
import tempfile
import unittest

from tests.run_competition_readiness import verify_manifest


class CompetitionReadinessTests(unittest.TestCase):
    def test_manifest_verification_accepts_matching_file(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            project = Path(raw)
            target = project / "evidence.txt"
            target.write_text("真实证据\n", encoding="utf-8")
            digest = hashlib.sha256(target.read_bytes()).hexdigest()
            (project / "SHA256SUMS.txt").write_text(f"{digest}  evidence.txt\n", encoding="utf-8")
            passed, errors, count = verify_manifest(project)
            self.assertTrue(passed)
            self.assertEqual(errors, [])
            self.assertEqual(count, 1)

    def test_manifest_verification_rejects_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            project = Path(raw)
            target = project / "evidence.txt"
            target.write_text("原始内容\n", encoding="utf-8")
            digest = hashlib.sha256(target.read_bytes()).hexdigest()
            (project / "SHA256SUMS.txt").write_text(f"{digest}  evidence.txt\n", encoding="utf-8")
            target.write_text("被修改\n", encoding="utf-8")
            passed, errors, count = verify_manifest(project)
            self.assertFalse(passed)
            self.assertEqual(count, 1)
            self.assertTrue(any("摘要不匹配" in error for error in errors))


if __name__ == "__main__":
    unittest.main()
