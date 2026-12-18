from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).with_name("run_proj32_privileged_acceptance.py")
SPEC = importlib.util.spec_from_file_location("run_proj32_privileged_acceptance", SCRIPT)
if SPEC is None or SPEC.loader is None:  # pragma: no cover
    raise RuntimeError("无法加载 proj32 特权总验收脚本")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class Proj32PrivilegedAcceptanceTests(unittest.TestCase):
    def test_preflight_requires_collector_tls_and_active_bpf_lsm(self) -> None:
        capability = {
            "kernel": {
                "version_supported": True, "architecture_supported": True,
                "btf": True, "bpffs": True, "lsm": ["lockdown", "bpf"],
            },
            "collector": {"available": True, "reasons": []},
            "tls": {"available": True, "reasons": []},
            "guard": {"available": True, "reasons": []},
        }
        attestation = {"complete": True}
        with patch.object(MODULE.platform, "system", return_value="Linux"):
            checks, blockers = MODULE.preflight(capability, attestation)
        self.assertTrue(all(checks.values()))
        self.assertEqual(blockers, [])
        capability["kernel"]["lsm"] = ["lockdown"]
        capability["guard"] = {"available": False, "reasons": ["LSM 未启用 bpf"]}
        with patch.object(MODULE.platform, "system", return_value="Linux"):
            checks, blockers = MODULE.preflight(capability, attestation)
        self.assertFalse(checks["bpf_lsm_active"])
        self.assertFalse(checks["bpf_lsm_runtime_available"])
        self.assertIn("LSM 未启用 bpf", blockers)

    def test_preflight_rejects_old_kernel_or_unverified_architecture(self) -> None:
        capability = {
            "kernel": {
                "version_supported": False, "architecture_supported": False,
                "btf": True, "bpffs": True, "lsm": ["bpf"],
            },
            "collector": {"available": True, "reasons": []},
            "tls": {"available": True, "reasons": []},
            "guard": {"available": True, "reasons": []},
        }
        with patch.object(MODULE.platform, "system", return_value="Linux"):
            checks, blockers = MODULE.preflight(capability, {"complete": True})
        self.assertFalse(checks["kernel_5_15_or_newer"])
        self.assertFalse(checks["x86_64_abi"])
        self.assertTrue(any("5.15" in item for item in blockers))
        self.assertTrue(any("x86-64" in item for item in blockers))

    def test_runtime_attestation_binds_boot_btf_manifest_and_loaders(self) -> None:
        with TemporaryDirectory() as raw:
            root = Path(raw)
            boot = root / "boot_id"
            boot.write_text("12345678-1234-5678-9234-567812345678\n", encoding="ascii")
            btf = root / "vmlinux"
            btf.write_bytes(b"BTF")
            manifest = root / "SHA256SUMS.txt"
            source = root / "source.txt"
            source.write_text("source\n", encoding="utf-8")
            manifest.write_text(
                f"{MODULE.file_sha256(source)}  source.txt\n", encoding="utf-8",
            )
            binaries = {}
            for name in ("collector", "guard", "tls"):
                binary = root / name
                binary.write_bytes(name.encode("ascii"))
                binaries[name] = {"available": True, "binary": str(binary), "reasons": []}
            capability = {
                "kernel": {"release": "6.6.1", "machine": "x86_64", "btf": True, "btf_path": str(btf)},
                **binaries,
            }
            first = MODULE.runtime_attestation(
                capability, boot_id_path=boot, manifest_path=manifest,
            )
            second = MODULE.runtime_attestation(
                capability, boot_id_path=boot, manifest_path=manifest,
            )
            checks = MODULE.attestation_continuity(first, second, include_binaries=True)
            self.assertTrue(first["complete"])
            self.assertTrue(first["source_manifest_valid"])
            self.assertEqual(first["source_manifest_entries"], 1)
            self.assertTrue(all(checks.values()))
            second["boot_id"] = "87654321-4321-6789-9234-567812345678"
            checks = MODULE.attestation_continuity(first, second, include_binaries=True)
            self.assertFalse(checks["same_boot_id"])

    def test_runtime_attestation_rejects_a_stale_source_manifest(self) -> None:
        with TemporaryDirectory() as raw:
            root = Path(raw)
            source = root / "source.txt"
            source.write_text("changed\n", encoding="utf-8")
            manifest = root / "SHA256SUMS.txt"
            manifest.write_text(f"{'0' * 64}  source.txt\n", encoding="utf-8")
            valid, count, errors = MODULE.verify_source_manifest(manifest)
        self.assertFalse(valid)
        self.assertEqual(count, 1)
        self.assertTrue(any("摘要不匹配" in item for item in errors))

    def test_preflight_rejects_incomplete_runtime_attestation(self) -> None:
        capability = {
            "kernel": {
                "version_supported": True, "architecture_supported": True,
                "btf": True, "bpffs": True, "lsm": ["bpf"],
            },
            "collector": {"available": True, "reasons": []},
            "tls": {"available": True, "reasons": []},
            "guard": {"available": True, "reasons": []},
        }
        with patch.object(MODULE.platform, "system", return_value="Linux"):
            checks, blockers = MODULE.preflight(capability, {"complete": False})
        self.assertFalse(checks["runtime_attestation_complete"])
        self.assertTrue(any("boot_id" in item for item in blockers))

    def test_monitoring_preflight_does_not_require_optional_bpf_lsm(self) -> None:
        capability = {
            "kernel": {
                "version_supported": True, "architecture_supported": True,
                "btf": True, "bpffs": True, "lsm": [],
            },
            "collector": {"available": True, "reasons": []},
            "tls": {"available": True, "reasons": []},
            "guard": {"available": False, "reasons": ["LSM 未启用 bpf"]},
        }
        with patch.object(MODULE.platform, "system", return_value="Linux"):
            checks, blockers = MODULE.preflight(
                capability, {"complete": True}, require_guard=False,
            )
        self.assertTrue(all(checks.values()))
        self.assertNotIn("bpf_lsm_active", checks)
        self.assertFalse(any("LSM" in item for item in blockers))
        self.assertEqual([item[0] for item in MODULE.MONITORING_STAGES], [
            "equivalence", "tls", "atomic", "overhead",
        ])

    def test_stage_validation_rejects_green_exit_without_strict_metrics(self) -> None:
        with TemporaryDirectory() as raw:
            path = Path(raw) / "summary.json"
            value = {
                "schema_version": "tracechain-agent-ebpf-equivalence-1.0",
                "status": "PASS", "workloads_executed": True,
                "metrics": {
                    "semantic_equivalence_rate": 100.0,
                    "ebpf_lost_events": 0,
                },
            }
            path.write_text(json.dumps(value), encoding="utf-8")
            stage = MODULE.validate_stage(
                "equivalence", "tracechain-agent-ebpf-equivalence-1.0", 0, value, path,
            )
            self.assertTrue(stage["passed"])
            value["metrics"]["ebpf_lost_events"] = 1
            path.write_text(json.dumps(value), encoding="utf-8")
            stage = MODULE.validate_stage(
                "equivalence", "tracechain-agent-ebpf-equivalence-1.0", 0, value, path,
            )
            self.assertFalse(stage["passed"])
            self.assertFalse(stage["checks"]["zero_lost_events"])

    def test_evidence_chain_rejects_spliced_or_tampered_stage(self) -> None:
        acceptance_id = "acceptance-one"
        stages = []
        previous = None
        for index, name in enumerate(("equivalence", "tls", "atomic"), 1):
            stage = {"name": name, "summary_sha256": str(index) * 64}
            stage["evidence_link"] = MODULE.evidence_link(
                acceptance_id=acceptance_id, index=index, name=name,
                summary_sha256=stage["summary_sha256"], previous_sha256=previous,
            )
            previous = stage["evidence_link"]["link_sha256"]
            stages.append(stage)
        self.assertTrue(MODULE.verify_evidence_chain(stages, acceptance_id))
        stages[1]["summary_sha256"] = "f" * 64
        self.assertFalse(MODULE.verify_evidence_chain(stages, acceptance_id))

    def test_competition_profile_contains_real_agent_and_matrix(self) -> None:
        self.assertEqual([item[0] for item in MODULE.COMPETITION_STAGES], [
            "equivalence", "tls", "atomic", "real_agent", "performance_matrix",
        ])
        command = MODULE.stage_command(
            "real_agent", "tests/run_real_agent_acceptance.py", Path("out"), 30,
            provider="codex", executable="/usr/bin/codex", consent_live_agent=True,
        )
        self.assertIn("--consent-live-agent", command)
        self.assertIn("/usr/bin/codex", command)


if __name__ == "__main__":
    unittest.main()
