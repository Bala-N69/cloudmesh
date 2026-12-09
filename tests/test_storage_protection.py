"""Bucket public-access and recovery checks use only explicit plan values."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from cloudmesh_sentinel.cli import scan_plan


ROOT = Path(__file__).resolve().parents[1]


def plan(after, before=None):
    return {"resource_changes": [{"type": "google_storage_bucket", "address": "bucket.example",
                                  "change": {"actions": ["update"], "before": before, "after": after}}]}


class StorageProtectionTests(unittest.TestCase):
    def test_explicit_risk_example_and_safe_example(self):
        risky = json.loads((ROOT / "examples/gcp-storage-risk-plan.json").read_text())
        findings = scan_plan(risky)
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(severity == "MEDIUM" for severity, _, _ in findings))
        self.assertIn("inherited", findings[0][2])
        self.assertIn("soft delete", findings[1][2])
        safe = json.loads((ROOT / "examples/safe-plan.json").read_text())
        self.assertEqual(scan_plan(safe), [])

    def test_missing_unknown_and_positive_values_do_not_claim_risk(self):
        for after in ({}, {"public_access_prevention": None, "soft_delete_policy": None},
                      {"public_access_prevention": "enforced", "soft_delete_policy": []},
                      {"public_access_prevention": "inherited"},
                      {"soft_delete_policy": [{"retention_duration_seconds": 604800}]},
                      {"soft_delete_policy": [{}]}):
            with self.subTest(after=after):
                self.assertEqual(scan_plan(plan(after)), [])

    def test_only_explicit_prevention_downgrade_is_flagged(self):
        downgraded = plan({"public_access_prevention": "inherited"},
                          {"public_access_prevention": "enforced"})
        self.assertEqual(len(scan_plan(downgraded)), 1)
        self.assertIn("changes from enforced", scan_plan(downgraded)[0][2])
        self.assertEqual(scan_plan(plan({"public_access_prevention": "inherited"},
                                        {"public_access_prevention": "inherited"})), [])

    def test_invalid_shapes_are_rejected(self):
        invalid = [
            {"public_access_prevention": "disabled"},
            {"public_access_prevention": False},
            {"public_access_prevention": []},
            {"soft_delete_policy": {}},
            {"soft_delete_policy": [None]},
            {"soft_delete_policy": [{}, {}]},
            {"soft_delete_policy": [{"retention_duration_seconds": True}]},
            {"soft_delete_policy": [{"retention_duration_seconds": "0"}]},
            {"soft_delete_policy": [{"retention_duration_seconds": -1}]},
        ]
        for after in invalid:
            with self.subTest(after=after), self.assertRaises(ValueError):
                scan_plan(plan(after))

    def test_invalid_later_resource_has_no_partial_cli_or_batch_report(self):
        document = {"resource_changes": [
            plan({"public_access_prevention": "inherited"},
                 {"public_access_prevention": "enforced"})["resource_changes"][0],
            plan({"soft_delete_policy": [{"retention_duration_seconds": "0"}]})["resource_changes"][0],
        ]}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "invalid.json"
            path.write_text(json.dumps(document))
            manifest = Path(directory) / "batch.json"
            manifest.write_text(json.dumps({"inputs": [{"path": "invalid.json", "kind": "terraform"}]}))
            for command in (("cloudmesh_sentinel.cli", path), ("cloudmesh_sentinel.batch", manifest)):
                with self.subTest(command=command):
                    result = subprocess.run([sys.executable, "-m", command[0], str(command[1]),
                                             "--format", "json"], cwd=ROOT, capture_output=True,
                                            text=True, timeout=10)
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(result.stdout, "")

    def test_risky_example_meets_medium_gate_not_high_gate(self):
        path = ROOT / "examples/gcp-storage-risk-plan.json"
        for gate, expected in (("medium", 1), ("high", 0)):
            with self.subTest(gate=gate):
                result = subprocess.run([sys.executable, "-m", "cloudmesh_sentinel.cli", str(path),
                                         "--fail-on", gate], cwd=ROOT, capture_output=True,
                                        text=True, timeout=10)
                self.assertEqual(result.returncode, expected)
                self.assertIn("2 finding(s)", result.stdout)
