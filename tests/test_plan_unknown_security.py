"""Unknown Terraform values must not silently appear safe."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from cloudmesh_sentinel.cli import scan_plan

ROOT = Path(__file__).resolve().parents[1]


def plan(kind, unknown, after=None):
    return {"resource_changes": [{"address": kind + ".demo", "type": kind,
            "change": {"actions": ["create"], "after": after or {}, "after_unknown": unknown}}]}


class UnknownSecurityTests(unittest.TestCase):
    def test_unknown_firewall_sources_report_review_not_exposure(self):
        findings = scan_plan(plan("google_compute_firewall", {"source_ranges": True}))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0][0], "MEDIUM")
        self.assertIn("source_ranges", findings[0][2])
        self.assertNotIn("0.0.0.0/0", findings[0][2])

    def test_nested_sql_unknowns_and_parent_unknown(self):
        kind = "google_sql_database_instance"
        nested = {"settings": [{"ip_configuration": [{"ipv4_enabled": True,
                   "authorized_networks": False}], "backup_configuration": True}]}
        finding = scan_plan(plan(kind, nested))[0]
        self.assertIn("settings.ip_configuration.ipv4_enabled", finding[2])
        self.assertIn("settings.backup_configuration", finding[2])
        self.assertNotIn("authorized_networks", finding[2])
        parent = scan_plan(plan(kind, {"settings": True}))[0]
        self.assertIn("until apply: settings;", parent[2])

    def test_all_supported_resource_types_and_safe_unknowns(self):
        cases = [("google_compute_instance", {"network_interface": [
                    {"access_config": True}]}),
                 ("google_storage_bucket", {"public_access_prevention": True}),
                 ("google_container_cluster", {"master_authorized_networks_config": True})]
        for kind, unknown in cases:
            with self.subTest(kind=kind):
                self.assertEqual(scan_plan(plan(kind, unknown))[0][0], "MEDIUM")
        self.assertEqual(scan_plan(plan("google_storage_bucket", {"name": True})), [])
        self.assertEqual(scan_plan(plan("other_type", {"source_ranges": True})), [])
        self.assertEqual(scan_plan(plan("google_compute_firewall", {"allow": False})), [])

    def test_known_risk_and_unknown_risk_both_remain_visible(self):
        document = plan("google_compute_firewall", {"disabled": True},
                        {"source_ranges": ["0.0.0.0/0"], "allow": [{"protocol": "tcp", "ports": ["22"]}]})
        findings = scan_plan(document)
        self.assertEqual([item[0] for item in findings], ["MEDIUM", "HIGH"])

    def test_malformed_unknowns_fail_without_partial_report(self):
        for unknown in (True, [], {"network_interface": {"access_config": True}},
                        {"settings": [{"ip_configuration": "bad"}]}):
            kind = ("google_sql_database_instance" if isinstance(unknown, dict) and "settings" in unknown
                    else "google_compute_instance")
            with self.subTest(unknown=unknown), self.assertRaisesRegex(ValueError, "after_unknown"):
                scan_plan(plan(kind, unknown))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "plan.json"
            path.write_text(json.dumps({"resource_changes": [
                plan("google_compute_firewall", {"source_ranges": True})["resource_changes"][0],
                plan("google_compute_instance", {"network_interface": "bad"})["resource_changes"][0]]}))
            for module in ("cli", "batch"):
                source = path
                if module == "batch":
                    source = Path(directory) / "batch.json"
                    source.write_text(json.dumps({"inputs": [{"path": "plan.json", "kind": "terraform"}]}))
                result = subprocess.run([sys.executable, "-m", "cloudmesh_sentinel." + module,
                                         str(source), "--format", "json"], cwd=ROOT,
                                        capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")

    def test_example_medium_gate(self):
        path = ROOT / "examples/gcp-unknown-risk-plan.json"
        result = subprocess.run([sys.executable, str(ROOT / "cloudmesh_sentinel/cli.py"),
                                 str(path), "--format", "json", "--fail-on", "medium"],
                                cwd=ROOT, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stdout)["summary"]["MEDIUM"], 2)
