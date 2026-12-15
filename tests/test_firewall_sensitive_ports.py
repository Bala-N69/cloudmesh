import json
from pathlib import Path
import subprocess
import sys
import unittest

from cloudmesh_sentinel.cli import scan_plan

ROOT = Path(__file__).resolve().parents[1]


def plan(ports, protocol="tcp", sources=None):
    return {"resource_changes": [{"type": "google_compute_firewall", "address": "google_compute_firewall.db",
            "change": {"after": {"source_ranges": sources or ["0.0.0.0/0"],
                                 "allow": [{"protocol": protocol, "ports": ports}]}}}]}


class SensitiveFirewallPortTests(unittest.TestCase):
    def test_public_management_and_datastore_ports_high(self):
        for port in ("2375", "3306", "5432", "6379", "27017", "9200", "6443"):
            with self.subTest(port=port):
                self.assertEqual(scan_plan(plan([port]))[0][0], "HIGH")

    def test_ranges_and_ipv6(self):
        self.assertEqual(scan_plan(plan(["5400-5500"], sources=["::/0"]))[0][0], "HIGH")
        self.assertEqual(scan_plan(plan(["443"]))[0][0], "MEDIUM")
        self.assertEqual(scan_plan(plan(["5432"], protocol="udp"))[0][0], "MEDIUM")
        self.assertEqual(scan_plan(plan(["5432"], sources=["10.0.0.0/8"])), [])

    def test_cli_example_fails_high_gate(self):
        path = ROOT / "examples/gcp-database-firewall-risk-plan.json"
        self.assertEqual(scan_plan(json.loads(path.read_text()))[0][0], "HIGH")
        result = subprocess.run([sys.executable, str(ROOT / "cloudmesh_sentinel/cli.py"), str(path),
                                 "--fail-on", "high"], cwd=ROOT,
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("Firewall allows traffic", result.stdout)
