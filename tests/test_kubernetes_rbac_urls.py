import json
from pathlib import Path
import subprocess
import sys
import unittest

from cloudmesh_sentinel.cli import scan_kubernetes

ROOT = Path(__file__).resolve().parents[1]


def role(urls, verbs=None, kind="ClusterRole"):
    return {"kind": kind, "metadata": {"name": "api-endpoints"},
            "rules": [{"nonResourceURLs": urls, "verbs": verbs or ["get"]}]}


class RbacUrlTests(unittest.TestCase):
    def test_all_urls_are_high(self):
        for url in ("*", "/*"):
            with self.subTest(url=url):
                findings = scan_kubernetes(role([url]))
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0][0], "HIGH")
                self.assertIn("all non-resource URLs", findings[0][2])

    def test_prefix_glob_medium_and_exact_health_path_safe(self):
        self.assertEqual(scan_kubernetes(role(["/healthz"])), [])
        finding = scan_kubernetes(role(["/healthz/*"]))
        self.assertEqual(len(finding), 1)
        self.assertEqual(finding[0][0], "MEDIUM")

    def test_role_cannot_grant_non_resource_urls(self):
        self.assertEqual(scan_kubernetes(role(["/*"], kind="Role")), [])

    def test_malformed_urls_rejected(self):
        for urls in (["relative"], ["/api*more"], ["/a**"], [4], "/*"):
            with self.subTest(urls=urls), self.assertRaisesRegex(ValueError, "nonResourceURLs"):
                scan_kubernetes(role(urls))

    def test_example_fails_high_gate(self):
        path = ROOT / "examples/kubernetes-rbac-urls-risky.json"
        self.assertEqual(len(scan_kubernetes(json.loads(path.read_text()))), 1)
        result = subprocess.run([sys.executable, str(ROOT / "cloudmesh_sentinel/cli.py"), str(path),
                                 "--input-kind", "kubernetes", "--fail-on", "high"],
                                cwd=ROOT, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("all non-resource URLs", result.stdout)
