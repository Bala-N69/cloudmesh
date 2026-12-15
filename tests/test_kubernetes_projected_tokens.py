import json
from pathlib import Path
import subprocess
import sys
import unittest

from cloudmesh_sentinel.cli import scan_kubernetes

ROOT = Path(__file__).resolve().parents[1]


def workload(volumes):
    return {"kind": "Pod", "metadata": {"name": "demo"}, "spec": {
        "automountServiceAccountToken": False, "volumes": volumes,
        "securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
        "containers": [{"name": "web", "image": "example.invalid/demo:1.0",
                        "securityContext": {"allowPrivilegeEscalation": False, "runAsNonRoot": True,
                                            "readOnlyRootFilesystem": True,
                                            "capabilities": {"drop": ["ALL"]}}}]}}


class ProjectedTokenTests(unittest.TestCase):
    def test_explicit_projection_warns_despite_automount_disabled(self):
        volume = {"name": "api-token", "projected": {"sources": [
            {"configMap": {"name": "settings"}},
            {"serviceAccountToken": {"path": "token", "audience": "api"}}]}}
        findings = scan_kubernetes(workload([volume]))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0][0], "MEDIUM")
        self.assertIn("projects a service-account token", findings[0][2])

    def test_non_token_projection_is_not_flagged(self):
        document = workload([{"name": "config", "projected": {"sources": [
            {"configMap": {"name": "settings"}}]}}])
        self.assertEqual(scan_kubernetes(document), [])

    def test_malformed_projected_sources_fail_closed(self):
        for volume in ("bad", [None], [{"projected": []}],
                       [{"projected": {"sources": "bad"}}],
                       [{"projected": {"sources": [{"serviceAccountToken": True}]}}]):
            with self.subTest(volume=volume), self.assertRaisesRegex(ValueError, "volume|sources|serviceAccountToken"):
                scan_kubernetes(workload(volume))

    def test_example_reports_one_medium_and_gate(self):
        path = ROOT / "examples/kubernetes-projected-token.json"
        document = json.loads(path.read_text())
        self.assertEqual(len(scan_kubernetes(document)), 1)
        result = subprocess.run([sys.executable, str(ROOT / "cloudmesh_sentinel/cli.py"), str(path),
                                 "--input-kind", "kubernetes", "--fail-on", "medium"],
                                cwd=ROOT, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("projects a service-account token", result.stdout)
