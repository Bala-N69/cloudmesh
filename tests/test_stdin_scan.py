import json
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class StdinScanTests(unittest.TestCase):
    def run_scan(self, payload, *args):
        return subprocess.run(
            [sys.executable, "-m", "cloudmesh_sentinel.cli", "-", *args],
            input=payload, text=True, capture_output=True, cwd=ROOT, timeout=10,
        )

    def test_terraform_stdin_respects_gate(self):
        payload = (ROOT / "examples/demo-plan.json").read_text()
        result = self.run_scan(payload, "--format", "json", "--fail-on", "high")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["summary"]["HIGH"], 3)

    def test_kubernetes_stdin(self):
        payload = (ROOT / "examples/kubernetes-safe.json").read_text()
        result = self.run_scan(payload, "--input-kind", "kubernetes")
        self.assertEqual(result.returncode, 0)
        self.assertIn("0 finding(s)", result.stdout)

    def test_stdin_preserves_strict_parser(self):
        for payload in ('{"resource_changes":[],"resource_changes":[]}',
                        '{"resource_changes":[],"value":NaN}'):
            with self.subTest(payload=payload):
                result = self.run_scan(payload)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")

    def test_sarif_source_is_stdin(self):
        result = self.run_scan((ROOT / "examples/demo-plan.json").read_text(),
                               "--format", "sarif")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, "")
        self.assertEqual(result.stdout.count('"uri": "stdin"'), 3)

    def test_stdin_disallows_file_source_root(self):
        result = self.run_scan("{}", "--format", "sarif", "--source-root", str(ROOT))
        self.assertEqual(result.returncode, 2)
        self.assertIn("requires a file path", result.stderr)


if __name__ == "__main__":
    unittest.main()
