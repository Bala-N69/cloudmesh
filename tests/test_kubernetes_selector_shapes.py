import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from cloudmesh_sentinel.cli import scan_kubernetes


ROOT = Path(__file__).resolve().parents[1]


def policy(selector):
    return {"kind": "NetworkPolicy", "metadata": {"name": "demo"},
            "spec": {"podSelector": selector, "policyTypes": ["Ingress"],
                     "ingress": [{"from": [{"podSelector": {"matchLabels": {"app": "client"}}}]}]}}


class SelectorShapeTests(unittest.TestCase):
    def test_valid_expressions_and_empty_selector(self):
        valid = {"matchExpressions": [{"key": "team", "operator": "In", "values": ["platform"]},
                                       {"key": "tier", "operator": "Exists"}]}
        self.assertEqual(scan_kubernetes(policy(valid)), [])
        self.assertEqual(scan_kubernetes(policy({})), [])

    def test_bad_top_level_and_peer_selectors_fail(self):
        invalid = [{"matchLabels": []}, {"matchLabels": {"app": True}},
                   {"matchLabels": {"": "web"}}, {"matchExpressions": {}},
                   {"matchExpressions": [None]},
                   {"matchExpressions": [{"key": "team", "operator": "In", "values": []}]},
                   {"matchExpressions": [{"key": "team", "operator": "Exists", "values": ["x"]}]},
                   {"matchExpressions": [{"key": "team", "operator": "Bad"}]},
                   {"matchExpressions": [{"key": "team", "operator": []}]},
                   {"typo": {}}]
        for selector in invalid:
            with self.subTest(selector=selector), self.assertRaisesRegex(ValueError, "selector|match"):
                scan_kubernetes(policy(selector))
            document = policy({})
            document["spec"]["ingress"][0]["from"][0]["podSelector"] = selector
            with self.subTest(peer=selector), self.assertRaisesRegex(ValueError, "selector|match"):
                scan_kubernetes(document)

    def test_bad_selector_in_second_item_rejects_entire_cli_report(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "list.json"
            path.write_text(json.dumps({"kind": "List", "items": [
                policy({}), policy({"matchLabels": {"app": False}})]}))
            result = subprocess.run([sys.executable, str(ROOT / "cloudmesh_sentinel/cli.py"),
                                     str(path), "--input-kind", "kubernetes", "--format", "json"],
                                    cwd=ROOT, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertIn("matchLabels", result.stderr)
