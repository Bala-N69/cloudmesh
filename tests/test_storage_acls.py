import json
from pathlib import Path
import subprocess
import sys
import unittest

from cloudmesh_sentinel.cli import scan_plan

ROOT = Path(__file__).resolve().parents[1]


def plan(kind, after):
    return {"resource_changes": [{"type": kind, "address": kind + ".demo",
            "change": {"actions": ["create"], "after": after}}]}


class StorageAclTests(unittest.TestCase):
    def test_public_role_entities_and_canned_acls(self):
        for kind in ("google_storage_bucket_acl", "google_storage_object_acl",
                     "google_storage_default_object_acl"):
            for after in ({"role_entity": ["READER:allUsers"]},
                          {"role_entity": ["READER:allAuthenticatedUsers"]},
                          {"predefined_acl": "publicRead"},
                          {"default_acl": "authenticatedRead"}):
                with self.subTest(kind=kind, after=after):
                    findings = scan_plan(plan(kind, after))
                    self.assertEqual(len(findings), 1)
                    self.assertEqual(findings[0][0], "HIGH")

    def test_access_control_entities(self):
        for kind in ("google_storage_bucket_access_control", "google_storage_object_access_control",
                     "google_storage_default_object_access_control"):
            with self.subTest(kind=kind):
                self.assertEqual(scan_plan(plan(kind, {"entity": "allUsers", "role": "READER"}))[0][0], "HIGH")
                self.assertEqual(scan_plan(plan(kind, {"entity": "user-example@example.invalid"})), [])

    def test_private_acls_and_malformed_shapes(self):
        self.assertEqual(scan_plan(plan("google_storage_bucket_acl", {"predefined_acl": "private"})), [])
        for after in ({"role_entity": "READER:allUsers"}, {"role_entity": [None]},
                      {"role_entity": ["allUsers"]}, {"entity": 4}, {"predefined_acl": []}):
            with self.subTest(after=after), self.assertRaisesRegex(ValueError, "ACL|predefined"):
                scan_plan(plan("google_storage_bucket_acl", after))

    def test_example_fails_high_gate(self):
        path = ROOT / "examples/gcp-public-acl-risk-plan.json"
        self.assertEqual(len(scan_plan(json.loads(path.read_text()))), 2)
        result = subprocess.run([sys.executable, str(ROOT / "cloudmesh_sentinel/cli.py"), str(path),
                                 "--fail-on", "high"], cwd=ROOT,
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("Cloud Storage ACL", result.stdout)
