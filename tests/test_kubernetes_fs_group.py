"""Review explicitly configured root fsGroup without inferring volume permissions."""
import json
from pathlib import Path
import unittest

from cloudmesh_sentinel.cli import scan_kubernetes


ROOT = Path(__file__).resolve().parents[1]


class KubernetesFsGroupTests(unittest.TestCase):
    def setUp(self):
        self.document = json.loads((ROOT / "examples/kubernetes-safe.json").read_text())
        self.security = self.document["spec"]["template"]["spec"]["securityContext"]

    def test_root_fs_group_reports_medium(self):
        self.security["fsGroup"] = 0
        findings = scan_kubernetes(self.document)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0][0], "MEDIUM")
        self.assertIn("fsGroup 0", findings[0][2])

    def test_missing_null_and_nonroot_are_clean(self):
        for group in (None, 1000):
            with self.subTest(group=group):
                self.security["fsGroup"] = group
                self.assertEqual(scan_kubernetes(self.document), [])

    def test_malformed_group_is_rejected(self):
        for group in ("0", True, -1, 1.5, [], {}):
            with self.subTest(group=group):
                self.security["fsGroup"] = group
                with self.assertRaisesRegex(ValueError, "fsGroup"):
                    scan_kubernetes(self.document)
