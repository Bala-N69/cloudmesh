"""Review explicit root supplemental groups in Kubernetes workloads."""
import json
from pathlib import Path
import unittest

from cloudmesh_sentinel.cli import scan_kubernetes


ROOT = Path(__file__).resolve().parents[1]


class KubernetesSupplementalGroupsTests(unittest.TestCase):
    def setUp(self):
        self.document = json.loads((ROOT / "examples/kubernetes-safe.json").read_text())
        self.security = self.document["spec"]["template"]["spec"]["securityContext"]

    def test_explicit_root_group_reports_once(self):
        self.security["supplementalGroups"] = [1000, 0, 0]
        findings = scan_kubernetes(self.document)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0][0], "MEDIUM")
        self.assertIn("supplemental GID 0", findings[0][2])

    def test_missing_empty_and_nonroot_are_clean(self):
        for groups in (None, [], [1000, 2000]):
            with self.subTest(groups=groups):
                self.security["supplementalGroups"] = groups
                self.assertEqual(scan_kubernetes(self.document), [])

    def test_invalid_values_rejected(self):
        for groups in ("0", 0, {}, [True], [-1], [1.5], ["1000"]):
            with self.subTest(groups=groups):
                self.security["supplementalGroups"] = groups
                with self.assertRaisesRegex(ValueError, "supplementalGroups"):
                    scan_kubernetes(self.document)
