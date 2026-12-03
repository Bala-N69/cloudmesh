"""Give the broad SYS_ADMIN capability a stronger finding."""
import copy
import json
from pathlib import Path
import unittest

from cloudmesh_sentinel.cli import scan_kubernetes


ROOT = Path(__file__).resolve().parents[1]


class KubernetesSysAdminTests(unittest.TestCase):
    def setUp(self):
        self.document = json.loads((ROOT / "examples/kubernetes-safe.json").read_text())

    def test_sys_admin_is_high_in_all_container_groups(self):
        for group in ("containers", "initContainers", "ephemeralContainers"):
            with self.subTest(group=group):
                document = copy.deepcopy(self.document)
                spec = document["spec"]["template"]["spec"]
                if group != "containers":
                    spec[group] = [copy.deepcopy(spec["containers"][0])]
                spec[group][0]["securityContext"]["capabilities"]["add"] = ["NET_BIND_SERVICE", "SYS_ADMIN"]
                findings = scan_kubernetes(document)
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0][0], "HIGH")
                self.assertIn(f"/{group}/", findings[0][1])
                self.assertIn("SYS_ADMIN", findings[0][2])

    def test_other_additions_keep_medium(self):
        self.document["spec"]["template"]["spec"]["containers"][0]["securityContext"]["capabilities"]["add"] = ["NET_BIND_SERVICE"]
        findings = scan_kubernetes(self.document)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0][0], "MEDIUM")
