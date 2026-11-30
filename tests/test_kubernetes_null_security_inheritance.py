"""Null container security values inherit pod settings rather than hiding them."""
import json
from pathlib import Path
import unittest

from cloudmesh_sentinel.cli import scan_kubernetes


ROOT = Path(__file__).resolve().parents[1]


class NullSecurityInheritanceTests(unittest.TestCase):
    def setUp(self):
        self.document = json.loads((ROOT / "examples/kubernetes-safe.json").read_text())
        self.spec = self.document["spec"]["template"]["spec"]
        self.security = self.spec["containers"][0]["securityContext"]

    def test_null_values_inherit_safe_pod_settings(self):
        self.security["runAsNonRoot"] = None
        self.security["seccompProfile"] = None
        self.assertEqual(scan_kubernetes(self.document), [])

    def test_explicit_unsafe_overrides_still_report(self):
        self.security["runAsNonRoot"] = False
        self.security["seccompProfile"] = {"type": "Unconfined"}
        findings = scan_kubernetes(self.document)
        self.assertEqual([severity for severity, _, _ in findings], ["HIGH", "MEDIUM"])

    def test_null_without_safe_pod_settings_still_reports(self):
        self.spec["securityContext"].pop("runAsNonRoot")
        self.spec["securityContext"].pop("seccompProfile")
        self.security["runAsNonRoot"] = None
        self.security["seccompProfile"] = None
        findings = scan_kubernetes(self.document)
        self.assertEqual([severity for severity, _, _ in findings], ["HIGH", "MEDIUM"])
