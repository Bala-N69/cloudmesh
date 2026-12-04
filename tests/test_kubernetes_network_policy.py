"""Offline NetworkPolicy review focuses on rules with unrestricted peers."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from cloudmesh_sentinel.cli import scan_kubernetes


ROOT = Path(__file__).resolve().parents[1]


def policy(spec, name="policy"):
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": name, "namespace": "lab"}, "spec": spec}


class KubernetesNetworkPolicyTests(unittest.TestCase):
    def test_default_deny_example_and_explicit_empty_rules(self):
        example = json.loads((ROOT / "examples/kubernetes-networkpolicy-safe.json").read_text())
        self.assertEqual(scan_kubernetes(example), [])
        self.assertEqual(scan_kubernetes(policy({"podSelector": {}, "policyTypes": ["Ingress", "Egress"]})), [])

    def test_unrestricted_ingress_and_egress_rules(self):
        document = policy({"podSelector": {}, "policyTypes": ["Ingress", "Egress"],
                           "ingress": [{}], "egress": [{"to": [], "ports": []}]})
        findings = scan_kubernetes(document)
        self.assertEqual(len(findings), 2)
        self.assertEqual([severity for severity, _, _ in findings], ["HIGH", "HIGH"])
        self.assertTrue(all(address == "NetworkPolicy/lab/policy" for _, address, _ in findings))
        self.assertIn("ingress rule 1", findings[0][2])
        self.assertIn("egress rule 1", findings[1][2])

    def test_any_peer_on_limited_ports_is_medium(self):
        findings = scan_kubernetes(policy({"ingress": [{"from": [], "ports": [{"port": 443}]}]}))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0][0], "MEDIUM")

    def test_port_entry_without_number_is_high(self):
        for ports in ([{}], [{"protocol": "UDP"}], [{"port": 443}, {}]):
            with self.subTest(ports=ports):
                findings = scan_kubernetes(policy({"ingress": [{"ports": ports}]}))
                self.assertEqual(findings[0][0], "HIGH")

    def test_explicit_peers_do_not_trigger_unrestricted_rule(self):
        document = policy({"policyTypes": ["Ingress", "Egress"],
                           "ingress": [{"from": [{"podSelector": {"matchLabels": {"app": "client"}}}]}],
                           "egress": [{"to": [{"namespaceSelector": {"matchLabels": {"team": "ops"}}}]}]})
        self.assertEqual(scan_kubernetes(document), [])

    def test_policy_types_control_active_directions(self):
        only_egress = policy({"policyTypes": ["Egress"], "ingress": [{}], "egress": [{}]})
        self.assertEqual(len(scan_kubernetes(only_egress)), 1)
        self.assertIn("egress", scan_kubernetes(only_egress)[0][2])
        inferred = policy({"egress": [{}]})
        self.assertEqual(len(scan_kubernetes(inferred)), 1)
        self.assertIn("egress", scan_kubernetes(inferred)[0][2])

    def test_cli_severity_gate_for_unrestricted_rules(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            path.write_text(json.dumps(policy({"ingress": [{}]})))
            for threshold, expected in (("none", 0), ("medium", 1), ("high", 1)):
                with self.subTest(threshold=threshold):
                    result = subprocess.run([sys.executable, str(ROOT / "cloudmesh_sentinel/cli.py"),
                                             str(path), "--input-kind", "kubernetes", "--format", "json",
                                             "--fail-on", threshold],
                                            cwd=ROOT, capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, expected, result.stderr)
                    self.assertEqual(json.loads(result.stdout)["summary"],
                                     {"total": 1, "MEDIUM": 0, "HIGH": 1})

    def test_malformed_fields_fail_without_partial_cli_report(self):
        invalid_specs = [{"policyTypes": []}, {"policyTypes": ["Ingress", "Ingress"]},
                         {"policyTypes": [{}]}, {"podSelector": []}, {"ingress": {}},
                         {"ingress": [None]}, {"ingress": [{"from": "all"}]},
                         {"egress": [{"to": [None]}]}, {"egress": [{"ports": [None]}]},
                         {"policyTypes": ["Ingress"], "egress": [{"to": "bad"}]}]
        for spec in invalid_specs:
            with self.subTest(spec=spec), self.assertRaises(ValueError):
                scan_kubernetes(policy(spec))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policies.json"
            path.write_text(json.dumps({"kind": "List", "items": [
                policy({"ingress": [{}]}, "open"), policy({"ingress": [{"from": "bad"}]}, "invalid")]}))
            result = subprocess.run([sys.executable, str(ROOT / "cloudmesh_sentinel/cli.py"),
                                     str(path), "--input-kind", "kubernetes", "--format", "json"],
                                    cwd=ROOT, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
