"""Offline RBAC review detects broad rules and high-privilege bindings."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from cloudmesh_sentinel.cli import scan_kubernetes


ROOT = Path(__file__).resolve().parents[1]


def role(rules, kind="Role"):
    return {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind,
            "metadata": {"name": "example", "namespace": "lab"}, "rules": rules}


def binding(role_name, kind="RoleBinding", subjects=None):
    return {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind,
            "metadata": {"name": "example", "namespace": "lab"},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role_name},
            "subjects": subjects if subjects is not None else [{"kind": "ServiceAccount", "name": "app", "namespace": "lab"}]}


class KubernetesRbacTests(unittest.TestCase):
    def test_safe_example_and_narrow_role(self):
        example = json.loads((ROOT / "examples/kubernetes-rbac-safe.json").read_text())
        self.assertEqual(scan_kubernetes(example), [])
        self.assertEqual(scan_kubernetes(role([])), [])

    def test_wildcard_rules(self):
        wildcard = role([{"apiGroups": [""], "resources": ["*"], "verbs": ["*"]}], "ClusterRole")
        findings = scan_kubernetes(wildcard)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0][0], "HIGH")
        self.assertEqual(findings[0][1], "ClusterRole/cluster/example")
        for rule in ({"resources": ["pods"], "verbs": ["*"]},
                     {"resources": ["*"], "verbs": ["get"]}):
            with self.subTest(rule=rule):
                self.assertEqual(scan_kubernetes(role([rule]))[0][0], "MEDIUM")

    def test_secrets_read_in_core_api_group(self):
        findings = scan_kubernetes(role([{"apiGroups": [""], "resources": ["secrets"],
                                         "verbs": ["list"]}]))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0][0], "HIGH")
        self.assertIn("Secrets", findings[0][2])
        self.assertEqual(scan_kubernetes(role([{"apiGroups": ["apps"], "resources": ["secrets"],
                                               "verbs": ["get"]}])), [])
        self.assertEqual(scan_kubernetes(role([{"apiGroups": [""], "resources": ["secrets"],
                                               "verbs": ["create"]}])), [])
        wildcard_read = scan_kubernetes(role([{"apiGroups": [""], "resources": ["*"],
                                               "verbs": ["get"]}]))
        self.assertEqual(len(wildcard_read), 1)
        self.assertEqual(wildcard_read[0][0], "HIGH")

    def test_explicit_escalate_and_bind_permissions(self):
        for verb, resource in (("escalate", "roles"), ("escalate", "clusterroles"),
                               ("bind", "roles"), ("bind", "clusterroles")):
            with self.subTest(verb=verb, resource=resource):
                rule = {"apiGroups": ["rbac.authorization.k8s.io"],
                        "resources": [resource], "verbs": [verb]}
                findings = scan_kubernetes(role([rule]))
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0][0], "HIGH")
                self.assertIn(verb, findings[0][2])
        wildcard_group = {"apiGroups": ["*"], "resources": ["roles"], "verbs": ["escalate"]}
        self.assertEqual(scan_kubernetes(role([wildcard_group]))[0][0], "HIGH")
        wildcard_verbs = {"apiGroups": ["rbac.authorization.k8s.io"],
                          "resources": ["roles"], "verbs": ["*"]}
        wildcard_findings = scan_kubernetes(role([wildcard_verbs]))
        self.assertEqual(wildcard_findings[0][0], "HIGH")
        self.assertIn("escalate, bind", wildcard_findings[0][2])
        limited_binding = {"apiGroups": ["rbac.authorization.k8s.io"],
                           "resources": ["clusterroles"], "resourceNames": ["view"], "verbs": ["bind"]}
        self.assertEqual(scan_kubernetes(role([limited_binding]))[0][0], "HIGH")

    def test_unrelated_escalation_words_are_not_flagged(self):
        for rule in ({"apiGroups": ["apps"], "resources": ["roles"], "verbs": ["escalate"]},
                     {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["rolebindings"], "verbs": ["bind"]},
                     {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["roles"], "verbs": ["get"]}):
            with self.subTest(rule=rule):
                self.assertEqual(scan_kubernetes(role([rule])), [])

    def test_impersonation_scope_and_named_identity(self):
        unrestricted = {"apiGroups": [""], "resources": ["users", "groups"],
                        "verbs": ["impersonate"]}
        findings = scan_kubernetes(role([unrestricted], "ClusterRole"))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0][0], "HIGH")
        self.assertIn("without resourceNames", findings[0][2])
        named = {**unrestricted, "resourceNames": ["debug-user"]}
        named_findings = scan_kubernetes(role([named], "ClusterRole"))
        self.assertEqual(named_findings[0][0], "MEDIUM")
        self.assertIn("named identities", named_findings[0][2])
        service_account = {"apiGroups": [""], "resources": ["serviceaccounts"],
                           "verbs": ["impersonate"]}
        self.assertEqual(scan_kubernetes(role([service_account]))[0][0], "HIGH")
        self.assertEqual(scan_kubernetes(role([unrestricted])), [])
        self.assertEqual(scan_kubernetes(role([{"apiGroups": ["apps"], "resources": ["users"],
                                          "verbs": ["impersonate"]}], "ClusterRole")), [])

    def test_anonymous_binding_subjects(self):
        for subject in ({"kind": "User", "name": "system:anonymous"},
                        {"kind": "Group", "name": "system:unauthenticated"}):
            with self.subTest(subject=subject):
                findings = scan_kubernetes(binding("view", subjects=[subject]))
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0][0], "MEDIUM")
                self.assertIn("anonymous", findings[0][2])
        self.assertEqual(scan_kubernetes(binding("view", subjects=[
            {"kind": "Group", "name": "system:authenticated"}])), [])
        self.assertEqual(scan_kubernetes(binding("view", subjects=[])), [])
        combined = scan_kubernetes(binding("cluster-admin", "ClusterRoleBinding", subjects=[
            {"kind": "Group", "name": "system:unauthenticated"}]))
        self.assertEqual([item[0] for item in combined], ["HIGH", "MEDIUM"])

    def test_cluster_admin_bindings(self):
        for kind, scope in (("RoleBinding", "within the binding namespace"),
                            ("ClusterRoleBinding", "cluster-wide")):
            with self.subTest(kind=kind):
                findings = scan_kubernetes(binding("cluster-admin", kind))
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0][0], "HIGH")
                self.assertIn(scope, findings[0][2])
        self.assertEqual(scan_kubernetes(binding("view")), [])
        self.assertEqual(scan_kubernetes(binding("cluster-admin", subjects=[])), [])

    def test_list_combines_roles_and_bindings(self):
        document = {"kind": "List", "items": [role([{"apiGroups": [""], "resources": ["secrets"],
                                                      "verbs": ["get"]}]), binding("cluster-admin")]}
        self.assertEqual(len(scan_kubernetes(document)), 2)

    def test_cli_severity_gate_blocks_risky_rbac(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rbac.json"
            path.write_text(json.dumps(binding("cluster-admin", "ClusterRoleBinding")))
            result = subprocess.run([sys.executable, str(ROOT / "cloudmesh_sentinel/cli.py"),
                                     str(path), "--input-kind", "kubernetes", "--fail-on", "high"],
                                    cwd=ROOT, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 1)
            self.assertIn("cluster-admin", result.stdout)

    def test_cli_gates_impersonation_and_anonymous_binding(self):
        document = {"kind": "List", "items": [
            role([{"apiGroups": [""], "resources": ["users"], "verbs": ["impersonate"]}], "ClusterRole"),
            binding("view", subjects=[{"kind": "Group", "name": "system:unauthenticated"}])]}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rbac.json"
            path.write_text(json.dumps(document))
            result = subprocess.run([sys.executable, str(ROOT / "cloudmesh_sentinel/cli.py"),
                                     str(path), "--input-kind", "kubernetes", "--format", "json",
                                     "--fail-on", "high"], cwd=ROOT, capture_output=True,
                                    text=True, timeout=10)
            self.assertEqual(result.returncode, 1)
            report = json.loads(result.stdout)
            self.assertEqual(report["summary"], {"total": 2, "MEDIUM": 1, "HIGH": 1})

    def test_invalid_inputs_fail_without_partial_report(self):
        bad_roles = ["rules", [None], [{"verbs": "get"}], [{"verbs": [True]}],
                     [{"verbs": ["get"], "resources": "pods"}],
                     [{"verbs": ["get"], "apiGroups": [False]}]]
        for rules in bad_roles:
            with self.subTest(rules=rules), self.assertRaises(ValueError):
                scan_kubernetes(role(rules))
        bad_bindings = [binding("cluster-admin", subjects=[{}]),
                        binding("cluster-admin", subjects="all"),
                        binding("cluster-admin", kind="ClusterRoleBinding"),
                        binding("cluster-admin")]
        bad_bindings[-2]["roleRef"]["kind"] = "Role"
        bad_bindings[-1]["roleRef"]["apiGroup"] = "other.example"
        for document in bad_bindings:
            with self.subTest(document=document), self.assertRaises(ValueError):
                scan_kubernetes(document)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rbac.json"
            path.write_text(json.dumps({"kind": "List", "items": [
                role([{"resources": ["*"], "verbs": ["*"]}]), role([{"verbs": "bad"}])]}))
            result = subprocess.run([sys.executable, str(ROOT / "cloudmesh_sentinel/cli.py"),
                                     str(path), "--input-kind", "kubernetes", "--format", "json"],
                                    cwd=ROOT, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
