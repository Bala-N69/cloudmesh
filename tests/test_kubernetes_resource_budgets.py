"""Opt-in resource-budget audit for Kubernetes workloads."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from cloudmesh_sentinel.cli import scan_kubernetes


ROOT = Path(__file__).resolve().parents[1]
BUDGET = {"requests": {"cpu": "50m", "memory": "64Mi", "ephemeral-storage": "128Mi"},
          "limits": {"memory": "128Mi", "ephemeral-storage": "256Mi"}}


def workload(resources=None, group="containers"):
    safe = {"name": "main", "resources": BUDGET,
            "securityContext": {"allowPrivilegeEscalation": False, "runAsNonRoot": True,
                                "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}}}
    spec = {"automountServiceAccountToken": False,
            "securityContext": {"runAsNonRoot": True,
                                "seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [dict(safe)]}
    candidate = dict(safe, name="candidate", resources=resources)
    if group == "containers":
        spec["containers"] = [candidate]
    else:
        spec[group] = [candidate]
    return {"kind": "Pod", "metadata": {"name": "budget-demo"}, "spec": spec}


class KubernetesResourceBudgetTests(unittest.TestCase):
    def test_opt_in_and_complete_budget(self):
        self.assertEqual(scan_kubernetes(workload(None)), [])
        self.assertEqual(scan_kubernetes(workload(BUDGET), check_resource_budgets=True), [])

    def test_missing_budget_fields_reported_once_per_container(self):
        for group in ("containers", "initContainers"):
            with self.subTest(group=group):
                findings = scan_kubernetes(workload({}, group), check_resource_budgets=True)
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0][0], "MEDIUM")
                self.assertIn(f"/{group}/candidate", findings[0][1])
                for field in ("requests.cpu", "requests.memory", "requests.ephemeral-storage",
                              "limits.memory", "limits.ephemeral-storage"):
                    self.assertIn(field, findings[0][2])

    def test_ephemeral_containers_are_excluded(self):
        self.assertEqual(scan_kubernetes(workload(None, "ephemeralContainers"),
                                         check_resource_budgets=True), [])

    def test_partial_budget_and_valid_numeric_values(self):
        partial = {"requests": {"cpu": 1, "memory": "64Mi", "ephemeral-storage": "128Mi"},
                   "limits": {"memory": "128Mi"}}
        findings = scan_kubernetes(workload(partial), check_resource_budgets=True)
        self.assertEqual(len(findings), 1)
        self.assertIn("limits.ephemeral-storage", findings[0][2])
        self.assertNotIn("requests.cpu", findings[0][2])

    def test_malformed_supplied_budgets_fail_closed(self):
        cases = [[], False, {"requests": []}, {"limits": "128Mi"},
                 {"requests": {"cpu": True}}, {"requests": {"cpu": 0}},
                 {"limits": {"memory": ""}}, {"limits": {"memory": -1}}]
        for resources in cases:
            with self.subTest(resources=resources), self.assertRaisesRegex(ValueError, "resources"):
                scan_kubernetes(workload(resources), check_resource_budgets=True)

    def test_single_cli_opt_in_gate(self):
        path = ROOT / "examples/kubernetes-budget-risky.json"
        base = [sys.executable, str(ROOT / "cloudmesh_sentinel/cli.py"), str(path),
                "--input-kind", "kubernetes", "--format", "json", "--fail-on", "medium"]
        ordinary = subprocess.run(base, cwd=ROOT, capture_output=True, text=True, timeout=10)
        strict = subprocess.run(base + ["--check-resource-budgets"], cwd=ROOT,
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(ordinary.returncode, 0, ordinary.stderr)
        self.assertEqual(strict.returncode, 1, strict.stderr)
        self.assertEqual(json.loads(strict.stdout)["summary"],
                         {"total": 1, "MEDIUM": 1, "HIGH": 0})

    def test_batch_audits_kubernetes_but_not_terraform(self):
        with tempfile.TemporaryDirectory() as directory:
            manifest = Path(directory) / "batch.json"
            manifest.write_text(json.dumps({"inputs": [
                {"path": str(ROOT / "examples/safe-plan.json"), "kind": "terraform"},
                {"path": str(ROOT / "examples/kubernetes-budget-risky.json"), "kind": "kubernetes"}]}))
            result = subprocess.run([sys.executable, "-m", "cloudmesh_sentinel.batch", str(manifest),
                                     "--format", "json", "--check-resource-budgets", "--fail-on", "medium"],
                                    cwd=ROOT, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 1, result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["summary"]["total"], 1)
            self.assertEqual(report["files"][0]["findings"], [])
            self.assertEqual(len(report["files"][1]["findings"]), 1)

    def test_flag_rejects_terraform_single_input(self):
        result = subprocess.run([sys.executable, str(ROOT / "cloudmesh_sentinel/cli.py"),
                                 str(ROOT / "examples/safe-plan.json"), "--check-resource-budgets"],
                                cwd=ROOT, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 2)
        self.assertIn("requires --input-kind kubernetes", result.stderr)
