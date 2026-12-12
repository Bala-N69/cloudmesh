"""Check image tag drift across Kubernetes container groups."""

import subprocess
import sys
import unittest
from pathlib import Path

from cloudmesh_sentinel.cli import scan_kubernetes


def workload(image, group="containers"):
    container = {"name": "web", "image": image, "securityContext": {
        "allowPrivilegeEscalation": False, "runAsNonRoot": True,
        "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}}}
    spec = {"automountServiceAccountToken": False,
            "securityContext": {"runAsNonRoot": True,
                                "seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [container if group == "containers" else
                           {**container, "name": "main", "image": "example.test/app:1.0"}]}
    if group != "containers":
        spec[group] = [container]
    return {"kind": "Pod", "metadata": {"name": "demo"}, "spec": spec}


class KubernetesImageTagTests(unittest.TestCase):
    def test_unpinned_images_in_all_container_groups(self):
        for group in ("containers", "initContainers", "ephemeralContainers"):
            for image in ("nginx", "nginx:latest", "registry.test:5000/app",
                          "registry.test:5000/app:latest"):
                with self.subTest(group=group, image=image):
                    findings = scan_kubernetes(workload(image, group))
                    self.assertEqual(len(findings), 1)
                    self.assertEqual(findings[0][0], "MEDIUM")
                    self.assertIn(f"/{group}/web", findings[0][1])

    def test_versioned_tag_and_digest_do_not_trigger(self):
        for image in ("nginx:1.27-alpine", "registry.test:5000/app:1.0",
                      "registry.test/app@sha256:" + "a" * 64):
            with self.subTest(image=image):
                self.assertEqual(scan_kubernetes(workload(image)), [])

    def test_invalid_image_values_are_rejected(self):
        for image in ("", "  ", True, 4, []):
            with self.subTest(image=image):
                with self.assertRaisesRegex(ValueError, "image"):
                    scan_kubernetes(workload(image))

    def test_example_fails_medium_gate(self):
        root = Path(__file__).resolve().parents[1]
        result = subprocess.run(
            [sys.executable, str(root / "cloudmesh_sentinel/cli.py"),
             str(root / "examples/kubernetes-image-drift.json"),
             "--input-kind", "kubernetes", "--fail-on", "medium"],
            cwd=root, text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("1 finding(s)", result.stdout)
        self.assertIn("implicit or latest tag", result.stdout)
