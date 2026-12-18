import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from cloudmesh_sentinel.cli import scan_plan

ROOT = Path(__file__).resolve().parents[1]


class PlanStructureTests(unittest.TestCase):
    def test_top_level_and_resource_shapes_rejected(self):
        invalid = [None, [], {"resource_changes": None}, {"resource_changes": {}},
                   {"resource_changes": [None]}, {"resource_changes": [False]},
                   {"resource_changes": [{"change": []}]},
                   {"resource_changes": [{"type": [], "change": {}}]}]
        for document in invalid:
            with self.subTest(document=document), self.assertRaisesRegex(ValueError, "plan|resource|change|type"):
                scan_plan(document)

    def test_compatible_missing_optional_fields(self):
        self.assertEqual(scan_plan({}), [])
        self.assertEqual(scan_plan({"resource_changes": [{"change": {"actions": ["delete"]}}]}),
                         [("HIGH", "unknown resource", "Resource will be deleted.")])

    def test_second_malformed_resource_rejects_single_and_batch_without_report(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            path = folder / "plan.json"
            path.write_text(json.dumps({"resource_changes": [
                {"address": "first", "change": {"actions": ["delete"]}},
                {"address": "second", "change": []}]}))
            manifest = folder / "batch.json"
            manifest.write_text(json.dumps({"inputs": [{"path": "plan.json", "kind": "terraform"}]}))
            for module, source in (("cli", path), ("batch", manifest)):
                for output in ("text", "json", "markdown", "sarif"):
                    with self.subTest(module=module, output=output):
                        result = subprocess.run([sys.executable, "-m", "cloudmesh_sentinel." + module,
                                                 str(source), "--format", output], cwd=ROOT,
                                                capture_output=True, text=True, timeout=10)
                        self.assertEqual(result.returncode, 2)
                        self.assertEqual(result.stdout, "")
                        self.assertIn("Resource change must be an object", result.stderr)
