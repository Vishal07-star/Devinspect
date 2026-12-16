
import json
import tempfile
import unittest
from pathlib import Path

from devinspect.quality import inspect_node_project


class TestQualityInspector(unittest.TestCase):

    def test_detect_quality_scripts(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)

            package = {
                "name": "sample-project",
                "scripts": {
                    "build": "nest build",
                    "lint": "oxlint src/",
                    "test": "jest"
                },
                "dependencies": {
                    "@nestjs/core": "^11.0.0"
                }
            }

            (root / "package.json").write_text(json.dumps(package))

            result = inspect_node_project(str(root))

            self.assertEqual(result["packages_inspected"], 1)

            checks = result["packages"][0]["checks"]
            check_types = [check["type"] for check in checks]

            self.assertIn("build", check_types)
            self.assertIn("lint", check_types)
            self.assertIn("test", check_types)

    def test_detect_installed_local_tool(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)

            package = {
                "scripts": {
                    "lint": "eslint ."
                }
            }

            (root / "package.json").write_text(json.dumps(package))

            bin_dir = root / "node_modules" / ".bin"
            bin_dir.mkdir(parents=True)
            (bin_dir / "eslint").touch()

            result = inspect_node_project(str(root))

            lint_check = result["packages"][0]["checks"][0]

            self.assertEqual(lint_check["tool"], "eslint")
            self.assertTrue(lint_check["tool_installed"])

    def test_invalid_directory(self):
        with self.assertRaises(ValueError):
            inspect_node_project("/this/path/does/not/exist")

    def test_project_without_package_json(self):
        with tempfile.TemporaryDirectory() as temp:
            result = inspect_node_project(temp)

            self.assertEqual(result["packages_inspected"], 0)
            self.assertEqual(result["packages"], [])


if __name__ == "__main__":
    unittest.main()
