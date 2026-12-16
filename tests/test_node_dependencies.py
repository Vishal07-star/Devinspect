
import json
import tempfile
import unittest
from pathlib import Path

from devinspect.engines.node_dependencies import (
    inspect_node_dependencies,
)


class TestNodeDependencyInspection(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

        package = {
            "name": "sample-project",
            "dependencies": {
                "express": "^5.0.0",
                "missing-package": "^1.0.0",
            },
        }

        (self.root / "package.json").write_text(
            json.dumps(package),
            encoding="utf-8",
        )

        installed = self.root / "node_modules" / "express"
        installed.mkdir(parents=True)

        (installed / "package.json").write_text(
            json.dumps({
                "name": "express",
                "version": "5.0.1",
            }),
            encoding="utf-8",
        )

        lockfile = {
            "lockfileVersion": 3,
            "packages": {
                "": {
                    "name": "sample-project",
                },
                "node_modules/express": {
                    "version": "5.0.1",
                },
            },
        }

        (self.root / "package-lock.json").write_text(
            json.dumps(lockfile),
            encoding="utf-8",
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_valid_dependency(self):
        result = inspect_node_dependencies(str(self.root))

        findings = result["packages"][0]["findings"]

        express = next(
            item for item in findings
            if item["name"] == "express"
        )

        self.assertEqual(express["status"], "valid")

    def test_missing_dependency(self):
        result = inspect_node_dependencies(str(self.root))

        findings = result["packages"][0]["findings"]

        missing = next(
            item for item in findings
            if item["name"] == "missing-package"
        )

        self.assertEqual(missing["status"], "missing")

    def test_incomplete_dependency(self):
        incomplete = self.root / "node_modules" / "missing-package"
        incomplete.mkdir(parents=True)

        result = inspect_node_dependencies(str(self.root))

        findings = result["packages"][0]["findings"]

        missing = next(
            item for item in findings
            if item["name"] == "missing-package"
        )

        self.assertEqual(missing["status"], "incomplete")

    def test_version_mismatch(self):
        express_metadata = (
            self.root / "node_modules" / "express" / "package.json"
        )

        express_metadata.write_text(
            json.dumps({
                "name": "express",
                "version": "5.0.2",
            }),
            encoding="utf-8",
        )

        result = inspect_node_dependencies(str(self.root))

        findings = result["packages"][0]["findings"]

        express = next(
            item for item in findings
            if item["name"] == "express"
        )

        self.assertEqual(express["status"], "version_mismatch")


if __name__ == "__main__":
    unittest.main()
