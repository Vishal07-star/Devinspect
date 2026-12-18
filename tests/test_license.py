
import json
import tempfile
import unittest
from pathlib import Path

from devinspect.engines.license import (
    classify_license,
    inspect_package_json,
    inspect_pyproject,
    inspect_license_project,
    inspect_node_dependencies,
    inspect_python_dependencies,
)


class TestLicenseInspection(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.project_path = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_classify_mit(self):
        self.assertEqual(classify_license("MIT"), "Permissive")

    def test_classify_apache(self):
        self.assertEqual(
            classify_license("Apache-2.0"),
            "Permissive"
        )

    def test_classify_gpl(self):
        self.assertEqual(
            classify_license("GPL-3.0"),
            "Strong Copyleft"
        )

    def test_classify_agpl(self):
        self.assertEqual(
            classify_license("AGPL-3.0"),
            "Network Copyleft"
        )

    def test_classify_lgpl(self):
        self.assertEqual(
            classify_license("LGPL-3.0"),
            "Weak Copyleft"
        )

    def test_classify_missing(self):
        self.assertEqual(classify_license(None), "Missing")

    def test_classify_unknown(self):
        self.assertEqual(classify_license("CUSTOM-LICENSE"), "Unknown")

    def test_package_json_mit(self):
        file_path = self.project_path / "package.json"
        file_path.write_text(json.dumps({
            "name": "test-project",
            "license": "MIT"
        }))

        result = inspect_package_json(file_path)

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["license"], "MIT")
        self.assertEqual(result[0]["category"], "Permissive")

    def test_package_json_missing_license(self):
        file_path = self.project_path / "package.json"
        file_path.write_text(json.dumps({
            "name": "test-project"
        }))

        result = inspect_package_json(file_path)

        self.assertEqual(result[0]["category"], "Missing")

    def test_package_json_license_object(self):
        file_path = self.project_path / "package.json"
        file_path.write_text(json.dumps({
            "name": "test-project",
            "license": {"type": "MIT"}
        }))

        result = inspect_package_json(file_path)

        self.assertEqual(result[0]["license"], "MIT")

    def test_invalid_package_json(self):
        file_path = self.project_path / "package.json"
        file_path.write_text("{invalid json")

        self.assertEqual(inspect_package_json(file_path), [])

    def test_pyproject_mit(self):
        file_path = self.project_path / "pyproject.toml"
        file_path.write_text(
            '[project]\n'
            'name = "test-project"\n'
            'license = "MIT"\n'
        )

        result = inspect_pyproject(file_path)

        self.assertEqual(result[0]["license"], "MIT")
        self.assertEqual(result[0]["category"], "Permissive")

    def test_pyproject_missing_license(self):
        file_path = self.project_path / "pyproject.toml"
        file_path.write_text(
            '[project]\n'
            'name = "test-project"\n'
        )

        result = inspect_pyproject(file_path)

        self.assertEqual(result[0]["category"], "Missing")

    def test_invalid_pyproject(self):
        file_path = self.project_path / "pyproject.toml"
        file_path.write_text("[invalid toml")

        self.assertEqual(inspect_pyproject(file_path), [])

    def test_inspect_license_project(self):
        (self.project_path / "package.json").write_text(
            json.dumps({
                "name": "node-project",
                "license": "MIT"
            })
        )

        (self.project_path / "pyproject.toml").write_text(
            '[project]\n'
            'name = "python-project"\n'
            'license = "GPL-3.0"\n'
        )

        result = inspect_license_project(self.project_path)

        self.assertEqual(result["files_scanned"], 2)
        self.assertEqual(result["projects_checked"], 2)
        self.assertEqual(result["permissive"], 1)
        self.assertEqual(result["strong_copyleft"], 1)

    def test_node_dependency_license(self):
        package_dir = (
            self.project_path / "node_modules" / "express"
        )
        package_dir.mkdir(parents=True)

        (package_dir / "package.json").write_text(
            json.dumps({
                "name": "express",
                "license": "MIT"
            })
        )

        result = inspect_node_dependencies(self.project_path)

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["project"], "express")
        self.assertEqual(result[0]["category"], "Permissive")
        self.assertEqual(result[0]["source"], "dependency")

    def test_node_dependency_missing_license(self):
        package_dir = (
            self.project_path / "node_modules" / "example"
        )
        package_dir.mkdir(parents=True)

        (package_dir / "package.json").write_text(
            json.dumps({"name": "example"})
        )

        result = inspect_node_dependencies(self.project_path)

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["category"], "Missing")

    def test_python_dependency_license(self):
        metadata_dir = (
            self.project_path
            / "site-packages"
            / "example-1.0.dist-info"
        )
        metadata_dir.mkdir(parents=True)

        (metadata_dir / "METADATA").write_text(
            "Metadata-Version: 2.1\n"
            "Name: example\n"
            "Version: 1.0\n"
            "License-Expression: MIT\n"
        )

        result = inspect_python_dependencies(self.project_path)

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["project"], "example")
        self.assertEqual(result[0]["category"], "Permissive")

    def test_python_dependency_missing_license(self):
        metadata_dir = (
            self.project_path
            / "site-packages"
            / "example-1.0.dist-info"
        )
        metadata_dir.mkdir(parents=True)

        (metadata_dir / "METADATA").write_text(
            "Metadata-Version: 2.1\n"
            "Name: example\n"
            "Version: 1.0\n"
        )

        result = inspect_python_dependencies(self.project_path)

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["category"], "Missing")

    def test_license_project_counts_dependencies(self):
        package_dir = (
            self.project_path / "node_modules" / "express"
        )
        package_dir.mkdir(parents=True)

        (package_dir / "package.json").write_text(
            json.dumps({
                "name": "express",
                "license": "MIT"
            })
        )

        result = inspect_license_project(self.project_path)

        self.assertEqual(result["dependencies_checked"], 1)
        self.assertEqual(result["permissive"], 1)


if __name__ == "__main__":
    unittest.main()
