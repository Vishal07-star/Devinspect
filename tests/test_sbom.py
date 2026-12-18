
import json
import tempfile
import unittest
from pathlib import Path

from devinspect.engines.sbom import (
    find_dependency_files,
    parse_requirements,
    parse_package_json,
    parse_package_lock,
    parse_pyproject_toml,
    parse_pipfile,
    generate_cyclonedx,
    inspect_sbom_project,
    parse_poetry_lock,
)

class TestSBOMInspection(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.project_path = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_find_requirements_file(self):
        (self.project_path / "requirements.txt").write_text(
            "requests==2.31.0\n"
        )

        files = find_dependency_files(self.project_path)

        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].name, "requirements.txt")

    def test_find_package_json(self):
        (self.project_path / "package.json").write_text(
            '{"dependencies": {"express": "^4.18.2"}}'
        )

        files = find_dependency_files(self.project_path)

        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].name, "package.json")

    def test_find_pyproject_toml(self):
        (self.project_path / "pyproject.toml").write_text(
            '[project]\nname = "demo"\n'
        )

        files = find_dependency_files(self.project_path)

        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].name, "pyproject.toml")

    def test_ignore_unsupported_files(self):
        (self.project_path / "README.md").write_text("Example")

        files = find_dependency_files(self.project_path)

        self.assertEqual(files, [])

    def test_ignore_excluded_directories(self):
        excluded = self.project_path / "node_modules"
        excluded.mkdir()

        (excluded / "package.json").write_text(
            '{"dependencies": {"express": "4.18.2"}}'
        )

        files = find_dependency_files(self.project_path)

        self.assertEqual(files, [])

    def test_parse_requirements(self):
        file_path = self.project_path / "requirements.txt"
        file_path.write_text(
            "requests==2.31.0\n"
            "flask==3.0.0\n"
            "# comment\n"
        )

        components = parse_requirements(file_path)

        self.assertEqual(len(components), 2)
        self.assertEqual(components[0]["name"], "requests")
        self.assertEqual(components[0]["version"], "2.31.0")

    def test_ignore_unpinned_requirements(self):
        file_path = self.project_path / "requirements.txt"
        file_path.write_text(
            "requests\n"
            "flask>=3.0.0\n"
        )

        components = parse_requirements(file_path)

        self.assertEqual(components, [])

    def test_parse_package_json(self):
        file_path = self.project_path / "package.json"
        file_path.write_text(json.dumps({
            "dependencies": {
                "express": "^4.18.2"
            }
        }))

        components = parse_package_json(file_path)

        self.assertEqual(len(components), 1)
        self.assertEqual(components[0]["name"], "express")

    def test_parse_dev_dependencies(self):
        file_path = self.project_path / "package.json"
        file_path.write_text(json.dumps({
            "devDependencies": {
                "jest": "^29.0.0"
            }
        }))

        components = parse_package_json(file_path)

        self.assertEqual(len(components), 1)
        self.assertEqual(components[0]["name"], "jest")

    def test_invalid_package_json(self):
        file_path = self.project_path / "package.json"
        file_path.write_text("{invalid json")

        components = parse_package_json(file_path)

        self.assertEqual(components, [])

    def test_parse_pyproject_dependencies(self):
        file_path = self.project_path / "pyproject.toml"
        file_path.write_text(
            '[project]\n'
            'name = "demo"\n'
            'dependencies = ["requests>=2.31", "flask==3.0"]\n'
        )

        components = parse_pyproject_toml(file_path)

        self.assertEqual(len(components), 2)
        self.assertEqual(components[0]["name"], "requests")
        self.assertEqual(components[1]["name"], "flask")

    def test_parse_pyproject_optional_dependencies(self):
        file_path = self.project_path / "pyproject.toml"
        file_path.write_text(
            '[project.optional-dependencies]\n'
            'dev = ["pytest>=7.0", "black>=23.0"]\n'
        )

        components = parse_pyproject_toml(file_path)

        self.assertEqual(len(components), 2)
        self.assertEqual(components[0]["name"], "pytest")
        self.assertEqual(components[1]["name"], "black")

    def test_parse_poetry_dependencies(self):
        file_path = self.project_path / "pyproject.toml"
        file_path.write_text(
            '[tool.poetry.dependencies]\n'
            'python = "^3.11"\n'
            'requests = "^2.31"\n'
            'flask = "3.0.0"\n'
        )

        components = parse_pyproject_toml(file_path)

        self.assertEqual(len(components), 2)
        self.assertEqual(components[0]["name"], "requests")
        self.assertEqual(components[1]["name"], "flask")

    def test_parse_poetry_dev_group(self):
        file_path = self.project_path / "pyproject.toml"
        file_path.write_text(
            '[tool.poetry.group.dev.dependencies]\n'
            'pytest = "^7.0"\n'
        )

        components = parse_pyproject_toml(file_path)

        self.assertEqual(len(components), 1)
        self.assertEqual(components[0]["name"], "pytest")

    def test_invalid_pyproject_toml(self):
        file_path = self.project_path / "pyproject.toml"
        file_path.write_text("[invalid toml")

        components = parse_pyproject_toml(file_path)

        self.assertEqual(components, [])

    def test_normalize_python_package_name(self):
        file_path = self.project_path / "pyproject.toml"
        file_path.write_text(
            '[project]\n'
            'dependencies = ["my_package>=1.0"]\n'
        )

        components = parse_pyproject_toml(file_path)

        self.assertEqual(
            components[0]["purl"],
            "pkg:pypi/my-package@>=1.0",
        )

    def test_generate_cyclonedx(self):
        components = [{
            "type": "library",
            "name": "requests",
            "version": "2.31.0",
            "purl": "pkg:pypi/requests@2.31.0",
        }]

        sbom = generate_cyclonedx(components)

        self.assertEqual(sbom["bomFormat"], "CycloneDX")
        self.assertEqual(sbom["specVersion"], "1.5")
        self.assertEqual(len(sbom["components"]), 1)

    def test_inspect_python_project(self):
        (self.project_path / "requirements.txt").write_text(
            "requests==2.31.0\n"
        )

        result = inspect_sbom_project(self.project_path)

        self.assertEqual(result["files_scanned"], 1)
        self.assertEqual(result["components_count"], 1)
        self.assertEqual(result["python_components"], 1)
        self.assertEqual(result["node_components"], 0)

    def test_inspect_pyproject_project(self):
        (self.project_path / "pyproject.toml").write_text(
            '[project]\n'
            'dependencies = ["requests>=2.31"]\n'
        )

        result = inspect_sbom_project(self.project_path)

        self.assertEqual(result["files_scanned"], 1)
        self.assertEqual(result["components_count"], 1)
        self.assertEqual(result["python_components"], 1)

    def test_inspect_node_project(self):
        (self.project_path / "package.json").write_text(json.dumps({
            "dependencies": {
                "express": "4.18.2"
            }
        }))

        result = inspect_sbom_project(self.project_path)

        self.assertEqual(result["files_scanned"], 1)
        self.assertEqual(result["components_count"], 1)
        self.assertEqual(result["node_components"], 1)

    def test_inspect_invalid_path(self):
        invalid_path = self.project_path / "missing"

        result = inspect_sbom_project(invalid_path)

        self.assertEqual(result["files_scanned"], 0)
        self.assertEqual(result["components_count"], 0)

    def test_inspect_empty_project(self):
        result = inspect_sbom_project(self.project_path)

        self.assertEqual(result["files_scanned"], 0)
        self.assertEqual(result["components_count"], 0)
        self.assertEqual(result["sbom"]["bomFormat"], "CycloneDX")

    def test_detect_multiple_manifests(self):
        (self.project_path / "requirements.txt").write_text(
            "requests==2.31.0\n"
        )

        (self.project_path / "package.json").write_text(json.dumps({
            "dependencies": {
                "express": "4.18.2"
            }
        }))

        result = inspect_sbom_project(self.project_path)

        self.assertEqual(result["files_scanned"], 2)
        self.assertEqual(result["components_count"], 2)


    def test_find_pipfile(self):
        (self.project_path / "Pipfile").write_text(
            '[packages]\nrequests = "==2.31.0"\n'
        )

        files = find_dependency_files(self.project_path)

        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].name, "Pipfile")

    def test_parse_pipfile(self):
        file_path = self.project_path / "Pipfile"
        file_path.write_text(
            '[packages]\n'
            'requests = "==2.31.0"\n'
            'flask = ">=3.0.0"\n'
        )

        components = parse_pipfile(file_path)

        self.assertEqual(len(components), 2)
        self.assertEqual(components[0]["name"], "requests")
        self.assertEqual(components[0]["version"], "==2.31.0")

    def test_parse_pipfile_dev_dependencies(self):
        file_path = self.project_path / "Pipfile"
        file_path.write_text(
            '[dev-packages]\n'
            'pytest = ">=7.0"\n'
        )

        components = parse_pipfile(file_path)

        self.assertEqual(len(components), 1)
        self.assertEqual(components[0]["name"], "pytest")


    def test_find_package_lock(self):
        (self.project_path / "package-lock.json").write_text(
            '{"lockfileVersion": 3, "packages": {}}'
        )

        files = find_dependency_files(self.project_path)

        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].name, "package-lock.json")

    def test_parse_package_lock_v3(self):
        file_path = self.project_path / "package-lock.json"
        file_path.write_text(json.dumps({
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "demo", "version": "1.0.0"},
                "node_modules/express": {"version": "4.18.2"},
                "node_modules/lodash": {"version": "4.17.21"},
            }
        }))

        components = parse_package_lock(file_path)

        self.assertEqual(len(components), 2)
        self.assertEqual(components[0]["name"], "express")
        self.assertEqual(components[0]["version"], "4.18.2")

    def test_parse_package_lock_v2(self):
        file_path = self.project_path / "package-lock.json"
        file_path.write_text(json.dumps({
            "lockfileVersion": 2,
            "packages": {
                "node_modules/react": {"version": "18.2.0"},
            }
        }))

        components = parse_package_lock(file_path)

        self.assertEqual(len(components), 1)
        self.assertEqual(components[0]["name"], "react")

    def test_parse_scoped_package_lock(self):
        file_path = self.project_path / "package-lock.json"
        file_path.write_text(json.dumps({
            "lockfileVersion": 3,
            "packages": {
                "node_modules/@types/node": {
                    "version": "20.0.0"
                }
            }
        }))

        components = parse_package_lock(file_path)

        self.assertEqual(len(components), 1)
        self.assertEqual(
            components[0]["name"],
            "@types/node",
        )
        self.assertEqual(
            components[0]["purl"],
            "pkg:npm/@types/node@20.0.0",
        )

    def test_invalid_package_lock(self):
        file_path = self.project_path / "package-lock.json"
        file_path.write_text("{invalid json")

        components = parse_package_lock(file_path)

        self.assertEqual(components, [])

    def test_find_poetry_lock(self):
        (self.project_path / "poetry.lock").write_text(
            '[[package]]\nname = "requests"\nversion = "2.31.0"\n'
        )

        files = find_dependency_files(self.project_path)

        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].name, "poetry.lock")

    def test_parse_poetry_lock(self):
        file_path = self.project_path / "poetry.lock"
        file_path.write_text(
            '[[package]]\n'
            'name = "requests"\n'
            'version = "2.31.0"\n\n'
            '[[package]]\n'
            'name = "flask"\n'
            'version = "3.0.0"\n'
        )

        components = parse_poetry_lock(file_path)

        self.assertEqual(len(components), 2)
        self.assertEqual(components[0]["name"], "requests")
        self.assertEqual(components[0]["version"], "2.31.0")
        self.assertEqual(components[1]["name"], "flask")

    def test_invalid_poetry_lock(self):
        file_path = self.project_path / "poetry.lock"
        file_path.write_text("[invalid toml")

        components = parse_poetry_lock(file_path)

        self.assertEqual(components, [])

    def test_inspect_poetry_lock_project(self):
        (self.project_path / "poetry.lock").write_text(
            '[[package]]\n'
            'name = "requests"\n'
            'version = "2.31.0"\n'
        )

        result = inspect_sbom_project(self.project_path)

        self.assertEqual(result["files_scanned"], 1)
        self.assertEqual(result["components_count"], 1)
        self.assertEqual(result["python_components"], 1)



    def test_package_lock_overrides_package_json(self):
        (self.project_path / "package.json").write_text(
            json.dumps({
                "dependencies": {
                    "express": "^4.18.2"
                }
            })
        )

        (self.project_path / "package-lock.json").write_text(
            json.dumps({
                "lockfileVersion": 3,
                "packages": {
                    "": {
                        "name": "test-project"
                    },
                    "node_modules/express": {
                        "version": "4.18.2"
                    }
                }
            })
        )

        result = inspect_sbom_project(self.project_path)

        self.assertEqual(result["components_count"], 1)
        self.assertEqual(result["node_components"], 1)
        self.assertEqual(result["components"][0]["name"], "express")
        self.assertEqual(result["components"][0]["version"], "4.18.2")

    def test_poetry_lock_overrides_pyproject(self):
        (self.project_path / "pyproject.toml").write_text(
            '[project]\n'
            'name = "test-project"\n'
            'version = "1.0.0"\n'
            'dependencies = ["requests>=2.0"]\n'
        )

        (self.project_path / "poetry.lock").write_text(
            '[[package]]\n'
            'name = "requests"\n'
            'version = "2.31.0"\n'
        )

        result = inspect_sbom_project(self.project_path)

        self.assertEqual(result["components_count"], 1)
        self.assertEqual(result["python_components"], 1)
        self.assertEqual(result["components"][0]["name"], "requests")
        self.assertEqual(result["components"][0]["version"], "2.31.0")


if __name__ == "__main__":
    unittest.main()
