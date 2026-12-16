
import tempfile
import unittest
from pathlib import Path

from devinspect.engines.python import inspect_python_project


class TestPythonQualityInspector(unittest.TestCase):

    def test_detect_requirements(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)

            (root / "requirements.txt").write_text(
                "django>=5.0\nrequests\npytest\n"
            )

            result = inspect_python_project(str(root))

            self.assertEqual(result["dependency_count"], 3)
            self.assertIn("django", result["dependencies_detected"])
            self.assertIn("requests", result["dependencies_detected"])
            self.assertIn("requirements.txt", result["configuration_files"])

    def test_detect_pyproject_and_ruff(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)

            (root / "pyproject.toml").write_text(
                '[project]\n'
                'name = "sample-project"\n'
                'dependencies = ["requests>=2.0"]\n'
                '\n'
                '[tool.ruff]\n'
            )

            result = inspect_python_project(str(root))

            self.assertIn("requests", result["dependencies_detected"])

            ruff = next(
                tool for tool in result["tools"]
                if tool["name"] == "ruff"
            )

            self.assertTrue(ruff["configured"])
            self.assertEqual(ruff["status"], "missing")

    def test_detect_project_virtual_environment_tool(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)

            (root / "pytest.ini").write_text("[pytest]\n")

            binary_dir = root / ".venv" / "bin"
            binary_dir.mkdir(parents=True)
            (binary_dir / "pytest").touch()

            result = inspect_python_project(str(root))

            self.assertTrue(result["virtual_environment_present"])
            self.assertEqual(result["tools"][0]["name"], "pytest")
            self.assertEqual(result["tools"][0]["status"], "project")

    def test_empty_python_project(self):
        with tempfile.TemporaryDirectory() as temp:
            result = inspect_python_project(temp)

            self.assertEqual(result["dependency_count"], 0)
            self.assertEqual(result["configuration_files"], [])
            self.assertEqual(result["tools"], [])
            self.assertFalse(result["virtual_environment_present"])

    def test_invalid_directory(self):
        with self.assertRaises(ValueError):
            inspect_python_project("/this/path/does/not/exist")


if __name__ == "__main__":
    unittest.main()
