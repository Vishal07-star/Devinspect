
import json
import tempfile
import unittest
from pathlib import Path

from devinspect.engines.test_engine import inspect_test_project


class TestTestInspection(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.project = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def create_file(self, filename, content=""):
        file_path = self.project / filename
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text(content, encoding="utf-8")
        return file_path

    def test_detect_python_test_file(self):
        self.create_file(
            "tests/test_example.py",
            "def test_example():\n    assert True\n",
        )

        result = inspect_test_project(str(self.project))

        self.assertEqual(result["test_files_count"], 1)
        self.assertIn(
            "tests/test_example.py",
            result["test_files"],
        )

    def test_detect_unittest_framework(self):
        self.create_file(
            "tests/test_example.py",
            "import unittest\n\n"
            "class ExampleTest(unittest.TestCase):\n"
            "    def test_example(self):\n"
            "        self.assertTrue(True)\n",
        )

        result = inspect_test_project(str(self.project))

        framework_names = [
            framework["name"]
            for framework in result["frameworks"]
        ]

        self.assertIn("unittest", framework_names)

    def test_detect_pytest_configuration(self):
        self.create_file(
            "pytest.ini",
            "[pytest]\n"
            "testpaths = tests\n",
        )

        self.create_file(
            "tests/test_example.py",
            "def test_example():\n    assert True\n",
        )

        result = inspect_test_project(str(self.project))

        self.assertIn(
            "pytest.ini",
            result["configuration_files"],
        )

        framework_names = [
            framework["name"]
            for framework in result["frameworks"]
        ]

        self.assertIn("Pytest", framework_names)

    def test_detect_node_test_file(self):
        self.create_file(
            "src/example.test.js",
            "test('example', () => {});\n",
        )

        result = inspect_test_project(str(self.project))

        self.assertIn(
            "src/example.test.js",
            result["test_files"],
        )

    def test_detect_jest_and_test_script(self):
        package = {
            "name": "sample-project",
            "devDependencies": {
                "jest": "^30.0.0"
            },
            "scripts": {
                "test": "jest",
                "test:e2e": "jest --config test/jest-e2e.json",
            },
        }

        self.create_file(
            "package.json",
            json.dumps(package),
        )

        result = inspect_test_project(str(self.project))

        framework_names = [
            framework["name"]
            for framework in result["frameworks"]
        ]

        self.assertIn("Jest", framework_names)
        self.assertEqual(len(result["test_scripts"]), 2)

    def test_detect_coverage_configuration(self):
        self.create_file(
            ".coveragerc",
            "[run]\n"
            "branch = True\n",
        )

        result = inspect_test_project(str(self.project))

        self.assertIn(
            ".coveragerc",
            result["coverage_configuration_files"],
        )

    def test_ignore_node_modules(self):
        self.create_file(
            "node_modules/package/test/example.test.js",
            "test('example', () => {});\n",
        )

        result = inspect_test_project(str(self.project))

        self.assertEqual(result["test_files_count"], 0)

    def test_invalid_directory(self):
        invalid_path = self.project / "does_not_exist"

        with self.assertRaises(ValueError):
            inspect_test_project(str(invalid_path))


if __name__ == "__main__":
    unittest.main()
