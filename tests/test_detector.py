
import json
import tempfile
import unittest
from pathlib import Path

from devinspect.detector import detect_project


class TestProjectDetector(unittest.TestCase):

    def test_detect_node_typescript_project(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)

            (root / "package.json").write_text(json.dumps({
                "dependencies": {
                    "typescript": "^6.0.0",
                    "react": "^19.0.0"
                }
            }))

            (root / "package-lock.json").write_text("{}")
            (root / "tsconfig.json").write_text("{}")

            result = detect_project(str(root))

            self.assertIn("TypeScript", result["languages"])
            self.assertIn("React", result["frameworks"])
            self.assertIn("npm", result["package_managers"])

    def test_detect_python_project(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)

            (root / "requirements.txt").write_text("pytest")

            result = detect_project(str(root))

            self.assertIn("Python", result["languages"])
            self.assertIn("pip", result["package_managers"])

    def test_invalid_directory(self):
        with self.assertRaises(ValueError):
            detect_project("/this/path/does/not/exist")

    def test_empty_project(self):
        with tempfile.TemporaryDirectory() as temp:
            result = detect_project(temp)

            self.assertEqual(result["languages"], [])
            self.assertEqual(result["frameworks"], [])


if __name__ == "__main__":
    unittest.main()
