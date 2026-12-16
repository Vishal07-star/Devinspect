
import tempfile
import unittest
from pathlib import Path

from devinspect.engines.security import inspect_security


class TestSecurityInspection(unittest.TestCase):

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

    def test_detect_hardcoded_password(self):
        self.create_file(
            "config.py",
            'password = "supersecret123"\n'
        )

        result = inspect_security(str(self.project))

        self.assertEqual(result["findings_count"], 1)

        self.assertEqual(
            result["findings"][0]["rule"],
            "hardcoded_secret"
        )

    def test_detect_aws_access_key(self):
        self.create_file(
            "config.py",
            'aws_key = "AKIA1234567890ABCDEF"\n'
        )

        result = inspect_security(str(self.project))

        rules = [
            finding["rule"]
            for finding in result["findings"]
        ]

        self.assertIn("aws_access_key", rules)

    def test_detect_env_file(self):
        self.create_file(
            ".env",
            "APP_NAME=myapp\n"
        )

        result = inspect_security(str(self.project))

        rules = [
            finding["rule"]
            for finding in result["findings"]
        ]

        self.assertIn("environment_file", rules)

    def test_detect_env_secret(self):
        self.create_file(
            ".env",
            "API_KEY=supersecretvalue123\n"
        )

        result = inspect_security(str(self.project))

        rules = [
            finding["rule"]
            for finding in result["findings"]
        ]

        self.assertIn("environment_secret", rules)

    def test_detect_private_key_file(self):
        self.create_file(
            "id_rsa",
            "PRIVATE KEY CONTENT"
        )

        result = inspect_security(str(self.project))

        rules = [
            finding["rule"]
            for finding in result["findings"]
        ]

        self.assertIn("private_key_file", rules)

    def test_ignore_placeholder_values(self):
        self.create_file(
            "config.py",
            'api_key = "your_api_key_here"\n'
        )

        result = inspect_security(str(self.project))

        self.assertEqual(result["findings_count"], 0)

    def test_ignore_node_modules(self):
        self.create_file(
            "node_modules/package/config.js",
            'password = "supersecret123"\n'
        )

        result = inspect_security(str(self.project))

        self.assertEqual(result["findings_count"], 0)

    def test_invalid_directory(self):
        invalid_path = self.project / "does_not_exist"

        with self.assertRaises(ValueError):
            inspect_security(str(invalid_path))


if __name__ == "__main__":
    unittest.main()
