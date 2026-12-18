
import tempfile
import unittest
from pathlib import Path

from devinspect.engines.secrets import (
    find_secret_files,
    inspect_secret_file,
    inspect_secrets_project,
    is_placeholder,
)


class TestSecretsInspection(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.project_path = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def create_file(self, name, content):
        file_path = self.project_path / name
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text(content, encoding="utf-8")
        return file_path

    def test_detect_aws_access_key(self):
        file_path = self.create_file(
            "config.py",
            'aws_key = "AKIA1234567890ABCDEF"',
        )

        findings = inspect_secret_file(file_path, self.project_path)

        self.assertEqual(findings[0]["id"], "SECRET001")
        self.assertEqual(findings[0]["severity"], "critical")

    def test_detect_private_key(self):
        file_path = self.create_file(
            "private.pem",
            "-----BEGIN RSA PRIVATE KEY-----",
        )

        findings = inspect_secret_file(file_path, self.project_path)

        self.assertTrue(
            any(f["id"] == "SECRET002" for f in findings)
        )

    def test_detect_hardcoded_password(self):
        file_path = self.create_file(
            "config.py",
            'password = "supersecret123"',
        )

        findings = inspect_secret_file(file_path, self.project_path)

        self.assertTrue(
            any(f["id"] == "SECRET003" for f in findings)
        )

    def test_detect_api_token(self):
        file_path = self.create_file(
            "config.js",
            'api_key = "abcdef1234567890xyz"',
        )

        findings = inspect_secret_file(file_path, self.project_path)

        self.assertTrue(
            any(f["id"] == "SECRET004" for f in findings)
        )

    def test_detect_database_credentials(self):
        file_path = self.create_file(
            "database.env",
            "DATABASE_URL=mongodb://admin:secret123@localhost:27017/db",
        )

        findings = inspect_secret_file(file_path, self.project_path)

        self.assertTrue(
            any(f["id"] == "SECRET005" for f in findings)
        )

    def test_detect_generic_secret(self):
        file_path = self.create_file(
            "config.py",
            'client_secret = "abcdef1234567890xyz"',
        )

        findings = inspect_secret_file(file_path, self.project_path)

        self.assertTrue(
            any(f["id"] == "SECRET006" for f in findings)
        )

    def test_ignore_placeholder(self):
        self.assertTrue(is_placeholder("your_password"))
        self.assertTrue(is_placeholder("changeme"))
        self.assertFalse(is_placeholder("real-secret-value-123"))

    def test_ignore_excluded_directories(self):
        self.create_file(
            "node_modules/package/config.js",
            'password = "supersecret123"',
        )

        files = find_secret_files(self.project_path)

        self.assertEqual(files, [])

    def test_find_secret_files(self):
        self.create_file("app.py", "print('hello')")
        self.create_file("config.env", "APP_ENV=development")

        files = find_secret_files(self.project_path)

        self.assertEqual(len(files), 2)

    def test_inspect_project(self):
        self.create_file(
            "config.py",
            'password = "supersecret123"',
        )

        result = inspect_secrets_project(self.project_path)

        self.assertEqual(result["files_scanned"], 1)
        self.assertGreater(result["findings_count"], 0)
        self.assertGreater(result["summary"]["high"], 0)

    def test_invalid_project_path(self):
        result = inspect_secrets_project(
            self.project_path / "missing"
        )

        self.assertEqual(result["files_scanned"], 0)
        self.assertEqual(result["findings_count"], 0)

    def test_line_number(self):
        file_path = self.create_file(
            "config.py",
            "APP_NAME = 'demo'\npassword = 'supersecret123'",
        )

        findings = inspect_secret_file(file_path, self.project_path)

        self.assertEqual(findings[0]["line"], 2)

    def test_large_file_excluded(self):
        file_path = self.project_path / "large.txt"
        file_path.write_text("x" * (2 * 1024 * 1024 + 1))

        files = find_secret_files(self.project_path)

        self.assertNotIn(file_path, files)


if __name__ == "__main__":
    unittest.main()
