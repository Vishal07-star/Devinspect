
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from devinspect.engines.git import (
    LARGE_FILE_LIMIT,
    inspect_git_project,
)


@unittest.skipUnless(shutil.which("git"), "Git is not installed")
class TestGitInspection(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.project_path = Path(self.temp_dir.name)

        self.run_git("init")
        self.run_git("config", "user.name", "DevInspect Test")
        self.run_git("config", "user.email", "test@example.com")

    def tearDown(self):
        self.temp_dir.cleanup()

    def run_git(self, *arguments):
        return subprocess.run(
            ["git", "-C", str(self.project_path), *arguments],
            capture_output=True,
            text=True,
            check=True,
        )

    def create_file(self, filename, content="test content"):
        file_path = self.project_path / filename
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text(content)
        return file_path

    def commit_files(self):
        self.run_git("add", "-A")
        self.run_git(
            "commit",
            "-m",
            "Initial test commit",
            "--allow-empty",
        )

    def test_detect_git_repository(self):
        result = inspect_git_project(self.project_path)

        self.assertTrue(result["git_available"])
        self.assertTrue(result["repository_detected"])

    def test_detect_tracked_files(self):
        self.create_file("README.md")
        self.create_file("app.py")
        self.commit_files()

        result = inspect_git_project(self.project_path)

        self.assertEqual(result["tracked_files_count"], 2)
        self.assertIn("README.md", result["tracked_files"])
        self.assertIn("app.py", result["tracked_files"])

    def test_detect_sensitive_tracked_file(self):
        self.create_file(".env", "SECRET_KEY=example")
        self.commit_files()

        result = inspect_git_project(self.project_path)

        self.assertEqual(result["sensitive_files_count"], 1)
        self.assertGreaterEqual(result["findings_count"], 1)

        rules = [
            finding["rule"]
            for finding in result["findings"]
        ]

        self.assertIn("sensitive_file_tracked", rules)

        finding = next(
            item for item in result["findings"]
            if item["rule"] == "sensitive_file_tracked"
        )

        self.assertEqual(finding["severity"], "critical")

    def test_ignore_placeholder_environment_file(self):
        self.create_file(
            ".env.example",
            "API_KEY=your-key-here",
        )
        self.commit_files()

        result = inspect_git_project(self.project_path)

        self.assertEqual(result["sensitive_files_count"], 0)

        rules = [
            finding["rule"]
            for finding in result["findings"]
        ]

        self.assertNotIn("sensitive_file_tracked", rules)

    def test_detect_large_tracked_file(self):
        file_path = self.project_path / "large.bin"
        file_path.write_bytes(b"x" * (LARGE_FILE_LIMIT + 1))
        self.commit_files()

        result = inspect_git_project(self.project_path)

        self.assertEqual(result["large_files_count"], 1)
        self.assertEqual(
            result["large_files"][0]["file"],
            "large.bin",
        )

        rules = [
            finding["rule"]
            for finding in result["findings"]
        ]

        self.assertIn("large_file_tracked", rules)

    def test_detect_missing_project_files(self):
        self.create_file("app.py")
        self.commit_files()

        result = inspect_git_project(self.project_path)

        rules = [
            finding["rule"]
            for finding in result["findings"]
        ]

        self.assertIn("missing_gitignore", rules)
        self.assertIn("missing_readme", rules)
        self.assertIn("missing_license", rules)

    def test_detect_project_configuration_files(self):
        self.create_file(".gitignore", "venv/\n")
        self.create_file("README.md", "# Project")
        self.create_file("LICENSE", "Test license")
        self.commit_files()

        result = inspect_git_project(self.project_path)

        self.assertTrue(result["gitignore_present"])
        self.assertTrue(result["readme_present"])
        self.assertTrue(result["license_present"])

        rules = [
            finding["rule"]
            for finding in result["findings"]
        ]

        self.assertNotIn("missing_gitignore", rules)
        self.assertNotIn("missing_readme", rules)
        self.assertNotIn("missing_license", rules)

    def test_detect_clean_working_tree(self):
        self.create_file("app.py")
        self.commit_files()

        result = inspect_git_project(self.project_path)

        self.assertTrue(result["working_tree_clean"])
        self.assertEqual(result["changed_files_count"], 0)

    def test_detect_dirty_working_tree(self):
        self.create_file("app.py")
        self.commit_files()

        self.create_file("app.py", "updated content")

        result = inspect_git_project(self.project_path)

        self.assertFalse(result["working_tree_clean"])
        self.assertGreater(result["changed_files_count"], 0)

    def test_ignore_untracked_sensitive_file(self):
        self.create_file("app.py")
        self.commit_files()

        self.create_file(".env", "SECRET_KEY=example")

        result = inspect_git_project(self.project_path)

        self.assertEqual(result["sensitive_files_count"], 0)

    def test_non_git_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            result = inspect_git_project(directory)

        self.assertTrue(result["git_available"])
        self.assertFalse(result["repository_detected"])
        self.assertEqual(result["findings_count"], 0)

    def test_invalid_project_path(self):
        result = inspect_git_project(
            self.project_path / "does-not-exist"
        )

        self.assertFalse(result["repository_detected"])
        self.assertEqual(result["findings_count"], 0)


if __name__ == "__main__":
    unittest.main()
