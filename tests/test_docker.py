
import tempfile
import unittest
from pathlib import Path

from devinspect.engines.docker import inspect_docker


class TestDockerInspection(unittest.TestCase):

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

    def test_detect_dockerfile(self):
        self.create_file(
            "Dockerfile",
            "FROM python:3.12\nWORKDIR /app\nCOPY . .\n",
        )

        result = inspect_docker(str(self.project))

        self.assertEqual(result["dockerfiles_detected"], 1)

    def test_detect_compose_file(self):
        self.create_file(
            "compose.yaml",
            """
services:
  web:
    image: nginx:1.27
  database:
    image: postgres:16
""",
        )

        result = inspect_docker(str(self.project))

        self.assertEqual(result["compose_files_detected"], 1)
        self.assertEqual(
            result["compose_files"][0]["service_count"],
            2,
        )

    def test_detect_dockerignore(self):
        self.create_file(
            ".dockerignore",
            "node_modules\n.git\n.env\n",
        )

        result = inspect_docker(str(self.project))

        self.assertEqual(result["dockerignore_files_detected"], 1)

    def test_detect_root_user(self):
        self.create_file(
            "Dockerfile",
            "FROM python:3.12\nUSER root\n",
        )

        result = inspect_docker(str(self.project))

        rules = [
            finding["rule"]
            for finding in result["findings"]
        ]

        self.assertIn("root_user", rules)

    def test_detect_missing_user_and_healthcheck(self):
        self.create_file(
            "Dockerfile",
            "FROM python:3.12\nWORKDIR /app\n",
        )

        result = inspect_docker(str(self.project))

        rules = [
            finding["rule"]
            for finding in result["findings"]
        ]

        self.assertIn("missing_user_instruction", rules)
        self.assertIn("missing_healthcheck", rules)

    def test_detect_privileged_compose(self):
        self.create_file(
            "docker-compose.yml",
            """
services:
  app:
    image: nginx:1.27
    privileged: true
""",
        )

        result = inspect_docker(str(self.project))

        rules = [
            finding["rule"]
            for finding in result["findings"]
        ]

        self.assertIn("privileged_container", rules)

    def test_detect_hardcoded_secret(self):
        self.create_file(
            "Dockerfile",
            """
FROM python:3.12
ENV API_KEY=example-secret-value
""",
        )

        result = inspect_docker(str(self.project))

        rules = [
            finding["rule"]
            for finding in result["findings"]
        ]

        self.assertIn("possible_hardcoded_secret", rules)

    def test_ignore_node_modules(self):
        self.create_file(
            "node_modules/example/Dockerfile",
            "FROM nginx:latest\n",
        )

        result = inspect_docker(str(self.project))

        self.assertEqual(result["dockerfiles_detected"], 0)

    def test_invalid_directory(self):
        invalid_path = self.project / "missing"

        with self.assertRaises(ValueError):
            inspect_docker(str(invalid_path))


if __name__ == "__main__":
    unittest.main()
