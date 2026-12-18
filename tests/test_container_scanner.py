
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

from devinspect.engines.container_scanner import (
    extract_images,
    scan_container_image,
    inspect_container_images,
)


class TestContainerScanner(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.project = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def create_file(self, filename, content):
        file_path = self.project / filename
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text(content, encoding="utf-8")
        return file_path

    def test_extract_dockerfile_images(self):
        self.create_file(
            "Dockerfile",
            """
FROM python:3.12
FROM nginx:1.27 AS web
FROM scratch
""",
        )

        images = extract_images(self.project)

        self.assertEqual(
            images,
            ["nginx:1.27", "python:3.12"],
        )

    def test_extract_compose_images(self):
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

        images = extract_images(self.project)

        self.assertEqual(
            images,
            ["nginx:1.27", "postgres:16"],
        )

    def test_remove_duplicate_images(self):
        self.create_file(
            "Dockerfile",
            "FROM nginx:1.27\n",
        )

        self.create_file(
            "compose.yaml",
            """
services:
  web:
    image: nginx:1.27
""",
        )

        images = extract_images(self.project)

        self.assertEqual(images, ["nginx:1.27"])

    @patch(
        "devinspect.engines.container_scanner.shutil.which",
        return_value=None,
    )
    def test_scanner_unavailable(self, mock_which):
        result = scan_container_image("nginx:1.27")

        self.assertEqual(
            result["status"],
            "scanner_unavailable",
        )
        self.assertEqual(result["vulnerabilities"], [])

    @patch(
        "devinspect.engines.container_scanner.shutil.which",
        return_value="/usr/bin/trivy",
    )
    @patch(
        "devinspect.engines.container_scanner.subprocess.run"
    )
    def test_successful_scan(self, mock_run, mock_which):
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout=json.dumps({
                "Results": [{
                    "Vulnerabilities": [{
                        "VulnerabilityID": "CVE-2025-1234",
                        "PkgName": "openssl",
                        "InstalledVersion": "1.0",
                        "FixedVersion": "1.1",
                        "Severity": "HIGH",
                        "Title": "Example vulnerability",
                        "PrimaryURL": "https://example.com",
                    }],
                }],
            }),
            stderr="",
        )

        result = scan_container_image("nginx:1.27")

        self.assertEqual(result["status"], "completed")
        self.assertEqual(len(result["vulnerabilities"]), 1)
        self.assertEqual(result["summary"]["high"], 1)

    @patch(
        "devinspect.engines.container_scanner.shutil.which",
        return_value="/usr/bin/trivy",
    )
    @patch(
        "devinspect.engines.container_scanner.subprocess.run"
    )
    def test_failed_scan(self, mock_run, mock_which):
        mock_run.return_value = MagicMock(
            returncode=1,
            stdout="",
            stderr="Image scan failed",
        )

        result = scan_container_image("nginx:1.27")

        self.assertEqual(result["status"], "failed")
        self.assertIn("failed", result["error"].lower())

    def test_no_images_detected(self):
        result = inspect_container_images(self.project)

        self.assertEqual(result["images_detected"], 0)
        self.assertEqual(result["scan_status"], "no_images")

    def test_invalid_directory(self):
        invalid_path = self.project / "missing"

        with self.assertRaises(ValueError):
            inspect_container_images(invalid_path)

    @patch(
        "devinspect.engines.container_scanner.scan_container_image"
    )
    def test_inspect_images_scanner_unavailable(self, mock_scan):
        self.create_file(
            "Dockerfile",
            "FROM nginx:1.27\n",
        )

        mock_scan.return_value = {
            "image": "nginx:1.27",
            "status": "scanner_unavailable",
            "vulnerabilities": [],
            "summary": {
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "unknown": 0,
            },
            "error": "Trivy is not installed.",
        }

        result = inspect_container_images(self.project)

        self.assertEqual(result["images_detected"], 1)
        self.assertEqual(result["images_scanned"], 0)
        self.assertEqual(
            result["scan_status"],
            "scanner_unavailable",
        )


if __name__ == "__main__":
    unittest.main()
