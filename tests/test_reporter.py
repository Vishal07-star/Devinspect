
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from devinspect.reporter import (
    save_json_report,
    save_html_report,
    render_helm_inspection,
)


class TestReporter(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.report_dir = Path(self.temp_dir.name)

        self.sample_result = {
            "project": "sample-project",
            "path": "/tmp/sample-project",
            "languages": ["Python"],
            "frameworks": [],
            "package_managers": [],
            "components": [],
            "configuration_files": [],
            "helm_inspection": {
                "charts_detected": 1,
                "values_files_detected": 1,
                "template_files_detected": 1,
                "findings_count": 1,
                "severity_summary": {
                    "Critical": 1,
                    "High": 0,
                    "Medium": 0,
                    "Low": 0,
                },
                "charts": [
                    {
                        "name": "sample-app",
                        "directory": ".",
                        "chart_file": "Chart.yaml",
                        "values_files": ["values.yaml"],
                        "template_files": [
                            "templates/deployment.yaml"
                        ],
                    }
                ],
                "findings": [
                    {
                        "file": "templates/deployment.yaml",
                        "line": 10,
                        "rule": "privileged_container",
                        "severity": "Critical",
                        "message": "Privileged container detected.",
                    }
                ],
            },
        }

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_save_json_report(self):
        with patch(
            "devinspect.reporter.REPORT_DIR",
            self.report_dir,
        ):
            report_path = save_json_report(self.sample_result)

        self.assertTrue(report_path.exists())

        with report_path.open(encoding="utf-8") as file:
            data = json.load(file)

        self.assertEqual(data["project"], "sample-project")
        self.assertIn("helm_inspection", data)

    def test_json_report_contains_helm_data(self):
        with patch(
            "devinspect.reporter.REPORT_DIR",
            self.report_dir,
        ):
            report_path = save_json_report(self.sample_result)

        with report_path.open(encoding="utf-8") as file:
            data = json.load(file)

        helm = data["helm_inspection"]

        self.assertEqual(helm["charts_detected"], 1)
        self.assertEqual(helm["values_files_detected"], 1)
        self.assertEqual(helm["template_files_detected"], 1)
        self.assertEqual(helm["findings_count"], 1)
        self.assertEqual(
            helm["findings"][0]["rule"],
            "privileged_container",
        )

    def test_save_html_report(self):
        with patch(
            "devinspect.reporter.REPORT_DIR",
            self.report_dir,
        ):
            report_path = save_html_report(self.sample_result)

        self.assertTrue(report_path.exists())

        html = report_path.read_text(encoding="utf-8")

        self.assertIn("Inspection Dashboard", html)
        self.assertIn("sample-project", html)

    def test_html_report_contains_helm_section(self):
        with patch(
            "devinspect.reporter.REPORT_DIR",
            self.report_dir,
        ):
            report_path = save_html_report(self.sample_result)

        html = report_path.read_text(encoding="utf-8")

        self.assertIn("Helm Inspection", html)
        self.assertIn("sample-app", html)
        self.assertIn("privileged_container", html)
        self.assertIn("Helm Charts", html)

    def test_html_escapes_project_name(self):
        result = dict(self.sample_result)
        result["project"] = "<script>alert('xss')</script>"

        with patch(
            "devinspect.reporter.REPORT_DIR",
            self.report_dir,
        ):
            report_path = save_html_report(result)

        html = report_path.read_text(encoding="utf-8")

        self.assertNotIn(
            "<script>alert('xss')</script>",
            html,
        )
        self.assertIn("&lt;script&gt;", html)

    def test_render_helm_inspection(self):
        html = render_helm_inspection(
            self.sample_result["helm_inspection"]
        )

        self.assertIn("Helm Inspection", html)
        self.assertIn("sample-app", html)
        self.assertIn("privileged_container", html)

    def test_render_helm_inspection_without_data(self):
        html = render_helm_inspection(None)

        self.assertEqual(html, "")


if __name__ == "__main__":
    unittest.main()

