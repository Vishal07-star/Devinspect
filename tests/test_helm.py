
import tempfile
import unittest
from pathlib import Path

from devinspect.engines.helm import (
    find_helm_charts,
    find_helm_files,
    get_chart_metadata,
    inspect_helm_project,
)


class TestHelmInspection(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.project_path = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def create_chart(self, name="sample-app"):
        chart_path = self.project_path / name
        templates_path = chart_path / "templates"

        templates_path.mkdir(parents=True)

        chart_content = """\
apiVersion: v2
name: sample-app
description: Sample Helm chart
type: application
version: 0.1.0
"""

        (chart_path / "Chart.yaml").write_text(
            chart_content,
            encoding="utf-8",
        )

        (chart_path / "values.yaml").write_text(
            "replicaCount: 1\n",
            encoding="utf-8",
        )

        return chart_path

    def create_deployment(self, chart_path):
        template = """\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: nginx
spec:
  replicas: 1
  selector:
    matchLabels:
      app: nginx
  template:
    metadata:
      labels:
        app: nginx
    spec:
      containers:
        - name: nginx
          image: nginx:latest
          securityContext:
            privileged: true
            runAsUser: 0
"""

        template_path = chart_path / "templates" / "deployment.yaml"

        template_path.write_text(
            template,
            encoding="utf-8",
        )

        return template_path

    def test_find_helm_charts(self):
        self.create_chart()

        charts = find_helm_charts(self.project_path)

        self.assertEqual(len(charts), 1)

    def test_no_helm_charts(self):
        charts = find_helm_charts(self.project_path)

        self.assertEqual(charts, [])

    def test_get_chart_metadata(self):
        chart_path = self.create_chart()

        metadata = get_chart_metadata(
            chart_path / "Chart.yaml"
        )

        self.assertEqual(metadata["apiVersion"], "v2")
        self.assertEqual(metadata["name"], "sample-app")
        self.assertEqual(metadata["version"], "0.1.0")

    def test_find_helm_files(self):
        chart_path = self.create_chart()
        self.create_deployment(chart_path)

        values_files, template_files = find_helm_files(chart_path)

        self.assertEqual(len(values_files), 1)
        self.assertEqual(len(template_files), 1)

    def test_detect_chart_and_template_files(self):
        chart_path = self.create_chart()
        self.create_deployment(chart_path)

        result = inspect_helm_project(self.project_path)

        self.assertEqual(result["charts_detected"], 1)
        self.assertEqual(result["values_files_detected"], 1)
        self.assertEqual(result["template_files_detected"], 1)

    def test_detect_privileged_container(self):
        chart_path = self.create_chart()
        self.create_deployment(chart_path)

        result = inspect_helm_project(self.project_path)

        rules = [
            finding["rule"]
            for finding in result["findings"]
        ]

        self.assertIn("privileged_container", rules)

    def test_detect_container_running_as_root(self):
        chart_path = self.create_chart()
        self.create_deployment(chart_path)

        result = inspect_helm_project(self.project_path)

        rules = [
            finding["rule"]
            for finding in result["findings"]
        ]

        self.assertIn("container_runs_as_root", rules)

    def test_detect_missing_resource_limits(self):
        chart_path = self.create_chart()
        self.create_deployment(chart_path)

        result = inspect_helm_project(self.project_path)

        rules = [
            finding["rule"]
            for finding in result["findings"]
        ]

        self.assertIn("missing_resource_limits", rules)

    def test_detect_missing_resource_requests(self):
        chart_path = self.create_chart()
        self.create_deployment(chart_path)

        result = inspect_helm_project(self.project_path)

        rules = [
            finding["rule"]
            for finding in result["findings"]
        ]

        self.assertIn("missing_resource_requests", rules)

    def test_detect_missing_readiness_probe(self):
        chart_path = self.create_chart()
        self.create_deployment(chart_path)

        result = inspect_helm_project(self.project_path)

        rules = [
            finding["rule"]
            for finding in result["findings"]
        ]

        self.assertIn("missing_readiness_probe", rules)

    def test_detect_missing_liveness_probe(self):
        chart_path = self.create_chart()
        self.create_deployment(chart_path)

        result = inspect_helm_project(self.project_path)

        rules = [
            finding["rule"]
            for finding in result["findings"]
        ]

        self.assertIn("missing_liveness_probe", rules)

    def test_missing_chart_metadata(self):
        chart_path = self.create_chart()

        (chart_path / "Chart.yaml").write_text(
            "description: Incomplete chart\n",
            encoding="utf-8",
        )

        result = inspect_helm_project(self.project_path)

        rules = [
            finding["rule"]
            for finding in result["findings"]
        ]

        self.assertIn("missing_chart_api_version", rules)
        self.assertIn("missing_chart_name", rules)
        self.assertIn("missing_chart_version", rules)

    def test_missing_values_file(self):
        chart_path = self.create_chart()

        (chart_path / "values.yaml").unlink()

        result = inspect_helm_project(self.project_path)

        rules = [
            finding["rule"]
            for finding in result["findings"]
        ]

        self.assertIn("missing_values_file", rules)

    def test_empty_project(self):
        result = inspect_helm_project(self.project_path)

        self.assertEqual(result["charts_detected"], 0)
        self.assertEqual(result["values_files_detected"], 0)
        self.assertEqual(result["template_files_detected"], 0)
        self.assertEqual(result["findings_count"], 0)

    def test_severity_summary(self):
        chart_path = self.create_chart()
        self.create_deployment(chart_path)

        result = inspect_helm_project(self.project_path)

        self.assertEqual(
            result["severity_summary"],
            {
                "Critical": 1,
                "High": 1,
                "Medium": 2,
                "Low": 2,
            },
        )


if __name__ == "__main__":
    unittest.main()
