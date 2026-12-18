
import tempfile
import unittest
from pathlib import Path

from devinspect.engines.kubernetes import (
    find_kubernetes_files,
    inspect_kubernetes_project,
)


class TestKubernetesInspection(unittest.TestCase):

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

    def test_find_kubernetes_files(self):
        self.create_file("deployment.yaml", "kind: Deployment")
        self.create_file("service.yml", "kind: Service")
        self.create_file("notes.txt", "not yaml")

        files = find_kubernetes_files(self.project_path)

        self.assertEqual(len(files), 2)

    def test_excludes_node_modules(self):
        self.create_file(
            "node_modules/package/deployment.yaml",
            "kind: Deployment",
        )

        files = find_kubernetes_files(self.project_path)

        self.assertEqual(files, [])

    def test_detects_deployment(self):
        self.create_file(
            "deployment.yaml",
            """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      containers:
        - name: web
          image: nginx
          resources:
            requests:
              memory: "64Mi"
            limits:
              memory: "128Mi"
          readinessProbe:
            httpGet:
              path: /
          livenessProbe:
            httpGet:
              path: /
""",
        )

        result = inspect_kubernetes_project(self.project_path)

        self.assertEqual(result["manifests_detected"], 1)
        self.assertEqual(result["resources_detected"], 1)
        self.assertEqual(result["resource_types"]["Deployment"], 1)
        self.assertEqual(result["findings_count"], 0)

    def test_detects_privileged_container(self):
        self.create_file(
            "deployment.yaml",
            """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: unsafe
spec:
  template:
    spec:
      containers:
        - name: app
          image: nginx
          securityContext:
            privileged: true
""",
        )

        result = inspect_kubernetes_project(self.project_path)

        rules = [item["rule"] for item in result["findings"]]

        self.assertIn("privileged_container", rules)

    def test_detects_root_user(self):
        self.create_file(
            "deployment.yaml",
            """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: root-app
spec:
  template:
    spec:
      containers:
        - name: app
          image: nginx
          securityContext:
            runAsUser: 0
""",
        )

        result = inspect_kubernetes_project(self.project_path)

        rules = [item["rule"] for item in result["findings"]]

        self.assertIn("container_runs_as_root", rules)

    def test_detects_host_network_and_pid(self):
        self.create_file(
            "pod.yaml",
            """
apiVersion: v1
kind: Pod
metadata:
  name: host-pod
spec:
  hostNetwork: true
  hostPID: true
  containers:
    - name: app
      image: nginx
""",
        )

        result = inspect_kubernetes_project(self.project_path)

        rules = [item["rule"] for item in result["findings"]]

        self.assertIn("host_network_enabled", rules)
        self.assertIn("host_pid_enabled", rules)

    def test_detects_missing_resources_and_probes(self):
        self.create_file(
            "deployment.yaml",
            """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: basic
spec:
  template:
    spec:
      containers:
        - name: app
          image: nginx
""",
        )

        result = inspect_kubernetes_project(self.project_path)

        rules = [item["rule"] for item in result["findings"]]

        self.assertIn("missing_resource_limits", rules)
        self.assertIn("missing_resource_requests", rules)
        self.assertIn("missing_readiness_probe", rules)
        self.assertIn("missing_liveness_probe", rules)

    def test_ignores_non_kubernetes_yaml(self):
        self.create_file(
            "config.yaml",
            """
server:
  port: 3000
""",
        )

        result = inspect_kubernetes_project(self.project_path)

        self.assertEqual(result["resources_detected"], 0)
        self.assertEqual(result["findings_count"], 0)


if __name__ == "__main__":
    unittest.main()
