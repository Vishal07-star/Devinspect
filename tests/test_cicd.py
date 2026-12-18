
import tempfile
import unittest
from pathlib import Path

from devinspect.engines.cicd import inspect_cicd


class TestCICDInspection(unittest.TestCase):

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

    def test_detect_github_actions(self):
        self.create_file(
            ".github/workflows/ci.yml",
            """
name: CI

on:
  push:
  pull_request:

jobs:
  build:
    runs-on: ubuntu-latest

  test:
    runs-on: ubuntu-latest
""",
        )

        result = inspect_cicd(str(self.project))

        self.assertEqual(result["pipelines_detected"], 1)
        self.assertIn("GitHub Actions", result["providers"])

    def test_detect_github_triggers_and_jobs(self):
        self.create_file(
            ".github/workflows/ci.yml",
            """
on:
  push:
  pull_request:
  workflow_dispatch:

jobs:
  build:
    runs-on: ubuntu-latest
  test:
    runs-on: ubuntu-latest
""",
        )

        result = inspect_cicd(str(self.project))
        pipeline = result["pipelines"][0]

        self.assertIn("push", pipeline["triggers"])
        self.assertIn("pull_request", pipeline["triggers"])
        self.assertIn("workflow_dispatch", pipeline["triggers"])
        self.assertIn("build", pipeline["jobs"])
        self.assertIn("test", pipeline["jobs"])

    def test_detect_deployment_configuration(self):
        self.create_file(
            ".github/workflows/deploy.yml",
            """
jobs:
  deploy:
    steps:
      - name: Deploy application
        run: echo deploying
""",
        )

        result = inspect_cicd(str(self.project))

        self.assertEqual(
            result["deployment_configurations_detected"],
            1,
        )

        self.assertTrue(
            result["pipelines"][0]["deployment_detected"]
        )

    def test_detect_gitlab_ci(self):
        self.create_file(
            ".gitlab-ci.yml",
            """
stages:
  - build
  - test

build_job:
  stage: build

test_job:
  stage: test
""",
        )

        result = inspect_cicd(str(self.project))

        self.assertIn("GitLab CI", result["providers"])
        self.assertEqual(result["pipelines_detected"], 1)

    def test_detect_jenkins(self):
        self.create_file(
            "Jenkinsfile",
            """
pipeline {
    agent any
    stages {
        stage('Build') {
            steps {
                echo 'Building'
            }
        }
        stage('Test') {
            steps {
                echo 'Testing'
            }
        }
    }
}
""",
        )

        result = inspect_cicd(str(self.project))

        self.assertIn("Jenkins", result["providers"])

        jobs = result["pipelines"][0]["jobs"]

        self.assertIn("Build", jobs)
        self.assertIn("Test", jobs)

    def test_detect_circleci(self):
        self.create_file(
            ".circleci/config.yml",
            """
version: 2.1

jobs:
  build:
    docker:
      - image: cimg/base:stable

  test:
    docker:
      - image: cimg/base:stable
""",
        )

        result = inspect_cicd(str(self.project))

        self.assertIn("CircleCI", result["providers"])

        jobs = result["pipelines"][0]["jobs"]

        self.assertIn("build", jobs)
        self.assertIn("test", jobs)

    def test_ignore_node_modules(self):
        self.create_file(
            "node_modules/example/.github/workflows/ci.yml",
            "jobs:\n  build:\n    runs-on: ubuntu-latest\n",
        )

        result = inspect_cicd(str(self.project))

        self.assertEqual(result["pipelines_detected"], 0)

    def test_invalid_directory(self):
        invalid_path = self.project / "missing"

        with self.assertRaises(ValueError):
            inspect_cicd(str(invalid_path))


if __name__ == "__main__":
    unittest.main()
