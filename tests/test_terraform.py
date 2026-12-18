
import tempfile
import unittest
from pathlib import Path

from devinspect.engines.terraform import inspect_terraform_project


class TestTerraformInspection(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.project_path = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def create_file(self, filename, content):
        file_path = self.project_path / filename
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text(content, encoding="utf-8")
        return file_path

    def test_detect_terraform_file(self):
        self.create_file(
            "main.tf",
            """
terraform {
    required_version = ">= 1.5.0"
}

provider "aws" {
    region = "ap-south-1"
}

resource "aws_instance" "example" {
    ami = "ami-12345678"
}

variable "environment" {
    default = "development"
}

output "instance_id" {
    value = "example"
}
""",
        )

        result = inspect_terraform_project(self.project_path)

        self.assertEqual(result["tf_files_detected"], 1)
        self.assertEqual(result["providers_detected"], 1)
        self.assertEqual(result["resources_detected"], 1)
        self.assertEqual(result["variables_detected"], 1)
        self.assertEqual(result["outputs_detected"], 1)
        self.assertEqual(result["terraform_blocks_detected"], 1)

    def test_detect_tfvars_file(self):
        self.create_file(
            "terraform.tfvars",
            """
region = "ap-south-1"
environment = "development"
""",
        )

        result = inspect_terraform_project(self.project_path)

        self.assertEqual(result["tfvars_files_detected"], 1)
        self.assertEqual(result["files_detected"], 1)

    def test_detect_multiple_resources(self):
        self.create_file(
            "main.tf",
            """
resource "aws_instance" "first" {
    ami = "ami-12345678"
}

resource "aws_instance" "second" {
    ami = "ami-87654321"
}
""",
        )

        result = inspect_terraform_project(self.project_path)

        self.assertEqual(result["resources_detected"], 2)

    def test_detect_hardcoded_password(self):
        self.create_file(
            "main.tf",
            """
resource "example_resource" "test" {
    password = "my-secret-password"
}
""",
        )

        result = inspect_terraform_project(self.project_path)

        self.assertEqual(result["findings_count"], 1)
        self.assertEqual(
            result["findings"][0]["rule"],
            "hardcoded_credential",
        )
        self.assertEqual(
            result["findings"][0]["severity"],
            "critical",
        )

    def test_detect_hardcoded_secret_in_tfvars(self):
        self.create_file(
            "secrets.tfvars",
            """
secret_key = "example-secret-value"
""",
        )

        result = inspect_terraform_project(self.project_path)

        self.assertEqual(result["findings_count"], 1)
        self.assertEqual(result["summary"]["critical"], 1)

    def test_ignore_commented_credentials(self):
        self.create_file(
            "main.tf",
            """
# password = "not-a-real-password"
// secret = "not-a-real-secret"
resource "example_resource" "test" {
    name = "example"
}
""",
        )

        result = inspect_terraform_project(self.project_path)

        self.assertEqual(result["findings_count"], 0)

    def test_empty_project(self):
        result = inspect_terraform_project(self.project_path)

        self.assertEqual(result["files_detected"], 0)
        self.assertEqual(result["resources_detected"], 0)
        self.assertEqual(result["findings_count"], 0)

    def test_invalid_project_path(self):
        invalid_path = self.project_path / "does-not-exist"

        result = inspect_terraform_project(invalid_path)

        self.assertEqual(result["files_detected"], 0)
        self.assertEqual(result["findings_count"], 0)


if __name__ == "__main__":
    unittest.main()
