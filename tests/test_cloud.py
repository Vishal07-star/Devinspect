
import tempfile
import unittest
from pathlib import Path

from devinspect.engines.cloud import (
    detect_cloud_platform,
    find_cloud_files,
    inspect_cloud_file,
    inspect_cloud_project,
)


class TestCloudInspection(unittest.TestCase):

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

    def test_detect_aws_template(self):
        file_path = self.create_file(
            "template.yaml",
            """
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  Bucket:
    Type: AWS::S3::Bucket
"""
        )

        self.assertEqual(
            detect_cloud_platform(
                file_path,
                file_path.read_text(),
            ),
            "AWS",
        )

    def test_detect_azure_bicep(self):
        file_path = self.create_file(
            "main.bicep",
            "resource storage 'Microsoft.Storage/storageAccounts@2023-01-01' = {}",
        )

        self.assertEqual(
            detect_cloud_platform(
                file_path,
                file_path.read_text(),
            ),
            "Azure",
        )

    def test_detect_azure_arm(self):
        file_path = self.create_file(
            "azure.json",
            """
{
    "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
    "resources": []
}
"""
        )

        self.assertEqual(
            detect_cloud_platform(
                file_path,
                file_path.read_text(),
            ),
            "Azure",
        )

    def test_detect_gcp_template(self):
        file_path = self.create_file(
            "gcp.yaml",
            """
resources:
  - name: example
    type: compute.v1.instance
"""
        )

        self.assertEqual(
            detect_cloud_platform(
                file_path,
                file_path.read_text(),
            ),
            "GCP",
        )

    def test_ignore_normal_yaml(self):
        file_path = self.create_file(
            "config.yaml",
            """
name: example
version: 1
"""
        )

        self.assertIsNone(
            detect_cloud_platform(
                file_path,
                file_path.read_text(),
            )
        )

    def test_find_cloud_files(self):
        self.create_file(
            "template.yaml",
            "AWSTemplateFormatVersion: '2010-09-09'",
        )

        self.create_file(
            "main.bicep",
            "resource example 'Microsoft.Storage/storageAccounts@2023-01-01' = {}",
        )

        self.create_file(
            "config.yaml",
            "name: normal",
        )

        files = find_cloud_files(self.project_path)

        self.assertEqual(len(files), 2)

    def test_detect_wildcard_iam_permission(self):
        file_path = self.create_file(
            "template.yaml",
            """
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  Policy:
    Type: AWS::IAM::Policy
    Properties:
      PolicyDocument:
        Statement:
          - Effect: Allow
            Action: "*"
            Resource: "*"
"""
        )

        findings = inspect_cloud_file(
            file_path,
            self.project_path,
        )

        self.assertTrue(
            any(f["rule"] == "CLOUD001" for f in findings)
        )

    def test_detect_public_access(self):
        file_path = self.create_file(
            "template.yaml",
            """
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      PublicReadAccess: true
"""
        )

        findings = inspect_cloud_file(
            file_path,
            self.project_path,
        )

        self.assertTrue(
            any(f["rule"] == "CLOUD002" for f in findings)
        )

    def test_detect_disabled_encryption(self):
        file_path = self.create_file(
            "template.yaml",
            """
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  Database:
    Type: AWS::RDS::DBInstance
    Properties:
      StorageEncrypted: false
"""
        )

        findings = inspect_cloud_file(
            file_path,
            self.project_path,
        )

        self.assertTrue(
            any(f["rule"] == "CLOUD003" for f in findings)
        )

    def test_detect_hardcoded_credentials(self):
        file_path = self.create_file(
            "template.yaml",
            """
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  Application:
    Type: AWS::SomeService::Example
    Properties:
      Password: "MyHardcodedPassword123"
"""
        )

        findings = inspect_cloud_file(
            file_path,
            self.project_path,
        )

        self.assertTrue(
            any(f["rule"] == "CLOUD004" for f in findings)
        )

    def test_detect_open_network_rule(self):
        file_path = self.create_file(
            "template.yaml",
            """
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  SecurityGroup:
    Type: AWS::EC2::SecurityGroup
    Properties:
      CidrIp: 0.0.0.0/0
"""
        )

        findings = inspect_cloud_file(
            file_path,
            self.project_path,
        )

        self.assertTrue(
            any(f["rule"] == "CLOUD005" for f in findings)
        )

    def test_detect_disabled_tls(self):
        file_path = self.create_file(
            "template.yaml",
            """
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  Application:
    Type: AWS::SomeService::Example
    Properties:
      TlsEnabled: false
"""
        )

        findings = inspect_cloud_file(
            file_path,
            self.project_path,
        )

        self.assertTrue(
            any(f["rule"] == "CLOUD006" for f in findings)
        )

    def test_inspect_cloud_project(self):
        self.create_file(
            "template.yaml",
            """
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      PublicReadAccess: true
"""
        )

        result = inspect_cloud_project(self.project_path)

        self.assertEqual(result["files_scanned"], 1)
        self.assertEqual(result["aws_files"], 1)
        self.assertGreater(result["findings_count"], 0)

    def test_invalid_project_path(self):
        result = inspect_cloud_project(
            self.project_path / "missing"
        )

        self.assertEqual(result["files_scanned"], 0)
        self.assertEqual(result["findings_count"], 0)

    def test_severity_summary(self):
        self.create_file(
            "template.yaml",
            """
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      PublicReadAccess: true
      StorageEncrypted: false
"""
        )

        result = inspect_cloud_project(self.project_path)

        self.assertEqual(
            result["summary"]["high"],
            2,
        )


if __name__ == "__main__":
    unittest.main()
