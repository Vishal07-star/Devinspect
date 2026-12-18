import unittest
from unittest.mock import patch

from devinspect.engines.policy import inspect_dependency_policy


class TestDependencyPolicy(unittest.TestCase):

    def setUp(self):
        self.vulnerability_result = {
            "scan_status": "completed",
            "findings": [],
        }

        self.license_result = {
            "results": [],
        }

    def test_policy_pass(self):
        result = inspect_dependency_policy(
            "sample",
            self.vulnerability_result,
            self.license_result,
        )

        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["findings_count"], 0)

    def test_critical_vulnerability_blocks(self):
        self.vulnerability_result["findings"] = [{
            "package": "requests",
            "severity": "critical",
            "id": "CVE-1234",
        }]

        result = inspect_dependency_policy(
            "sample",
            self.vulnerability_result,
            self.license_result,
        )

        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["blocked_count"], 1)

    def test_high_vulnerability_warns(self):
        self.vulnerability_result["findings"] = [{
            "package": "express",
            "severity": "high",
            "id": "CVE-5678",
        }]

        result = inspect_dependency_policy(
            "sample",
            self.vulnerability_result,
            self.license_result,
        )

        self.assertEqual(result["status"], "WARN")
        self.assertEqual(result["warnings_count"], 1)

    def test_blocked_license_fails(self):
        self.license_result["results"] = [{
            "project": "example",
            "license": "GPL-3.0",
            "category": "Strong Copyleft",
            "source": "dependency",
        }]

        result = inspect_dependency_policy(
            "sample",
            self.vulnerability_result,
            self.license_result,
            {
                "blocked_license_categories": ["Strong Copyleft"],
            },
        )

        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["blocked_count"], 1)

    def test_copyleft_license_warns_by_default(self):
        self.license_result["results"] = [{
            "project": "example",
            "license": "GPL-3.0",
            "category": "Strong Copyleft",
            "source": "dependency",
        }]

        result = inspect_dependency_policy(
            "sample",
            self.vulnerability_result,
            self.license_result,
        )

        self.assertEqual(result["status"], "WARN")

    def test_missing_license_warns(self):
        self.license_result["results"] = [{
            "project": "example",
            "license": None,
            "category": "Missing",
            "source": "dependency",
        }]

        result = inspect_dependency_policy(
            "sample",
            self.vulnerability_result,
            self.license_result,
        )

        self.assertEqual(result["status"], "WARN")

    def test_unknown_license_warns(self):
        self.license_result["results"] = [{
            "project": "example",
            "license": "CUSTOM",
            "category": "Unknown",
            "source": "dependency",
        }]

        result = inspect_dependency_policy(
            "sample",
            self.vulnerability_result,
            self.license_result,
        )

        self.assertEqual(result["status"], "WARN")

    def test_failed_scan_warns(self):
        self.vulnerability_result["scan_status"] = "failed"

        result = inspect_dependency_policy(
            "sample",
            self.vulnerability_result,
            self.license_result,
        )

        self.assertEqual(result["status"], "WARN")

    def test_partial_scan_warns(self):
        self.vulnerability_result["scan_status"] = "partial"

        result = inspect_dependency_policy(
            "sample",
            self.vulnerability_result,
            self.license_result,
        )

        self.assertEqual(result["status"], "WARN")

    def test_custom_policy_allows_critical(self):
        self.vulnerability_result["findings"] = [{
            "package": "requests",
            "severity": "critical",
        }]

        result = inspect_dependency_policy(
            "sample",
            self.vulnerability_result,
            self.license_result,
            {
                "block_severities": [],
                "warn_severities": ["critical"],
            },
        )

        self.assertEqual(result["status"], "WARN")

    def test_blocking_and_warning_counts(self):
        self.vulnerability_result["findings"] = [
            {"package": "a", "severity": "critical"},
            {"package": "b", "severity": "high"},
        ]

        result = inspect_dependency_policy(
            "sample",
            self.vulnerability_result,
            self.license_result,
        )

        self.assertEqual(result["blocked_count"], 1)
        self.assertEqual(result["warnings_count"], 1)
        self.assertEqual(result["findings_count"], 2)
        self.assertEqual(result["status"], "FAIL")

    def test_scan_not_fully_completed(self):
        self.vulnerability_result["scan_status"] = (
            "no_scannable_dependencies"
        )

        result = inspect_dependency_policy(
            "sample",
            self.vulnerability_result,
            self.license_result,
        )

        self.assertEqual(result["status"], "WARN")

    def test_engines_called_when_results_not_provided(self):
        with patch(
            "devinspect.engines.policy.inspect_vulnerable_components",
            return_value=self.vulnerability_result,
        ) as mock_vulnerability, patch(
            "devinspect.engines.policy.inspect_license_project",
            return_value=self.license_result,
        ) as mock_license:

            result = inspect_dependency_policy("sample")

        mock_vulnerability.assert_called_once_with("sample")
        mock_license.assert_called_once_with("sample")
        self.assertEqual(result["status"], "PASS")


if __name__ == "__main__":
    unittest.main()
