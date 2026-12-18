
import json
import re
from pathlib import Path


EXCLUDED_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "env",
    "dist",
    "build",
    "coverage",
    ".terraform",
    ".next",
}

CLOUD_EXTENSIONS = {".json", ".yaml", ".yml", ".bicep"}

SEVERITIES = ("critical", "high", "medium", "low")


def find_cloud_files(project_path):
    """Find possible cloud configuration files."""
    project_path = Path(project_path)
    cloud_files = []

    for path in project_path.rglob("*"):
        if not path.is_file():
            continue

        if any(part in EXCLUDED_DIRS for part in path.parts):
            continue

        if path.suffix.lower() not in CLOUD_EXTENSIONS:
            continue

        if path.suffix.lower() == ".bicep":
            cloud_files.append(path)
            continue

        try:
            content = path.read_text(
                encoding="utf-8",
                errors="ignore",
            )
        except OSError:
            continue

        if detect_cloud_platform(path, content):
            cloud_files.append(path)

    return sorted(cloud_files)


def detect_cloud_platform(file_path, content):
    """Identify AWS, Azure, or GCP configuration files."""
    name = file_path.name.lower()
    text = content.lower()

    if file_path.suffix.lower() == ".bicep":
        return "Azure"

    if (
        "awstemplateformatversion" in text
        or "aws::" in text
        or name in {"sam.yaml", "sam.yml"}
        or "transform: aws::serverless" in text
    ):
        return "AWS"

    if (
        "$schema" in text
        and (
            "deploymenttemplate.json" in text
            or "microsoft.resources/deployments" in text
        )
    ):
        return "Azure"

    if (
        "resources:" in text
        and "type:" in text
        and (
            "deploymentmanager" in text
            or "compute.v1" in text
            or "storage.v1" in text
            or "cloudfunctions" in text
        )
    ):
        return "GCP"

    return None


def find_line_number(content, pattern):
    """Return the first matching line number."""
    for number, line in enumerate(content.splitlines(), start=1):
        if re.search(pattern, line, re.IGNORECASE):
            return number

    return None


def inspect_cloud_file(file_path, project_path):
    """Inspect one cloud configuration file."""
    findings = []

    try:
        content = file_path.read_text(
            encoding="utf-8",
            errors="ignore",
        )
    except OSError:
        return findings

    platform = detect_cloud_platform(file_path, content)

    if not platform:
        return findings

    relative_path = str(file_path.relative_to(project_path))

    def add_finding(rule, severity, message, pattern):
        findings.append({
            "file": relative_path,
            "line": find_line_number(content, pattern),
            "platform": platform,
            "rule": rule,
            "severity": severity,
            "message": message,
        })

    # Wildcard IAM permissions
    if re.search(
        r"action\s*:\s*['\"]?\*|"
        r"action\s*:\s*\[\s*['\"]?\*|"
        r'"Action"\s*:\s*"\*"',
        content,
        re.IGNORECASE,
    ):
        add_finding(
            "CLOUD001",
            "high",
            "Wildcard IAM actions detected. "
            "Use least-privilege permissions.",
            r"action\s*:",
        )

    # Public access configuration
    if re.search(
        r"publicaccessblockconfiguration\s*:\s*\{[^}]*"
        r"blockpublicacls\s*:\s*false|"
        r"blockpublicpolicy\s*:\s*false|"
        r"blockpublicacls\s*:\s*false|"
        r"blockpublicpolicy\s*:\s*false|"
        r"publicreadaccess\s*:\s*true|"
        r"allusers",
        content,
        re.IGNORECASE,
    ):
        add_finding(
            "CLOUD002",
            "high",
            "Potentially public cloud resource access detected.",
            r"public|allusers",
        )

    # Disabled encryption
    if re.search(
        r"encrypted\s*:\s*false|"
        r"enableencryption\s*:\s*false|"
        r"encryptionenabled\s*:\s*false",
        content,
        re.IGNORECASE,
    ):
        add_finding(
            "CLOUD003",
            "high",
            "Cloud resource encryption appears to be disabled.",
            r"encrypted|encryption",
        )

    # Hardcoded credentials
    if re.search(
        r"(password|secretaccesskey|clientsecret|"
        r"accesskey|api_key)\s*:\s*['\"]?"
        r"(?!\$\{|!ref|!getatt|!sub|param|parameters|"
        r"securestring|secureobject)[A-Za-z0-9_+/=-]{8,}",
        content,
        re.IGNORECASE,
    ):
        add_finding(
            "CLOUD004",
            "critical",
            "Possible hardcoded credential detected. "
            "Use a secret manager or secure parameter.",
            r"password|secretaccesskey|clientsecret|accesskey|api_key",
        )

    # Insecure network rules
    if re.search(
        r"0\.0\.0\.0/0|::/0",
        content,
    ):
        add_finding(
            "CLOUD005",
            "medium",
            "Network configuration allows traffic from "
            "any IP address. Review exposed ports and protocols.",
            r"0\.0\.0\.0/0|::/0",
        )

    # HTTP-only configuration
    if re.search(
        r"protocol\s*:\s*['\"]?http['\"]?|"
        r"tlsenabled\s*:\s*false|"
        r"ssl_enabled\s*:\s*false",
        content,
        re.IGNORECASE,
    ):
        add_finding(
            "CLOUD006",
            "medium",
            "Potentially insecure HTTP or disabled TLS configuration.",
            r"protocol|tlsenabled|ssl_enabled",
        )

    return findings


def inspect_cloud_project(project_path):
    """Inspect cloud configuration files in a project."""
    project_path = Path(project_path)

    result = {
        "files_scanned": 0,
        "aws_files": 0,
        "azure_files": 0,
        "gcp_files": 0,
        "findings_count": 0,
        "summary": {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
        },
        "files": [],
        "findings": [],
    }

    if not project_path.exists() or not project_path.is_dir():
        return result

    cloud_files = find_cloud_files(project_path)

    result["files_scanned"] = len(cloud_files)

    for file_path in cloud_files:
        try:
            content = file_path.read_text(
                encoding="utf-8",
                errors="ignore",
            )
        except OSError:
            continue

        platform = detect_cloud_platform(file_path, content)

        if platform == "AWS":
            result["aws_files"] += 1
        elif platform == "Azure":
            result["azure_files"] += 1
        elif platform == "GCP":
            result["gcp_files"] += 1

        result["files"].append({
            "file": str(file_path.relative_to(project_path)),
            "platform": platform,
        })

        findings = inspect_cloud_file(file_path, project_path)
        result["findings"].extend(findings)

    for finding in result["findings"]:
        severity = finding["severity"]

        if severity in result["summary"]:
            result["summary"][severity] += 1

    result["findings_count"] = len(result["findings"])

    return result
