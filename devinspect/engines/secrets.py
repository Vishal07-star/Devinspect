
import re
from pathlib import Path


EXCLUDED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    "node_modules",
    "dist",
    "build",
    "coverage",
    ".next",
    ".terraform",
}

EXCLUDED_FILES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
}

SEVERITIES = ("critical", "high", "medium", "low")

SECRET_PATTERNS = [
    {
        "id": "SECRET001",
        "name": "AWS Access Key",
        "pattern": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "severity": "critical",
    },
    {
        "id": "SECRET002",
        "name": "Private Key",
        "pattern": re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
        ),
        "severity": "critical",
    },
    {
        "id": "SECRET003",
        "name": "Hardcoded Password",
        "pattern": re.compile(
            r"""(?i)\b(?:password|passwd|pwd)\s*[:=]\s*["']([^"']{4,})["']"""
        ),
        "severity": "high",
    },
    {
        "id": "SECRET004",
        "name": "API Key or Token",
        "pattern": re.compile(
            r"""(?i)\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret[_-]?key)\s*[:=]\s*["']([A-Za-z0-9_\-./+=]{12,})["']"""
        ),
        "severity": "high",
    },
    {
        "id": "SECRET005",
        "name": "Database Credentials",
        "pattern": re.compile(
            r"""(?i)(?:mongodb|postgres|mysql|redis)://[^:\s]+:[^@\s]+@"""
        ),
        "severity": "high",
    },
    {
        "id": "SECRET006",
        "name": "Possible Generic Secret",
        "pattern": re.compile(
            r"""(?i)\b(?:client_secret|signing_key|encryption_key)\s*[:=]\s*["']([^"']{16,})["']"""
        ),
        "severity": "medium",
    },
]

PLACEHOLDER_VALUES = {
    "your_password",
    "your_api_key",
    "your_secret",
    "example",
    "changeme",
    "change_me",
    "replace_me",
    "placeholder",
    "dummy",
    "test",
    "password",
    "secret",
    "xxxxxxxx",
}


def is_placeholder(value):
    """Check whether a detected value looks like a placeholder."""
    normalized = value.strip().lower()

    if normalized in PLACEHOLDER_VALUES:
        return True

    if normalized.startswith(("your_", "example_", "placeholder_")):
        return True

    if len(set(normalized)) <= 2:
        return True

    return False


def find_secret_files(project_path):
    """Find files that may contain exposed secrets."""
    project_path = Path(project_path)

    if not project_path.exists() or not project_path.is_dir():
        return []

    files = []

    for file_path in project_path.rglob("*"):
        if not file_path.is_file():
            continue

        if any(part in EXCLUDED_DIRS for part in file_path.parts):
            continue

        if file_path.name in EXCLUDED_FILES:
            continue

        try:
            if file_path.stat().st_size > 2 * 1024 * 1024:
                continue
        except OSError:
            continue

        files.append(file_path)

    return files


def inspect_secret_file(file_path, project_path):
    """Inspect one file for possible exposed secrets."""
    findings = []

    try:
        content = Path(file_path).read_text(
            encoding="utf-8",
            errors="ignore",
        )
    except (OSError, UnicodeError):
        return findings

    for line_number, line in enumerate(content.splitlines(), start=1):
        for rule in SECRET_PATTERNS:
            matches = rule["pattern"].finditer(line)

            for match in matches:
                matched_value = match.group(0)

                if is_placeholder(matched_value):
                    continue

                findings.append({
                    "id": rule["id"],
                    "name": rule["name"],
                    "severity": rule["severity"],
                    "file": str(Path(file_path).relative_to(project_path)),
                    "line": line_number,
                    "description": (
                        f"Possible {rule['name'].lower()} detected."
                    ),
                    "recommendation": (
                        "Remove the exposed secret, rotate the credential, "
                        "and use environment variables or a secrets manager."
                    ),
                })

    return findings


def inspect_secrets_project(project_path):
    """Inspect a project for potentially exposed secrets."""
    project_path = Path(project_path)

    result = {
        "files_scanned": 0,
        "findings_count": 0,
        "summary": {
            severity: 0 for severity in SEVERITIES
        },
        "files": [],
        "findings": [],
    }

    if not project_path.exists() or not project_path.is_dir():
        return result

    files = find_secret_files(project_path)

    result["files_scanned"] = len(files)

    for file_path in files:
        findings = inspect_secret_file(file_path, project_path)
        result["findings"].extend(findings)

        if findings:
            result["files"].append(
                str(file_path.relative_to(project_path))
            )

    for finding in result["findings"]:
        severity = finding["severity"]

        if severity in result["summary"]:
            result["summary"][severity] += 1

    result["findings_count"] = len(result["findings"])

    return result
