
import os
import re
import fnmatch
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
    ".next",
    "coverage",
}

TEXT_EXTENSIONS = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".java",
    ".c",
    ".cpp",
    ".h",
    ".hpp",
    ".go",
    ".rs",
    ".php",
    ".rb",
    ".html",
    ".css",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".xml",
    ".sh",
    ".bash",
    ".sql",
    ".properties",
    ".txt",
    ".env",
}

PRIVATE_KEY_NAMES = {
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
}

PRIVATE_KEY_EXTENSIONS = {
    ".pem",
    ".key",
    ".p12",
    ".pfx",
}

MAX_FILE_SIZE = 1024 * 1024


SECRET_PATTERNS = [
    (
        "environment_secret",
        re.compile(
            r"""(?i)^\s*(?:export\s+)?"""
            r"""(API[_-]?KEY|SECRET[_-]?KEY|ACCESS[_-]?TOKEN|"""
            r"""AUTH[_-]?TOKEN|PASSWORD|CLIENT[_-]?SECRET|DATABASE_URL)"""
            r"""\s*=\s*["']?([^\s"'#]{8,})"""
        ),
        "Possible secret in environment configuration",
        "high",
    ),
    (
        "hardcoded_secret",
        re.compile(
            r"""(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token|"""
            r"""auth[_-]?token|password|passwd|client[_-]?secret)"""
            r"""\b\s*[:=]\s*["']([^"'\t ]{8,})["']"""
        ),
        "Possible hardcoded credential",
        "high",
    ),
    (
        "aws_access_key",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "Possible AWS access key",
        "critical",
    ),
    (
        "github_token",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
        "Possible GitHub token",
        "critical",
    ),
    (
        "private_key_content",
        re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
        ),
        "Private key content found in a file",
        "critical",
    ),
]


PLACEHOLDERS = {
    "your_api_key",
    "your_api_key_here",
    "your_secret",
    "your_secret_key",
    "your_password",
    "your_token",
    "changeme",
    "change_me",
    "example",
    "placeholder",
    "your_value",
    "xxxxxxxx",
    "replace_me",
    "replace_this",
    "test",
    "dummy",
}


def find_project_files(root: Path) -> list[Path]:
    """Find project files while excluding generated directories."""

    files = []

    for current_root, directories, filenames in os.walk(root):
        directories[:] = [
            directory
            for directory in directories
            if directory not in EXCLUDED_DIRS
        ]

        current_path = Path(current_root)

        for filename in filenames:
            files.append(current_path / filename)

    return files


def is_placeholder(value: str) -> bool:
    """Check whether a detected value is an obvious placeholder."""

    normalized = value.strip().strip("\"'").lower()

    if normalized in PLACEHOLDERS:
        return True

    if any(
        placeholder in normalized
        for placeholder in [
            "your_api_key",
            "your_secret",
            "your_password",
            "your_token",
            "placeholder",
            "changeme",
            "change_me",
            "replace_me",
            "example",
        ]
    ):
        return True

    if len(normalized) >= 8 and set(normalized) == {"x"}:
        return True

    return False


def is_ignored_by_gitignore(
    file_path: Path,
    root: Path,
) -> bool:
    """Check simple root-level gitignore rules for a file."""

    gitignore = root / ".gitignore"

    if not gitignore.is_file():
        return False

    try:
        rules = gitignore.read_text(
            encoding="utf-8"
        ).splitlines()
    except OSError:
        return False

    relative_path = str(file_path.relative_to(root))
    filename = file_path.name

    for rule in rules:
        rule = rule.strip()

        if not rule or rule.startswith("#"):
            continue

        if rule.startswith("!"):
            continue

        rule = rule.rstrip("/")

        if (
            fnmatch.fnmatch(filename, rule)
            or fnmatch.fnmatch(relative_path, rule)
        ):
            return True

    return False


def inspect_file(
    file_path: Path,
    root: Path,
) -> list[dict]:
    """Inspect one file for potential security issues."""

    findings = []
    filename = file_path.name
    relative_path = str(file_path.relative_to(root))

    # Check for private key files.
    if (
        filename.lower() in PRIVATE_KEY_NAMES
        or file_path.suffix.lower() in PRIVATE_KEY_EXTENSIONS
    ):
        findings.append({
            "rule": "private_key_file",
            "file": relative_path,
            "line": None,
            "severity": "critical",
            "message": "Potential private key or certificate file found",
        })

    # Check for environment files.
    if (
        filename.startswith(".env")
        and filename not in {
            ".env.example",
            ".env.sample",
            ".env.template",
        }
    ):
        ignored = is_ignored_by_gitignore(file_path, root)

        findings.append({
            "rule": "environment_file",
            "file": relative_path,
            "line": None,
            "severity": "medium",
            "message": (
                "Environment configuration file found. "
                "Gitignore rule found."
                if ignored
                else "Environment configuration file found. "
                     "No matching gitignore rule detected."
            ),
            "gitignore_rule_found": ignored,
        })

    # Ignore unsupported file types.
    if (
        file_path.suffix.lower() not in TEXT_EXTENSIONS
        and not filename.startswith(".env")
    ):
        return findings

    # Ignore oversized files.
    try:
        if file_path.stat().st_size > MAX_FILE_SIZE:
            return findings

        content = file_path.read_text(
            encoding="utf-8",
            errors="ignore",
        )

    except OSError:
        return findings

    is_env_file = (
        filename.startswith(".env")
        and filename not in {
            ".env.example",
            ".env.sample",
            ".env.template",
        }
    )

    for line_number, line in enumerate(
        content.splitlines(),
        start=1,
    ):
        for rule, pattern, message, severity in SECRET_PATTERNS:

            # Environment-specific patterns should only inspect .env files.
            if rule == "environment_secret" and not is_env_file:
                continue

            # General hardcoded credential patterns should not
            # duplicate findings from environment-specific patterns.
            if rule == "hardcoded_secret" and is_env_file:
                continue

            match = pattern.search(line)

            if not match:
                continue

            # Use the last captured group when available.
            # Otherwise use the complete matched text.
            if match.lastindex:
                detected_value = match.group(match.lastindex)
            else:
                detected_value = match.group(0)

            if is_placeholder(detected_value):
                continue

            findings.append({
                "rule": rule,
                "file": relative_path,
                "line": line_number,
                "severity": severity,
                "message": message,
            })

    return findings


def inspect_security(root: str) -> dict:
    """Run static security inspection on a project."""

    root_path = Path(root).expanduser().resolve()

    if not root_path.exists() or not root_path.is_dir():
        raise ValueError(
            f"Invalid project directory: {root_path}"
        )

    files = find_project_files(root_path)

    findings = []

    for file_path in files:
        findings.extend(
            inspect_file(file_path, root_path)
        )

    summary = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
    }

    for finding in findings:
        severity = finding["severity"]

        if severity in summary:
            summary[severity] += 1

    return {
        "engine": "Security Inspection",
        "project": root_path.name,
        "path": str(root_path),
        "files_scanned": len(files),
        "findings_count": len(findings),
        "summary": summary,
        "findings": findings,
    }
