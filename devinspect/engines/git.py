
import subprocess
import shutil
from pathlib import Path


LARGE_FILE_LIMIT = 10 * 1024 * 1024

SENSITIVE_FILENAMES = {
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "credentials.json",
    "service-account.json",
    "secrets.json",
}

SENSITIVE_EXTENSIONS = {
    ".pem",
    ".key",
    ".p12",
    ".pfx",
}

PLACEHOLDER_ENV_FILES = {
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.example.local",
}


def empty_result():
    return {
        "git_available": False,
        "repository_detected": False,
        "branch": None,
        "tracked_files_count": 0,
        "large_files_count": 0,
        "sensitive_files_count": 0,
        "changed_files_count": 0,
        "working_tree_clean": None,
        "gitignore_present": False,
        "readme_present": False,
        "license_present": False,
        "findings_count": 0,
        "summary": {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
        },
        "tracked_files": [],
        "large_files": [],
        "sensitive_files": [],
        "findings": [],
    }


def add_finding(result, file, rule, severity, message):
    result["findings"].append({
        "file": file,
        "line": None,
        "rule": rule,
        "severity": severity,
        "message": message,
    })


def run_git(project_path, *arguments):
    try:
        return subprocess.run(
            ["git", "-C", str(project_path), *arguments],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def is_sensitive_file(relative_path):
    path = Path(relative_path)
    filename = path.name.lower()

    if filename in PLACEHOLDER_ENV_FILES:
        return False

    if filename in SENSITIVE_FILENAMES:
        return True

    if filename == ".env" or filename.startswith(".env."):
        return True

    if path.suffix.lower() in SENSITIVE_EXTENSIONS:
        return True

    return False


def find_tracked_files(project_path):
    result = run_git(project_path, "ls-files", "-z")

    if result is None or result.returncode != 0:
        return []

    return sorted(
        item
        for item in result.stdout.split("\0")
        if item
    )


def inspect_tracked_files(project_path, result):
    tracked_files = find_tracked_files(project_path)

    result["tracked_files"] = tracked_files
    result["tracked_files_count"] = len(tracked_files)

    for relative_path in tracked_files:
        file_path = project_path / relative_path

        if is_sensitive_file(relative_path):
            result["sensitive_files"].append(relative_path)

            add_finding(
                result,
                relative_path,
                "sensitive_file_tracked",
                "critical",
                (
                    "A potentially sensitive file is tracked by Git. "
                    "Remove it from version control and rotate exposed credentials."
                ),
            )

        try:
            if not file_path.is_file():
                continue

            file_size = file_path.stat().st_size

        except OSError:
            continue

        if file_size > LARGE_FILE_LIMIT:
            result["large_files"].append({
                "file": relative_path,
                "size_bytes": file_size,
                "size_mb": round(file_size / (1024 * 1024), 2),
            })

            add_finding(
                result,
                relative_path,
                "large_file_tracked",
                "medium",
                (
                    f"Large tracked file detected "
                    f"({file_size / (1024 * 1024):.2f} MB). "
                    "Consider Git LFS or external artifact storage."
                ),
            )

    result["sensitive_files_count"] = len(result["sensitive_files"])
    result["large_files_count"] = len(result["large_files"])


def inspect_repository_status(project_path, result):
    branch_result = run_git(
        project_path,
        "rev-parse",
        "--abbrev-ref",
        "HEAD",
    )

    if branch_result is not None and branch_result.returncode == 0:
        branch = branch_result.stdout.strip()

        if branch and branch != "HEAD":
            result["branch"] = branch
        else:
            result["branch"] = "DETACHED"

    status_result = run_git(
        project_path,
        "status",
        "--porcelain",
    )

    if status_result is not None and status_result.returncode == 0:
        changed_files = [
            line
            for line in status_result.stdout.splitlines()
            if line.strip()
        ]

        result["changed_files_count"] = len(changed_files)
        result["working_tree_clean"] = not changed_files


def inspect_repository_configuration(project_path, result):
    root_entries = {
        item.name.lower()
        for item in project_path.iterdir()
    }

    result["gitignore_present"] = ".gitignore" in root_entries

    result["readme_present"] = any(
        name.startswith("readme")
        for name in root_entries
    )

    result["license_present"] = any(
        name.startswith(("license", "licence", "copying"))
        for name in root_entries
    )

    if not result["gitignore_present"]:
        add_finding(
            result,
            ".gitignore",
            "missing_gitignore",
            "medium",
            (
                "No .gitignore file was found at the project root. "
                "Add one to prevent generated files and local secrets "
                "from being committed."
            ),
        )

    if not result["readme_present"]:
        add_finding(
            result,
            "README",
            "missing_readme",
            "low",
            "No README file was found at the project root.",
        )

    if not result["license_present"]:
        add_finding(
            result,
            "LICENSE",
            "missing_license",
            "low",
            "No license file was found at the project root.",
        )


def inspect_git_project(project_path):
    result = empty_result()
    project_path = Path(project_path).resolve()

    if not project_path.exists() or not project_path.is_dir():
        return result

    if shutil.which("git") is None:
        return result

    result["git_available"] = True

    repository_result = run_git(
        project_path,
        "rev-parse",
        "--show-toplevel",
    )

    if (
        repository_result is None
        or repository_result.returncode != 0
    ):
        return result

    result["repository_detected"] = True

    inspect_repository_configuration(project_path, result)
    inspect_tracked_files(project_path, result)
    inspect_repository_status(project_path, result)

    result["findings_count"] = len(result["findings"])

    for finding in result["findings"]:
        severity = finding["severity"].lower()
        result["summary"][severity] += 1

    return result
