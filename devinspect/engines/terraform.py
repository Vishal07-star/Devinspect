
import re
from pathlib import Path


IGNORED_DIRECTORIES = {
    ".git",
    ".terraform",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
}

BLOCK_PATTERNS = {
    "providers": r'^\s*provider\s+"[^"]+"\s*\{',
    "resources": r'^\s*resource\s+"[^"]+"\s+"[^"]+"\s*\{',
    "data_sources": r'^\s*data\s+"[^"]+"\s+"[^"]+"\s*\{',
    "variables": r'^\s*variable\s+"[^"]+"\s*\{',
    "outputs": r'^\s*output\s+"[^"]+"\s*\{',
    "modules": r'^\s*module\s+"[^"]+"\s*\{',
    "terraform_blocks": r'^\s*terraform\s*\{',
}

SECRET_PATTERN = re.compile(
    r"""(?i)\b(password|secret|secret_key|access_key|token)\s*=\s*["']([^"']+)["']"""
)


def empty_result():
    return {
        "files_detected": 0,
        "tf_files_detected": 0,
        "tfvars_files_detected": 0,
        "providers_detected": 0,
        "resources_detected": 0,
        "data_sources_detected": 0,
        "variables_detected": 0,
        "outputs_detected": 0,
        "modules_detected": 0,
        "terraform_blocks_detected": 0,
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


def find_terraform_files(project_path):
    files = []

    for path in Path(project_path).rglob("*"):
        if not path.is_file():
            continue

        if any(part in IGNORED_DIRECTORIES for part in path.parts):
            continue

        if path.suffix.lower() in {".tf", ".tfvars"}:
            files.append(path)

    return sorted(files)


def inspect_terraform_project(project_path):
    result = empty_result()

    project_path = Path(project_path)

    if not project_path.exists() or not project_path.is_dir():
        return result

    terraform_files = find_terraform_files(project_path)

    for file_path in terraform_files:
        relative_path = str(file_path.relative_to(project_path))

        file_info = {
            "file": relative_path,
            "type": "tfvars" if file_path.suffix.lower() == ".tfvars" else "terraform",
            "providers": 0,
            "resources": 0,
            "data_sources": 0,
            "variables": 0,
            "outputs": 0,
            "terraform_blocks": 0,
            "modules": 0,
        }

        if file_info["type"] == "tfvars":
            result["tfvars_files_detected"] += 1
        else:
            result["tf_files_detected"] += 1

        try:
            content = file_path.read_text(
                encoding="utf-8",
                errors="replace",
            )
        except OSError:
            continue

        lines = content.splitlines()

        if file_info["type"] == "terraform":
            for line in lines:
                stripped = line.strip()

                if not stripped or stripped.startswith("#") or stripped.startswith("//"):
                    continue

                for category, pattern in BLOCK_PATTERNS.items():
                    if re.match(pattern, line):
                        result[f"{category}_detected"] += 1
                        file_info[category] += 1

        for line_number, line in enumerate(lines, start=1):
            stripped = line.strip()

            if not stripped or stripped.startswith("#") or stripped.startswith("//"):
                continue

            if SECRET_PATTERN.search(line):
                result["findings"].append({
                    "file": relative_path,
                    "line": line_number,
                    "rule": "hardcoded_credential",
                    "severity": "critical",
                    "message": (
                        "Possible hardcoded credential detected. "
                        "Use a secure secret-management mechanism instead."
                    ),
                })

        result["files"].append(file_info)

    result["files_detected"] = (
        result["tf_files_detected"] + result["tfvars_files_detected"]
    )

    result["findings_count"] = len(result["findings"])

    for finding in result["findings"]:
        severity = finding["severity"].lower()
        result["summary"][severity] += 1

    return result
