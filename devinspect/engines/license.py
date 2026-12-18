
import json
import tomllib
from email.parser import Parser
from pathlib import Path


SUPPORTED_LICENSES = {
    "MIT": "Permissive",
    "Apache-2.0": "Permissive",
    "BSD-2-Clause": "Permissive",
    "BSD-3-Clause": "Permissive",
    "ISC": "Permissive",
    "MPL-2.0": "Weak Copyleft",
    "LGPL-2.1": "Weak Copyleft",
    "LGPL-3.0": "Weak Copyleft",
    "GPL-2.0": "Strong Copyleft",
    "GPL-3.0": "Strong Copyleft",
    "AGPL-3.0": "Network Copyleft",
    "Unlicense": "Public Domain",
}

EXCLUDED_DIRS = {
    ".git",
    "__pycache__",
    "dist",
    "build",
    "coverage",
    ".venv",
    "venv",
    "env",
    ".next",
    ".terraform",
}

MAX_METADATA_SIZE = 2 * 1024 * 1024


def classify_license(license_name):
    if not license_name:
        return "Missing"

    normalized = license_name.strip()

    if normalized in SUPPORTED_LICENSES:
        return SUPPORTED_LICENSES[normalized]

    return "Unknown"


def create_license_result(name, license_name, file_path, source):
    return {
        "project": name,
        "license": license_name,
        "category": classify_license(license_name),
        "file": str(file_path),
        "source": source,
    }


def inspect_package_json(file_path):
    results = []

    try:
        data = json.loads(
            file_path.read_text(encoding="utf-8")
        )
    except (OSError, json.JSONDecodeError):
        return results

    license_name = data.get("license")

    if isinstance(license_name, dict):
        license_name = license_name.get("type")

    if not isinstance(license_name, str):
        license_name = None

    results.append(
        create_license_result(
            data.get("name", file_path.parent.name),
            license_name,
            file_path,
            "project",
        )
    )

    return results


def inspect_pyproject(file_path):
    results = []

    try:
        with file_path.open("rb") as file:
            data = tomllib.load(file)
    except (OSError, tomllib.TOMLDecodeError):
        return results

    project = data.get("project", {})
    poetry = data.get("tool", {}).get("poetry", {})

    license_data = project.get("license")

    if isinstance(license_data, dict):
        license_name = (
            license_data.get("text")
            or license_data.get("file")
        )
    else:
        license_name = license_data

    if not license_name:
        license_name = poetry.get("license")

    if isinstance(license_name, list):
        license_name = ", ".join(
            str(item) for item in license_name
        )

    if not isinstance(license_name, str):
        license_name = None

    project_name = (
        project.get("name")
        or poetry.get("name")
        or file_path.parent.name
    )

    results.append(
        create_license_result(
            project_name,
            license_name,
            file_path,
            "project",
        )
    )

    return results


def inspect_node_dependencies(project_path):
    results = []
    node_modules = project_path / "node_modules"

    if not node_modules.is_dir():
        return results

    for package_file in node_modules.rglob("package.json"):
        if any(
            part in EXCLUDED_DIRS
            for part in package_file.relative_to(
                project_path
            ).parts
        ):
            continue

        try:
            if package_file.stat().st_size > MAX_METADATA_SIZE:
                continue

            data = json.loads(
                package_file.read_text(encoding="utf-8")
            )
        except (OSError, json.JSONDecodeError):
            continue

        package_name = data.get(
            "name",
            package_file.parent.name,
        )

        license_name = data.get("license")

        if isinstance(license_name, dict):
            license_name = license_name.get("type")

        if not isinstance(license_name, str):
            license_name = None

        results.append(
            create_license_result(
                package_name,
                license_name,
                package_file,
                "dependency",
            )
        )

    return results


def inspect_python_dependencies(project_path):
    results = []

    for metadata_file in project_path.rglob("METADATA"):
        relative_parts = metadata_file.relative_to(
            project_path
        ).parts

        if not any(
            part.endswith(".dist-info")
            for part in relative_parts[:-1]
        ):
            continue

        if any(
            part in EXCLUDED_DIRS
            for part in relative_parts
        ):
            continue

        try:
            if metadata_file.stat().st_size > MAX_METADATA_SIZE:
                continue

            content = metadata_file.read_text(
                encoding="utf-8",
                errors="replace",
            )

            metadata = Parser().parsestr(content)

        except OSError:
            continue

        package_name = metadata.get("Name")

        if not package_name:
            continue

        license_name = (
            metadata.get("License-Expression")
            or metadata.get("License")
        )

        results.append(
            create_license_result(
                package_name,
                license_name,
                metadata_file,
                "dependency",
            )
        )

    return results


def inspect_license_project(project_path):
    project_path = Path(project_path)

    result = {
        "files_scanned": 0,
        "projects_checked": 0,
        "dependencies_checked": 0,
        "permissive": 0,
        "weak_copyleft": 0,
        "strong_copyleft": 0,
        "network_copyleft": 0,
        "missing": 0,
        "unknown": 0,
        "results": [],
    }

    if not project_path.exists() or not project_path.is_dir():
        return result

    for file_path in project_path.rglob("*"):
        if not file_path.is_file():
            continue

        relative_parts = file_path.relative_to(
            project_path
        ).parts

        if any(
            part in EXCLUDED_DIRS
            for part in relative_parts
        )or "node_modules" in relative_parts:
            continue

        if file_path.name == "package.json":
            licenses = inspect_package_json(file_path)

        elif file_path.name == "pyproject.toml":
            licenses = inspect_pyproject(file_path)

        else:
            continue

        result["files_scanned"] += 1
        result["results"].extend(licenses)

    dependency_results = (
        inspect_node_dependencies(project_path)
        + inspect_python_dependencies(project_path)
    )

    result["results"].extend(dependency_results)
    result["projects_checked"] = sum(
        1 for item in result["results"]
        if item["source"] == "project"
    )
    result["dependencies_checked"] = len(dependency_results)

    category_mapping = {
        "Permissive": "permissive",
        "Weak Copyleft": "weak_copyleft",
        "Strong Copyleft": "strong_copyleft",
        "Network Copyleft": "network_copyleft",
        "Missing": "missing",
        "Unknown": "unknown",
    }

    for item in result["results"]:
        key = category_mapping.get(item["category"])

        if key:
            result[key] += 1

    return result
