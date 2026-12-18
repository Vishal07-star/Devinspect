
import json
import re
import tomllib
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

SUPPORTED_FILES = {
    "requirements.txt",
    "package.json",
    "pyproject.toml",
    "Pipfile",
    "package-lock.json",
    "poetry.lock",
}

MAX_FILE_SIZE = 2 * 1024 * 1024


def find_dependency_files(project_path):
    project_path = Path(project_path)

    if not project_path.exists() or not project_path.is_dir():
        return []

    dependency_files = []

    for file_path in project_path.rglob("*"):
        if not file_path.is_file():
            continue

        if any(part in EXCLUDED_DIRS for part in file_path.parts):
            continue

        if file_path.name not in SUPPORTED_FILES:
            continue

        try:
            if file_path.stat().st_size > MAX_FILE_SIZE:
                continue
        except OSError:
            continue

        dependency_files.append(file_path)

    return sorted(dependency_files)


def parse_requirements(file_path):
    components = []

    try:
        lines = file_path.read_text(
            encoding="utf-8",
            errors="ignore",
        ).splitlines()
    except OSError:
        return components

    for line in lines:
        line = line.strip()

        if not line or line.startswith("#"):
            continue

        if line.startswith(("-", "http://", "https://")):
            continue

        if "==" in line:
            name, version = line.split("==", 1)
            name = name.strip()
            version = version.split(";")[0].strip()

            if name and version:
                components.append({
                    "type": "library",
                    "name": name,
                    "version": version,
                    "purl": f"pkg:pypi/{name.lower()}@{version}",
                })

    return components


def parse_package_json(file_path):
    components = []

    try:
        data = json.loads(
            file_path.read_text(encoding="utf-8")
        )
    except (OSError, json.JSONDecodeError):
        return components

    dependency_types = (
        "dependencies",
        "devDependencies",
        "optionalDependencies",
    )

    for dependency_type in dependency_types:
        dependencies = data.get(dependency_type, {})

        if not isinstance(dependencies, dict):
            continue

        for name, version in dependencies.items():
            if not isinstance(name, str) or not isinstance(version, str):
                continue

            components.append({
                "type": "library",
                "name": name,
                "version": version,
                "purl": f"pkg:npm/{name}@{version}",
            })

    return components


def parse_package_lock(file_path):
    components = []

    try:
        data = json.loads(
            file_path.read_text(encoding="utf-8")
        )
    except (OSError, json.JSONDecodeError):
        return components

    lockfile_version = data.get("lockfileVersion")

    if lockfile_version not in (2, 3):
        return components

    packages = data.get("packages", {})

    if not isinstance(packages, dict):
        return components

    for package_path, package_data in packages.items():
        if not package_path.startswith("node_modules/"):
            continue

        if not isinstance(package_data, dict):
            continue

        name = package_path.split("node_modules/")[-1]
        version = package_data.get("version")

        if not isinstance(version, str) or not version:
            continue

        components.append({
            "type": "library",
            "name": name,
            "version": version,
            "purl": f"pkg:npm/{name}@{version}",
        })

    return components

def create_python_component(name, version):
    normalized_name = re.sub(r"[-_.]+", "-", name).lower()

    return {
        "type": "library",
        "name": name,
        "version": version or "*",
        "purl": f"pkg:pypi/{normalized_name}@{version or '*'}",
    }


def parse_pyproject_dependency(dependency):
    if isinstance(dependency, str):
        dependency = dependency.split(";", 1)[0].strip()

        if " @ " in dependency:
            return None

        match = re.match(
            r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(.*)$",
            dependency,
        )

        if not match:
            return None

        name = match.group(1)
        version = match.group(2).strip() or "*"

        return create_python_component(name, version)

    if isinstance(dependency, dict):
        version = dependency.get("version", "*")

        if not isinstance(version, str):
            version = "*"

        return None

    return None


def parse_pyproject_toml(file_path):
    components = []

    try:
        with file_path.open("rb") as file:
            data = tomllib.load(file)
    except (OSError, tomllib.TOMLDecodeError):
        return components

    project = data.get("project", {})

    if isinstance(project, dict):
        dependencies = project.get("dependencies", [])

        if isinstance(dependencies, list):
            for dependency in dependencies:
                component = parse_pyproject_dependency(dependency)

                if component:
                    components.append(component)

        optional_dependencies = project.get(
            "optional-dependencies", {}
        )

        if isinstance(optional_dependencies, dict):
            for dependency_list in optional_dependencies.values():
                if not isinstance(dependency_list, list):
                    continue

                for dependency in dependency_list:
                    component = parse_pyproject_dependency(
                        dependency
                    )

                    if component:
                        components.append(component)

    poetry = (
        data.get("tool", {})
        .get("poetry", {})
    )

    if isinstance(poetry, dict):
        dependency_sections = [
            poetry.get("dependencies", {}),
            poetry.get("dev-dependencies", {}),
        ]

        groups = poetry.get("group", {})

        if isinstance(groups, dict):
            for group in groups.values():
                if isinstance(group, dict):
                    dependency_sections.append(
                        group.get("dependencies", {})
                    )

        for dependencies in dependency_sections:
            if not isinstance(dependencies, dict):
                continue

            for name, dependency in dependencies.items():
                if name.lower() == "python":
                    continue

                if isinstance(dependency, str):
                    version = dependency
                elif isinstance(dependency, dict):
                    version = dependency.get("version", "*")
                else:
                    continue

                if not isinstance(version, str):
                    version = "*"

                components.append(
                    create_python_component(name, version)
                )

    return components

def parse_pipfile(file_path):
    components = []

    try:
        with file_path.open("rb") as file:
            data = tomllib.load(file)
    except (OSError, tomllib.TOMLDecodeError):
        return components

    dependency_sections = [
        data.get("packages", {}),
        data.get("dev-packages", {}),
    ]

    for dependencies in dependency_sections:
        if not isinstance(dependencies, dict):
            continue

        for name, dependency in dependencies.items():
            if isinstance(dependency, str):
                version = dependency
            elif isinstance(dependency, dict):
                version = dependency.get("version", "*")
            else:
                continue

            if not isinstance(version, str):
                version = "*"

            components.append(
                create_python_component(name, version)
            )

    return components
def generate_cyclonedx(components):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": components,
    }



def inspect_sbom_project(project_path):
    project_path = Path(project_path)

    result = {
        "files_scanned": 0,
        "components_count": 0,
        "python_components": 0,
        "node_components": 0,
        "components": [],
        "files": [],
        "sbom": {},
    }

    if not project_path.exists() or not project_path.is_dir():
        return result

    dependency_files = find_dependency_files(project_path)
    component_sources = []

    for file_path in dependency_files:
        result["files_scanned"] += 1
        is_lockfile = False

        if file_path.name == "requirements.txt":
            components = parse_requirements(file_path)

        elif file_path.name == "package.json":
            components = parse_package_json(file_path)

        elif file_path.name == "pyproject.toml":
            components = parse_pyproject_toml(file_path)

        elif file_path.name == "Pipfile":
            components = parse_pipfile(file_path)

        elif file_path.name == "poetry.lock":
            components = parse_poetry_lock(file_path)
            is_lockfile = True

        elif file_path.name == "package-lock.json":
            components = parse_package_lock(file_path)
            is_lockfile = True

        else:
            components = []

        component_sources.append((components, is_lockfile))

        result["files"].append({
            "file": str(file_path.relative_to(project_path)),
            "components_count": len(components),
        })

    result["components"] = deduplicate_components(
        component_sources
    )

    for component in result["components"]:
        purl = component.get("purl", "")

        if purl.startswith("pkg:pypi/"):
            result["python_components"] += 1

        elif purl.startswith("pkg:npm/"):
            result["node_components"] += 1

    result["components_count"] = len(result["components"])
    result["sbom"] = generate_cyclonedx(result["components"])

    return result

def deduplicate_components(component_sources):
    manifest_components = {}
    lockfile_components = {}
    key_order = []
    other_components = []

    for components, is_lockfile in component_sources:
        for component in components:
            name = component.get("name", "").strip()
            purl = component.get("purl", "")
            version = component.get("version", "*")

            if not name:
                other_components.append(component)
                continue

            if purl.startswith("pkg:npm/"):
                ecosystem = "npm"
                normalized_name = name.lower()

            elif purl.startswith("pkg:pypi/"):
                ecosystem = "pypi"
                normalized_name = re.sub(
                    r"[-_.]+", "-", name
                ).lower()

            else:
                other_components.append(component)
                continue

            key = (ecosystem, normalized_name)

            if key not in key_order:
                key_order.append(key)

            if is_lockfile:
                lockfile_components.setdefault(key, {})

                version_key = str(version)

                lockfile_components[key].setdefault(
                    version_key, component
                )

            else:
                manifest_components.setdefault(key, component)

    result = []

    for key in key_order:
        if key in lockfile_components:
            result.extend(
                lockfile_components[key].values()
            )

        elif key in manifest_components:
            result.append(manifest_components[key])

    result.extend(other_components)

    return result


def save_sbom_report(sbom_result, output_dir="reports"):
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    sbom_file = output_path / "sbom.json"

    sbom_data = sbom_result.get("sbom") or generate_cyclonedx(
        sbom_result.get("components", [])
    )

    sbom_file.write_text(
        json.dumps(sbom_data, indent=4),
        encoding="utf-8",
    )

    return sbom_file

def parse_poetry_lock(file_path):
    components = []

    try:
        with file_path.open("rb") as file:
            data = tomllib.load(file)
    except (OSError, tomllib.TOMLDecodeError):
        return components

    packages = data.get("package", [])

    if not isinstance(packages, list):
        return components

    for package in packages:
        if not isinstance(package, dict):
            continue

        name = package.get("name")
        version = package.get("version")

        if not isinstance(name, str) or not name:
            continue

        if not isinstance(version, str) or not version:
            continue

        components.append(
            create_python_component(name, version)
        )

    return components
