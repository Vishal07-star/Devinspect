
import json
from pathlib import Path


DEPENDENCY_SECTIONS = [
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
]


def read_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def find_installed_package(name: str, package_dir: Path, root: Path):
    """Find a dependency by searching node_modules up to the project root."""

    current = package_dir

    while True:
        candidate = current / "node_modules" / name

        if candidate.is_dir():
            return candidate

        if current == root or current.parent == current:
            break

        current = current.parent

    return None


def inspect_node_dependencies(root: str) -> dict:
    """Inspect direct Node.js dependencies without executing npm."""

    root_path = Path(root).expanduser().resolve()

    if not root_path.is_dir():
        raise ValueError(f"Invalid project directory: {root_path}")

    package_files = [
        path
        for path in root_path.rglob("package.json")
        if not any(
            part in {"node_modules", ".git", "dist", "build"}
            for part in path.relative_to(root_path).parts
        )
    ]

    package_results = []

    for package_file in package_files:
        package = read_json(package_file)

        if package is None:
            continue

        package_dir = package_file.parent
        package_name = package.get("name", package_dir.name)

        dependencies = {}

        for section in DEPENDENCY_SECTIONS:
            section_dependencies = package.get(section, {})

            if isinstance(section_dependencies, dict):
                for name, version in section_dependencies.items():
                    dependencies[name] = {
                        "requested": str(version),
                        "section": section,
                    }

        lockfile_path = package_dir / "package-lock.json"
        lockfile = read_json(lockfile_path)

        if lockfile is None and package_dir != root_path:
            lockfile_path = root_path / "package-lock.json"
            lockfile = read_json(lockfile_path)

        lock_packages = (
            lockfile.get("packages", {})
            if isinstance(lockfile, dict)
            else {}
        )

        findings = []

        for dependency_name, details in sorted(dependencies.items()):
            installed_dir = find_installed_package(
                dependency_name,
                package_dir,
                root_path,
            )

            lock_entry = lock_packages.get(
                f"node_modules/{dependency_name}"
            )

            if installed_dir is None:
                status = "missing"
                installed_version = None

            else:
                installed_metadata = read_json(
                    installed_dir / "package.json"
                )

                if installed_metadata is None:
                    status = "incomplete"
                    installed_version = None

                else:
                    installed_version = installed_metadata.get("version")

                    if not installed_version:
                        status = "invalid_metadata"

                    elif lock_entry is None:
                        status = "lockfile_entry_missing"

                    elif str(installed_version) != str(
                        lock_entry.get("version", "")
                    ):
                        status = "version_mismatch"

                    else:
                        status = "valid"

            findings.append({
                "name": dependency_name,
                "requested_version": details["requested"],
                "section": details["section"],
                "installed_version": installed_version,
                "status": status,
            })

        counts = {}

        for finding in findings:
            status = finding["status"]
            counts[status] = counts.get(status, 0) + 1

        package_results.append({
            "name": package_name,
            "directory": str(package_dir.relative_to(root_path)),
            "dependency_count": len(dependencies),
            "findings": findings,
            "summary": counts,
        })

    return {
        "engine": "Node.js Dependency Integrity Inspection",
        "packages_inspected": len(package_results),
        "packages": package_results,
    }
