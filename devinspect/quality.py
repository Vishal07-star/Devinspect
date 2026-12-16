
import json
import shlex
from pathlib import Path


QUALITY_SCRIPT_TYPES = {
    "build": ["build", "compile"],
    "lint": ["lint"],
    "test": ["test", "test:unit", "test:e2e", "e2e"],
}

IGNORED_COMMANDS = {
    "npm",
    "npx",
    "python",
    "python3",
    "echo",
    "cd",
    "cross-env",
    "env",
}


def find_local_binary(name: str, package_dir: Path, root: Path):
    """Find a tool in the package or its parent node_modules folders."""

    current = package_dir

    while True:
        binary = current / "node_modules" / ".bin" / name

        if binary.exists():
            return binary

        if current == root or current.parent == current:
            break

        current = current.parent

    return None


def inspect_command(command: str, package_dir: Path, root: Path) -> dict:
    """Inspect a script command without executing it."""

    try:
        parts = shlex.split(command)
    except ValueError:
        return {
            "tool": None,
            "tool_installed": None,
        }

    if not parts:
        return {
            "tool": None,
            "tool_installed": None,
        }

    executable = Path(parts[0]).name

    # Handle commands such as:
    # node --experimental-vm-modules ./node_modules/jest/bin/jest.js
    if executable == "node":
        script_file = None

        for part in parts[1:]:
            if part.startswith("-"):
                continue

            if part.endswith((".js", ".cjs", ".mjs")):
                script_file = Path(part)
                break

        if script_file is None:
            return {
                "tool": None,
                "tool_installed": None,
            }

        if not script_file.is_absolute():
            script_file = package_dir / script_file

        tool = script_file.stem

        return {
            "tool": tool,
            "tool_installed": script_file.is_file(),
        }

    if executable in IGNORED_COMMANDS:
        return {
            "tool": None,
            "tool_installed": None,
        }

    binary = find_local_binary(executable, package_dir, root)

    return {
        "tool": executable,
        "tool_installed": binary is not None,
    }


def inspect_node_project(root: str) -> dict:
    """Inspect Node.js packages and their quality scripts."""

    root_path = Path(root).expanduser().resolve()

    if not root_path.exists() or not root_path.is_dir():
        raise ValueError(f"Invalid project directory: {root_path}")

    package_files = [
        path
        for path in root_path.rglob("package.json")
        if not any(
            part in {"node_modules", ".git", "dist", "build"}
            for part in path.relative_to(root_path).parts
        )
    ]

    packages = []

    for package_file in package_files:
        try:
            package = json.loads(
                package_file.read_text(encoding="utf-8")
            )
        except (OSError, json.JSONDecodeError):
            continue

        package_dir = package_file.parent
        scripts = package.get("scripts", {})

        dependencies = {
            **package.get("dependencies", {}),
            **package.get("devDependencies", {}),
        }

        checks = []

        for check_type, script_names in QUALITY_SCRIPT_TYPES.items():
            for script_name in script_names:
                if script_name not in scripts:
                    continue

                command = scripts[script_name]

                inspection = inspect_command(
                    command,
                    package_dir,
                    root_path,
                )

                checks.append({
                    "type": check_type,
                    "script": script_name,
                    "command": command,
                    "tool": inspection["tool"],
                    "tool_installed": inspection["tool_installed"],
                })

        if (package_dir / "package-lock.json").exists():
            package_manager = "npm"
        elif (package_dir / "yarn.lock").exists():
            package_manager = "Yarn"
        elif (package_dir / "pnpm-lock.yaml").exists():
            package_manager = "pnpm"
        else:
            package_manager = "Unknown"

        packages.append({
            "directory": str(package_dir.relative_to(root_path)),
            "name": package.get("name", package_dir.name),
            "package_manager": package_manager,
            "node_modules_present": (
                package_dir / "node_modules"
            ).is_dir(),
            "dependency_count": len(dependencies),
            "checks": checks,
        })

    return {
        "engine": "Node.js Quality Inspection",
        "packages_inspected": len(packages),
        "packages": packages,
    }
