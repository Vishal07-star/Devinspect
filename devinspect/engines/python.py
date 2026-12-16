import os
import re
import shutil
import tomllib
from pathlib import Path


PYTHON_TOOLS = {
    "ruff": ["ruff"],
    "flake8": ["flake8"],
    "pylint": ["pylint"],
    "black": ["black"],
    "mypy": ["mypy"],
    "pytest": ["pytest"],
}


def find_python_tool(name: str, root: Path) -> str:
    """Check project virtual environments and system PATH."""

    executable = f"{name}.exe" if os.name == "nt" else name

    for environment in [".venv", "venv", "env"]:
        binary = root / environment / (
            "Scripts" if os.name == "nt" else "bin"
        ) / executable

        if binary.is_file():
            return "project"

    if shutil.which(name):
        return "system"

    return "missing"


def inspect_python_project(root: str) -> dict:
    """Statically inspect Python dependencies and quality tools."""

    root_path = Path(root).expanduser().resolve()

    if not root_path.exists() or not root_path.is_dir():
        raise ValueError(f"Invalid project directory: {root_path}")

    configuration_files = []
    dependencies = set()
    configured_tools = set()

    requirements_files = list(root_path.glob("requirements*.txt"))

    for requirements_file in requirements_files:
        configuration_files.append(
            str(requirements_file.relative_to(root_path))
        )

        try:
            lines = requirements_file.read_text(
                encoding="utf-8"
            ).splitlines()

            for line in lines:
                line = line.strip()

                if not line or line.startswith(("#", "-", "git+")):
                    continue

                match = re.match(
                    r"^([A-Za-z0-9_.-]+)",
                    line
                )

                if match:
                    dependencies.add(match.group(1).lower())

        except OSError:
            continue

    pyproject = root_path / "pyproject.toml"

    if pyproject.is_file():
        configuration_files.append("pyproject.toml")

        try:
            data = tomllib.loads(
                pyproject.read_text(encoding="utf-8")
            )

            project = data.get("project", {})

            for dependency in project.get("dependencies", []):
                match = re.match(
                    r"^([A-Za-z0-9_.-]+)",
                    dependency
                )

                if match:
                    dependencies.add(match.group(1).lower())

            optional_dependencies = project.get(
                "optional-dependencies", {}
            )

            for group in optional_dependencies.values():
                for dependency in group:
                    match = re.match(
                        r"^([A-Za-z0-9_.-]+)",
                        dependency
                    )

                    if match:
                        dependencies.add(match.group(1).lower())

            tool_config = data.get("tool", {})

            for tool in PYTHON_TOOLS:
                if tool in tool_config:
                    configured_tools.add(tool)

        except (OSError, tomllib.TOMLDecodeError):
            pass

    config_names = {
        ".flake8": "flake8",
        "pylintrc": "pylint",
        ".pylintrc": "pylint",
        ".black": "black",
        "pytest.ini": "pytest",
        "tox.ini": None,
    }

    for filename, tool in config_names.items():
        if (root_path / filename).is_file():
            configuration_files.append(filename)

            if tool:
                configured_tools.add(tool)

    for tool in PYTHON_TOOLS:
        if tool in dependencies:
            configured_tools.add(tool)

    tools = []

    for tool in sorted(configured_tools):
        location = find_python_tool(tool, root_path)

        tools.append({
            "name": tool,
            "configured": True,
            "status": location,
        })

    virtual_environment = any(
        (root_path / name).is_dir()
        for name in [".venv", "venv", "env"]
    )

    return {
        "engine": "Python Quality Inspection",
        "project": root_path.name,
        "path": str(root_path),
        "dependencies_detected": sorted(dependencies),
        "dependency_count": len(dependencies),
        "configuration_files": sorted(set(configuration_files)),
        "virtual_environment_present": virtual_environment,
        "tools": tools,
    }
