
import json
import os
import re
import shutil
import tomllib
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
    ".next",
}

TEST_FILE_PATTERNS = [
    "test_*.py",
    "*_test.py",
    "*.test.js",
    "*.test.jsx",
    "*.test.ts",
    "*.test.tsx",
    "*.spec.js",
    "*.spec.jsx",
    "*.spec.ts",
    "*.spec.tsx",
]

TEST_DIRECTORIES = {
    "test",
    "tests",
    "__tests__",
}

TEST_CONFIG_FILES = {
    "pytest.ini",
    "tox.ini",
    ".coveragerc",
    "jest.config.js",
    "jest.config.ts",
    "jest.config.json",
    "vitest.config.js",
    "vitest.config.ts",
    "vitest.config.mjs",
    ".mocharc.json",
    ".mocharc.js",
    ".mocharc.yaml",
    "playwright.config.js",
    "playwright.config.ts",
    "cypress.config.js",
    "cypress.config.ts",
}

NODE_FRAMEWORKS = {
    "jest": "Jest",
    "vitest": "Vitest",
    "mocha": "Mocha",
    "playwright": "Playwright",
    "@playwright/test": "Playwright",
    "cypress": "Cypress",
}

PYTHON_FRAMEWORKS = {
    "pytest": "Pytest",
    "pytest-cov": "Pytest",
    "nose2": "Nose2",
}


def find_project_files(root: Path) -> list[Path]:
    """Find project files without traversing generated directories."""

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


def is_test_file(file_path: Path) -> bool:
    """Check whether a file follows a common test naming pattern."""

    return any(
        file_path.match(pattern)
        for pattern in TEST_FILE_PATTERNS
    )


def find_node_tool(name: str, package_dir: Path, root: Path) -> bool:
    """Check whether a Node.js testing tool is installed locally."""

    for directory in [package_dir, *package_dir.parents]:
        binary = directory / "node_modules" / ".bin" / name

        if binary.exists():
            return True

        if directory == root:
            break

    return False


def find_python_tool(name: str, root: Path) -> bool:
    """Check project virtual environments and system PATH."""

    executable = f"{name}.exe" if os.name == "nt" else name

    for environment in [".venv", "venv", "env"]:
        binary = root / environment / (
            "Scripts" if os.name == "nt" else "bin"
        ) / executable

        if binary.is_file():
            return True

    return shutil.which(name) is not None


def read_python_dependencies(root: Path) -> set[str]:
    """Read Python dependencies from requirements and pyproject files."""

    dependencies = set()

    for requirements_file in root.glob("requirements*.txt"):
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
                    line,
                )

                if match:
                    dependencies.add(match.group(1).lower())

        except OSError:
            continue

    pyproject = root / "pyproject.toml"

    if pyproject.is_file():
        try:
            data = tomllib.loads(
                pyproject.read_text(encoding="utf-8")
            )

            project = data.get("project", {})

            for dependency in project.get("dependencies", []):
                match = re.match(
                    r"^([A-Za-z0-9_.-]+)",
                    dependency,
                )

                if match:
                    dependencies.add(match.group(1).lower())

            optional = project.get("optional-dependencies", {})

            for group in optional.values():
                for dependency in group:
                    match = re.match(
                        r"^([A-Za-z0-9_.-]+)",
                        dependency,
                    )

                    if match:
                        dependencies.add(match.group(1).lower())

        except (OSError, tomllib.TOMLDecodeError):
            pass

    return dependencies


def inspect_node_tests(root: Path, package_files: list[Path]) -> list[dict]:
    """Inspect test scripts and frameworks in Node.js packages."""

    packages = []

    for package_file in package_files:
        try:
            package = json.loads(
                package_file.read_text(encoding="utf-8")
            )
        except (OSError, json.JSONDecodeError):
            continue

        package_dir = package_file.parent

        dependencies = {
            **package.get("dependencies", {}),
            **package.get("devDependencies", {}),
            **package.get("optionalDependencies", {}),
        }

        frameworks = []

        for dependency, framework_name in NODE_FRAMEWORKS.items():
            if dependency in dependencies:
                tool_name = (
                    "playwright"
                    if dependency == "@playwright/test"
                    else dependency
                )

                frameworks.append({
                    "name": framework_name,
                    "installed": find_node_tool(
                        tool_name,
                        package_dir,
                        root,
                    ),
                })

        scripts = package.get("scripts", {})
        test_scripts = {
            name: command
            for name, command in scripts.items()
            if name == "test" or name.startswith("test:")
        }

        packages.append({
            "name": package.get("name", package_dir.name),
            "directory": str(package_dir.relative_to(root)) or ".",
            "frameworks": frameworks,
            "test_scripts": test_scripts,
        })

    return packages


def inspect_python_tests(
    root: Path,
    files: list[Path],
    test_files: list[Path],
) -> list[dict]:
    """Inspect Python testing frameworks and their availability."""

    dependencies = read_python_dependencies(root)

    frameworks = []

    if "pytest" in dependencies or (root / "pytest.ini").is_file():
        frameworks.append({
            "name": "Pytest",
            "installed": find_python_tool("pytest", root),
        })

    if "nose2" in dependencies:
        frameworks.append({
            "name": "Nose2",
            "installed": find_python_tool("nose2", root),
        })

    uses_unittest = False

    for file_path in test_files:
        if file_path.suffix != ".py":
            continue

        try:
            content = file_path.read_text(
                encoding="utf-8",
                errors="ignore",
            )

            if re.search(r"\bimport\s+unittest\b|\bfrom\s+unittest\b", content):
                uses_unittest = True
                break

        except OSError:
            continue

    if uses_unittest:
        frameworks.append({
            "name": "unittest",
            "installed": True,
        })

    return frameworks


def inspect_test_project(root: str) -> dict:
    """Statically inspect test files, frameworks, scripts and configuration."""

    root_path = Path(root).expanduser().resolve()

    if not root_path.exists() or not root_path.is_dir():
        raise ValueError(
            f"Invalid project directory: {root_path}"
        )

    files = find_project_files(root_path)

    test_files = [
        file_path
        for file_path in files
        if is_test_file(file_path)
        or any(
            part.lower() in TEST_DIRECTORIES
            for part in file_path.relative_to(root_path).parts[:-1]
        )
    ]

    configuration_files = sorted({
        str(file_path.relative_to(root_path))
        for file_path in files
        if file_path.name in TEST_CONFIG_FILES
        or (
            file_path.name == "pyproject.toml"
            and _has_pytest_configuration(file_path)
        )
    })

    package_files = [
        file_path
        for file_path in files
        if file_path.name == "package.json"
    ]

    node_packages = inspect_node_tests(
        root_path,
        package_files,
    )

    python_frameworks = inspect_python_tests(
        root_path,
        files,
        test_files,
    )

    node_frameworks = {}

    for package in node_packages:
        for framework in package["frameworks"]:
            node_frameworks[framework["name"]] = framework

    all_frameworks = list(node_frameworks.values())

    for framework in python_frameworks:
        if framework["name"] not in {
            item["name"] for item in all_frameworks
        }:
            all_frameworks.append(framework)

    test_scripts = []

    for package in node_packages:
        for name, command in package["test_scripts"].items():
            test_scripts.append({
                "package": package["name"],
                "script": name,
                "command": command,
            })

    coverage_files = sorted({
        str(file_path.relative_to(root_path))
        for file_path in files
        if file_path.name in {
            ".coveragerc",
            "coverage.yml",
            "codecov.yml",
            "codecov.yaml",
        }
    })

    return {
        "engine": "Test Inspection",
        "project": root_path.name,
        "path": str(root_path),
        "test_files_count": len(test_files),
        "test_files": sorted(
            str(file_path.relative_to(root_path))
            for file_path in test_files
        ),
        "frameworks": all_frameworks,
        "test_scripts": test_scripts,
        "configuration_files": configuration_files,
        "coverage_configuration_files": coverage_files,
        "node_packages": node_packages,
    }


def _has_pytest_configuration(file_path: Path) -> bool:
    """Check whether pyproject.toml contains pytest configuration."""

    try:
        data = tomllib.loads(
            file_path.read_text(encoding="utf-8")
        )
        return "pytest" in data.get("tool", {})
    except (OSError, tomllib.TOMLDecodeError):
        return False
