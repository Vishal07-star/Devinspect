
import json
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
}


CONFIGURATION_FILES = {
    "package.json",
    "tsconfig.json",
    "app.json",
    "nest-cli.json",
    "requirements.txt",
    "pyproject.toml",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "CMakeLists.txt",
    "Cargo.toml",
    "go.mod",
}


def find_project_files(root: Path) -> list[Path]:
    """Find project files while excluding generated directories."""

    files = []

    for path in root.rglob("*"):
        relative_parts = path.relative_to(root).parts

        if any(part in EXCLUDED_DIRS for part in relative_parts):
            continue

        if path.is_file():
            files.append(path)

    return files


def detect_project(root: str) -> dict:
    """Detect languages, frameworks and package managers."""

    root = Path(root).expanduser().resolve()

    if not root.exists() or not root.is_dir():
        raise ValueError(f"Invalid project directory: {root}")

    files = find_project_files(root)

    languages = set()
    frameworks = set()
    package_managers = set()
    components = set()

    package_files = [
        file for file in files
        if file.name == "package.json"
    ]

    for package_file in package_files:
        try:
            package = json.loads(
                package_file.read_text(encoding="utf-8")
            )
        except (json.JSONDecodeError, OSError):
            continue

        dependencies = {
            **package.get("dependencies", {}),
            **package.get("devDependencies", {}),
        }

        package_dir = package_file.parent

        if "typescript" in dependencies or (
            package_dir / "tsconfig.json"
        ).is_file():
            languages.add("TypeScript")

        if dependencies:
            languages.add("JavaScript")

        if "expo" in dependencies:
            frameworks.add("Expo")
            components.add("Frontend")

        if "react-native" in dependencies:
            frameworks.add("React Native")
            components.add("Frontend")

        if "react" in dependencies:
            frameworks.add("React")

        if "@nestjs/core" in dependencies:
            frameworks.add("NestJS")
            components.add("Backend")

        if "express" in dependencies:
            frameworks.add("Express")

        if "@nestjs/platform-express" in dependencies:
            frameworks.add("Express platform adapter")

        if package_dir == root:
            components.add("Root application")

        if (package_dir / "package-lock.json").exists():
            package_managers.add("npm")
        elif (package_dir / "yarn.lock").exists():
            package_managers.add("Yarn")
        elif (package_dir / "pnpm-lock.yaml").exists():
            package_managers.add("pnpm")

    # Python detection
    if any(file.suffix == ".py" for file in files):
        languages.add("Python")

    if any(file.name.startswith("requirements") and
           file.name.endswith(".txt") for file in files):
        package_managers.add("pip")
        languages.add("Python")

    if any(file.name == "pyproject.toml" for file in files):
        languages.add("Python")

    # Java detection
    if any(file.name == "pom.xml" for file in files):
        languages.add("Java")
        package_managers.add("Maven")

    if any(
        file.name in {"build.gradle", "build.gradle.kts"}
        for file in files
    ):
        languages.add("Java")
        package_managers.add("Gradle")

    # C and C++ detection
    if any(file.name == "CMakeLists.txt" for file in files):
        languages.update({"C", "C++"})
        frameworks.add("CMake")

    if any(file.suffix in {".c", ".h"} for file in files):
        languages.add("C")

    if any(file.suffix in {".cpp", ".hpp", ".cc", ".cxx"}
           for file in files):
        languages.add("C++")

    # Rust detection
    if any(file.name == "Cargo.toml" for file in files):
        languages.add("Rust")
        package_managers.add("Cargo")

    # Go detection
    if any(file.name == "go.mod" for file in files):
        languages.add("Go")
        package_managers.add("Go Modules")

    configuration_files = sorted({
        str(file.relative_to(root))
        for file in files
        if file.name in CONFIGURATION_FILES
    })

    return {
        "project": root.name,
        "path": str(root),
        "languages": sorted(languages),
        "frameworks": sorted(frameworks),
        "package_managers": sorted(package_managers),
        "components": sorted(components),
        "configuration_files": configuration_files,
    }
