
import json
from pathlib import Path

EXCLUDED_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
}


def find_project_files(root: Path) -> list[Path]:
    """Find project configuration files without scanning generated folders."""

    files = []

    for path in root.rglob("*"):
        if not path.is_file():
            continue

        if any(part in EXCLUDED_DIRS for part in path.parts):
            continue

        files.append(path)

    return files


def detect_project(root: str) -> dict:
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
            package = json.loads(package_file.read_text())
        except (json.JSONDecodeError, OSError):
            continue

        dependencies = {
            **package.get("dependencies", {}),
            **package.get("devDependencies", {}),
        }

        if "typescript" in dependencies:
            languages.add("TypeScript")

        if any(file.name == "tsconfig.json" for file in files):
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

        if package_file.parent == root:
            components.add("Root application")

        if (package_file.parent / "package-lock.json").exists():
            package_managers.add("npm")

        elif (package_file.parent / "yarn.lock").exists():
            package_managers.add("Yarn")

        elif (package_file.parent / "pnpm-lock.yaml").exists():
            package_managers.add("pnpm")

    if any(file.name == "requirements.txt" for file in files):
        languages.add("Python")
        package_managers.add("pip")

    if any(file.name == "pyproject.toml" for file in files):
        languages.add("Python")

    if any(file.name == "pom.xml" for file in files):
        languages.add("Java")
        package_managers.add("Maven")

    if any(file.name == "build.gradle" or file.name == "build.gradle.kts"
           for file in files):
        languages.add("Java")
        package_managers.add("Gradle")

    if any(file.name == "CMakeLists.txt" for file in files):
        languages.update({"C", "C++"})
        frameworks.add("CMake")

    if any(file.name == "Cargo.toml" for file in files):
        languages.add("Rust")
        package_managers.add("Cargo")

    if any(file.name == "go.mod" for file in files):
        languages.add("Go")
        package_managers.add("Go Modules")

    return {
        "project": root.name,
        "path": str(root),
        "languages": sorted(languages),
        "frameworks": sorted(frameworks),
        "package_managers": sorted(package_managers),
        "components": sorted(components),
        "configuration_files": sorted({
            str(file.relative_to(root))
            for file in files
            if file.name in {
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
        }),
    }
