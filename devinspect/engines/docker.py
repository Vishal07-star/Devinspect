
import os
import re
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

DOCKERFILE_NAMES = {
    "dockerfile",
}

COMPOSE_NAMES = {
    "compose.yml",
    "compose.yaml",
    "docker-compose.yml",
    "docker-compose.yaml",
}

DOCKERIGNORE_NAME = ".dockerignore"


def find_project_files(root: Path) -> list[Path]:
    """Find project files without traversing excluded directories."""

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


def is_dockerfile(file_path: Path) -> bool:
    """Identify Dockerfiles, including named variants."""

    name = file_path.name.lower()

    return (
        name in DOCKERFILE_NAMES
        or name.startswith("dockerfile.")
    )


def is_compose_file(file_path: Path) -> bool:
    """Identify Docker Compose configuration files."""

    return file_path.name.lower() in COMPOSE_NAMES


def read_file(file_path: Path) -> str:
    """Read a text file safely."""

    try:
        return file_path.read_text(
            encoding="utf-8",
            errors="ignore",
        )
    except OSError:
        return ""


def add_finding(findings, severity, rule, file_path, message):
    """Add a structured inspection finding."""

    findings.append({
        "severity": severity,
        "rule": rule,
        "file": str(file_path),
        "message": message,
    })


def inspect_dockerfile(file_path: Path, root: Path) -> dict:
    """Inspect one Dockerfile using static text analysis."""

    content = read_file(file_path)

    if not content:
        return {
            "file": str(file_path.relative_to(root)),
            "instructions": [],
            "base_images": [],
            "exposed_ports": [],
            "has_user_instruction": False,
            "has_healthcheck": False,
            "findings": [],
        }

    instructions = []
    base_images = []
    exposed_ports = []
    findings = []

    for line_number, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()

        if not stripped or stripped.startswith("#"):
            continue

        match = re.match(
            r"^([A-Z]+)\s+(.*)$",
            stripped,
            re.IGNORECASE,
        )

        if not match:
            continue

        instruction = match.group(1).upper()
        value = match.group(2).strip()

        instructions.append(instruction)

        if instruction == "FROM":
            image_match = re.match(
                r"(?:--platform=\S+\s+)?([^\s]+)",
                value,
            )

            if image_match:
                image = image_match.group(1)
                base_images.append(image)

                if image.endswith(":latest") or (
                    ":" not in image and "@" not in image
                ):
                    add_finding(
                        findings,
                        "medium",
                        "latest_base_image",
                        file_path.relative_to(root),
                        f"Base image '{image}' uses an implicit or latest tag. "
                        "Consider pinning a specific version or digest.",
                    )

        elif instruction == "EXPOSE":
            ports = re.findall(
                r"\b\d{1,5}(?:/(?:tcp|udp))?\b",
                value,
            )
            exposed_ports.extend(ports)

        elif instruction == "USER":
            user = value.split()[0] if value else ""

            if user.lower() in {"root", "0"}:
                add_finding(
                    findings,
                    "high",
                    "root_user",
                    file_path.relative_to(root),
                    f"Dockerfile explicitly switches to root user at line {line_number}.",
                )

        elif instruction in {"ARG", "ENV"}:
            if re.search(
                r"(PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|PRIVATE_KEY)\s*=",
                value,
                re.IGNORECASE,
            ):
                add_finding(
                    findings,
                    "high",
                    "possible_hardcoded_secret",
                    file_path.relative_to(root),
                    f"Possible sensitive value in {instruction} instruction "
                    f"at line {line_number}. Review the value.",
                )

    has_user_instruction = "USER" in instructions
    has_healthcheck = "HEALTHCHECK" in instructions

    if not has_user_instruction:
        add_finding(
            findings,
            "medium",
            "missing_user_instruction",
            file_path.relative_to(root),
            "No USER instruction detected. The container may run as root "
            "depending on the base image and runtime configuration.",
        )

    if not has_healthcheck:
        add_finding(
            findings,
            "low",
            "missing_healthcheck",
            file_path.relative_to(root),
            "No HEALTHCHECK instruction detected. Consider adding one "
            "if container health monitoring is needed.",
        )

    return {
        "file": str(file_path.relative_to(root)),
        "instructions": sorted(set(instructions)),
        "base_images": sorted(set(base_images)),
        "exposed_ports": sorted(set(exposed_ports)),
        "has_user_instruction": has_user_instruction,
        "has_healthcheck": has_healthcheck,
        "findings": findings,
    }


def inspect_compose_file(file_path: Path, root: Path) -> dict:
    """Inspect Docker Compose configuration using static text analysis."""

    content = read_file(file_path)
    findings = []

    privileged_services = []
    service_names = []

    lines = content.splitlines()
    in_services = False

    for line_number, line in enumerate(lines, start=1):
        if re.match(r"^services\s*:\s*(#.*)?$", line):
            in_services = True
            continue

        if in_services:
            service_match = re.match(
                r"^  ([A-Za-z0-9_.-]+)\s*:\s*(?:#.*)?$",
                line,
            )

            if service_match:
                service_names.append(service_match.group(1))

            if line and not line.startswith((" ", "\t", "#")):
                in_services = False

        if re.search(
            r"^\s*privileged\s*:\s*true\b",
            line,
            re.IGNORECASE,
        ):
            privileged_services.append(line_number)

            add_finding(
                findings,
                "high",
                "privileged_container",
                file_path.relative_to(root),
                f"Privileged container configuration detected at line {line_number}.",
            )

        if re.search(
            r"^\s*network_mode\s*:\s*host\b",
            line,
            re.IGNORECASE,
        ):
            add_finding(
                findings,
                "medium",
                "host_network_mode",
                file_path.relative_to(root),
                f"Host network mode detected at line {line_number}. "
                "Review whether this access is necessary.",
            )

        if re.search(
            r"^\s*pid\s*:\s*host\b",
            line,
            re.IGNORECASE,
        ):
            add_finding(
                findings,
                "high",
                "host_pid_namespace",
                file_path.relative_to(root),
                f"Host PID namespace detected at line {line_number}.",
            )

        if re.search(
            r"^\s*image\s*:\s*['\"]?[^'\"#\s]+:latest\b",
            line,
            re.IGNORECASE,
        ):
            add_finding(
                findings,
                "medium",
                "latest_compose_image",
                file_path.relative_to(root),
                f"An image using the latest tag was detected at line {line_number}.",
            )

        if re.search(
            r"^\s*(PASSWORD|PASSWD|SECRET|TOKEN|API_KEY)\s*:\s*"
            r"(?!\$\{)(?!['\"]?\s*['\"]?\s*(?:#|$))\S+",
            line,
            re.IGNORECASE,
        ):
            add_finding(
                findings,
                "high",
                "possible_compose_secret",
                file_path.relative_to(root),
                f"Possible hardcoded sensitive value at line {line_number}.",
            )

    return {
        "file": str(file_path.relative_to(root)),
        "services": sorted(set(service_names)),
        "service_count": len(set(service_names)),
        "privileged_service_lines": privileged_services,
        "findings": findings,
    }


def inspect_dockerignore(file_path: Path, root: Path) -> dict:
    """Inspect .dockerignore for common exclusions."""

    content = read_file(file_path)

    patterns = [
        line.strip()
        for line in content.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]

    lower_patterns = {pattern.lower() for pattern in patterns}

    common_exclusions = {
        "node_modules",
        ".git",
        ".env",
        ".venv",
        "__pycache__",
        "*.log",
    }

    missing_exclusions = sorted(
        common_exclusions - lower_patterns
    )

    findings = []

    if not patterns:
        add_finding(
            findings,
            "low",
            "empty_dockerignore",
            file_path.relative_to(root),
            ".dockerignore is empty. Consider excluding unnecessary "
            "files from the Docker build context.",
        )

    return {
        "file": str(file_path.relative_to(root)),
        "patterns": patterns,
        "pattern_count": len(patterns),
        "missing_common_exclusions": missing_exclusions,
        "findings": findings,
    }


def inspect_docker(root: str) -> dict:
    """Run static Docker inspection on a project directory."""

    root_path = Path(root).expanduser().resolve()

    if not root_path.exists() or not root_path.is_dir():
        raise ValueError(
            f"Invalid project directory: {root_path}"
        )

    files = find_project_files(root_path)

    dockerfiles = []
    compose_files = []
    dockerignore_files = []
    findings = []

    for file_path in files:
        if is_dockerfile(file_path):
            result = inspect_dockerfile(file_path, root_path)
            dockerfiles.append(result)
            findings.extend(result["findings"])

        elif is_compose_file(file_path):
            result = inspect_compose_file(file_path, root_path)
            compose_files.append(result)
            findings.extend(result["findings"])

        elif file_path.name == DOCKERIGNORE_NAME:
            result = inspect_dockerignore(file_path, root_path)
            dockerignore_files.append(result)
            findings.extend(result["findings"])

    summary = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
    }

    for finding in findings:
        severity = finding["severity"]

        if severity in summary:
            summary[severity] += 1

    return {
        "engine": "Docker Inspection",
        "project": root_path.name,
        "path": str(root_path),
        "dockerfiles_detected": len(dockerfiles),
        "compose_files_detected": len(compose_files),
        "dockerignore_files_detected": len(dockerignore_files),
        "dockerfiles": sorted(
            dockerfiles,
            key=lambda item: item["file"],
        ),
        "compose_files": sorted(
            compose_files,
            key=lambda item: item["file"],
        ),
        "dockerignore_files": sorted(
            dockerignore_files,
            key=lambda item: item["file"],
        ),
        "findings_count": len(findings),
        "summary": summary,
        "findings": findings,
    }
