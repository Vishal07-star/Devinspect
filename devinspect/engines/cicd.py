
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

PIPELINE_CONFIGS = {
    ".gitlab-ci.yml": "GitLab CI",
    "Jenkinsfile": "Jenkins",
    "azure-pipelines.yml": "Azure Pipelines",
    "azure-pipelines.yaml": "Azure Pipelines",
    "bitbucket-pipelines.yml": "Bitbucket Pipelines",
    "bitbucket-pipelines.yaml": "Bitbucket Pipelines",
    ".circleci/config.yml": "CircleCI",
    ".circleci/config.yaml": "CircleCI",
}

DEPLOYMENT_KEYWORDS = {
    "deploy",
    "deployment",
    "publish",
    "release",
    "production",
    "staging",
    "upload-artifact",
    "pages",
}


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


def detect_provider(file_path: Path, root: Path):
    """Identify the CI/CD platform from its configuration path."""

    relative_path = file_path.relative_to(root).as_posix()

    if relative_path.startswith(".github/workflows/"):
        if file_path.suffix.lower() in {".yml", ".yaml"}:
            return "GitHub Actions"

    return PIPELINE_CONFIGS.get(relative_path)


def extract_triggers(content: str, provider: str) -> list[str]:
    """Extract common pipeline triggers using static text inspection."""

    triggers = set()

    trigger_patterns = {
        "push": r"(?m)^\s*push\s*:",
        "pull_request": r"(?m)^\s*pull_request\s*:",
        "workflow_dispatch": r"(?m)^\s*workflow_dispatch\s*:",
        "schedule": r"(?m)^\s*schedule\s*:",
        "merge_request": r"(?m)^\s*merge_request_event\s*:",
        "web": r"(?m)^\s*web\s*:",
        "pipeline": r"(?m)^\s*pipeline\s*:",
        "cron": r"(?m)^\s*cron\s*:",
    }

    for trigger, pattern in trigger_patterns.items():
        if re.search(pattern, content):
            triggers.add(trigger)

    if provider == "Jenkins":
        if re.search(r"\btriggers\s*\{", content):
            triggers.add("Jenkins triggers configured")

        if re.search(r"\bcron\s*\(", content):
            triggers.add("cron")

    return sorted(triggers)


def extract_jobs(content: str, provider: str) -> list[str]:
    """Extract likely job or stage names without parsing or executing YAML."""

    jobs = set()

    if provider == "GitHub Actions":
        in_jobs = False

        for line in content.splitlines():
            if re.match(r"^\s*jobs\s*:\s*(#.*)?$", line):
                in_jobs = True
                continue

            if in_jobs:
                match = re.match(r"^  ([A-Za-z0-9_-]+)\s*:\s*(?:#.*)?$", line)

                if match:
                    jobs.add(match.group(1))

                if line and not line.startswith((" ", "\t", "#")):
                    in_jobs = False

    elif provider == "GitLab CI":
        for line in content.splitlines():
            match = re.match(
                r"^([A-Za-z0-9_.-]+)\s*:\s*(?:#.*)?$",
                line,
            )

            if match:
                name = match.group(1)

                if name not in {
                    "stages",
                    "variables",
                    "workflow",
                    "default",
                    "include",
                    "image",
                    "services",
                    "cache",
                } and not name.startswith("."):
                    jobs.add(name)

    elif provider == "CircleCI":
        in_jobs = False

        for line in content.splitlines():
            if re.match(r"^\s*jobs\s*:\s*(#.*)?$", line):
                in_jobs = True
                continue

            if in_jobs:
                match = re.match(r"^  ([A-Za-z0-9_-]+)\s*:\s*(?:#.*)?$", line)

                if match:
                    jobs.add(match.group(1))

                if line and not line.startswith((" ", "\t", "#")):
                    in_jobs = False

    elif provider == "Azure Pipelines":
        for line in content.splitlines():
            match = re.match(
                r"^\s*-\s*job\s*:\s*([A-Za-z0-9_.-]+)",
                line,
            )

            if match:
                jobs.add(match.group(1))

            match = re.match(
                r"^\s*-\s*stage\s*:\s*([A-Za-z0-9_.-]+)",
                line,
            )

            if match:
                jobs.add(match.group(1))

    elif provider == "Jenkins":
        for match in re.finditer(
            r"\bstage\s*\(\s*['\"]([^'\"]+)['\"]\s*\)",
            content,
        ):
            jobs.add(match.group(1))

    return sorted(jobs)


def detect_deployment(content: str) -> bool:
    """Identify possible deployment-related pipeline configuration."""

    pattern = re.compile(
        r"\b(" + "|".join(
            re.escape(keyword)
            for keyword in DEPLOYMENT_KEYWORDS
        ) + r")\b",
        re.IGNORECASE,
    )

    return bool(pattern.search(content))


def inspect_pipeline_file(file_path: Path, root: Path) -> dict:
    """Inspect one CI/CD configuration file."""

    provider = detect_provider(file_path, root)

    if not provider:
        return {}

    try:
        content = file_path.read_text(
            encoding="utf-8",
            errors="ignore",
        )
    except OSError:
        return {}

    return {
        "provider": provider,
        "configuration_file": str(file_path.relative_to(root)),
        "triggers": extract_triggers(content, provider),
        "jobs": extract_jobs(content, provider),
        "deployment_detected": detect_deployment(content),
    }


def inspect_cicd(root: str) -> dict:
    """Statically inspect CI/CD pipeline configuration in a project."""

    root_path = Path(root).expanduser().resolve()

    if not root_path.exists() or not root_path.is_dir():
        raise ValueError(
            f"Invalid project directory: {root_path}"
        )

    files = find_project_files(root_path)

    pipelines = []

    for file_path in files:
        pipeline = inspect_pipeline_file(file_path, root_path)

        if pipeline:
            pipelines.append(pipeline)

    providers = sorted({
        pipeline["provider"]
        for pipeline in pipelines
    })

    deployment_count = sum(
        pipeline["deployment_detected"]
        for pipeline in pipelines
    )

    return {
        "engine": "CI/CD Inspection",
        "project": root_path.name,
        "path": str(root_path),
        "pipelines_detected": len(pipelines),
        "providers": providers,
        "deployment_configurations_detected": deployment_count,
        "pipelines": sorted(
            pipelines,
            key=lambda pipeline: pipeline["configuration_file"],
        ),
    }
