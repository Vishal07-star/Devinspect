
import json
import shutil
import subprocess
from pathlib import Path


SEVERITIES = ("critical", "high", "medium", "low", "unknown")


def extract_images(project_path):
    """Extract image references from Dockerfiles and Compose files."""

    from devinspect.engines.docker import (
        find_project_files,
        is_dockerfile,
        is_compose_file,
        read_file,
    )

    images = set()

    for file_path in find_project_files(Path(project_path)):
        content = read_file(file_path)

        if is_dockerfile(file_path):
            for line in content.splitlines():
                stripped = line.strip()

                if stripped.upper().startswith("FROM "):
                    parts = stripped.split()

                    if len(parts) >= 2:
                        image_index = 2 if parts[1].startswith("--") else 1

                        if len(parts) > image_index:
                            image = parts[image_index]

                            if image.upper() != "SCRATCH":
                                images.add(image)

        elif is_compose_file(file_path):
            for line in content.splitlines():
                stripped = line.strip()

                if stripped.startswith("image:"):
                    image = stripped.split(":", 1)[1].strip()
                    image = image.strip("'\"")

                    if image and not image.startswith("${"):
                        images.add(image)

    return sorted(images)


def scan_container_image(image):
    """Scan one container image using Trivy."""

    if not shutil.which("trivy"):
        return {
            "image": image,
            "status": "scanner_unavailable",
            "vulnerabilities": [],
            "summary": {severity: 0 for severity in SEVERITIES},
            "error": "Trivy is not installed.",
        }

    try:
        process = subprocess.run(
            [
                "trivy",
                "image",
                "--format",
                "json",
                "--quiet",
                image,
            ],
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )

        if process.returncode != 0:
            return {
                "image": image,
                "status": "failed",
                "vulnerabilities": [],
                "summary": {severity: 0 for severity in SEVERITIES},
                "error": process.stderr.strip() or "Trivy scan failed.",
            }

        data = json.loads(process.stdout or "{}")

        vulnerabilities = []
        summary = {severity: 0 for severity in SEVERITIES}

        for result in data.get("Results") or []:
            for vulnerability in result.get("Vulnerabilities") or []:
                severity = str(
                    vulnerability.get("Severity") or "unknown"
                ).lower()

                if severity not in summary:
                    severity = "unknown"

                summary[severity] += 1

                vulnerabilities.append({
                    "id": vulnerability.get("VulnerabilityID"),
                    "package": vulnerability.get("PkgName"),
                    "installed_version": vulnerability.get("InstalledVersion"),
                    "fixed_version": vulnerability.get("FixedVersion"),
                    "severity": severity,
                    "title": vulnerability.get("Title"),
                    "primary_url": vulnerability.get("PrimaryURL"),
                })

        return {
            "image": image,
            "status": "completed",
            "vulnerabilities": vulnerabilities,
            "summary": summary,
            "error": None,
        }

    except subprocess.TimeoutExpired:
        error = "Trivy scan timed out."
    except (OSError, json.JSONDecodeError) as exc:
        error = str(exc)

    return {
        "image": image,
        "status": "failed",
        "vulnerabilities": [],
        "summary": {severity: 0 for severity in SEVERITIES},
        "error": error,
    }


def inspect_container_images(project_path):
    """Inspect all discovered container images."""

    root = Path(project_path).expanduser().resolve()

    if not root.exists() or not root.is_dir():
        raise ValueError(f"Invalid project directory: {root}")

    images = extract_images(root)

    results = [
        scan_container_image(image)
        for image in images
    ]

    summary = {severity: 0 for severity in SEVERITIES}

    for result in results:
        for severity, count in result["summary"].items():
            summary[severity] += count

    statuses = [result["status"] for result in results]

    if not images:
        scan_status = "no_images"
    elif all(status == "scanner_unavailable" for status in statuses):
        scan_status = "scanner_unavailable"
    elif all(status == "completed" for status in statuses):
        scan_status = "completed"
    elif all(status == "failed" for status in statuses):
        scan_status = "failed"
    else:
        scan_status = "partial"

    return {
        "engine": "Container Image Security Scanning",
        "project": root.name,
        "images_detected": len(images),
        "images_scanned": statuses.count("completed"),
        "scan_status": scan_status,
        "summary": summary,
        "vulnerabilities_found": sum(summary.values()),
        "results": results,
    }
