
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

SEVERITIES = ("Critical", "High", "Medium", "Low")


def find_helm_charts(project_path):
    project_path = Path(project_path)
    charts = []

    if not project_path.exists() or not project_path.is_dir():
        return charts

    for path in project_path.rglob("Chart.yaml"):
        if not path.is_file():
            continue

        if any(part in EXCLUDED_DIRS for part in path.parts):
            continue

        charts.append(path.parent)

    return sorted(set(charts))


def read_file(file_path):
    try:
        return file_path.read_text(
            encoding="utf-8",
            errors="replace",
        )
    except OSError:
        return ""


def get_chart_metadata(chart_file):
    content = read_file(chart_file)

    metadata = {}

    for field in ("apiVersion", "name", "version", "description", "type"):
        match = re.search(
            rf"(?m)^{field}\s*:\s*['\"]?([^'\"#\n]+)",
            content,
        )

        metadata[field] = (
            match.group(1).strip()
            if match
            else None
        )

    return metadata


def find_helm_files(chart_path):
    chart_path = Path(chart_path)

    values_files = []
    template_files = []

    values_file = chart_path / "values.yaml"

    if values_file.is_file():
        values_files.append(values_file)

    templates_dir = chart_path / "templates"

    if templates_dir.is_dir():
        for path in templates_dir.rglob("*"):
            if not path.is_file():
                continue

            if any(part in EXCLUDED_DIRS for part in path.parts):
                continue

            if path.suffix.lower() in {".yaml", ".yml", ".tpl"}:
                template_files.append(path)

    return values_files, sorted(template_files)


def inspect_helm_project(project_path):
    project_path = Path(project_path)
    charts = find_helm_charts(project_path)

    findings = []
    severity_summary = {
        severity: 0 for severity in SEVERITIES
    }

    chart_details = []

    def add_finding(file_path, rule, severity, message, line=None):
        finding = {
            "file": str(file_path.relative_to(project_path)),
            "line": line,
            "rule": rule,
            "severity": severity,
            "message": message,
        }

        findings.append(finding)
        severity_summary[severity] += 1

    for chart_path in charts:
        chart_file = chart_path / "Chart.yaml"
        metadata = get_chart_metadata(chart_file)

        values_files, template_files = find_helm_files(chart_path)

        chart_name = metadata["name"] or chart_path.name

        chart_details.append({
            "name": chart_name,
            "directory": str(chart_path.relative_to(project_path)),
            "chart_file": str(chart_file.relative_to(project_path)),
            "values_files": [
                str(path.relative_to(project_path))
                for path in values_files
            ],
            "template_files": [
                str(path.relative_to(project_path))
                for path in template_files
            ],
        })

        if not metadata["apiVersion"]:
            add_finding(
                chart_file,
                "missing_chart_api_version",
                "High",
                "Chart.yaml is missing the required apiVersion field.",
            )

        elif metadata["apiVersion"] not in {"v1", "v2"}:
            add_finding(
                chart_file,
                "unsupported_chart_api_version",
                "Medium",
                f"Chart API version '{metadata['apiVersion']}' is not recognized.",
            )

        if not metadata["name"]:
            add_finding(
                chart_file,
                "missing_chart_name",
                "High",
                "Chart.yaml is missing the required name field.",
            )

        if not metadata["version"]:
            add_finding(
                chart_file,
                "missing_chart_version",
                "High",
                "Chart.yaml is missing the required version field.",
            )

        if not values_files:
            add_finding(
                chart_file,
                "missing_values_file",
                "Low",
                "Chart does not contain a values.yaml file.",
            )

        for template_file in template_files:
            content = read_file(template_file)
            lines = content.splitlines()

            def find_line(pattern):
                for index, line in enumerate(lines, start=1):
                    if re.search(pattern, line):
                        return index
                return None

            if re.search(
                r"(?m)^\s*privileged\s*:\s*true\b",
                content,
                re.I,
            ):
                add_finding(
                    template_file,
                    "privileged_container",
                    "Critical",
                    "Template enables privileged container execution.",
                    find_line(r"privileged\s*:\s*true"),
                )

            if re.search(
                r"(?m)^\s*runAsUser\s*:\s*0\b",
                content,
            ):
                add_finding(
                    template_file,
                    "container_runs_as_root",
                    "High",
                    "Template explicitly configures a container to run as root.",
                    find_line(r"runAsUser\s*:\s*0\b"),
                )

            if re.search(
                r"(?m)^\s*hostNetwork\s*:\s*true\b",
                content,
                re.I,
            ):
                add_finding(
                    template_file,
                    "host_network_enabled",
                    "High",
                    "Template enables host networking.",
                    find_line(r"hostNetwork\s*:\s*true"),
                )

            if not re.search(
                r"(?m)^\s*limits\s*:",
                content,
            ) and re.search(
                r"(?m)^\s*containers\s*:",
                content,
            ):
                add_finding(
                    template_file,
                    "missing_resource_limits",
                    "Medium",
                    "Template has containers without detected resource limits.",
                    find_line(r"containers\s*:"),
                )

            if not re.search(
                r"(?m)^\s*requests\s*:",
                content,
            ) and re.search(
                r"(?m)^\s*containers\s*:",
                content,
            ):
                add_finding(
                    template_file,
                    "missing_resource_requests",
                    "Low",
                    "Template has containers without detected resource requests.",
                    find_line(r"containers\s*:"),
                )

            if not re.search(
                r"(?m)^\s*readinessProbe\s*:",
                content,
            ) and re.search(
                r"(?m)^\s*containers\s*:",
                content,
            ):
                add_finding(
                    template_file,
                    "missing_readiness_probe",
                    "Medium",
                    "Template has containers without a detected readiness probe.",
                    find_line(r"containers\s*:"),
                )

            if not re.search(
                r"(?m)^\s*livenessProbe\s*:",
                content,
            ) and re.search(
                r"(?m)^\s*containers\s*:",
                content,
            ):
                add_finding(
                    template_file,
                    "missing_liveness_probe",
                    "Low",
                    "Template has containers without a detected liveness probe.",
                    find_line(r"containers\s*:"),
                )

    chart_files_detected = len(charts)
    values_files_detected = sum(
        len(chart["values_files"])
        for chart in chart_details
    )
    template_files_detected = sum(
        len(chart["template_files"])
        for chart in chart_details
    )

    return {
        "charts_detected": chart_files_detected,
        "values_files_detected": values_files_detected,
        "template_files_detected": template_files_detected,
        "findings_count": len(findings),
        "severity_summary": severity_summary,
        "charts": chart_details,
        "findings": findings,
    }
