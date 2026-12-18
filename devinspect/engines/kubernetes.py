
import re
from pathlib import Path


KUBERNETES_EXTENSIONS = {".yaml", ".yml"}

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

KUBERNETES_KINDS = {
    "Pod",
    "Service",
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "ReplicaSet",
    "Job",
    "CronJob",
    "ConfigMap",
    "Secret",
    "Namespace",
    "PersistentVolume",
    "PersistentVolumeClaim",
    "StorageClass",
    "Ingress",
    "NetworkPolicy",
    "ServiceAccount",
    "Role",
    "RoleBinding",
    "ClusterRole",
    "ClusterRoleBinding",
    "HorizontalPodAutoscaler",
    "PodDisruptionBudget",
    "ResourceQuota",
    "LimitRange",
    "Endpoints",
    "EndpointSlice",
    "CustomResourceDefinition",
}

SEVERITIES = ("Critical", "High", "Medium", "Low")


def find_kubernetes_files(project_path):
    project_path = Path(project_path)
    files = []

    if not project_path.exists() or not project_path.is_dir():
        return files

    for path in project_path.rglob("*"):
        if not path.is_file():
            continue

        if any(part in EXCLUDED_DIRS for part in path.parts):
            continue

        if path.suffix.lower() in KUBERNETES_EXTENSIONS:
            files.append(path)

    return sorted(files)


def split_documents(content):
    return re.split(r"(?m)^---\s*$", content)


def get_resource_kind(document):
    match = re.search(
        r"(?m)^kind\s*:\s*([A-Za-z]+)\s*(?:#.*)?$",
        document,
    )

    if not match:
        return None

    kind = match.group(1)

    return kind if kind in KUBERNETES_KINDS else None


def is_kubernetes_resource(document):
    has_api_version = bool(
        re.search(
            r"(?m)^apiVersion\s*:\s*[^\s#]+",
            document,
        )
    )

    has_metadata = bool(
        re.search(
            r"(?m)^metadata\s*:",
            document,
        )
    )

    return (
        has_api_version
        and has_metadata
        and get_resource_kind(document) is not None
    )


def get_resource_name(document):
    metadata_match = re.search(
        r"(?m)^metadata\s*:\s*\n((?:[ \t]+.*\n?)*)",
        document,
    )

    if not metadata_match:
        return "unknown"

    metadata = metadata_match.group(1)

    match = re.search(
        r"(?m)^\s+name\s*:\s*([^\s#]+)",
        metadata,
    )

    return match.group(1).strip("'\"") if match else "unknown"


def inspect_kubernetes_project(project_path):
    project_path = Path(project_path)
    files = find_kubernetes_files(project_path)

    findings = []
    resource_types = {}
    resources_detected = 0
    manifests_detected = 0

    severity_summary = {
        severity: 0 for severity in SEVERITIES
    }

    def add_finding(file_path, line_number, rule, severity, message):
        finding = {
            "file": str(file_path.relative_to(project_path)),
            "line": line_number,
            "rule": rule,
            "severity": severity,
            "message": message,
        }

        findings.append(finding)
        severity_summary[severity] += 1

    for file_path in files:
        try:
            content = file_path.read_text(
                encoding="utf-8",
                errors="replace",
            )
        except OSError:
            continue

        file_has_resource = False

        for document in split_documents(content):
            if not is_kubernetes_resource(document):
                continue

            file_has_resource = True
            kind = get_resource_kind(document)

            resources_detected += 1
            resource_types[kind] = resource_types.get(kind, 0) + 1

            resource_name = get_resource_name(document)
            lines = document.splitlines()

            def find_line(pattern):
                for index, line in enumerate(lines, start=1):
                    if re.search(pattern, line):
                        return index
                return 1

            has_containers = bool(
                re.search(
                    r"(?m)^\s*(containers|initContainers)\s*:",
                    document,
                )
            )

            is_workload = kind in {
                "Pod",
                "Deployment",
                "StatefulSet",
                "DaemonSet",
                "Job",
                "CronJob",
                "ReplicaSet",
            }

            if not is_workload or not has_containers:
                continue

            if re.search(
                r"(?m)^\s*privileged\s*:\s*true\b",
                document,
                re.I,
            ):
                add_finding(
                    file_path,
                    find_line(r"privileged\s*:\s*true"),
                    "privileged_container",
                    "Critical",
                    f"{kind} '{resource_name}' allows privileged container execution.",
                )

            if re.search(
                r"(?m)^\s*runAsUser\s*:\s*0\b",
                document,
            ):
                add_finding(
                    file_path,
                    find_line(r"runAsUser\s*:\s*0\b"),
                    "container_runs_as_root",
                    "High",
                    f"{kind} '{resource_name}' explicitly runs as root.",
                )

            if re.search(
                r"(?m)^\s*hostNetwork\s*:\s*true\b",
                document,
                re.I,
            ):
                add_finding(
                    file_path,
                    find_line(r"hostNetwork\s*:\s*true"),
                    "host_network_enabled",
                    "High",
                    f"{kind} '{resource_name}' uses the host network.",
                )

            if re.search(
                r"(?m)^\s*hostPID\s*:\s*true\b",
                document,
                re.I,
            ):
                add_finding(
                    file_path,
                    find_line(r"hostPID\s*:\s*true"),
                    "host_pid_enabled",
                    "High",
                    f"{kind} '{resource_name}' shares the host process namespace.",
                )

            if not re.search(
                r"(?m)^\s*limits\s*:",
                document,
            ):
                add_finding(
                    file_path,
                    find_line(r"containers\s*:"),
                    "missing_resource_limits",
                    "Medium",
                    f"{kind} '{resource_name}' has no detected container resource limits.",
                )

            if not re.search(
                r"(?m)^\s*requests\s*:",
                document,
            ):
                add_finding(
                    file_path,
                    find_line(r"containers\s*:"),
                    "missing_resource_requests",
                    "Low",
                    f"{kind} '{resource_name}' has no detected container resource requests.",
                )

            if not re.search(
                r"(?m)^\s*readinessProbe\s*:",
                document,
            ):
                add_finding(
                    file_path,
                    find_line(r"containers\s*:"),
                    "missing_readiness_probe",
                    "Medium",
                    f"{kind} '{resource_name}' has no detected readiness probe.",
                )

            if not re.search(
                r"(?m)^\s*livenessProbe\s*:",
                document,
            ):
                add_finding(
                    file_path,
                    find_line(r"containers\s*:"),
                    "missing_liveness_probe",
                    "Low",
                    f"{kind} '{resource_name}' has no detected liveness probe.",
                )

        if file_has_resource:
            manifests_detected += 1

    return {
        "manifests_detected": manifests_detected,
        "resources_detected": resources_detected,
        "resource_types": resource_types,
        "findings_count": len(findings),
        "severity_summary": severity_summary,
        "findings": findings,
    }
