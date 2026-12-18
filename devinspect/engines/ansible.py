
import re
from pathlib import Path


IGNORED_DIRECTORIES = {
    ".git",
    ".terraform",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".ansible",
}

YAML_EXTENSIONS = {".yml", ".yaml"}
INVENTORY_EXTENSIONS = {".ini", ".inventory"}

SECRET_PATTERN = re.compile(
    r"""(?i)^\s*(?:ansible_)?(?:password|secret|secret_key|access_key|token)\s*:\s*(.+?)\s*(?:#.*)?$"""
)

BECOME_PATTERN = re.compile(
    r"^\s*become\s*:\s*true\s*(?:#.*)?$",
    re.IGNORECASE,
)

HOST_KEY_PATTERN = re.compile(
    r"^\s*host_key_checking\s*=\s*false\s*(?:#.*)?$",
    re.IGNORECASE,
)

SHELL_PATTERN = re.compile(
    r"^\s*(?:ansible\.builtin\.)?(shell|command)\s*:",
    re.IGNORECASE,
)


def empty_result():
    return {
        "files_detected": 0,
        "playbooks_detected": 0,
        "inventory_files_detected": 0,
        "role_files_detected": 0,
        "task_files_detected": 0,
        "config_files_detected": 0,
        "role_directories_detected": 0,
        "tasks_detected": 0,
        "handlers_detected": 0,
        "variables_detected": 0,
        "findings_count": 0,
        "summary": {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
        },
        "files": [],
        "findings": [],
    }


def is_ignored(path):
    return any(part in IGNORED_DIRECTORIES for part in path.parts)


def read_file(path):
    try:
        return path.read_text(
            encoding="utf-8",
            errors="replace",
        )
    except OSError:
        return None


def is_ansible_yaml(content, relative_path):
    path_parts = Path(relative_path).parts
    lower_parts = {part.lower() for part in path_parts}

    if lower_parts.intersection({
        "roles",
        "tasks",
        "handlers",
        "group_vars",
        "host_vars",
        "playbooks",
    }):
        return True

    markers = (
        r"^\s*-\s*hosts\s*:",
        r"^\s*hosts\s*:",
        r"^\s*import_playbook\s*:",
        r"^\s*include_playbook\s*:",
        r"^\s*tasks\s*:",
        r"^\s*handlers\s*:",
        r"^\s*ansible\.builtin\.",
    )

    return any(
        re.search(pattern, content, re.MULTILINE)
        for pattern in markers
    )


def classify_file(path, content, project_path):
    relative_path = str(path.relative_to(project_path))
    lower_path = relative_path.lower()
    parts = {part.lower() for part in path.parts}

    if path.name.lower() == "ansible.cfg":
        return "config"

    if (
        path.suffix.lower() in INVENTORY_EXTENSIONS
        or path.name.lower() in {"inventory", "hosts"}
        or parts.intersection({"inventory", "inventories"})
    ):
        return "inventory"

    if path.suffix.lower() not in YAML_EXTENSIONS:
        return None

    if not is_ansible_yaml(content, relative_path):
        return None

    if "roles" in parts:
        if "tasks" in parts:
            return "task"
        return "role"

    if "group_vars" in parts or "host_vars" in parts:
        return "variable"

    if "handlers" in parts:
        return "role"

    if (
        re.search(r"^\s*-\s*hosts\s*:", content, re.MULTILINE)
        or re.search(r"^\s*hosts\s*:", content, re.MULTILINE)
        or re.search(r"^\s*import_playbook\s*:", content, re.MULTILINE)
    ):
        return "playbook"

    if re.search(r"^\s*tasks\s*:", content, re.MULTILINE):
        return "task"

    if re.search(r"^\s*handlers\s*:", content, re.MULTILINE):
        return "role"

    return "role"


def is_placeholder(value):
    value = value.strip().strip("\"'").strip()

    if not value:
        return True

    lower_value = value.lower()

    placeholders = {
        "changeme",
        "change_me",
        "example",
        "placeholder",
        "your_password",
        "your_secret",
        "your_token",
        "none",
        "null",
        "false",
    }

    if lower_value in placeholders:
        return True

    if lower_value.startswith((
        "{{",
        "{%",
        "vault_",
        "!vault",
    )):
        return True

    if lower_value.startswith("$"):
        return True

    return False


def add_finding(result, relative_path, line_number, rule, severity, message):
    result["findings"].append({
        "file": relative_path,
        "line": line_number,
        "rule": rule,
        "severity": severity,
        "message": message,
    })


def inspect_file(content, relative_path, result):
    lines = content.splitlines()

    for line_number, line in enumerate(lines, start=1):
        stripped = line.strip()

        if not stripped or stripped.startswith("#"):
            continue

        secret_match = SECRET_PATTERN.match(line)

        if secret_match:
            value = secret_match.group(1)

            if not is_placeholder(value):
                add_finding(
                    result,
                    relative_path,
                    line_number,
                    "hardcoded_credential",
                    "critical",
                    (
                        "Possible hardcoded credential detected. "
                        "Use Ansible Vault or a secure secret manager."
                    ),
                )

        if BECOME_PATTERN.match(line):
            add_finding(
                result,
                relative_path,
                line_number,
                "privilege_escalation",
                "medium",
                (
                    "Privilege escalation is enabled. "
                    "Review whether elevated privileges are necessary."
                ),
            )

        if HOST_KEY_PATTERN.match(line):
            add_finding(
                result,
                relative_path,
                line_number,
                "host_key_checking_disabled",
                "high",
                (
                    "SSH host key checking is disabled. "
                    "Enable host key verification."
                ),
            )

        if SHELL_PATTERN.match(line):
            add_finding(
                result,
                relative_path,
                line_number,
                "shell_command_usage",
                "medium",
                (
                    "Shell or command module detected. "
                    "Review input handling and prefer dedicated Ansible modules "
                    "when possible."
                ),
            )

        if re.match(r"^\s*-\s*name\s*:", line):
            result["tasks_detected"] += 1

        if re.match(r"^\s*handlers\s*:", line):
            result["handlers_detected"] += 1

        if re.match(r"^\s*(?:vars|vars_files)\s*:", line):
            result["variables_detected"] += 1


def find_ansible_files(project_path):
    project_path = Path(project_path)
    discovered = []

    for path in project_path.rglob("*"):
        if not path.is_file():
            continue

        if is_ignored(path.relative_to(project_path)):
            continue

        if path.name.lower() == "ansible.cfg":
            discovered.append(path)
            continue

        if (
            path.suffix.lower() in INVENTORY_EXTENSIONS
            or path.name.lower() in {"inventory", "hosts"}
            or {part.lower() for part in path.parts}.intersection({
                "inventory",
                "inventories",
            })
        ):
            discovered.append(path)
            continue

        if path.suffix.lower() not in YAML_EXTENSIONS:
            continue

        content = read_file(path)

        if content is None:
            continue

        relative_path = str(path.relative_to(project_path))

        if is_ansible_yaml(content, relative_path):
            discovered.append(path)

    return sorted(discovered)


def inspect_ansible_project(project_path):
    result = empty_result()
    project_path = Path(project_path)

    if not project_path.exists() or not project_path.is_dir():
        return result

    ansible_files = find_ansible_files(project_path)
    role_directories = set()

    for file_path in ansible_files:
        relative_path = str(file_path.relative_to(project_path))
        content = read_file(file_path)

        if content is None:
            continue

        file_type = classify_file(
            file_path,
            content,
            project_path,
        )

        if file_type is None:
            continue

        file_info = {
            "file": relative_path,
            "type": file_type,
            "tasks": 0,
            "handlers": 0,
            "variables": 0,
        }

        result["files_detected"] += 1

        if file_type == "playbook":
            result["playbooks_detected"] += 1

        elif file_type == "inventory":
            result["inventory_files_detected"] += 1

        elif file_type == "task":
            result["task_files_detected"] += 1

        elif file_type == "role":
            result["role_files_detected"] += 1

        elif file_type == "config":
            result["config_files_detected"] += 1

        if "roles" in file_path.relative_to(project_path).parts:
            relative_parts = file_path.relative_to(project_path).parts
            role_index = next(
                (
                    index
                    for index, part in enumerate(relative_parts)
                    if part.lower() == "roles"
                ),
                None,
            )

            if (
                role_index is not None
                and len(relative_parts) > role_index + 1
            ):
                role_directories.add(
                    str(Path(*relative_parts[:role_index + 2]))
                )

        tasks_before = result["tasks_detected"]
        handlers_before = result["handlers_detected"]
        variables_before = result["variables_detected"]

        inspect_file(
            content,
            relative_path,
            result,
        )

        file_info["tasks"] = (
            result["tasks_detected"] - tasks_before
        )
        file_info["handlers"] = (
            result["handlers_detected"] - handlers_before
        )
        file_info["variables"] = (
            result["variables_detected"] - variables_before
        )

        result["files"].append(file_info)

    result["role_directories_detected"] = len(role_directories)
    result["findings_count"] = len(result["findings"])

    for finding in result["findings"]:
        severity = finding["severity"].lower()
        result["summary"][severity] += 1

    return result
