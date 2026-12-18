from devinspect.engines.license import inspect_license_project
from devinspect.engines.vulnerability import inspect_vulnerable_components


DEFAULT_POLICY = {
    "block_severities": ["critical"],
    "warn_severities": ["high"],
    "blocked_license_categories": [],
    "warn_license_categories": [
        "Strong Copyleft",
        "Network Copyleft",
    ],
    "missing_license_action": "warn",
    "unknown_license_action": "warn",
}


def inspect_dependency_policy(
    project_path,
    vulnerability_result=None,
    license_result=None,
    policy_config=None,
):
    config = DEFAULT_POLICY.copy()

    if policy_config:
        config.update(policy_config)

    if vulnerability_result is None:
        vulnerability_result = inspect_vulnerable_components(
            project_path
        )

    if license_result is None:
        license_result = inspect_license_project(
            project_path
        )

    findings = []

    def add_finding(action, finding_type, message, details=None):
        findings.append({
            "action": action,
            "type": finding_type,
            "message": message,
            "details": details or {},
        })

    for vulnerability in vulnerability_result.get("findings", []):
        severity = vulnerability.get("severity", "unknown").lower()

        if severity in config["block_severities"]:
            add_finding(
                "block",
                "vulnerability",
                f"Critical vulnerability found in "
                f"{vulnerability.get('package', 'unknown package')}",
                vulnerability,
            )

        elif severity in config["warn_severities"]:
            add_finding(
                "warn",
                "vulnerability",
                f"High severity vulnerability found in "
                f"{vulnerability.get('package', 'unknown package')}",
                vulnerability,
            )

    for license_item in license_result.get("results", []):
        category = license_item.get("category", "Unknown")

        if category in config["blocked_license_categories"]:
            add_finding(
                "block",
                "license",
                f"Prohibited license found: "
                f"{license_item.get('license') or category}",
                license_item,
            )

        elif category in config["warn_license_categories"]:
            add_finding(
                "warn",
                "license",
                f"License requires review: {category}",
                license_item,
            )

        elif category == "Missing":
            action = config["missing_license_action"]

            if action in ("warn", "block"):
                add_finding(
                    action,
                    "license",
                    "License information is missing",
                    license_item,
                )

        elif category == "Unknown":
            action = config["unknown_license_action"]

            if action in ("warn", "block"):
                add_finding(
                    action,
                    "license",
                    "License information is unknown",
                    license_item,
                )

    scan_status = vulnerability_result.get("scan_status")

    if scan_status in ("failed", "partial", "no_scannable_dependencies"):
        add_finding(
            "warn",
            "scan",
            f"Vulnerability scan was not fully completed: {scan_status}",
        )

    blocked_count = sum(
        1 for item in findings
        if item["action"] == "block"
    )

    warning_count = sum(
        1 for item in findings
        if item["action"] == "warn"
    )

    if blocked_count:
        status = "FAIL"
    elif warning_count:
        status = "WARN"
    else:
        status = "PASS"

    return {
        "engine": "Dependency Policy Enforcement",
        "status": status,
        "findings_count": len(findings),
        "blocked_count": blocked_count,
        "warnings_count": warning_count,
        "findings": findings,
    }
