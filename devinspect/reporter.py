
import json
from datetime import datetime, timezone
from html import escape
from pathlib import Path


REPORT_DIR = Path("reports")
SEVERITIES = ("critical", "high", "medium", "low")


# =========================================================
# COMMON HTML HELPERS
# =========================================================

def safe(value):
    """Escape values before inserting them into HTML."""
    if value is None:
        return "N/A"
    return escape(str(value))


def metric_card(label, value, description=""):
    return f"""
        <article class="metric-card">
            <span class="metric-label">{safe(label)}</span>
            <strong class="metric-value">{safe(value)}</strong>
            <span class="metric-description">{safe(description)}</span>
        </article>
    """


def section_header(kicker, title, icon):
    return f"""
        <div class="section-heading">
            <div>
                <span class="section-kicker">{safe(kicker)}</span>
                <h2>{safe(title)}</h2>
            </div>
            <span class="section-icon">{safe(icon)}</span>
        </div>
    """


def empty_state(title, message):
    return f"""
        <div class="empty-state-box">
            <div class="empty-icon">INFO</div>
            <h3>{safe(title)}</h3>
            <p>{safe(message)}</p>
        </div>
    """


def render_list(items):
    if not items:
        return '<p class="empty-state">None detected.</p>'

    return (
        '<ul class="data-list">'
        + "".join(f"<li>{safe(item)}</li>" for item in items)
        + "</ul>"
    )


def status_badge(status):
    status = str(status or "unknown").lower()

    colors = {
        "valid": "success",
        "available": "success",
        "success": "success",
        "missing": "danger",
        "failed": "danger",
        "incomplete": "warning",
        "invalid_metadata": "warning",
        "lockfile_entry_missing": "warning",
        "version_mismatch": "warning",
        "project": "info",
        "system": "success",
        "unknown": "neutral",
    }

    color = colors.get(status, "neutral")

    return (
        f'<span class="badge badge-{color}">'
        f'{safe(status.replace("_", " ").title())}</span>'
    )


def severity_badge(severity):
    severity = str(severity or "unknown").lower()

    colors = {
        "critical": "critical",
        "high": "danger",
        "medium": "warning",
        "low": "info",
    }

    color = colors.get(severity, "neutral")

    return (
        f'<span class="badge badge-{color}">'
        f'{safe(severity.upper())}</span>'
    )


def render_table(headers, rows):
    """Render a reusable responsive HTML table."""
    if not rows:
        return empty_state(
            "No records found",
            "There is no data to display."
        )

    header_html = "".join(
        f"<th>{safe(header)}</th>" for header in headers
    )

    row_html = []

    for row in rows:
        cells = "".join(f"<td>{cell}</td>" for cell in row)
        row_html.append(f"<tr>{cells}</tr>")

    return f"""
        <div class="table-wrapper">
            <table>
                <thead><tr>{header_html}</tr></thead>
                <tbody>{''.join(row_html)}</tbody>
            </table>
        </div>
    """


def render_severity_summary(summary):
    summary = summary or {}
    cards = []

    for severity in SEVERITIES:
        count = summary.get(
            severity,
            summary.get(severity.capitalize(), 0)
        )

        cards.append(f"""
            <article class="severity-card severity-{severity}">
                {severity_badge(severity)}
                <strong>{safe(count)}</strong>
                <span>{safe(severity.capitalize())} findings</span>
            </article>
        """)

    return f'<div class="severity-grid">{"".join(cards)}</div>'


def render_findings_table(findings, include_line=True):
    if not findings:
        return empty_state(
            "No findings detected",
            "No issues were identified by the current static inspection checks."
        )

    rows = []

    for finding in findings:
        location = safe(finding.get("file"))

        if include_line and finding.get("line") is not None:
            location += f":{safe(finding.get('line'))}"

        rows.append([
            f'<span class="file-location">{location}</span>',
            safe(finding.get("rule")),
            severity_badge(finding.get("severity")),
            safe(finding.get("message")),
        ])

    return render_table(
        ["File / Location", "Rule", "Severity", "Description"],
        rows,
    )


# =========================================================
# 1. NODE.JS QUALITY
# =========================================================

def render_node_quality(quality):
    if not quality:
        return ""

    sections = []

    for package in quality.get("packages", []):
        rows = []

        for check in package.get("checks", []):
            installed = check.get("tool_installed")

            status = (
                status_badge("valid") if installed is True
                else status_badge("missing") if installed is False
                else status_badge("unknown")
            )

            rows.append([
                safe(check.get("type")),
                safe(check.get("command")),
                safe(check.get("tool") or "Unknown"),
                status,
            ])

        table = render_table(
            ["Type", "Command", "Tool", "Status"],
            rows,
        ) if rows else empty_state(
            "No quality scripts",
            "No quality scripts were detected for this package."
        )

        sections.append(f"""
            <article class="sub-card">
                <h3>{safe(package.get('name'))}</h3>

                <div class="detail-grid">
                    <div>
                        <span class="detail-label">Directory</span>
                        <strong>{safe(package.get('directory'))}</strong>
                    </div>
                    <div>
                        <span class="detail-label">Package Manager</span>
                        <strong>{safe(package.get('package_manager'))}</strong>
                    </div>
                    <div>
                        <span class="detail-label">Dependencies</span>
                        <strong>{safe(package.get('dependency_count', 0))}</strong>
                    </div>
                    <div>
                        <span class="detail-label">node_modules</span>
                        <strong>{safe(package.get('node_modules_present', False))}</strong>
                    </div>
                </div>

                <h4>Quality Checks</h4>
                {table}
            </article>
        """)

    return f"""
        <section class="section">
            {section_header("CODE QUALITY", "Node.js Quality Inspection", "JS")}

            <div class="metric-grid">
                {metric_card("Packages Inspected", quality.get("packages_inspected", 0))}
            </div>

            {''.join(sections) or empty_state(
                "No packages found",
                "No Node.js packages were available for inspection."
            )}
        </section>
    """


# =========================================================
# 2. NODE.JS DEPENDENCY INTEGRITY
# =========================================================

def render_dependency_integrity(integrity):
    if not integrity:
        return ""

    sections = []

    for package in integrity.get("packages", []):
        rows = []

        for finding in package.get("findings", []):
            rows.append([
                safe(finding.get("name")),
                safe(finding.get("requested_version")),
                safe(finding.get("installed_version") or "Not installed"),
                status_badge(finding.get("status")),
            ])

        summary_items = []

        for status, count in sorted(package.get("summary", {}).items()):
            summary_items.append(
                f"<li>{status_badge(status)} "
                f"<strong>{safe(count)}</strong></li>"
            )

        sections.append(f"""
            <article class="sub-card">
                <h3>{safe(package.get('name'))}</h3>

                <p class="muted">
                    Directory: {safe(package.get('directory'))}
                    | Dependencies: {safe(package.get('dependency_count', 0))}
                </p>

                <h4>Dependency Summary</h4>
                <ul class="data-list">
                    {''.join(summary_items) or '<li>No summary available.</li>'}
                </ul>

                <h4>Dependency Details</h4>
                {render_table(
                    ["Dependency", "Requested", "Installed", "Status"],
                    rows
                )}
            </article>
        """)

    return f"""
        <section class="section">
            {section_header("DEPENDENCY ANALYSIS", "Node.js Dependency Integrity", "PKG")}

            <div class="metric-grid">
                {metric_card("Packages Inspected", integrity.get("packages_inspected", 0))}
            </div>

            {''.join(sections) or empty_state(
                "No packages found",
                "No dependency packages were inspected."
            )}
        </section>
    """


# =========================================================
# 3. PYTHON QUALITY
# =========================================================

def render_python_quality(quality):
    if not quality:
        return ""

    rows = []

    for tool in quality.get("tools", []):
        rows.append([
            safe(tool.get("name")),
            status_badge(tool.get("status")),
        ])

    return f"""
        <section class="section">
            {section_header("PYTHON ANALYSIS", "Python Quality Inspection", "PY")}

            <div class="detail-grid">
                <div>
                    <span class="detail-label">Dependencies Detected</span>
                    <strong>{safe(quality.get('dependency_count', 0))}</strong>
                </div>
                <div>
                    <span class="detail-label">Virtual Environment</span>
                    <strong>{safe(quality.get('virtual_environment_present', False))}</strong>
                </div>
            </div>

            <h3>Detected Dependencies</h3>
            {render_list(quality.get('dependencies_detected', []))}

            <h3>Configured Quality Tools</h3>
            {render_table(["Tool", "Status"], rows)}
        </section>
    """


# =========================================================
# 4. SECURITY INSPECTION
# =========================================================

def render_security(security):
    if not security:
        return ""

    return f"""
        <section class="section">
            {section_header("SECURITY ANALYSIS", "Security Inspection", "SEC")}

            <div class="metric-grid">
                {metric_card("Files Scanned", security.get("files_scanned", 0))}
                {metric_card("Total Findings", security.get("findings_count", 0))}
            </div>

            <h3>Severity Summary</h3>
            {render_severity_summary(security.get('summary', {}))}

            <h3>Security Findings</h3>
            {render_findings_table(security.get('findings', []))}

            <p class="report-note">
                Security findings are based on static pattern matching.
                No findings does not guarantee that a project is secure.
            </p>
        </section>
    """


# =========================================================
# 5. TEST INSPECTION
# =========================================================

def render_test_inspection(test_results):
    if not test_results:
        return ""

    framework_rows = []

    for framework in test_results.get("frameworks", []):
        installed = framework.get("installed")

        status = (
            status_badge("valid") if installed is True
            else status_badge("missing") if installed is False
            else status_badge("unknown")
        )

        framework_rows.append([
            safe(framework.get("name")),
            status,
        ])

    script_rows = []

    for script in test_results.get("test_scripts", []):
        script_rows.append([
            safe(script.get("package")),
            safe(script.get("script")),
            safe(script.get("command")),
        ])

    return f"""
        <section class="section">
            {section_header("TEST ANALYSIS", "Test Inspection", "TEST")}

            <div class="metric-grid">
                {metric_card("Test Files", test_results.get("test_files_count", 0))}
                {metric_card("Frameworks", len(test_results.get("frameworks", [])))}
                {metric_card("Test Scripts", len(test_results.get("test_scripts", [])))}
            </div>

            <h3>Testing Frameworks</h3>
            {render_table(["Framework", "Availability"], framework_rows)}

            <h3>Test Scripts</h3>
            {render_table(["Package", "Script", "Command"], script_rows)}

            <h3>Test Configuration Files</h3>
            {render_list(test_results.get('configuration_files', []))}

            <h3>Coverage Configuration Files</h3>
            {render_list(test_results.get('coverage_configuration_files', []))}

            <h3>Detected Test Files</h3>
            {render_list(test_results.get('test_files', []))}

            <p class="report-note">
                This section reports static test discovery and configuration.
                It does not indicate that tests have been executed.
            </p>
        </section>
    """


# =========================================================
# 6. CI/CD INSPECTION
# =========================================================

def render_cicd_inspection(cicd):
    if not cicd:
        return ""

    pipelines = []

    for pipeline in cicd.get("pipelines", []):
        deployment = pipeline.get("deployment_detected", False)

        pipelines.append(f"""
            <article class="sub-card">
                <div class="pipeline-heading">
                    <h3>{safe(pipeline.get('provider'))}</h3>
                    {status_badge("valid" if deployment else "unknown")}
                </div>

                <span class="detail-label">Configuration File</span>
                <p class="file-location">
                    {safe(pipeline.get('configuration_file'))}
                </p>

                <div class="detail-grid">
                    <div>
                        <h4>Triggers</h4>
                        {render_list(pipeline.get('triggers', []))}
                    </div>
                    <div>
                        <h4>Jobs / Stages</h4>
                        {render_list(pipeline.get('jobs', []))}
                    </div>
                </div>

                <p class="muted">
                    Deployment-related keywords detected:
                    {safe(deployment)}
                </p>
            </article>
        """)

    return f"""
        <section class="section">
            {section_header("AUTOMATION ANALYSIS", "CI/CD Inspection", "CI/CD")}

            <div class="metric-grid">
                {metric_card("Pipelines", cicd.get("pipelines_detected", 0))}
                {metric_card("Providers", len(cicd.get("providers", [])))}
                {metric_card("Deployment Configurations", cicd.get("deployment_configurations_detected", 0))}
            </div>

            <h3>Detected Providers</h3>
            {render_list(cicd.get('providers', []))}

            <h3>Pipeline Details</h3>
            {''.join(pipelines) or empty_state(
                "No CI/CD configurations detected",
                "No supported pipeline configuration files were found."
            )}

            <p class="report-note">
                CI/CD inspection uses static configuration analysis.
                Deployment detection indicates matching keywords,
                not proof that a deployment works successfully.
            </p>
        </section>
    """


# =========================================================
# 7. DOCKER INSPECTION
# =========================================================

def render_docker_inspection(docker):
    if not docker:
        return ""

    dockerfiles = []

    for dockerfile in docker.get("dockerfiles", []):
        dockerfiles.append(f"""
            <article class="sub-card">
                <h3>Dockerfile</h3>
                <p class="file-location">{safe(dockerfile.get('file'))}</p>

                <div class="detail-grid">
                    <div>
                        <span class="detail-label">Base Images</span>
                        {render_list(dockerfile.get('base_images', []))}
                    </div>
                    <div>
                        <span class="detail-label">Exposed Ports</span>
                        {render_list(dockerfile.get('exposed_ports', []))}
                    </div>
                </div>
            </article>
        """)

    compose_files = []

    for compose in docker.get("compose_files", []):
        compose_files.append(f"""
            <article class="sub-card">
                <h3>Docker Compose</h3>
                <p class="file-location">{safe(compose.get('file'))}</p>
                <h4>Services</h4>
                {render_list(compose.get('services', []))}
            </article>
        """)

    ignore_files = []

    for ignore in docker.get("dockerignore_files", []):
        ignore_files.append(f"""
            <article class="sub-card">
                <h3>.dockerignore</h3>
                <p class="file-location">{safe(ignore.get('file'))}</p>
                <h4>Patterns</h4>
                {render_list(ignore.get('patterns', []))}
                <h4>Missing Common Exclusions</h4>
                {render_list(ignore.get('missing_common_exclusions', []))}
            </article>
        """)

    return f"""
        <section class="section">
            {section_header("CONTAINER ANALYSIS", "Docker Inspection", "DOCKER")}

            <div class="metric-grid">
                {metric_card("Dockerfiles", docker.get("dockerfiles_detected", 0))}
                {metric_card("Compose Files", docker.get("compose_files_detected", 0))}
                {metric_card("Dockerignore Files", docker.get("dockerignore_files_detected", 0))}
                {metric_card("Total Findings", docker.get("findings_count", len(docker.get("findings", []))))}
            </div>

            <h3>Severity Summary</h3>
            {render_severity_summary(docker.get('summary', {}))}

            <h3>Dockerfiles</h3>
            {''.join(dockerfiles) or empty_state(
                "No Dockerfiles detected",
                "No Dockerfile configurations were found."
            )}

            <h3>Docker Compose Files</h3>
            {''.join(compose_files) or empty_state(
                "No Compose files detected",
                "No Docker Compose configurations were found."
            )}

            <h3>Dockerignore Files</h3>
            {''.join(ignore_files) or empty_state(
                "No .dockerignore files detected",
                "No Docker ignore files were found."
            )}

            <h3>Docker Findings</h3>
            {render_findings_table(docker.get('findings', []), include_line=False)}

            <p class="report-note">
                Docker inspection uses static analysis. It does not build images
                or start containers.
            </p>
        </section>
    """


# =========================================================
# 8. KUBERNETES INSPECTION
# =========================================================

def render_kubernetes_inspection(kubernetes):
    if not kubernetes:
        return ""

    resource_rows = []

    for resource, count in kubernetes.get("resource_types", {}).items():
        resource_rows.append([
            safe(resource),
            safe(count),
        ])

    return f"""
        <section class="section">
            {section_header("ORCHESTRATION ANALYSIS", "Kubernetes Inspection", "K8S")}

            <div class="metric-grid">
                {metric_card("Manifests", kubernetes.get("manifests_detected", 0))}
                {metric_card("Resources", kubernetes.get("resources_detected", 0))}
                {metric_card("Total Findings", kubernetes.get("findings_count", 0))}
            </div>

            <h3>Resource Types</h3>
            {render_table(["Resource Type", "Count"], resource_rows)}

            <h3>Severity Summary</h3>
            {render_severity_summary(kubernetes.get('severity_summary', {}))}

            <h3>Kubernetes Findings</h3>
            {render_findings_table(kubernetes.get('findings', []))}

            <p class="report-note">
                Kubernetes inspection uses static manifest analysis.
                It does not connect to a Kubernetes cluster or deploy resources.
                Results are heuristic indicators, not a complete Kubernetes security audit.
            </p>
        </section>
    """


# =========================================================
# 9. TERRAFORM INSPECTION
# =========================================================

def render_terraform_inspection(terraform):
    if not terraform:
        return ""

    file_rows = []

    for item in terraform.get("files", []):
        file_rows.append([
            f'<span class="file-location">{safe(item.get("file"))}</span>',
            safe(item.get("type")),
            safe(item.get("providers", 0)),
            safe(item.get("resources", 0)),
            safe(item.get("data_sources", 0)),
            safe(item.get("variables", 0)),
            safe(item.get("outputs", 0)),
            safe(item.get("terraform_blocks", 0)),
            safe(item.get("modules", 0)),
        ])

    return f"""
        <section class="section">
            {section_header("INFRASTRUCTURE AS CODE", "Terraform Inspection", "TF")}

            <div class="metric-grid">
                {metric_card("Terraform Files", terraform.get("tf_files_detected", 0))}
                {metric_card("TFVars Files", terraform.get("tfvars_files_detected", 0))}
                {metric_card("Providers", terraform.get("providers_detected", 0))}
                {metric_card("Resources", terraform.get("resources_detected", 0))}
                {metric_card("Data Sources", terraform.get("data_sources_detected", 0))}
                {metric_card("Variables", terraform.get("variables_detected", 0))}
                {metric_card("Outputs", terraform.get("outputs_detected", 0))}
                {metric_card("Modules", terraform.get("modules_detected", 0))}
                {metric_card("Terraform Blocks", terraform.get("terraform_blocks_detected", 0))}
                {metric_card("Total Findings", terraform.get("findings_count", len(terraform.get("findings", []))))}
            </div>

            <h3>Severity Summary</h3>
            {render_severity_summary(terraform.get("summary", {}))}

            <h3>Terraform File Details</h3>
            {render_table(
                [
                    "File", "Type", "Providers", "Resources",
                    "Data Sources", "Variables", "Outputs",
                    "Terraform Blocks", "Modules",
                ],
                file_rows,
            )}

            <h3>Terraform Findings</h3>
            {render_findings_table(terraform.get("findings", []))}

            <p class="report-note">
                Terraform inspection uses static file analysis. It does not run
                terraform init, plan, or apply, and it does not create or modify
                cloud infrastructure. Findings are heuristic indicators and
                should be reviewed before deployment.
            </p>
        </section>
    """


# =========================================================
# 10. ANSIBLE INSPECTION
# =========================================================

def render_ansible_inspection(ansible):
    if not ansible:
        return ""

    file_rows = []

    for item in ansible.get("files", []):
        file_rows.append([
            f'<span class="file-location">{safe(item.get("file"))}</span>',
            safe(item.get("type", "Unknown")),
            safe(item.get("tasks", 0)),
            safe(item.get("handlers", 0)),
            safe(item.get("variables", 0)),
        ])

    return f"""
        <section class="section">
            {section_header("CONFIGURATION MANAGEMENT", "Ansible Inspection", "ANSIBLE")}

            <div class="metric-grid">
                {metric_card("Ansible Files", ansible.get("files_detected", 0))}
                {metric_card("Playbooks", ansible.get("playbooks_detected", 0))}
                {metric_card("Inventory Files", ansible.get("inventory_files_detected", 0))}
                {metric_card("Role Files", ansible.get("role_files_detected", 0))}
                {metric_card("Task Files", ansible.get("task_files_detected", 0))}
                {metric_card("Config Files", ansible.get("config_files_detected", 0))}
                {metric_card("Role Directories", ansible.get("role_directories_detected", 0))}
                {metric_card("Tasks", ansible.get("tasks_detected", 0))}
                {metric_card("Handlers", ansible.get("handlers_detected", 0))}
                {metric_card("Variables", ansible.get("variables_detected", 0))}
                {metric_card("Total Findings", ansible.get("findings_count", len(ansible.get("findings", []))))}
            </div>

            <h3>Severity Summary</h3>
            {render_severity_summary(ansible.get("summary", {}))}

            <h3>Ansible File Details</h3>
            {render_table(
                ["File", "Type", "Tasks", "Handlers", "Variables"],
                file_rows,
            )}

            <h3>Ansible Findings</h3>
            {render_findings_table(ansible.get("findings", []))}

            <p class="report-note">
                Ansible inspection uses static analysis of playbooks,
                inventory files, roles, tasks and configuration files.
                It does not execute Ansible playbooks or modify remote systems.
            </p>
        </section>
    """


# =========================================================
# 11. HELM INSPECTION
# =========================================================

def render_helm_inspection(helm):
    if not helm:
        return ""

    chart_rows = []

    for chart in helm.get("charts", []):
        chart_rows.append([
            safe(chart.get("name")),
            f'<span class="file-location">{safe(chart.get("directory"))}</span>',
            safe(chart.get("chart_file")),
            render_list(chart.get("values_files", [])),
            render_list(chart.get("template_files", [])),
        ])

    return f"""
        <section class="section">
            {section_header("KUBERNETES PACKAGING", "Helm Inspection", "HELM")}

            <div class="metric-grid">
                {metric_card("Helm Charts", helm.get("charts_detected", 0))}
                {metric_card("Values Files", helm.get("values_files_detected", 0))}
                {metric_card("Template Files", helm.get("template_files_detected", 0))}
                {metric_card("Total Findings", helm.get("findings_count", 0))}
            </div>

            <h3>Severity Summary</h3>
            {render_severity_summary(helm.get("severity_summary", {}))}

            <h3>Helm Chart Details</h3>
            {render_table(
                ["Chart Name", "Directory", "Chart File", "Values Files", "Template Files"],
                chart_rows,
            )}

            <h3>Helm Findings</h3>
            {render_findings_table(helm.get("findings", []))}

            <p class="report-note">
                Helm inspection uses static analysis of chart metadata,
                values files and templates. It does not render charts,
                install releases or connect to a Kubernetes cluster.
            </p>
        </section>
    """


# =========================================================
# 12. GIT INSPECTION
# =========================================================

def render_git_inspection(git):
    if not git:
        return ""

    working_tree_clean = git.get("working_tree_clean")

    if working_tree_clean is True:
        working_tree_status = status_badge("success")
        working_tree_label = "Clean"
    elif working_tree_clean is False:
        working_tree_status = status_badge("failed")
        working_tree_label = "Dirty"
    else:
        working_tree_status = status_badge("unknown")
        working_tree_label = "Unknown"

    git_available = git.get("git_available", False)
    repository_detected = git.get("repository_detected", False)

    large_file_rows = []

    for item in git.get("large_files", []):
        large_file_rows.append([
            f'<span class="file-location">{safe(item.get("file"))}</span>',
            safe(item.get("size_mb", 0)),
            safe(item.get("size_bytes", 0)),
        ])

    configuration_rows = [
        ["Git Available", status_badge("available" if git_available else "missing")],
        ["Repository Detected", status_badge("valid" if repository_detected else "missing")],
        ["Gitignore Present", status_badge("valid" if git.get("gitignore_present") else "missing")],
        ["README Present", status_badge("valid" if git.get("readme_present") else "missing")],
        ["License Present", status_badge("valid" if git.get("license_present") else "missing")],
    ]

    return f"""
        <section class="section">
            {section_header("VERSION CONTROL ANALYSIS", "Git Inspection", "GIT")}

            <div class="metric-grid">
                {metric_card("Tracked Files", git.get("tracked_files_count", 0))}
                {metric_card("Changed Files", git.get("changed_files_count", 0))}
                {metric_card("Large Files", git.get("large_files_count", 0))}
                {metric_card("Sensitive Files", git.get("sensitive_files_count", 0))}
                {metric_card("Total Findings", git.get("findings_count", len(git.get("findings", []))))}
            </div>

            <h3>Repository Information</h3>

            <div class="detail-grid">
                <div>
                    <span class="detail-label">Git Availability</span>
                    <strong>{status_badge("available" if git_available else "missing")}</strong>
                </div>

                <div>
                    <span class="detail-label">Repository Status</span>
                    <strong>{status_badge("valid" if repository_detected else "missing")}</strong>
                </div>

                <div>
                    <span class="detail-label">Current Branch</span>
                    <strong>{safe(git.get("branch") or "Unknown")}</strong>
                </div>

                <div>
                    <span class="detail-label">Working Tree</span>
                    <strong>{working_tree_status} {safe(working_tree_label)}</strong>
                </div>
            </div>

            <h3>Repository Configuration</h3>
            {render_table(["Configuration", "Status"], configuration_rows)}

            <h3>Severity Summary</h3>
            {render_severity_summary(git.get("summary", {}))}

            <h3>Large Tracked Files</h3>
            {render_table(["File", "Size (MB)", "Size (Bytes)"], large_file_rows)}

            <h3>Sensitive Tracked Files</h3>
            {render_list(git.get("sensitive_files", []))}

            <h3>Tracked Files</h3>
            {render_list(git.get("tracked_files", []))}

            <h3>Git Findings</h3>
            {render_findings_table(git.get("findings", []), include_line=False)}

            <p class="report-note">
                Git inspection checks repository status, tracked files,
                potentially sensitive files, large files and common
                repository configuration files. Detection is pattern-based.
            </p>
        </section>
    """


# =========================================================
# 13. CLOUD CONFIGURATION INSPECTION
# =========================================================

def render_cloud_inspection(cloud):
    if not cloud:
        return ""

    file_rows = []

    for item in cloud.get("files", []):
        file_rows.append([
            f'<span class="file-location">{safe(item.get("file"))}</span>',
            safe(item.get("platform", "Unknown")),
        ])

    return f"""
        <section class="section">
            {section_header(
                "CLOUD SECURITY ANALYSIS",
                "Cloud Configuration Inspection",
                "CLOUD"
            )}

            <div class="metric-grid">
                {metric_card("Files Scanned", cloud.get("files_scanned", 0))}
                {metric_card("AWS Files", cloud.get("aws_files", 0))}
                {metric_card("Azure Files", cloud.get("azure_files", 0))}
                {metric_card("GCP Files", cloud.get("gcp_files", 0))}
                {metric_card("Total Findings", cloud.get("findings_count", 0))}
            </div>

            <h3>Severity Summary</h3>
            {render_severity_summary(cloud.get("summary", {}))}

            <h3>Detected Cloud Configuration Files</h3>
            {render_table(
                ["Configuration File", "Cloud Platform"],
                file_rows,
            )}

            <h3>Cloud Security Findings</h3>
            {render_findings_table(cloud.get("findings", []))}

            <p class="report-note">
                Cloud inspection uses static pattern-based analysis
                of configuration files for AWS, Azure and Google Cloud.
                It does not connect to cloud accounts, deploy resources,
                or verify live cloud infrastructure. Findings are
                heuristic indicators and should be reviewed before deployment.
            </p>
        </section>
    """

# =========================================================
# 14. SECRETS & CREDENTIAL DETECTION
# =========================================================

def render_secrets_inspection(secrets):
    if not secrets:
        return ""

    findings = secrets.get("findings", [])
    rows = []

    for finding in findings:
        location = safe(finding.get("file"))

        if finding.get("line") is not None:
            location += f":{safe(finding.get('line'))}"

        rows.append([
            f'<span class="file-location">{location}</span>',
            safe(finding.get("id")),
            safe(finding.get("name")),
            severity_badge(finding.get("severity")),
            safe(finding.get("description")),
            safe(finding.get("recommendation")),
        ])

    return f"""
        <section class="section">
            {section_header(
                "SECRET DETECTION ANALYSIS",
                "Secrets & Credential Detection",
                "SECRETS"
            )}

            <div class="metric-grid">
                {metric_card("Files Scanned", secrets.get("files_scanned", 0))}
                {metric_card("Files Containing Findings", len(secrets.get("files", [])))}
                {metric_card("Total Findings", secrets.get("findings_count", 0))}
            </div>

            <h3>Severity Summary</h3>
            {render_severity_summary(secrets.get("summary", {}))}

            <h3>Detected Secret Findings</h3>
            {render_table(
                [
                    "File / Location",
                    "Rule",
                    "Finding",
                    "Severity",
                    "Description",
                    "Recommendation",
                ],
                rows,
            )}

            <p class="report-note">
                Secrets inspection uses static pattern matching to identify
                possible exposed credentials, API keys, passwords and private
                keys. Detected values are not displayed in this report.
                Findings are potential exposures and should be verified.
            </p>
        </section>
    """

# =========================================================
# 15. VULNERABILITY & DEPENDENCY RISK ANALYSIS
# =========================================================

def render_vulnerability_inspection(vulnerability):
    if not vulnerability:
        return ""

    findings = vulnerability.get("findings", [])
    rows = []

    for finding in findings:
        references = finding.get("references", [])

        reference_links = []

        for reference in references:
            url = safe(reference)

            reference_links.append(
                f'<a href="{url}" target="_blank" '
                f'rel="noopener noreferrer">View Reference</a>'
            )

        rows.append([
            safe(finding.get("id")),
            safe(finding.get("package")),
            safe(finding.get("version")),
            safe(finding.get("ecosystem")),
            severity_badge(finding.get("severity")),
            safe(finding.get("summary")),
            "<br>".join(reference_links) if reference_links else "N/A",
        ])

    return f"""
        <section class="section">
            {section_header(
                "DEPENDENCY RISK ANALYSIS",
                "Vulnerability Inspection",
                "OSV"
            )}

            <div class="metric-grid">
                {metric_card(
                    "Components Checked",
                    vulnerability.get("components_checked", 0)
                )}
                {metric_card(
                    "Vulnerabilities Found",
                    vulnerability.get("vulnerabilities_found", 0)
                )}
            </div>

            <h3>Detected Vulnerabilities</h3>

            {render_table(
                [
                    "Vulnerability ID",
                    "Package",
                    "Version",
                    "Ecosystem",
                    "Severity",
                    "Summary",
                    "References",
                ],
                rows,
            )}

            <p class="report-note">
                Vulnerability inspection checks resolved project dependencies
                against the OSV vulnerability database. Results depend on
                database availability and package version information.
                Review vulnerability details before applying dependency updates.
            </p>
        </section>
    """

# =========================================================
# 16. LICENSE COMPLIANCE INSPECTION
# =========================================================

def render_license_inspection(license_data):
    if not license_data:
        return ""

    rows = []

    for item in license_data.get("results", []):
        rows.append([
            safe(item.get("project")),
            safe(item.get("license") or "Not specified"),
            safe(item.get("category", "Unknown")),
            safe(item.get("source")),
            f'<span class="file-location">{safe(item.get("file"))}</span>',
        ])

    return f"""
        <section class="section">
            {section_header(
                "OPEN SOURCE COMPLIANCE",
                "License Compliance Inspection",
                "LICENSE"
            )}

            <div class="metric-grid">
                {metric_card("Projects Checked", license_data.get("projects_checked", 0))}
                {metric_card("Dependencies Checked", license_data.get("dependencies_checked", 0))}
                {metric_card("Files Scanned", license_data.get("files_scanned", 0))}
                {metric_card("Permissive", license_data.get("permissive", 0))}
                {metric_card("Weak Copyleft", license_data.get("weak_copyleft", 0))}
                {metric_card("Strong Copyleft", license_data.get("strong_copyleft", 0))}
                {metric_card("Network Copyleft", license_data.get("network_copyleft", 0))}
                {metric_card("Missing Licenses", license_data.get("missing", 0))}
                {metric_card("Unknown Licenses", license_data.get("unknown", 0))}
            </div>

            <h3>License Details</h3>

            {render_table(
                ["Project / Package", "License", "Category", "Source", "File"],
                rows,
            )}

            <p class="report-note">
                License inspection identifies declared project and installed
                dependency license information. License classifications should
                be reviewed against the actual license terms before distribution.
            </p>
        </section>
    """

# =========================================================
# 16. CONTAINER IMAGE VULNERABILITY SCANNING
# =========================================================

def render_container_image_inspection(container_data):
    if not container_data:
        return ""

    results = container_data.get("results", [])
    summary = container_data.get("summary", {})
    scan_status = container_data.get("scan_status", "unknown")

    status_labels = {
        "completed": "Completed",
        "partial": "Partially Completed",
        "failed": "Failed",
        "scanner_unavailable": "Scanner Unavailable",
        "no_images": "No Images Detected",
    }

    image_sections = []

    for result in results:
        image = safe(result.get("image", "Unknown"))
        status = result.get("status", "unknown")
        vulnerabilities = result.get("vulnerabilities", [])
        error = result.get("error")

        rows = []

        for vulnerability in vulnerabilities:
            rows.append([
                safe(vulnerability.get("id")),
                safe(vulnerability.get("package")),
                safe(vulnerability.get("installed_version")),
                safe(vulnerability.get("fixed_version")),
                severity_badge(vulnerability.get("severity")),
                safe(vulnerability.get("title")),
            ])

        error_html = ""

        if error:
            error_html = (
                '<p class="report-note">'
                f'{safe(error)}'
                '</p>'
            )

        image_sections.append(f"""
            <article class="sub-card">
                <h3>{image}</h3>

                <div class="detail-grid">
                    <div>
                        <span class="detail-label">Scan Status</span>
                        <strong>{status_badge(status)}</strong>
                    </div>

                    <div>
                        <span class="detail-label">Vulnerabilities</span>
                        <strong>{len(vulnerabilities)}</strong>
                    </div>
                </div>

                <h4>Vulnerability Details</h4>

                {render_table(
                    [
                        "CVE / ID",
                        "Package",
                        "Installed Version",
                        "Fixed Version",
                        "Severity",
                        "Description",
                    ],
                    rows,
                ) if rows else empty_state(
                    "No vulnerabilities reported",
                    "The scan returned no vulnerability findings for this image."
                )}

                {error_html}
            </article>
        """)

    status_colors = {
        "completed": "success",
        "partial": "warning",
        "failed": "danger",
        "scanner_unavailable": "warning",
        "no_images": "neutral",
    }

    status_color = status_colors.get(scan_status, "neutral")

    if scan_status == "scanner_unavailable":
        overall_message = (
            "Trivy is not installed. Container images were detected, "
            "but vulnerability scanning could not be performed."
        )
    elif scan_status == "failed":
        overall_message = (
            "Container image scanning failed. Review the individual "
            "image errors before relying on these results."
        )
    elif scan_status == "partial":
        overall_message = (
            "Some image scans did not complete successfully. "
            "Review individual image statuses and errors."
        )
    elif scan_status == "no_images":
        overall_message = (
            "No container image references were detected in the project."
        )
    else:
        overall_message = (
            "Results represent vulnerabilities reported by Trivy "
            "for the scanned container images."
        )

    return f"""
        <section class="section">
            {section_header(
                "CONTAINER SECURITY ANALYSIS",
                "Container Image Vulnerability Scanning",
                "TRIVY"
            )}

            <div class="metric-grid">
                {metric_card(
                    "Images Detected",
                    container_data.get("images_detected", 0)
                )}

                {metric_card(
                    "Images Scanned",
                    container_data.get("images_scanned", 0)
                )}

                {metric_card(
                    "Vulnerabilities",
                    container_data.get("vulnerabilities_found", 0)
                )}

                {metric_card("Critical", summary.get("critical", 0))}
                {metric_card("High", summary.get("high", 0))}
                {metric_card("Medium", summary.get("medium", 0))}
                {metric_card("Low", summary.get("low", 0))}
            </div>

            <div class="sub-card">
                <div class="pipeline-heading">
                    <h3>Overall Scan Status</h3>

                    <span class="badge badge-{status_color}">
                        {safe(status_labels.get(scan_status, scan_status))}
                    </span>
                </div>

                <p class="muted">{safe(overall_message)}</p>
            </div>

            <h3>Container Image Results</h3>

            {''.join(image_sections) or empty_state(
                "No container images detected",
                "No Docker image references were found in Dockerfiles or Compose files."
            )}

            <p class="report-note">
                Container image vulnerability scanning uses Trivy.
                Scanner failures or unavailable scanners do not mean
                that an image is vulnerability-free. Review reported
                vulnerabilities and available fixed versions before
                updating production images.
            </p>
        </section>
    """


# =========================================================
# 17. DEPENDENCY POLICY ENFORCEMENT
# =========================================================

def render_dependency_policy(policy):
    if not policy:
        return ""

    status = str(policy.get("status", "UNKNOWN")).upper()

    status_colors = {
        "PASS": "success",
        "WARN": "warning",
        "FAIL": "danger",
    }

    status_color = status_colors.get(status, "neutral")

    rows = []

    for finding in policy.get("findings", []):
        details = finding.get("details") or {}

        rows.append([
            status_badge(finding.get("action", "unknown")),
            safe(finding.get("type", "unknown")),
            safe(finding.get("message")),
            safe(details.get("package") or details.get("project")),
            safe(details.get("version")),
            safe(details.get("id") or details.get("license")),
        ])

    return f"""
        <section class="section">
            {section_header(
                "DEPENDENCY GOVERNANCE",
                "Dependency Policy Enforcement",
                "POLICY"
            )}

            <div class="sub-card">
                <div class="pipeline-heading">
                    <h3>Policy Evaluation Status</h3>
                    <span class="badge badge-{status_color}">
                        {safe(status)}
                    </span>
                </div>

                <p class="muted">
                    Overall result of dependency vulnerability and license
                    policy evaluation.
                </p>
            </div>

            <div class="metric-grid">
                {metric_card("Total Findings", policy.get("findings_count", 0))}
                {metric_card("Blocked Findings", policy.get("blocked_count", 0))}
                {metric_card("Warnings", policy.get("warnings_count", 0))}
            </div>

            <h3>Policy Findings</h3>

            {render_table(
                [
                    "Action",
                    "Finding Type",
                    "Description",
                    "Package / Project",
                    "Version",
                    "Vulnerability / License",
                ],
                rows,
            )}

            <p class="report-note">
                Policy results are based on the configured dependency
                vulnerability and license rules. PASS means no policy
                violations were detected by the current evaluation.
            </p>
        </section>
    """


# =========================================================
# JSON REPORT GENERATION
# =========================================================

def save_json_report(result):
    """Generate the JSON inspection report."""
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    report_path = REPORT_DIR / "inspection-report.json"

    report_path.write_text(
        json.dumps(result, indent=4, default=str),
        encoding="utf-8",
    )

    return report_path


# =========================================================
# HTML REPORT GENERATION
# =========================================================

def save_html_report(result):
    """Generate the DevInspect HTML dashboard."""
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    report_path = REPORT_DIR / "inspection-report.html"

    project = safe(result.get("project", "Unknown Project"))
    project_path = safe(result.get("path", "Unknown"))

    generated_at = datetime.now(timezone.utc).strftime(
        "%d %b %Y, %H:%M UTC"
    )

    languages = result.get("languages", [])
    frameworks = result.get("frameworks", [])
    package_managers = result.get("package_managers", [])
    components = result.get("components", [])
    configurations = result.get("configuration_files", [])

    # Render all inspection sections.
    sections = {
        "node_quality": render_node_quality(result.get("quality_inspection")),
        "dependencies": render_dependency_integrity(result.get("dependency_integrity")),
        "python": render_python_quality(result.get("python_quality_inspection")),
        "security": render_security(result.get("security_inspection")),
        "tests": render_test_inspection(result.get("test_inspection")),
        "cicd": render_cicd_inspection(result.get("cicd_inspection")),
        "docker": render_docker_inspection(result.get("docker_inspection")),
        "container_images": render_container_image_inspection(result.get("container_image_inspection")),
        "kubernetes": render_kubernetes_inspection(result.get("kubernetes_inspection")),
        "terraform": render_terraform_inspection(result.get("terraform_inspection")),
        "ansible": render_ansible_inspection(result.get("ansible_inspection")),
        "helm": render_helm_inspection(result.get("helm_inspection")),
        "git": render_git_inspection(result.get("git_inspection")),
        "cloud": render_cloud_inspection(result.get("cloud_inspection")),
        "secrets": render_secrets_inspection(result.get("secrets_inspection")),
        "vulnerability": render_vulnerability_inspection(result.get("vulnerability_inspection")),
        "license": render_license_inspection(result.get("license_inspection")),
        "policy": render_dependency_policy(result.get("dependency_policy")),
    }

    security_data = result.get("security_inspection") or {}
    test_data = result.get("test_inspection") or {}
    cicd_data = result.get("cicd_inspection") or {}
    docker_data = result.get("docker_inspection") or {}
    kubernetes_data = result.get("kubernetes_inspection") or {}
    terraform_data = result.get("terraform_inspection") or {}
    ansible_data = result.get("ansible_inspection") or {}
    helm_data = result.get("helm_inspection") or {}
    git_data = result.get("git_inspection") or {}
    secrets_data = result.get("secrets_inspection") or {}
    vulnerability_data = result.get("vulnerability_inspection") or {}
    cloud_data = result.get("cloud_inspection") or {}
    license_data = result.get("license_inspection") or {}
    policy_data = result.get("dependency_policy") or {}
    container_image_data = result.get("container_image_inspection") or {}
    total_findings = security_data.get("findings_count", 0)
    total_test_files = test_data.get("test_files_count", 0)
    total_pipelines = cicd_data.get("pipelines_detected", 0)
    total_dockerfiles = docker_data.get("dockerfiles_detected", 0)
    total_k8s_manifests = kubernetes_data.get("manifests_detected", 0)
    total_terraform_files = terraform_data.get("files_detected", 0)
    total_ansible_files = ansible_data.get("files_detected", 0)
    total_helm_charts = helm_data.get("charts_detected", 0)
    total_git_findings = git_data.get("findings_count", 0)
    total_cloud_files = cloud_data.get("files_scanned", 0)
    total_cloud_findings = cloud_data.get("findings_count", 0)
    total_secrets_findings = secrets_data.get("findings_count", 0)
    total_vulnerabilities = vulnerability_data.get("vulnerabilities_found", 0)
    total_license_dependencies = license_data.get("dependencies_checked", 0)
    policy_status = policy_data.get("status", "N/A")
    total_policy_findings = policy_data.get("findings_count", 0)
    total_container_images = container_image_data.get("images_detected", 0)
    total_container_images_scanned = container_image_data.get("images_scanned", 0)
    total_container_vulnerabilities = container_image_data.get("vulnerabilities_found", 0)
    container_scan_status = container_image_data.get("scan_status", "N/A")
    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="description" content="DevInspect automated project inspection dashboard">
    <meta name="theme-color" content="#0b1120">
    <title>DevInspect | {project}</title>

    <style>
        :root {{
            color-scheme: dark;
            --background: #080d19;
            --surface: #101a2b;
            --surface-soft: #152238;
            --surface-hover: #1b2b43;
            --text: #e8eef8;
            --muted: #91a2bb;
            --border: #263750;
            --primary: #a5b4fc;
            --success: #4ade80;
            --danger: #f87171;
            --warning: #fbbf24;
            --info: #60a5fa;
        }}

        * {{ box-sizing: border-box; }}
        html {{ scroll-behavior: smooth; }}

        body {{
            margin: 0;
            min-height: 100vh;
            background:
                radial-gradient(ellipse at 10% 0%, rgba(79,70,229,0.16), transparent 35%),
                radial-gradient(ellipse at 90% 15%, rgba(14,165,233,0.08), transparent 30%),
                var(--background);
            color: var(--text);
            font-family: Inter, -apple-system, BlinkMacSystemFont,
                "Segoe UI", Arial, sans-serif;
            line-height: 1.6;
        }}

        .container {{
            width: min(1280px, calc(100% - 40px));
            margin: 32px auto;
        }}

        .hero {{
            position: relative;
            overflow: hidden;
            padding: 42px;
            border: 1px solid #45428b;
            border-radius: 22px;
            background: linear-gradient(120deg, #111827, #312e81, #4338ca);
            box-shadow: 0 24px 70px rgba(0,0,0,0.28);
        }}

        .hero::after {{
            content: "";
            position: absolute;
            width: 350px;
            height: 350px;
            right: -110px;
            top: -170px;
            border-radius: 50%;
            background: rgba(255,255,255,0.07);
            pointer-events: none;
        }}

        .brand {{
            color: #c7d2fe;
            font-size: 11px;
            font-weight: 900;
            letter-spacing: 4px;
        }}

        .hero h1 {{
            margin: 12px 0 5px;
            font-size: clamp(32px, 5vw, 48px);
            line-height: 1.2;
            letter-spacing: -1.5px;
        }}

        .hero-subtitle {{
            color: #d1d5f5;
            font-size: 15px;
        }}

        .hero-meta {{
            display: grid;
            gap: 7px;
            margin-top: 25px;
            color: #e0e7ff;
            font-size: 12px;
            overflow-wrap: anywhere;
        }}

        .overview-heading {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 15px;
            margin: 35px 0 14px;
        }}

        .overview-heading h2 {{
            margin: 0;
            font-size: 21px;
        }}

        .generated-label {{
            color: var(--muted);
            font-size: 11px;
        }}

        .metric-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(155px, 1fr));
            gap: 14px;
            margin: 18px 0;
        }}

        .metric-card {{
            display: flex;
            flex-direction: column;
            gap: 6px;
            min-height: 115px;
            padding: 18px;
            background: linear-gradient(145deg, #17243a, #101a2b);
            border: 1px solid var(--border);
            border-radius: 14px;
            transition: transform .2s ease, border-color .2s ease;
        }}

        .metric-card:hover {{
            transform: translateY(-3px);
            border-color: #6366f1;
        }}

        .metric-value {{
            color: var(--primary);
            font-size: 30px;
            font-weight: 850;
            line-height: 1.3;
        }}

        .metric-label {{
            color: var(--muted);
            font-size: 11px;
            font-weight: 750;
            text-transform: uppercase;
            letter-spacing: .6px;
        }}

        .metric-description {{
            color: var(--muted);
            font-size: 10px;
        }}

        .section {{
            margin: 23px 0;
            padding: 27px;
            background: rgba(16,26,43,.94);
            border: 1px solid var(--border);
            border-radius: 17px;
            box-shadow: 0 10px 30px rgba(0,0,0,.12);
            overflow: hidden;
        }}

        .section-heading {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 15px;
            padding-bottom: 17px;
            margin-bottom: 20px;
            border-bottom: 1px solid var(--border);
        }}

        .section-kicker {{
            color: var(--primary);
            font-size: 10px;
            font-weight: 900;
            letter-spacing: 2px;
        }}

        .section h2 {{
            margin: 4px 0 0;
            font-size: 21px;
            letter-spacing: -.4px;
        }}

        .section h3 {{
            margin: 25px 0 12px;
            font-size: 15px;
        }}

        .section h4 {{
            margin: 18px 0 8px;
            font-size: 12px;
        }}

        .section-icon {{
            padding: 9px 13px;
            color: #c7d2fe;
            background: #25245a;
            border: 1px solid #45428b;
            border-radius: 9px;
            font-size: 10px;
            font-weight: 900;
            white-space: nowrap;
        }}

        .sub-card {{
            margin: 15px 0;
            padding: 19px;
            background: var(--surface-soft);
            border: 1px solid var(--border);
            border-radius: 13px;
            overflow: hidden;
        }}

        .sub-card h3 {{ margin-top: 0; }}

        .detail-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(165px, 1fr));
            gap: 18px;
            margin: 18px 0;
        }}

        .detail-grid strong {{
            display: block;
            overflow-wrap: anywhere;
            font-size: 13px;
        }}

        .detail-label {{
            display: block;
            color: var(--muted);
            font-size: 10px;
            font-weight: 800;
            text-transform: uppercase;
            letter-spacing: .7px;
        }}

        .table-wrapper {{
            width: 100%;
            margin: 13px 0;
            overflow-x: auto;
            border: 1px solid var(--border);
            border-radius: 10px;
        }}

        table {{
            width: 100%;
            min-width: 560px;
            border-collapse: collapse;
            font-size: 12px;
        }}

        th, td {{
            padding: 12px 14px;
            text-align: left;
            vertical-align: top;
            border-bottom: 1px solid var(--border);
        }}

        th {{
            background: #1c2b43;
            color: #cbd5e1;
            font-size: 10px;
            text-transform: uppercase;
            letter-spacing: .6px;
        }}

        td {{
            color: #d8e2f0;
            overflow-wrap: anywhere;
        }}

        tbody tr {{ transition: background .15s ease; }}
        tbody tr:hover {{ background: var(--surface-hover); }}
        tbody tr:last-child td {{ border-bottom: none; }}

        .badge {{
            display: inline-block;
            padding: 4px 9px;
            border-radius: 20px;
            font-size: 9px;
            font-weight: 900;
            white-space: nowrap;
        }}

        .badge-success {{ background: #123b2b; color: #86efac; }}
        .badge-danger {{ background: #451d28; color: #fca5a5; }}
        .badge-warning {{ background: #453419; color: #fcd34d; }}
        .badge-info {{ background: #172f50; color: #93c5fd; }}
        .badge-critical {{ background: #991b1b; color: #fff; }}
        .badge-neutral {{ background: #29384e; color: #cbd5e1; }}

        .severity-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(125px, 1fr));
            gap: 11px;
            margin: 17px 0;
        }}

        .severity-card {{
            display: flex;
            flex-direction: column;
            align-items: flex-start;
            gap: 7px;
            padding: 15px;
            background: var(--surface-soft);
            border: 1px solid var(--border);
            border-radius: 12px;
        }}

        .severity-card strong {{
            font-size: 26px;
            line-height: 1.2;
        }}

        .severity-card > span:last-child {{
            color: var(--muted);
            font-size: 10px;
        }}

        .severity-critical {{ border-left: 3px solid #ef4444; }}
        .severity-high {{ border-left: 3px solid #f87171; }}
        .severity-medium {{ border-left: 3px solid #fbbf24; }}
        .severity-low {{ border-left: 3px solid #60a5fa; }}

        .data-list {{
            padding-left: 21px;
            color: #d8e2f0;
            line-height: 1.9;
            overflow-wrap: anywhere;
        }}

        .muted, .empty-state {{
            color: var(--muted);
            font-size: 12px;
        }}

        .file-location {{
            color: #a5b4fc;
            font-family: monospace;
            font-size: 11px;
            overflow-wrap: anywhere;
        }}

        .empty-state-box {{
            padding: 27px 18px;
            margin: 12px 0;
            text-align: center;
            background: #142238;
            border: 1px dashed #40516d;
            border-radius: 12px;
        }}

        .empty-state-box h3 {{ margin: 10px 0 5px; }}

        .empty-state-box p {{
            margin: 0;
            color: var(--muted);
            font-size: 11px;
        }}

        .empty-icon {{
            display: inline-block;
            padding: 8px 12px;
            color: #c7d2fe;
            background: #25245a;
            border-radius: 8px;
            font-size: 10px;
            font-weight: 900;
        }}

        .report-note {{
            margin-top: 20px;
            padding: 13px 15px;
            background: #17243a;
            border-left: 3px solid #818cf8;
            border-radius: 5px;
            color: var(--muted);
            font-size: 11px;
        }}

        .pipeline-heading {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 10px;
        }}

        footer {{
            padding: 30px;
            text-align: center;
            color: var(--muted);
            font-size: 11px;
        }}

        footer strong {{
            color: #a5b4fc;
            letter-spacing: 3px;
        }}

        @media(max-width: 650px) {{
            .container {{
                width: calc(100% - 20px);
                margin: 10px auto;
            }}

            .hero {{ padding: 25px; }}
            .section {{ padding: 18px; }}
            .section h2 {{ font-size: 18px; }}

            .overview-heading {{
                align-items: flex-start;
                flex-direction: column;
            }}
        }}

        @media print {{
            body {{
                background: white;
                color: #111827;
            }}

            .container {{
                width: 100%;
                margin: 0;
            }}

            .section, .sub-card, .metric-card {{
                background: white;
                color: #111827;
                box-shadow: none;
                break-inside: avoid;
            }}

            .hero {{
                print-color-adjust: exact;
                -webkit-print-color-adjust: exact;
            }}

            .table-wrapper {{ overflow: visible; }}
            table {{ min-width: 0; }}
        }}
    </style>
</head>

<body>
<main class="container">

    <header class="hero">
        <div class="brand">DEVINSPECT / PROJECT ANALYSIS</div>
        <h1>Inspection Dashboard</h1>
        <p class="hero-subtitle">
            Automated project analysis and DevOps inspection
        </p>

        <div class="hero-meta">
            <div><strong>Project:</strong> {project}</div>
            <div><strong>Location:</strong> {project_path}</div>
            <div><strong>Generated:</strong> {safe(generated_at)}</div>
        </div>
    </header>

    <div class="overview-heading">
        <h2>Inspection Overview</h2>
        <span class="generated-label">Static analysis report</span>
    </div>

    <div class="metric-grid">
        {metric_card("Languages", len(languages))}
        {metric_card("Frameworks", len(frameworks))}
        {metric_card("Components", len(components))}
        {metric_card("Security Findings", total_findings)}
        {metric_card("Test Files", total_test_files)}
        {metric_card("CI/CD Pipelines", total_pipelines)}
        {metric_card("Dockerfiles", total_dockerfiles)}
        {metric_card("Kubernetes Manifests", total_k8s_manifests)}
        {metric_card("Terraform Files", total_terraform_files)}
        {metric_card("Ansible Files", total_ansible_files)}
        {metric_card("Helm Charts", total_helm_charts)}
        {metric_card("Git Findings", total_git_findings)}
        {metric_card("Cloud Config Files", total_cloud_files)}
        {metric_card("Cloud Findings", total_cloud_findings)}
        {metric_card("Secret Findings", total_secrets_findings)}
        {metric_card("Vulnerabilities", total_vulnerabilities)}
        {metric_card("Licensed Dependencies", total_license_dependencies)}
        {metric_card("Policy Status", policy_status)}
        {metric_card("Policy Findings", total_policy_findings)}
        {metric_card("Container Images", total_container_images)}
        {metric_card("Images Scanned", total_container_images_scanned)}
        {metric_card("Container Vulnerabilities", total_container_vulnerabilities)}
        {metric_card("Container Scan Status", container_scan_status)}
    </div>

    <section class="section">
        {section_header("PROJECT ANALYSIS", "Project Overview", "INFO")}

        <h3>Languages</h3>
        {render_list(languages)}

        <h3>Frameworks</h3>
        {render_list(frameworks)}

        <h3>Package Managers</h3>
        {render_list(package_managers)}

        <h3>Components</h3>
        {render_list(components)}

        <h3>Configuration Files</h3>
        {render_list(configurations)}
    </section>

    {sections["node_quality"]}
    {sections["dependencies"]}
    {sections["python"]}
    {sections["security"]}
    {sections["tests"]}
    {sections["cicd"]}
    {sections["docker"]}
    {sections["kubernetes"]}
    {sections["terraform"]}
    {sections["ansible"]}
    {sections["helm"]}
    {sections["git"]}
    {sections["cloud"]}
    {sections["secrets"]}
    {sections["vulnerability"]}
    {sections["license"]}
    {sections["policy"]}
    {sections["docker"]}
    {sections["container_images"]}
    {sections["kubernetes"]}
    <footer>
        <strong>DEVINSPECT</strong>
        <p>Automated Project Inspection Platform</p>
        <p>Generated {safe(generated_at)}</p>
    </footer>

</main>
</body>
</html>
"""

    report_path.write_text(html_content, encoding="utf-8")

    return report_path
