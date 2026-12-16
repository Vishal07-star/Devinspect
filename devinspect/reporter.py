
import json
from html import escape
from pathlib import Path


REPORT_DIR = Path("reports")


def save_json_report(result):
    """Generate a JSON inspection report."""

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    report_path = REPORT_DIR / "inspection-report.json"

    report_path.write_text(
        json.dumps(result, indent=4),
        encoding="utf-8",
    )

    return report_path


def render_list(items):
    """Render a list of values as HTML."""

    if not items:
        return "<p>None detected.</p>"

    elements = "".join(
        f"<li>{escape(str(item))}</li>"
        for item in items
    )

    return f"<ul>{elements}</ul>"


def status_badge(status):
    """Return a styled status label."""

    colors = {
        "valid": "#15803d",
        "missing": "#dc2626",
        "incomplete": "#d97706",
        "invalid_metadata": "#d97706",
        "lockfile_entry_missing": "#d97706",
        "version_mismatch": "#ea580c",
        "project": "#2563eb",
        "system": "#15803d",
        "unknown": "#64748b",
    }

    color = colors.get(status, "#64748b")

    return (
        f'<span class="badge" style="background:{color}">'
        f'{escape(str(status))}</span>'
    )


def severity_badge(severity):
    """Return a styled security severity label."""

    colors = {
        "critical": "#991b1b",
        "high": "#dc2626",
        "medium": "#d97706",
        "low": "#2563eb",
    }

    color = colors.get(str(severity).lower(), "#64748b")

    return (
        f'<span class="badge" style="background:{color}">'
        f'{escape(str(severity).upper())}</span>'
    )


def render_node_quality(quality):
    """Render Node.js quality inspection results."""

    if not quality:
        return ""

    sections = []

    for package in quality["packages"]:
        checks = []

        for check in package["checks"]:
            installed = check["tool_installed"]

            if installed is True:
                status = status_badge("valid")
            elif installed is False:
                status = status_badge("missing")
            else:
                status = status_badge("unknown")

            checks.append(f"""
                <tr>
                    <td>{escape(str(check['type']).upper())}</td>
                    <td>{escape(str(check['command']))}</td>
                    <td>{escape(str(check['tool'] or 'Unknown'))}</td>
                    <td>{status}</td>
                </tr>
            """)

        if checks:
            check_table = f"""
                <table>
                    <thead>
                        <tr>
                            <th>Type</th>
                            <th>Command</th>
                            <th>Tool</th>
                            <th>Status</th>
                        </tr>
                    </thead>
                    <tbody>
                        {''.join(checks)}
                    </tbody>
                </table>
            """
        else:
            check_table = "<p>No quality scripts detected.</p>"

        sections.append(f"""
            <div class="package">
                <h3>{escape(str(package['name']))}</h3>
                <p>Directory: {escape(str(package['directory']))}</p>
                <p>Package manager:
                    {escape(str(package['package_manager']))}</p>
                <p>Dependencies declared:
                    {package['dependency_count']}</p>
                <p>node_modules present:
                    {package['node_modules_present']}</p>
                {check_table}
            </div>
        """)

    return f"""
        <section>
            <h2>Node.js Quality Inspection</h2>
            <p>Packages inspected:
                {quality['packages_inspected']}</p>
            {''.join(sections)}
        </section>
    """


def render_dependency_integrity(integrity):
    """Render Node.js dependency integrity findings."""

    if not integrity:
        return ""

    sections = []

    for package in integrity["packages"]:
        findings = package["findings"]
        summary = package["summary"]

        rows = []

        for finding in findings:
            rows.append(f"""
                <tr>
                    <td>{escape(str(finding['name']))}</td>
                    <td>{escape(str(finding['requested_version']))}</td>
                    <td>{escape(str(finding['installed_version'] or 'Not installed'))}</td>
                    <td>{status_badge(finding['status'])}</td>
                </tr>
            """)

        summary_items = "".join(
            f"<li>{status_badge(status)} {count}</li>"
            for status, count in sorted(summary.items())
        )

        if rows:
            table = f"""
                <table>
                    <thead>
                        <tr>
                            <th>Dependency</th>
                            <th>Requested</th>
                            <th>Installed</th>
                            <th>Status</th>
                        </tr>
                    </thead>
                    <tbody>
                        {''.join(rows)}
                    </tbody>
                </table>
            """
        else:
            table = "<p>No dependencies declared.</p>"

        sections.append(f"""
            <div class="package">
                <h3>{escape(str(package['name']))}</h3>
                <p>Directory: {escape(str(package['directory']))}</p>
                <p>Total dependencies: {package['dependency_count']}</p>

                <h4>Dependency Summary</h4>
                <ul>{summary_items}</ul>

                <h4>Dependency Details</h4>
                {table}
            </div>
        """)

    return f"""
        <section>
            <h2>Node.js Dependency Integrity</h2>
            <p>Packages inspected:
                {integrity['packages_inspected']}</p>
            {''.join(sections)}
        </section>
    """


def render_python_quality(quality):
    """Render Python quality inspection results."""

    if not quality:
        return ""

    tools = []

    for tool in quality["tools"]:
        tools.append(f"""
            <tr>
                <td>{escape(str(tool['name']))}</td>
                <td>{status_badge(tool['status'])}</td>
            </tr>
        """)

    if tools:
        tool_table = f"""
            <table>
                <thead>
                    <tr>
                        <th>Tool</th>
                        <th>Status</th>
                    </tr>
                </thead>
                <tbody>
                    {''.join(tools)}
                </tbody>
            </table>
        """
    else:
        tool_table = "<p>No configured quality tools detected.</p>"

    return f"""
        <section>
            <h2>Python Quality Inspection</h2>

            <p>Dependencies detected:
                {quality['dependency_count']}</p>

            <p>Virtual environment:
                {quality['virtual_environment_present']}</p>

            <h3>Dependencies</h3>
            {render_list(quality['dependencies_detected'])}

            <h3>Configured Tools</h3>
            {tool_table}
        </section>
    """


def render_security(security):
    """Render security inspection results."""

    if not security:
        return ""

    summary = security.get("summary", {})

    severities = [
        "critical",
        "high",
        "medium",
        "low",
    ]

    summary_cards = []

    for severity in severities:
        count = summary.get(severity, 0)

        summary_cards.append(f"""
            <div class="security-card">
                {severity_badge(severity)}
                <h3>{count}</h3>
                <p>{severity.capitalize()} Findings</p>
            </div>
        """)

    findings = security.get("findings", [])
    rows = []

    for finding in findings:
        line = finding.get("line")
        location = escape(str(finding["file"]))

        if line is not None:
            location += f":{escape(str(line))}"

        rows.append(f"""
            <tr>
                <td>{location}</td>
                <td>{escape(str(finding['rule']))}</td>
                <td>{severity_badge(finding['severity'])}</td>
                <td>{escape(str(finding['message']))}</td>
            </tr>
        """)

    if rows:
        findings_table = f"""
            <table>
                <thead>
                    <tr>
                        <th>File / Location</th>
                        <th>Security Rule</th>
                        <th>Severity</th>
                        <th>Description</th>
                    </tr>
                </thead>
                <tbody>
                    {''.join(rows)}
                </tbody>
            </table>
        """
    else:
        findings_table = """
            <p class="success-message">
                No potential security issues detected.
            </p>
        """

    return f"""
        <section>
            <h2>Security Inspection</h2>

            <div class="security-summary">
                <div class="security-card">
                    <h3>{security.get('files_scanned', 0)}</h3>
                    <p>Files Scanned</p>
                </div>

                <div class="security-card">
                    <h3>{security.get('findings_count', 0)}</h3>
                    <p>Total Findings</p>
                </div>

                {''.join(summary_cards)}
            </div>

            <h3>Security Findings</h3>
            {findings_table}

            <p class="report-note">
                Security findings are based on static pattern matching.
                Review each finding before taking action.
            </p>
        </section>
    """


def render_test_inspection(test_results):
    """Render static test inspection results."""

    if not test_results:
        return ""

    frameworks = []

    for framework in test_results.get("frameworks", []):
        installed = framework.get("installed")

        if installed is True:
            status = status_badge("valid")
        elif installed is False:
            status = status_badge("missing")
        else:
            status = status_badge("unknown")

        frameworks.append(f"""
            <tr>
                <td>{escape(str(framework['name']))}</td>
                <td>{status}</td>
            </tr>
        """)

    if frameworks:
        framework_table = f"""
            <table>
                <thead>
                    <tr>
                        <th>Testing Framework</th>
                        <th>Availability</th>
                    </tr>
                </thead>
                <tbody>
                    {''.join(frameworks)}
                </tbody>
            </table>
        """
    else:
        framework_table = "<p>No testing frameworks detected.</p>"

    scripts = []

    for script in test_results.get("test_scripts", []):
        scripts.append(f"""
            <tr>
                <td>{escape(str(script['package']))}</td>
                <td>{escape(str(script['script']))}</td>
                <td>{escape(str(script['command']))}</td>
            </tr>
        """)

    if scripts:
        script_table = f"""
            <table>
                <thead>
                    <tr>
                        <th>Package</th>
                        <th>Script</th>
                        <th>Command</th>
                    </tr>
                </thead>
                <tbody>
                    {''.join(scripts)}
                </tbody>
            </table>
        """
    else:
        script_table = "<p>No test scripts detected.</p>"

    test_files = test_results.get("test_files", [])
    test_file_list = render_list(test_files)

    config_files = test_results.get("configuration_files", [])
    config_list = render_list(config_files)

    coverage_files = test_results.get(
        "coverage_configuration_files",
        [],
    )
    coverage_list = render_list(coverage_files)

    return f"""
        <section>
            <h2>Test Inspection</h2>

            <div class="test-summary">
                <div class="test-card">
                    <h3>{test_results.get('test_files_count', 0)}</h3>
                    <p>Test Files Detected</p>
                </div>

                <div class="test-card">
                    <h3>{len(test_results.get('frameworks', []))}</h3>
                    <p>Testing Frameworks</p>
                </div>

                <div class="test-card">
                    <h3>{len(test_results.get('test_scripts', []))}</h3>
                    <p>Test Scripts</p>
                </div>
            </div>

            <h3>Testing Frameworks</h3>
            {framework_table}

            <h3>Test Scripts</h3>
            {script_table}

            <h3>Test Configuration Files</h3>
            {config_list}

            <h3>Coverage Configuration Files</h3>
            {coverage_list}

            <h3>Detected Test Files</h3>
            {test_file_list}

            <p class="report-note">
                This section reports static test discovery and configuration.
                It does not indicate that the tests have been executed.
            </p>
        </section>
    """


def save_html_report(result):
    """Generate a complete HTML inspection report."""

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    report_path = REPORT_DIR / "inspection-report.html"

    project = escape(str(result["project"]))
    project_path = escape(str(result["path"]))

    languages = render_list(result["languages"])
    frameworks = render_list(result["frameworks"])
    package_managers = render_list(result["package_managers"])
    components = render_list(result["components"])
    configurations = render_list(result["configuration_files"])

    node_quality = render_node_quality(
        result.get("quality_inspection")
    )

    dependency_integrity = render_dependency_integrity(
        result.get("dependency_integrity")
    )

    python_quality = render_python_quality(
        result.get("python_quality_inspection")
    )

    security = render_security(
        result.get("security_inspection")
    )

    test_inspection = render_test_inspection(
        result.get("test_inspection")
    )

    html_content = f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport"
              content="width=device-width, initial-scale=1.0">

        <title>DevInspect Report - {project}</title>

        <style>
            * {{
                box-sizing: border-box;
            }}

            body {{
                margin: 0;
                padding: 30px;
                background: #f1f5f9;
                color: #1e293b;
                font-family: Arial, sans-serif;
            }}

            .container {{
                max-width: 1100px;
                margin: auto;
            }}

            header {{
                padding: 30px;
                background: #0f172a;
                color: white;
                border-radius: 12px;
                margin-bottom: 25px;
            }}

            header h1 {{
                margin-top: 0;
            }}

            header h2 {{
                color: white;
                border: none;
            }}

            section {{
                background: white;
                padding: 25px;
                margin-bottom: 25px;
                border-radius: 12px;
                box-shadow: 0 2px 8px rgba(0,0,0,0.05);
                overflow-x: auto;
            }}

            section h2 {{
                color: #2563eb;
                border-bottom: 1px solid #e2e8f0;
                padding-bottom: 12px;
            }}

            h3 {{
                margin-top: 25px;
            }}

            .package {{
                padding: 15px;
                margin-top: 20px;
                border: 1px solid #e2e8f0;
                border-radius: 8px;
            }}

            table {{
                width: 100%;
                border-collapse: collapse;
                margin-top: 15px;
                min-width: 550px;
            }}

            th, td {{
                text-align: left;
                padding: 12px;
                border-bottom: 1px solid #e2e8f0;
                overflow-wrap: anywhere;
            }}

            th {{
                background: #f8fafc;
            }}

            ul {{
                line-height: 1.8;
                overflow-wrap: anywhere;
            }}

            .badge {{
                display: inline-block;
                padding: 5px 10px;
                color: white;
                border-radius: 20px;
                font-size: 12px;
                font-weight: bold;
            }}

            .security-summary,
            .test-summary {{
                display: grid;
                grid-template-columns: repeat(
                    auto-fit,
                    minmax(140px, 1fr)
                );
                gap: 15px;
                margin: 20px 0;
            }}

            .security-card,
            .test-card {{
                padding: 15px;
                background: #f8fafc;
                border: 1px solid #e2e8f0;
                border-radius: 8px;
                text-align: center;
            }}

            .security-card h3,
            .test-card h3 {{
                font-size: 28px;
                margin: 12px 0 5px;
            }}

            .security-card p,
            .test-card p {{
                color: #64748b;
                font-size: 13px;
            }}

            .success-message {{
                padding: 15px;
                background: #f0fdf4;
                color: #166534;
                border-radius: 8px;
            }}

            .report-note {{
                margin-top: 20px;
                color: #64748b;
                font-size: 13px;
            }}

            footer {{
                text-align: center;
                color: #64748b;
                padding: 20px;
            }}

            @media(max-width: 600px) {{
                body {{
                    padding: 12px;
                }}

                section, header {{
                    padding: 18px;
                }}
            }}
        </style>
    </head>

    <body>
        <div class="container">

            <header>
                <h1>DevInspect</h1>
                <h2>Project Inspection Report</h2>
                <p>Project: {project}</p>
                <p>Path: {project_path}</p>
            </header>

            <section>
                <h2>Project Overview</h2>

                <h3>Languages</h3>
                {languages}

                <h3>Frameworks</h3>
                {frameworks}

                <h3>Package Managers</h3>
                {package_managers}

                <h3>Components</h3>
                {components}

                <h3>Configuration Files</h3>
                {configurations}
            </section>

            {node_quality}

            {dependency_integrity}

            {python_quality}

            {security}

            {test_inspection}

            <footer>
                Generated by DevInspect
            </footer>

        </div>
    </body>
    </html>
    """

    report_path.write_text(
        html_content,
        encoding="utf-8",
    )

    return report_path
