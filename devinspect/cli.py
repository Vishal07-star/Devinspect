
import argparse
import sys
from devinspect.engines.vulnerability import inspect_vulnerable_components
from devinspect.engines.license import inspect_license_project
from devinspect.engines.policy import inspect_dependency_policy
from devinspect.detector import detect_project
from devinspect.quality import inspect_node_project
from devinspect.engines.python import inspect_python_project
from devinspect.engines.node_dependencies import inspect_node_dependencies
from devinspect.engines.security import inspect_security
from devinspect.engines.test_engine import inspect_test_project
from devinspect.engines.cicd import inspect_cicd
from devinspect.engines.docker import inspect_docker
from devinspect.engines.kubernetes import inspect_kubernetes_project
from devinspect.engines.terraform import inspect_terraform_project
from devinspect.engines.ansible import inspect_ansible_project
from devinspect.engines.helm import inspect_helm_project
from devinspect.engines.git import inspect_git_project
from devinspect.engines.cloud import inspect_cloud_project
from devinspect.engines.secrets import inspect_secrets_project
from devinspect.engines.container_scanner import inspect_container_images
from devinspect.engines.sbom import (
    inspect_sbom_project,
    save_sbom_report,
)
from devinspect.reporter import save_json_report, save_html_report


def print_project_info(result):
    print("\n========== DevInspect ==========")
    print(f"Project: {result['project']}")
    print(f"Path: {result['path']}")

    sections = [
        ("Languages", "languages"),
        ("Frameworks", "frameworks"),
        ("Package Managers", "package_managers"),
        ("Components", "components"),
        ("Configuration Files", "configuration_files"),
    ]

    for section, key in sections:
        print(f"\n{section}:")

        if not result[key]:
            print("  None detected.")
            continue

        for item in result[key]:
            print(f"  - {item}")


def print_node_quality(quality):
    print("\n========== Node.js Quality Inspection ==========")
    print(f"Packages inspected: {quality['packages_inspected']}")

    for package in quality["packages"]:
        print(f"\nPackage: {package['name']}")
        print(f"Directory: {package['directory']}")
        print(f"Package manager: {package['package_manager']}")
        print(f"Dependencies declared: {package['dependency_count']}")
        print(f"node_modules present: {package['node_modules_present']}")

        if not package["checks"]:
            print("  No quality scripts detected.")

        for check in package["checks"]:
            print(f"  {check['type'].upper()}: {check['command']}")

            if check["tool_installed"] is True:
                print(f"    Tool: {check['tool']} (available)")
            elif check["tool_installed"] is False:
                print(f"    Tool: {check['tool']} (missing)")
            else:
                print("    Tool availability: not checked")


def print_node_dependency_integrity(integrity):
    print("\n========== Node.js Dependency Integrity ==========")
    print(f"Packages inspected: {integrity['packages_inspected']}")

    for package in integrity["packages"]:
        print(f"\nPackage: {package['name']}")
        print(f"Directory: {package['directory']}")
        print(f"Dependencies: {package['dependency_count']}")

        if not package["findings"]:
            print("  No dependencies declared.")
            continue

        for finding in package["findings"]:
            print(f"  {finding['name']}: {finding['status']}")

        print("  Summary:")

        for status, count in sorted(package["summary"].items()):
            print(f"    {status}: {count}")


def print_python_quality(quality):
    print("\n========== Python Quality Inspection ==========")
    print(f"Dependencies detected: {quality['dependency_count']}")
    print(f"Virtual environment: {quality['virtual_environment_present']}")

    print("\nDependencies:")

    if not quality["dependencies_detected"]:
        print("  No dependencies detected.")

    for dependency in quality["dependencies_detected"]:
        print(f"  - {dependency}")

    print("\nConfigured tools:")

    if not quality["tools"]:
        print("  No configured quality tools detected.")

    for tool in quality["tools"]:
        print(f"  {tool['name']}: {tool['status']}")


def print_security_results(security):
    print("\n========== Security Inspection ==========")
    print(f"Files scanned: {security['files_scanned']}")
    print(f"Findings: {security['findings_count']}")

    print("\nSeverity Summary:")

    for severity, count in security["summary"].items():
        print(f"  {severity.upper()}: {count}")

    print("\nSecurity Findings:")

    if not security["findings"]:
        print("  No potential security issues detected.")
        return

    for finding in security["findings"]:
        location = finding["file"]

        if finding["line"] is not None:
            location += f":{finding['line']}"

        print(f"  [{finding['severity'].upper()}] {location}")
        print(f"    Rule: {finding['rule']}")
        print(f"    {finding['message']}")


def print_test_results(test_results):
    print("\n========== Test Inspection ==========")
    print(f"Test files detected: {test_results['test_files_count']}")

    print("\nTesting Frameworks:")

    if not test_results["frameworks"]:
        print("  No testing frameworks detected.")

    for framework in test_results["frameworks"]:
        status = "available" if framework["installed"] else "not available"
        print(f"  {framework['name']}: {status}")

    print("\nTest Scripts:")

    if not test_results["test_scripts"]:
        print("  No test scripts detected.")

    for script in test_results["test_scripts"]:
        print(
            f"  {script['package']} - "
            f"{script['script']}: {script['command']}"
        )

    print("\nTest Configuration Files:")

    if not test_results["configuration_files"]:
        print("  None detected.")

    for config in test_results["configuration_files"]:
        print(f"  - {config}")

    print("\nCoverage Configuration:")

    if not test_results["coverage_configuration_files"]:
        print("  None detected.")

    for config in test_results["coverage_configuration_files"]:
        print(f"  - {config}")

    print("\nDetected Test Files:")

    if not test_results["test_files"]:
        print("  No test files detected.")

    for test_file in test_results["test_files"]:
        print(f"  - {test_file}")


def print_cicd_results(cicd):
    print("\n========== CI/CD Inspection ==========")
    print(f"Pipelines detected: {cicd['pipelines_detected']}")

    if not cicd["pipelines"]:
        print("No CI/CD pipeline configurations detected.")
        return

    print("\nCI/CD Providers:")

    for provider in cicd["providers"]:
        print(f"  - {provider}")

    print(
        "\nDeployment configurations detected: "
        f"{cicd['deployment_configurations_detected']}"
    )

    for pipeline in cicd["pipelines"]:
        print("\n----------------------------------")
        print(f"Provider: {pipeline['provider']}")
        print(f"Configuration: {pipeline['configuration_file']}")

        print("Triggers:")

        if pipeline["triggers"]:
            for trigger in pipeline["triggers"]:
                print(f"  - {trigger}")
        else:
            print("  No triggers detected.")

        print("Jobs / Stages:")

        if pipeline["jobs"]:
            for job in pipeline["jobs"]:
                print(f"  - {job}")
        else:
            print("  No jobs or stages detected.")

        print(
            f"Deployment detected: "
            f"{'Yes' if pipeline['deployment_detected'] else 'No'}"
        )


def print_docker_results(docker):
    print("\n========== Docker Inspection ==========")

    print(f"Dockerfiles detected: {docker['dockerfiles_detected']}")
    print(f"Compose files detected: {docker['compose_files_detected']}")
    print(
        f"Dockerignore files detected: "
        f"{docker['dockerignore_files_detected']}"
    )

    print("\nSeverity Summary:")

    for severity, count in docker["summary"].items():
        print(f"  {severity.capitalize()}: {count}")

    if docker["dockerfiles"]:
        print("\nDockerfiles:")

        for file in docker["dockerfiles"]:
            print(f"\nFile: {file['file']}")
            print(f"Base images: {', '.join(file['base_images']) or 'None'}")
            print(f"Exposed ports: {', '.join(file['exposed_ports']) or 'None'}")

    if docker["compose_files"]:
        print("\nCompose Files:")

        for file in docker["compose_files"]:
            print(f"\nFile: {file['file']}")
            print(f"Services: {', '.join(file['services']) or 'None'}")

    if docker["findings"]:
        print("\nDocker Findings:")

        for finding in docker["findings"]:
            print(
                f"[{finding['severity'].upper()}] "
                f"{finding['rule']}: {finding['message']}"
            )
            print(f"File: {finding['file']}")
    else:
        print("\nNo Docker findings detected.")


def print_kubernetes_results(kubernetes):
    print("\n========== Kubernetes Inspection ==========")

    print(f"Manifests detected: {kubernetes['manifests_detected']}")
    print(f"Resources detected: {kubernetes['resources_detected']}")
    print(f"Findings: {kubernetes['findings_count']}")

    print("\nResource Types:")

    if not kubernetes["resource_types"]:
        print("  No Kubernetes resources detected.")

    for resource, count in kubernetes["resource_types"].items():
        print(f"  {resource}: {count}")

    print("\nSeverity Summary:")

    for severity, count in kubernetes["severity_summary"].items():
        print(f"  {severity}: {count}")

    print("\nKubernetes Findings:")

    if not kubernetes["findings"]:
        print("  No Kubernetes findings detected.")
        return

    for finding in kubernetes["findings"]:
        print(
            f"  [{finding['severity'].upper()}] "
            f"{finding['file']}:{finding['line']}"
        )
        print(f"    Rule: {finding['rule']}")
        print(f"    {finding['message']}")


def print_terraform_results(terraform):
    print("\n========== Terraform Inspection ==========")

    print(f"Terraform files detected: {terraform['tf_files_detected']}")
    print(f"TFVars files detected: {terraform['tfvars_files_detected']}")
    print(f"Total files detected: {terraform['files_detected']}")

    print("\nTerraform Components:")
    print(f"  Providers: {terraform['providers_detected']}")
    print(f"  Resources: {terraform['resources_detected']}")
    print(f"  Data Sources: {terraform['data_sources_detected']}")
    print(f"  Variables: {terraform['variables_detected']}")
    print(f"  Outputs: {terraform['outputs_detected']}")
    print(f"  Modules: {terraform['modules_detected']}")
    print(f"  Terraform Blocks: {terraform['terraform_blocks_detected']}")

    print("\nSeverity Summary:")

    for severity, count in terraform["summary"].items():
        print(f"  {severity.capitalize()}: {count}")

    print("\nTerraform Files:")

    if not terraform["files"]:
        print("  No Terraform files detected.")
    else:
        for file in terraform["files"]:
            print(f"\n  File: {file['file']}")
            print(f"  Type: {file['type']}")
            print(f"  Providers: {file['providers']}")
            print(f"  Resources: {file['resources']}")
            print(f"  Data Sources: {file['data_sources']}")
            print(f"  Variables: {file['variables']}")
            print(f"  Outputs: {file['outputs']}")
            print(f"  Modules: {file['modules']}")

    print("\nTerraform Findings:")

    if not terraform["findings"]:
        print("  No Terraform findings detected.")
        return

    for finding in terraform["findings"]:
        location = finding["file"]

        if finding["line"] is not None:
            location += f":{finding['line']}"

        print(f"  [{finding['severity'].upper()}] {location}")
        print(f"    Rule: {finding['rule']}")
        print(f"    {finding['message']}")


def print_ansible_results(ansible):
    print("\n========== Ansible Inspection ==========")

    print(f"Files detected: {ansible['files_detected']}")
    print(f"Playbooks detected: {ansible['playbooks_detected']}")
    print(f"Inventory files detected: {ansible['inventory_files_detected']}")
    print(f"Role files detected: {ansible['role_files_detected']}")
    print(f"Task files detected: {ansible['task_files_detected']}")
    print(f"Configuration files detected: {ansible['config_files_detected']}")
    print(f"Role directories detected: {ansible['role_directories_detected']}")

    print("\nAnsible Components:")
    print(f"  Tasks: {ansible['tasks_detected']}")
    print(f"  Handlers: {ansible['handlers_detected']}")
    print(f"  Variables: {ansible['variables_detected']}")

    print("\nSeverity Summary:")

    for severity, count in ansible["summary"].items():
        print(f"  {severity.capitalize()}: {count}")

    print("\nAnsible Files:")

    if not ansible["files"]:
        print("  No Ansible files detected.")
    else:
        for file in ansible["files"]:
            print(f"\n  File: {file['file']}")
            print(f"  Type: {file['type']}")
            print(f"  Tasks: {file['tasks']}")
            print(f"  Handlers: {file['handlers']}")
            print(f"  Variables: {file['variables']}")

    print("\nAnsible Findings:")

    if not ansible["findings"]:
        print("  No Ansible findings detected.")
        return

    for finding in ansible["findings"]:
        location = finding["file"]

        if finding["line"] is not None:
            location += f":{finding['line']}"

        print(f"  [{finding['severity'].upper()}] {location}")
        print(f"    Rule: {finding['rule']}")
        print(f"    {finding['message']}")


def print_helm_results(helm):
    print("\n========== Helm Inspection ==========")

    print(f"Charts detected: {helm['charts_detected']}")
    print(f"Values files detected: {helm['values_files_detected']}")
    print(f"Template files detected: {helm['template_files_detected']}")
    print(f"Findings: {helm['findings_count']}")

    print("\nSeverity Summary:")

    for severity, count in helm["severity_summary"].items():
        print(f"  {severity}: {count}")

    print("\nHelm Charts:")

    if not helm["charts"]:
        print("  No Helm charts detected.")
    else:
        for chart in helm["charts"]:
            print(f"\n  Chart: {chart['name']}")
            print(f"  Directory: {chart['directory']}")
            print(f"  Chart file: {chart['chart_file']}")
            print(
                f"  Values files: "
                f"{', '.join(chart['values_files']) or 'None'}"
            )
            print(
                f"  Template files: "
                f"{', '.join(chart['template_files']) or 'None'}"
            )

    print("\nHelm Findings:")

    if not helm["findings"]:
        print("  No Helm findings detected.")
        return

    for finding in helm["findings"]:
        location = finding["file"]

        if finding.get("line") is not None:
            location += f":{finding['line']}"

        print(f"  [{finding['severity'].upper()}] {location}")
        print(f"    Rule: {finding['rule']}")
        print(f"    {finding['message']}")


def print_git_results(git):
    print("\n========== Git Inspection ==========")

    print(f"Git available: {git['git_available']}")
    print(f"Repository detected: {git['repository_detected']}")

    if not git["repository_detected"]:
        print("  No Git repository detected.")
        return

    print(f"Branch: {git['branch'] or 'Unknown'}")
    print(f"Tracked files: {git['tracked_files_count']}")
    print(f"Large files: {git['large_files_count']}")
    print(f"Sensitive tracked files: {git['sensitive_files_count']}")
    print(f"Changed files: {git['changed_files_count']}")

    if git["working_tree_clean"] is None:
        print("Working tree status: Unknown")
    elif git["working_tree_clean"]:
        print("Working tree status: Clean")
    else:
        print("Working tree status: Dirty")

    print("\nRepository Configuration:")
    print(f"  .gitignore present: {git['gitignore_present']}")
    print(f"  README present: {git['readme_present']}")
    print(f"  LICENSE present: {git['license_present']}")

    print("\nSeverity Summary:")

    for severity, count in git["summary"].items():
        print(f"  {severity.capitalize()}: {count}")

    print("\nLarge Files:")

    if not git["large_files"]:
        print("  No large tracked files detected.")

    for file in git["large_files"]:
        print(f"  {file['file']} - {file['size_mb']} MB")

    print("\nSensitive Tracked Files:")

    if not git["sensitive_files"]:
        print("  No sensitive tracked files detected.")

    for file in git["sensitive_files"]:
        print(f"  - {file}")

    print("\nGit Findings:")

    if not git["findings"]:
        print("  No Git findings detected.")
        return

    for finding in git["findings"]:
        print(f"  [{finding['severity'].upper()}] {finding['file']}")
        print(f"    Rule: {finding['rule']}")
        print(f"    {finding['message']}")


def print_cloud_results(cloud):
    print("\n========== Cloud Configuration Inspection ==========")

    print(f"Cloud files scanned: {cloud['files_scanned']}")
    print(f"AWS files detected: {cloud['aws_files']}")
    print(f"Azure files detected: {cloud['azure_files']}")
    print(f"GCP files detected: {cloud['gcp_files']}")
    print(f"Findings: {cloud['findings_count']}")

    print("\nSeverity Summary:")

    for severity, count in cloud["summary"].items():
        print(f"  {severity.upper()}: {count}")

    print("\nCloud Findings:")

    if not cloud["findings"]:
        print("  No cloud configuration findings detected.")
        return

    for finding in cloud["findings"]:
        location = finding["file"]

        if finding.get("line") is not None:
            location += f":{finding['line']}"

        print(
            f"  [{finding['severity'].upper()}] "
            f"{location}"
        )
        print(f"    Rule: {finding['rule']}")
        print(f"    {finding['message']}")


def print_secrets_results(secrets):
    print("\n========== Secrets & Credential Detection ==========")

    print(f"Files scanned: {secrets['files_scanned']}")
    print(f"Files containing findings: {len(secrets['files'])}")
    print(f"Findings: {secrets['findings_count']}")

    print("\nSeverity Summary:")

    for severity, count in secrets["summary"].items():
        print(f"  {severity.upper()}: {count}")

    print("\nSecret Detection Findings:")

    if not secrets["findings"]:
        print("  No potential exposed secrets detected.")
        return

    for finding in secrets["findings"]:
        location = finding["file"]

        if finding.get("line") is not None:
            location += f":{finding['line']}"

        print(
            f"  [{finding['severity'].upper()}] "
            f"{location}"
        )
        print(f"    Rule: {finding['id']}")
        print(f"    {finding['name']}")
        print(f"    {finding['description']}")
        print(f"    Recommendation: {finding['recommendation']}")



def print_sbom_results(sbom):
    print("\n" + "=" * 60)
    print("SBOM GENERATION")
    print("=" * 60)

    print(f"Dependency files scanned: {sbom.get('files_scanned', 0)}")
    print(f"Total components: {sbom.get('components_count', 0)}")
    print(f"Python components: {sbom.get('python_components', 0)}")
    print(f"Node.js components: {sbom.get('node_components', 0)}")

    print("\nDetected Components:")

    components = sbom.get("components", [])

    if not components:
        print("No supported dependency components detected.")

    for component in components:
        print(
            f"- {component.get('name', 'Unknown')} "
            f"({component.get('version', 'Unknown')})"
        )

    print("\nSBOM format: CycloneDX")
    print("Specification version: 1.5")


def print_vulnerability_results(vulnerability):
    print("\n" + "=" * 60)
    print("VULNERABILITY & DEPENDENCY RISK ANALYSIS")
    print("=" * 60)

    print(
        f"Components checked: "
        f"{vulnerability.get('components_checked', 0)}"
    )

    print(
        f"Vulnerabilities found: "
        f"{vulnerability.get('vulnerabilities_found', 0)}"
    )

    findings = vulnerability.get("findings", [])

    if not findings:
        print("\nNo known vulnerabilities detected.")
        return

    print("\nDetected Vulnerabilities:")

    for finding in findings:
        print(
            f"\n[{finding.get('severity', 'unknown').upper()}] "
            f"{finding.get('id', 'UNKNOWN')}"
        )

        print(
            f"Package: {finding.get('package', 'Unknown')} "
            f"({finding.get('version', 'Unknown')})"
        )

        print(f"Ecosystem: {finding.get('ecosystem', 'Unknown')}")
        print(f"Summary: {finding.get('summary', 'No description')}")

        aliases = finding.get("aliases", [])

        if aliases:
            print(f"Aliases: {', '.join(aliases)}")

        for reference in finding.get("references", []):
            print(f"Reference: {reference}")

def print_policy_results(policy):
    print("\n" + "=" * 60)
    print("DEPENDENCY POLICY ENFORCEMENT")
    print("=" * 60)

    print(f"Policy status: {policy.get('status', 'UNKNOWN')}")
    print(f"Total findings: {policy.get('findings_count', 0)}")
    print(f"Blocked findings: {policy.get('blocked_count', 0)}")
    print(f"Warnings: {policy.get('warnings_count', 0)}")

    findings = policy.get("findings", [])

    if not findings:
        print("\nNo dependency policy violations detected.")
        return

    print("\nPolicy Findings:")

    for finding in findings:
        action = finding.get("action", "unknown").upper()
        finding_type = finding.get("type", "unknown")
        message = finding.get("message", "No description")
        print(f"\n[{action}] {finding_type}: {message}")

        details = finding.get("details", {})
        if details:
            package = details.get("package") or details.get("project")
            if package:
                print(f"  Package/Project: {package}")

            if details.get("version"):
                print(f"  Version: {details['version']}")

            if details.get("license"):
                print(f"  License: {details['license']}")

            if details.get("id"):
                print(f"  Vulnerability: {details['id']}")

def main():
    parser = argparse.ArgumentParser(
        description="DevInspect - Automated project inspection"
    )

    parser.add_argument(
        "path",
        help="Path to the project you want to inspect",
    )

    parser.add_argument(
        "--fail-on-policy",
        action="store_true",
        help="Exit with status 1 when dependency policy evaluation fails",
    )

    args = parser.parse_args()

    try:
        result = detect_project(args.path)
        languages = result["languages"]

        if any(
            language in languages
            for language in ["JavaScript", "TypeScript"]
        ):
            result["quality_inspection"] = inspect_node_project(result["path"])
            result["dependency_integrity"] = inspect_node_dependencies(
                result["path"]
            )

        if "Python" in languages:
            result["python_quality_inspection"] = inspect_python_project(
                result["path"]
            )

        result["security_inspection"] = inspect_security(result["path"])
        result["test_inspection"] = inspect_test_project(result["path"])
        result["cicd_inspection"] = inspect_cicd(result["path"])
        result["docker_inspection"] = inspect_docker(result["path"])
        result["kubernetes_inspection"] = inspect_kubernetes_project(
            result["path"]
        )
        result["terraform_inspection"] = inspect_terraform_project(
            result["path"]
        )
        result["ansible_inspection"] = inspect_ansible_project(
            result["path"]
        )
        result["helm_inspection"] = inspect_helm_project(result["path"])
        result["git_inspection"] = inspect_git_project(result["path"])
        result["cloud_inspection"] = inspect_cloud_project(result["path"])
        result["secrets_inspection"] = inspect_secrets_project(result["path"])
        result["sbom_inspection"] = inspect_sbom_project(result["path"])
        result["vulnerability_inspection"] = inspect_vulnerable_components(
            result["path"]
        )
        result["license_inspection"] = inspect_license_project(
            result["path"]
        )
        result["dependency_policy"] = inspect_dependency_policy(
            result["path"],
            vulnerability_result=result["vulnerability_inspection"],
            license_result=result["license_inspection"],
        )
        result["container_image_inspection"] = inspect_container_images(result["path"])
        
        json_report = save_json_report(result)
        sbom_report = save_sbom_report(result["sbom_inspection"])
        html_report = save_html_report(result)

        print_project_info(result)

        if "quality_inspection" in result:
            print_node_quality(result["quality_inspection"])

        if "dependency_integrity" in result:
            print_node_dependency_integrity(
                result["dependency_integrity"]
            )

        if "python_quality_inspection" in result:
            print_python_quality(result["python_quality_inspection"])

        print_security_results(result["security_inspection"])
        print_test_results(result["test_inspection"])
        print_cicd_results(result["cicd_inspection"])
        print_docker_results(result["docker_inspection"])
        print_kubernetes_results(result["kubernetes_inspection"])
        print_terraform_results(result["terraform_inspection"])
        print_ansible_results(result["ansible_inspection"])
        print_helm_results(result["helm_inspection"])
        print_git_results(result["git_inspection"])
        print_cloud_results(result["cloud_inspection"])
        print_secrets_results(result["secrets_inspection"])
        print_sbom_results(result["sbom_inspection"])
        print_vulnerability_results(result["vulnerability_inspection"])
        print_policy_results(result["dependency_policy"])
        print("\n========== Reports Generated ==========")
        print(f"JSON Report: {json_report.resolve()}")
        print(f"SBOM Report: {sbom_report.resolve()}")
        print(f"HTML Report: {html_report.resolve()}")

        print("\n========== Inspection Complete ==========")

        if args.fail_on_policy and result["dependency_policy"]["status"] == "FAIL":
            print(
                "Dependency policy failed. Exiting with status 1.",
                file=sys.stderr,
            )
            sys.exit(1)

    except (ValueError, OSError) as error:
        print(f"Inspection failed: {error}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
