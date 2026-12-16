
import argparse
import sys

from devinspect.detector import detect_project
from devinspect.quality import inspect_node_project
from devinspect.engines.python import inspect_python_project
from devinspect.engines.node_dependencies import (
    inspect_node_dependencies,
)
from devinspect.engines.security import inspect_security
from devinspect.engines.test_engine import inspect_test_project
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
            print(
                f"  {check['type'].upper()}: "
                f"{check['command']}"
            )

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
            print(
                f"  {finding['name']}: "
                f"{finding['status']}"
            )

        print("  Summary:")

        for status, count in sorted(package["summary"].items()):
            print(f"    {status}: {count}")


def print_python_quality(quality):
    print("\n========== Python Quality Inspection ==========")
    print(f"Dependencies detected: {quality['dependency_count']}")
    print(
        f"Virtual environment: "
        f"{quality['virtual_environment_present']}"
    )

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
        status = (
            "available"
            if framework["installed"]
            else "not available"
        )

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


def main():
    parser = argparse.ArgumentParser(
        description="DevInspect - Automated project inspection"
    )

    parser.add_argument(
        "path",
        help="Path to the project you want to inspect",
    )

    args = parser.parse_args()

    try:
        # Step 1: Detect project structure.
        result = detect_project(args.path)
        languages = result["languages"]

        # Step 2: Inspect Node.js projects.
        if any(
            language in languages
            for language in ["JavaScript", "TypeScript"]
        ):
            result["quality_inspection"] = (
                inspect_node_project(result["path"])
            )

            result["dependency_integrity"] = (
                inspect_node_dependencies(result["path"])
            )

        # Step 3: Inspect Python projects.
        if "Python" in languages:
            result["python_quality_inspection"] = (
                inspect_python_project(result["path"])
            )

        # Step 4: Run static security inspection.
        result["security_inspection"] = inspect_security(
            result["path"]
        )

        # Step 5: Run static test inspection.
        result["test_inspection"] = inspect_test_project(
            result["path"]
        )

        # Step 6: Generate reports.
        json_report = save_json_report(result)
        html_report = save_html_report(result)

        # Step 7: Display project information.
        print_project_info(result)

        if "quality_inspection" in result:
            print_node_quality(result["quality_inspection"])

        if "dependency_integrity" in result:
            print_node_dependency_integrity(
                result["dependency_integrity"]
            )

        if "python_quality_inspection" in result:
            print_python_quality(
                result["python_quality_inspection"]
            )

        print_security_results(result["security_inspection"])

        print_test_results(result["test_inspection"])

        # Step 8: Display report locations.
        print("\n========== Reports Generated ==========")
        print(f"JSON Report: {json_report.resolve()}")
        print(f"HTML Report: {html_report.resolve()}")

        print("\n========== Inspection Complete ==========")

    except (ValueError, OSError) as error:
        print(f"Inspection failed: {error}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
