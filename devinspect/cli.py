
import argparse
import json
import sys

from devinspect.detector import detect_project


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
        result = detect_project(args.path)

        print("\n========== DevInspect ==========")
        print(f"Project: {result['project']}")
        print(f"Path: {result['path']}")

        print("\nLanguages:")
        for item in result["languages"]:
            print(f"  - {item}")

        print("\nFrameworks:")
        for item in result["frameworks"]:
            print(f"  - {item}")

        print("\nPackage Managers:")
        for item in result["package_managers"]:
            print(f"  - {item}")

        print("\nComponents:")
        for item in result["components"]:
            print(f"  - {item}")

        print("\nConfiguration Files:")
        for item in result["configuration_files"]:
            print(f"  - {item}")

        print("\n========== Inspection Complete ==========")

    except (ValueError, OSError) as error:
        print(f"Inspection failed: {error}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
