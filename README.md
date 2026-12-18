# DevInspect

DevInspect is an automated project inspection pipeline for analyzing software projects across code quality, security, dependencies, infrastructure, and DevOps configurations.

## Features

- Python and Node.js project inspection
- Static security analysis
- Secrets and credential detection
- Dependency integrity and vulnerability analysis
- License compliance and dependency policy enforcement
- Docker and container image security scanning
- Kubernetes and Helm inspection
- Terraform and Ansible inspection
- Cloud configuration inspection
- Git repository inspection
- CycloneDX SBOM generation
- HTML and JSON inspection reports

## Requirements

- Python 3.10 or newer
- Trivy (optional, for container image vulnerability scanning)

## Installation

Clone the repository:

    git clone https://github.com/Vishal07-star/Devinspect.git
    cd DevInspect

Create a virtual environment:

    python3 -m venv .venv
    source .venv/bin/activate

Install DevInspect:

    python -m pip install .

## Usage

Inspect a project:

    devinspect /path/to/project

Inspect the current directory:

    devinspect .

Fail when dependency policy evaluation returns FAIL:

    devinspect /path/to/project --fail-on-policy

## Generated Reports

DevInspect generates these local files:

- reports/inspection-report.html
- reports/inspection-report.json
- reports/sbom.json

Open the HTML report in your browser.

## Container Image Scanning

Container image vulnerability scanning uses Trivy. Install Trivy separately to enable this feature.

## License

See the LICENSE file.
