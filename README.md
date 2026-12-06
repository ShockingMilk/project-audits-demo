# Project Audits — Demonstration

A local-first, read-only repository auditing framework.

## Purpose

This project demonstrates centralized repository auditing,
configuration validation, security inspection, and reporting.

## Requirements

- Python 3.11 or later
- No third-party Python dependencies

## Installation

Project Audits Demo requires Python 3.11 or newer.

### 1. Clone the repository

```bash
git clone https://github.com/ShockingMilk/project-audits-demo.git
cd project-audits-demo
```

### 2. Create a virtual environment

**macOS / Linux**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

**Windows (PowerShell)**

```powershell
py -3 -m venv .venv
.venv\Scripts\Activate.ps1
```

### 3. Install the project

```bash
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

This installs the project in editable mode along with its development dependencies (pytest and Ruff).

## Running the Application

Run the application through Python's module interface:

```bash
python -m audit --help
```

Alternatively, use the installed console script:

**macOS / Linux**

```bash
./.venv/bin/audit --help
```

**Windows**

```powershell
.venv\Scripts\audit.exe --help
```

On macOS, the system provides its own executable named `audit`. Using the explicit virtual-environment path avoids that naming conflict.

### Available Commands

```bash
python -m audit audit
python -m audit history
python -m audit status
python -m audit authorize
```

Use `--help` with any command to see its available options.

## Development Checks

Run the automated test suite:

```bash
pytest -q
```

Run static lint checks:

```bash
ruff check .
```

The demonstration is designed to run locally. It does not require GitHub credentials, cloud services, or network access to the repositories being audited.

## Security

The demonstration engine:

- Does not execute repository code.
- Does not modify audited repositories.
- Does not require network access.
- Uses synthetic sample data.
- Does not intentionally store matched credential values.

## Reports

Reports are stored under:

    reports/<repository>/audits/<audit-id>/

Finding history is stored separately:

    reports/history/findings.json

Individual audit snapshots are immutable.

## Limitations

This demonstration performs basic static checks.
It is not a comprehensive security scanner.

The local implementation does not connect to GitHub.
Remote repository discovery and GitHub Actions automation
are separate integration capabilities.

## Licensing

MIT for software and executable resources.
CC BY 4.0 for documentation and educational resources.
