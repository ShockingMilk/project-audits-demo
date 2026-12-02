# Project Audits — Demonstration

A local-first, read-only repository auditing framework.

## Purpose

This project demonstrates centralized repository auditing,
configuration validation, security inspection, and reporting.

## Requirements

- Python 3.11 or later
- No third-party Python dependencies

## Getting Started

Clone or copy the repository locally.

Run the demonstration:

    python -m audit audit

On systems where the source directory is not automatically
available, set PYTHONPATH:

Linux/macOS:

    PYTHONPATH=src python -m audit audit

Windows PowerShell:

    $env:PYTHONPATH = "src"
    python -m audit audit

## Commands

Run audits:

    python -m audit audit

Audit one repository:

    python -m audit audit --repository healthy-project

View findings:

    python -m audit history

View status:

    python -m audit status

Accept a finding:

    python -m audit authorize F-IDENTIFIER --reason "Documented exception"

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
