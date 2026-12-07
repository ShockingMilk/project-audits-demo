# Project Audits — Demonstration

A local-first, read-only repository auditing framework.

## Purpose

This project demonstrates centralized repository auditing,
configuration validation, security inspection, and reporting.

## Requirements

- Python 3.11 or later
- No third-party Python dependencies required by the runtime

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

Each snapshot contains:

- `report.json` — structured audit results.
- `report.md` — human-readable audit results.

### Report Storage and Recovery

The report storage system uses a single-writer policy.

Only one audit process may write to a given report directory at a time. This protects the shared finding-history file from simultaneous updates and prevents cooperating audit processes from publishing reports concurrently.

A report-root lock file coordinates this behavior:

    reports/.audit-writer.lock

The lock is created when an audit begins saving its report and remains in place until snapshot publication and finding-history updating have completed.

#### Concurrent Audit Attempts

If another audit process is already writing to the same report directory, a second process will be rejected with an error indicating that another audit operation may be running or a stale lock exists.

Wait for the active audit to finish before starting another audit against that report directory.

Audits using separate report directories do not share this lock.

#### Recovering a Stale Lock

If an audit process is interrupted unexpectedly, the lock file may remain:

    reports/.audit-writer.lock

Do not automatically delete this file or assume it is stale simply because it has been present for some time.

To recover:

1. Confirm that no audit process is currently running against the report directory.
2. Check the lock file contents for the recorded process ID:

   ```text
   pid=<process-id>
   ```

3. Verify that the process is no longer running. Process IDs can be reused, so the recorded ID alone is not sufficient proof.
4. Once no audit process is using the report directory, manually remove the lock file.

**macOS / Linux**

```bash
rm reports/.audit-writer.lock
```

**Windows (PowerShell)**

```powershell
Remove-Item reports/.audit-writer.lock
```

1. Retry the audit.

Never remove a lock while an audit process may still be using it.

#### Recovering from a Finding-History Failure

Snapshot publication and finding-history updating are separate operations.

If the snapshot is successfully published but updating finding history fails, the application reports a history-update error and identifies the saved snapshot location.

In this situation:

- The published snapshot is retained.
- The snapshot is not automatically overwritten or deleted.
- The writer lock is released during normal exception handling.
- Finding history may be incomplete until the underlying problem is resolved.

To recover:

1. Note the snapshot location included in the error message.
2. Inspect the finding-history file and resolve the underlying issue.
3. Preserve the existing snapshot.
4. Rerun the audit only when a new audit ID is appropriate.

The same audit ID cannot be used to overwrite an existing snapshot. This is intentional and preserves the immutability of audit records.

If the history file is damaged, preserve a backup before attempting manual repair.

## Limitations

This demonstration performs basic static checks.
It is not a comprehensive security scanner.

The local implementation does not connect to GitHub.
Remote repository discovery and GitHub Actions automation
are separate integration capabilities.

## Licensing

MIT for software and executable resources.
CC BY 4.0 for documentation and educational resources.
