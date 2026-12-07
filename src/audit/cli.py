"""Project Audits command-line interface."""

import argparse
import unicodedata
from pathlib import Path

from audit.engine import inspect_repository
from audit.reporting.history import FindingHistory, HistoryError
from audit.reporting.storage import (
    HistoryUpdateError,
    save_report,
)
from audit.validation import (
    ValidationError,
    load_repository_config,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class RepositoryPathError(Exception):
    """Raised when a configured repository path is unsafe or invalid."""


def safe_terminal_text(value: object) -> str:
    """Escape characters that could manipulate terminal output."""

    text = str(value)
    escaped = []

    for character in text:
        codepoint = ord(character)
        category = unicodedata.category(character)

        # Preserve Unicode joiners used in emoji and some writing systems.
        is_preserved_joiner = codepoint in {0x200C, 0x200D}

        if (
            category in {"Cc", "Cs", "Zl", "Zp"}
            or (
                category == "Cf"
                and not is_preserved_joiner
            )
        ):
            if codepoint <= 0xFF:
                escaped.append(f"\\x{codepoint:02x}")
            elif codepoint <= 0xFFFF:
                escaped.append(f"\\u{codepoint:04x}")
            else:
                escaped.append(f"\\U{codepoint:08x}")
        else:
            escaped.append(character)

    return "".join(escaped)


def get_history():
    """Load the project's finding history."""

    return FindingHistory(
        PROJECT_ROOT / "reports" / "history" / "findings.json"
    )


def resolve_repository_path(
    repository_path: str,
    config_directory: Path,
    project_root: Path,
) -> Path:
    """Resolve a repository path and ensure it remains inside the project."""

    try:
        target = (
            config_directory / repository_path
        ).resolve(strict=True)

        target.relative_to(project_root.resolve(strict=True))

    except ValueError as exc:
        raise RepositoryPathError(
            "Configured path resolves outside the demonstration project."
        ) from exc

    except (OSError, RuntimeError) as exc:
        raise RepositoryPathError(
            f"Unable to resolve configured repository path: {exc}"
        ) from exc

    if not target.is_dir():
        raise RepositoryPathError(
            f"Configured path is not a directory: {target}"
        )

    return target


def command_audit(args):
    """Run audits for enabled configured repositories."""

    try:
        config_path = Path(args.config).expanduser().resolve(strict=True)
        config = load_repository_config(config_path)

    except (ValidationError, OSError, RuntimeError) as exc:
        print(f"Configuration error: {exc}")
        return 1

    project_root = PROJECT_ROOT.resolve()
    config_directory = config_path.parent
    report_root = PROJECT_ROOT / "reports"

    selected = [
        repository
        for repository in config["repositories"]
        if repository.get("enabled", True)
    ]

    if args.repository:
        requested_name = args.repository.casefold()

        selected = [
            repository
            for repository in selected
            if repository["name"].casefold() == requested_name
        ]

        if not selected:
            print(
                "No enabled repository matched that name: "
                f"{args.repository}"
            )
            return 1

    elif not selected:
        print("No enabled repositories are configured.")
        return 0

    failures = 0

    for repository in selected:
        name = repository["name"]

        try:
            target = resolve_repository_path(
                repository["path"],
                config_directory,
                project_root,
            )

        except RepositoryPathError as exc:
            print(f"[REFUSED] {name}: {exc}")
            failures += 1
            continue

        try:
            result = inspect_repository(name, target)
            report = result.to_dict()

            destination = save_report(
                report,
                report_root,
            )

            print(
                f"[OK] {name}: "
                f"{report['summary']['total']} findings"
            )
            print(f"     Report: {destination}")

        except HistoryUpdateError as exc:
            print(f"[ERROR] {name}: {exc}")
            print(
                "     The audit snapshot was saved, "
                "but finding history needs attention."
            )
            failures += 1

        # Keep one repository's unexpected failure from aborting the audit run.
        except Exception as exc:  # noqa: BLE001
            print(f"[ERROR] {name}: {exc}")
            failures += 1

    return 1 if failures else 0


def command_history(_args):
    """Display tracked finding history."""

    try:
        history = get_history()
        findings = history.list_findings()

    except (HistoryError, OSError) as exc:
        print(f"Unable to read finding history: {exc}")
        return 1

    if not findings:
        print("No finding history available.")
        return 0

    for finding in findings:
        print(
            f"{safe_terminal_text(finding['finding_id'])} | "
            f"{safe_terminal_text(finding['status'])} | "
            f"{safe_terminal_text(finding['severity'])} | "
            f"{safe_terminal_text(finding['repository'])} | "
            f"{safe_terminal_text(finding['title'])}"
        )

    return 0


def command_status(_args):
    """Display finding lifecycle counts."""

    try:
        history = get_history()
        findings = history.list_findings()

    except (HistoryError, OSError) as exc:
        print(f"Unable to read finding history: {exc}")
        return 1

    counts = {}

    for finding in findings:
        status = finding["status"]
        counts[status] = counts.get(status, 0) + 1

    print("Project Audits Status")
    print("---------------------")
    print(f"Tracked findings: {len(findings)}")

    for status, count in sorted(counts.items()):
        print(f"{status}: {count}")

    return 0


def command_authorize(args):
    """Mark a finding as accepted with a documented reason."""

    reason = args.reason.strip()

    if not reason:
        print("Unable to update finding: a non-empty reason is required.")
        return 1

    try:
        history = get_history()

        history.set_status(
            args.finding_id,
            "accepted",
            reason,
        )

        print(
            f"Finding {args.finding_id} "
            "marked as accepted."
        )

        return 0

    except (HistoryError, OSError) as exc:
        print(f"Unable to update finding: {exc}")
        return 1


def build_parser():
    """Build the command-line argument parser."""

    parser = argparse.ArgumentParser(
        prog="audit",
        description="Local Project Audits demonstration.",
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True,
    )

    audit_parser = subparsers.add_parser(
        "audit",
        help="Run repository audits.",
    )

    audit_parser.add_argument(
        "--config",
        default=str(
            PROJECT_ROOT / "config" / "repositories.json"
        ),
        help="Path to the repository configuration file.",
    )

    audit_parser.add_argument(
        "--repository",
        help="Audit one configured repository.",
    )

    audit_parser.set_defaults(func=command_audit)

    history_parser = subparsers.add_parser(
        "history",
        help="Display finding history.",
    )

    history_parser.set_defaults(func=command_history)

    status_parser = subparsers.add_parser(
        "status",
        help="Display audit status.",
    )

    status_parser.set_defaults(func=command_status)

    authorize_parser = subparsers.add_parser(
        "authorize",
        help="Accept a finding with a documented reason.",
    )

    authorize_parser.add_argument(
        "finding_id",
        help="Identifier of the finding to accept.",
    )

    authorize_parser.add_argument(
        "--reason",
        required=True,
        help="Document why the finding is being accepted.",
    )

    authorize_parser.set_defaults(func=command_authorize)

    return parser


def main():
    """Parse arguments and execute the selected command."""

    parser = build_parser()
    args = parser.parse_args()

    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())