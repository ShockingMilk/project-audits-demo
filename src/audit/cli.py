"""Project Audits command-line interface."""

import argparse
from pathlib import Path

from audit.engine import inspect_repository
from audit.reporting.storage import save_report
from audit.reporting.history import FindingHistory
from audit.validation import (
    load_repository_config,
    ValidationError,
)


PROJECT_ROOT = Path(__file__).resolve().parents[2]


def get_history():
    return FindingHistory(
        PROJECT_ROOT / "reports" / "history" / "findings.json"
    )


def command_audit(args):
    config_path = Path(args.config).expanduser().resolve()

    try:
        config = load_repository_config(config_path)
    except (ValidationError, OSError) as exc:
        print(f"Configuration error: {exc}")
        return 1

    # All configured repositories must remain inside the demo project.
    demo_root = PROJECT_ROOT.resolve()

    # Resolve repository paths relative to the directory containing
    # the config file, rather than its parent directory.
    config_directory = config_path.parent

    report_root = PROJECT_ROOT / "reports"

    selected = [
        repo for repo in config["repositories"]
        if repo.get("enabled", True)
    ]

    if args.repository:
        selected = [
            repo for repo in selected
            if repo["name"] == args.repository
        ]

        if not selected:
            print("No enabled repository matched that name.")
            return 1

    failures = 0

    for repository in selected:
        try:
            target = (
                config_directory / repository["path"]
            ).resolve(strict=True)

            # Prevent configured paths and symlinks from escaping
            # the demonstration project directory.
            target.relative_to(demo_root)

            if not target.is_dir():
                raise NotADirectoryError(
                    f"Configured path is not a directory: {target}"
                )

            result = inspect_repository(
                repository["name"],
                target,
            )

            report = result.to_dict()

            destination = save_report(
                report,
                report_root,
            )

            print(
                f"[OK] {repository['name']}: "
                f"{report['summary']['total']} findings"
            )

            print(f"     Report: {destination}")

        except ValueError:
            print(
                f"Refusing path outside demo directory: "
                f"{repository['name']}"
            )
            failures += 1

        except Exception as exc:
            print(
                f"[ERROR] {repository['name']}: {exc}"
            )
            failures += 1

    return 1 if failures else 0


def command_history(_args):
    history = get_history()
    findings = history.list_findings()

    if not findings:
        print("No finding history available.")
        return 0

    for finding in findings:
        print(
            f"{finding['finding_id']} | "
            f"{finding['status']} | "
            f"{finding['severity']} | "
            f"{finding['repository']} | "
            f"{finding['title']}"
        )

    return 0


def command_status(_args):
    history = get_history()
    findings = history.list_findings()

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
    try:
        history = get_history()

        history.set_status(
            args.finding_id,
            "accepted",
            args.reason,
        )

        print(
            f"Finding {args.finding_id} "
            "marked as accepted."
        )

        return 0

    except Exception as exc:
        print(f"Unable to update finding: {exc}")
        return 1


def build_parser():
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
    )

    authorize_parser.add_argument(
        "--reason",
        required=True,
    )

    authorize_parser.set_defaults(func=command_authorize)

    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()

    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
