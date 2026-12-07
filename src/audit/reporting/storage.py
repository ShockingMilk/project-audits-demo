"""Immutable audit report storage."""

import json
import os
import shutil
import stat
import tempfile
from pathlib import Path

from audit.reporting.history import FindingHistory
from audit.reporting.markdown import render_markdown
from audit.reporting.sanitization import sanitize_report
from audit.validation import validate_report


class HistoryUpdateError(RuntimeError):
    """Raised when a saved snapshot cannot be added to history."""

    def __init__(self, snapshot_path: Path, cause: Exception):
        self.snapshot_path = snapshot_path
        self.cause = cause

        super().__init__(
            "The audit snapshot was saved successfully, but finding "
            f"history could not be updated: {cause}. "
            f"Snapshot location: {snapshot_path}"
        )


def _write_file(path: Path, content: str) -> None:
    """Write and flush a file before it becomes part of a snapshot."""

    with path.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())


def _ensure_real_directory(path: Path) -> None:
    """Create a directory if needed and reject symlinks or non-directories."""

    try:
        path.mkdir()
    except FileExistsError:
        pass

    try:
        mode = path.lstat().st_mode
    except OSError as exc:
        raise ValueError(
            f"Unable to inspect report directory: {path}: {exc}"
        ) from exc

    if stat.S_ISLNK(mode):
        raise ValueError(
            f"Report storage directory must not be a symlink: {path}"
        )

    if not stat.S_ISDIR(mode):
        raise ValueError(
            f"Report storage path is not a directory: {path}"
        )


def _path_exists(path: Path) -> bool:
    """Check whether a path exists, including a broken symlink."""

    return os.path.lexists(path)


def _acquire_writer_lock(lock_path: Path) -> None:
    """Acquire the exclusive report-root writer lock.

    The lock is intentionally not removed automatically when it already
    exists. It may belong to an active process or be left behind by an
    interrupted process.
    """

    try:
        descriptor = os.open(
            lock_path,
            os.O_CREAT | os.O_EXCL | os.O_WRONLY,
            0o600,
        )
    except FileExistsError as exc:
        raise RuntimeError(
            "Another audit operation may already be running, or a stale "
            f"writer lock exists: {lock_path}. Confirm that no audit "
            "process is running before removing this lock file."
        ) from exc

    try:
        os.write(
            descriptor,
            f"pid={os.getpid()}\n".encode("ascii"),
        )
        os.fsync(descriptor)
    except Exception:
        os.close(descriptor)
        lock_path.unlink(missing_ok=True)
        raise
    else:
        try:
            os.close(descriptor)
        except OSError:
            lock_path.unlink(missing_ok=True)
            raise


def save_report(
    report: dict,
    report_root: Path,
) -> Path:
    """Save an immutable audit snapshot and update finding history.

    A single writer lock covers the complete operation, including snapshot
    publication and finding-history updates. This prevents cooperating
    audit processes from updating shared history simultaneously.

    If a process is interrupted, its lock may remain. The lock must be
    checked and manually removed only after confirming no audit process
    is still using this report directory.
    """

    validate_report(report)
    safe_report = sanitize_report(report)
    validate_report(safe_report)

    repository = safe_report["audit"]["repository"]
    audit_id = safe_report["audit"]["audit_id"]

    report_root = Path(os.path.abspath(report_root))

    report_root.parent.mkdir(
        parents=True,
        exist_ok=True,
    )
    _ensure_real_directory(report_root)

    lock_path = report_root / ".audit-writer.lock"
    _acquire_writer_lock(lock_path)

    try:
        repository_root = report_root / repository
        _ensure_real_directory(repository_root)

        audits_root = repository_root / "audits"
        _ensure_real_directory(audits_root)

        destination = audits_root / audit_id

        if _path_exists(destination):
            raise FileExistsError(
                f"Audit snapshot already exists: {destination}"
            )

        staging_path = Path(
            tempfile.mkdtemp(
                prefix=".audit-staging-",
                dir=audits_root,
            )
        )

        try:
            json_content = (
                json.dumps(
                    safe_report,
                    indent=2,
                    ensure_ascii=False,
                )
                + "\n"
            )

            markdown_content = render_markdown(safe_report)

            _write_file(
                staging_path / "report.json",
                json_content,
            )

            _write_file(
                staging_path / "report.md",
                markdown_content,
            )

            if _path_exists(destination):
                raise FileExistsError(
                    f"Audit snapshot already exists: {destination}"
                )

            staging_path.rename(destination)

        except Exception:
            if staging_path.exists():
                shutil.rmtree(staging_path, ignore_errors=True)

            raise

        try:
            history = FindingHistory(
                report_root / "history" / "findings.json"
            )
            history.update(safe_report)

        except Exception as exc:
            raise HistoryUpdateError(destination, exc) from exc

        return destination

    finally:
        try:
            lock_path.unlink(missing_ok=True)
        except OSError:
            # Do not hide the original failure. A remaining lock can be
            # investigated and removed manually after process verification.
            pass
