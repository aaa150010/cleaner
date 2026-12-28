from __future__ import annotations

import ctypes
import errno
import json
import os
import shutil
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from .errors import SyncError


RENAME_SWAP = 0x2
INSTALL_SCHEMA_VERSION = 2


def _atomic_write_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.parent / f".{path.name}.{os.getpid()}.{time.time_ns()}"
    try:
        temp.write_text(
            json.dumps(value, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        os.replace(temp, path)
    finally:
        if temp.exists():
            temp.unlink()


def read_install_journal(path: Path) -> dict | None:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SyncError(f"invalid install journal {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise SyncError(f"invalid install journal {path}: expected object")
    return data


def _write_install_journal(path: Path, value: dict) -> None:
    data = dict(value)
    data["schema_version"] = INSTALL_SCHEMA_VERSION
    data["updated_at"] = datetime.now(timezone.utc).isoformat()
    _atomic_write_json(path, data)


def _remove_path(path: Path | None, remove_tree: Callable[[Path], None]) -> None:
    if path is None or not path.exists():
        return
    if path.is_dir() and not path.is_symlink():
        remove_tree(path)
    else:
        path.unlink()


def _rename_swap(source: Path, destination: Path) -> bool:
    libc = ctypes.CDLL(None, use_errno=True)
    renamex_np = getattr(libc, "renamex_np", None)
    if renamex_np is None:
        return False
    result = renamex_np(
        os.fsencode(source), os.fsencode(destination), ctypes.c_uint(RENAME_SWAP)
    )
    if result == 0:
        return True
    error = ctypes.get_errno()
    if error in (
        errno.EINVAL,
        errno.ENOSYS,
        errno.ENOTSUP,
        getattr(errno, "EOPNOTSUPP", errno.ENOTSUP),
    ):
        return False
    raise OSError(error, os.strerror(error), str(source), None, str(destination))


def atomic_swap_dirs(
    source: Path,
    destination: Path,
    *,
    swap_fn: Callable[[Path, Path], bool] | None = None,
    backup_path: Path | None = None,
) -> Path | None:
    source = Path(source)
    destination = Path(destination)
    if not source.exists():
        raise FileNotFoundError(source)
    if not destination.exists():
        os.replace(source, destination)
        return None
    swap = swap_fn or _rename_swap
    if swap(source, destination):
        return source
    backup = backup_path or destination.parent / (
        f".{destination.name}.old.{os.getpid()}.{time.time_ns()}"
    )
    destination.rename(backup)
    try:
        os.replace(source, destination)
    except BaseException:
        if not destination.exists() and backup.exists():
            backup.rename(destination)
        raise
    return backup


def atomic_replace_dir(source: Path, destination: Path) -> None:
    source = Path(source)
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    backup = atomic_swap_dirs(source, destination)
    if backup is not None and backup.exists():
        shutil.rmtree(backup, ignore_errors=True)


def _restore_backup(
    destination: Path,
    backup: Path | None,
    *,
    remove_tree: Callable[[Path], None] = shutil.rmtree,
) -> None:
    if backup is None:
        return
    if backup.exists() and destination.exists():
        swapped_backup = atomic_swap_dirs(backup, destination)
        if swapped_backup is not None:
            _remove_path(swapped_backup, remove_tree)
        return
    if backup.exists() and not destination.exists():
        os.replace(backup, destination)
        return
    if not backup.exists() and destination.exists():
        return
    raise SyncError(f"cannot restore backup {backup} to {destination}")


def recover_install_transaction(
    journal_path: Path,
    *,
    validate_fn: Callable[[Path], None] | None = None,
    remove_tree: Callable[[Path], None] = shutil.rmtree,
) -> dict | None:
    journal = read_install_journal(journal_path)
    if journal is None:
        return None
    destination = Path(journal["destination"])
    staging = Path(journal["staging"])
    backup = Path(journal["backup"]) if journal.get("backup") else None
    fallback_backup = (
        Path(journal["fallback_backup"])
        if journal.get("fallback_backup")
        else None
    )
    phase = journal.get("phase")

    if phase in ("prepared", "swapping"):
        destination_valid = False
        staging_valid = False
        if validate_fn is not None:
            for candidate, target in ((destination, "destination"), (staging, "staging")):
                if not candidate.exists():
                    continue
                try:
                    validate_fn(candidate)
                except Exception:
                    continue
                if target == "destination":
                    destination_valid = True
                else:
                    staging_valid = True
        if destination_valid:
            _remove_path(staging, remove_tree)
            _remove_path(fallback_backup, remove_tree)
        elif not destination.exists() and (
            fallback_backup is not None or backup is not None
        ):
            _restore_backup(
                destination,
                fallback_backup if fallback_backup and fallback_backup.exists() else backup,
                remove_tree=remove_tree,
            )
            _remove_path(staging, remove_tree)
        elif destination.exists() and staging_valid:
            _remove_path(staging, remove_tree)
        elif destination.exists() and fallback_backup is not None and fallback_backup.exists():
            _restore_backup(destination, fallback_backup, remove_tree=remove_tree)
            _remove_path(staging, remove_tree)
        elif destination.exists() and backup is not None:
            _restore_backup(destination, backup, remove_tree=remove_tree)
            _remove_path(staging, remove_tree)
        elif destination.exists() and staging.exists():
            _restore_backup(destination, staging, remove_tree=remove_tree)
        elif not destination.exists() and staging.exists():
            os.replace(staging, destination)
    elif phase in ("moving_backup", "backup_moved"):
        if not destination.exists() and backup is not None and backup.exists():
            os.replace(backup, destination)
        elif destination.exists() and backup is not None and backup.exists():
            _restore_backup(destination, backup, remove_tree=remove_tree)
        _remove_path(staging, remove_tree)
    elif phase == "swapped":
        _restore_backup(destination, backup, remove_tree=remove_tree)
        _remove_path(staging, remove_tree)
    elif phase in ("validated", "complete"):
        _remove_path(backup, remove_tree)
        _remove_path(staging, remove_tree)
    else:
        raise SyncError(f"unknown install journal phase: {phase!r}")
    journal_path.unlink(missing_ok=True)
    return journal


def process_ids(executable: Path, run_fn: Callable[..., subprocess.CompletedProcess]) -> list[int]:
    result = run_fn(["pgrep", "-f", str(executable)], check=False)
    if result.returncode != 0:
        return []
    ids: list[int] = []
    for line in (result.stdout or "").splitlines():
        line = line.strip()
        if line.isdigit():
            ids.append(int(line))
    return ids


def is_process_running(
    executable: Path, run_fn: Callable[..., subprocess.CompletedProcess]
) -> bool:
    return bool(process_ids(executable, run_fn))


def wait_for_exit(
    executable: Path,
    *,
    run_fn: Callable[..., subprocess.CompletedProcess],
    timeout: float = 10.0,
    interval: float = 0.25,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> bool:
    deadline = monotonic_fn() + timeout
    while monotonic_fn() < deadline:
        if not is_process_running(executable, run_fn):
            return True
        sleep_fn(interval)
    return not is_process_running(executable, run_fn)


def graceful_quit(
    bundle_id: str,
    executable: Path,
    *,
    run_fn: Callable[..., subprocess.CompletedProcess],
    timeout: float = 10.0,
    interval: float = 0.25,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> bool:
    if not is_process_running(executable, run_fn):
        return False
    script = f'tell application id "{bundle_id}" to quit'
    result = run_fn(["osascript", "-e", script], check=False)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise SyncError(f"unable to quit {bundle_id}: {detail}")
    if not wait_for_exit(
        executable,
        run_fn=run_fn,
        timeout=timeout,
        interval=interval,
        sleep_fn=sleep_fn,
        monotonic_fn=monotonic_fn,
    ):
        raise SyncError(
            f"{bundle_id} is still running after graceful quit; installation aborted"
        )
    return True


def wait_for_launch(
    executable: Path,
    *,
    run_fn: Callable[..., subprocess.CompletedProcess],
    timeout: float = 10.0,
    interval: float = 0.25,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> bool:
    deadline = monotonic_fn() + timeout
    while monotonic_fn() < deadline:
        if is_process_running(executable, run_fn):
            return True
        sleep_fn(interval)
    return is_process_running(executable, run_fn)


def _default_copy(source: Path, destination: Path) -> None:
    shutil.copytree(source, destination, symlinks=True)


def install_bundle(
    source: Path,
    destination: Path,
    *,
    bundle_id: str,
    journal_path: Path,
    expected_build: int | None = None,
    launch: bool = True,
    validate_fn: Callable[[Path], None] | None = None,
    copy_fn: Callable[[Path, Path], None] = _default_copy,
    run_fn: Callable[..., subprocess.CompletedProcess],
    launch_fn: Callable[[Path], None] | None = None,
    refresh_fn: Callable[[Path], None] | None = None,
    quit_timeout: float = 10.0,
    launch_timeout: float = 10.0,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
    remove_tree: Callable[[Path], None] = shutil.rmtree,
) -> dict:
    source = Path(source)
    destination = Path(destination)
    journal_path = Path(journal_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    recover_install_transaction(
        journal_path, validate_fn=validate_fn, remove_tree=remove_tree
    )

    executable = destination / "Contents/MacOS" / destination.stem.removesuffix(".app")
    if not executable.exists():
        executable = destination / "Contents/MacOS/Cleaner"
    was_running = graceful_quit(
        bundle_id,
        executable,
        run_fn=run_fn,
        timeout=quit_timeout,
        sleep_fn=sleep_fn,
        monotonic_fn=monotonic_fn,
    )

    staging = destination.parent / (
        f".{destination.name}.install.{os.getpid()}.{time.time_ns()}"
    )
    fallback_backup = destination.parent / (
        f".{destination.name}.old.{os.getpid()}.{time.time_ns()}"
    )
    backup: Path | None = None
    journal = {
        "destination": str(destination),
        "staging": str(staging),
        "backup": "",
        "fallback_backup": str(fallback_backup),
        "expected_build": expected_build,
        "phase": "prepared",
    }
    try:
        _remove_path(staging, remove_tree)
        copy_fn(source, staging)
        if validate_fn is not None:
            validate_fn(staging)
        _write_install_journal(journal_path, journal)
        journal["phase"] = "swapping"
        _write_install_journal(journal_path, journal)
        backup = atomic_swap_dirs(
            staging, destination, backup_path=fallback_backup
        )
        journal["phase"] = "swapped"
        journal["backup"] = str(backup) if backup is not None else ""
        _write_install_journal(journal_path, journal)

        run_fn(
            ["xattr", "-dr", "com.apple.quarantine", str(destination)],
            check=False,
        )
        if refresh_fn is not None:
            refresh_fn(destination)
        if validate_fn is not None:
            validate_fn(destination)
        journal["phase"] = "validated"
        _write_install_journal(journal_path, journal)

        if launch:
            if launch_fn is None:
                raise SyncError("launch requested but no launch_fn was provided")
            launch_fn(destination)
            if launch_timeout > 0 and not wait_for_launch(
                executable,
                run_fn=run_fn,
                timeout=launch_timeout,
                sleep_fn=sleep_fn,
                monotonic_fn=monotonic_fn,
            ):
                raise SyncError("installed Cleaner did not start after launch")
        journal["phase"] = "complete"
        _write_install_journal(journal_path, journal)
    except BaseException:
        if backup is not None:
            try:
                _restore_backup(destination, backup, remove_tree=remove_tree)
            except Exception as restore_exc:
                raise SyncError(
                    f"install failed and rollback failed: {restore_exc}"
                ) from restore_exc
            if was_running and launch_fn is not None:
                try:
                    launch_fn(destination)
                except Exception:
                    pass
        _remove_path(staging, remove_tree)
        journal_path.unlink(missing_ok=True)
        raise

    _remove_path(backup, remove_tree)
    journal_path.unlink(missing_ok=True)
    return {
        "destination": str(destination),
        "launched": launch,
        "previous_was_running": was_running,
        "expected_build": expected_build,
    }
