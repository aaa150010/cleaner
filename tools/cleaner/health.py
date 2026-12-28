from __future__ import annotations

import json
import os
import tempfile
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from . import timing
from .errors import SyncError


SCHEMA_VERSION = 2
DEFAULT_INTERVAL_SECONDS = 20
DEFAULT_MAX_BACKOFF_SECONDS = 600
DEFAULT_LOG_MAX_BYTES = 5 * 1024 * 1024
DEFAULT_LOG_BACKUPS = 3
SPARKLE_NS = "http://www.andymatuschak.org/xml-namespaces/sparkle"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _epoch(value: float | int | datetime | None) -> float:
    if value is None:
        return time.time()
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.timestamp()
    return float(value)


@dataclass
class SyncStatus:
    """Persistent, schema-versioned health state for the local sync daemon."""

    schema_version: int = SCHEMA_VERSION
    status: str = "unknown"
    input_fingerprint: str = ""
    failure_count: int = 0
    next_retry_at: float | None = None
    last_attempt_at: float | None = None
    last_checked_at: float | None = None
    last_success_at: float | None = None
    last_error: str = ""
    version: str = ""
    upstream_build: int | None = None
    build: int | None = None
    archive: str = ""
    archive_size: int | None = None
    archive_sha256: str = ""
    feed_version: str = ""
    feed_build: int | None = None
    updated_at: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = {
            "schema_version": SCHEMA_VERSION,
            "status": self.status,
            "input_fingerprint": self.input_fingerprint,
            "failure_count": int(self.failure_count),
            "next_retry_at": self.next_retry_at,
            "last_attempt_at": self.last_attempt_at,
            "last_checked_at": self.last_checked_at,
            "last_success_at": self.last_success_at,
            "last_error": self.last_error,
            "version": self.version,
            "upstream_build": self.upstream_build,
            "build": self.build,
            "archive": self.archive,
            "archive_size": self.archive_size,
            "archive_sha256": self.archive_sha256,
            "feed_version": self.feed_version,
            "feed_build": self.feed_build,
            "updated_at": self.updated_at,
        }
        for key, value in self.extra.items():
            if key not in data:
                data[key] = value
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SyncStatus":
        if not isinstance(data, dict):
            raise SyncError("sync status must be a JSON object")
        known = {
            "schema_version",
            "status",
            "input_fingerprint",
            "failure_count",
            "next_retry_at",
            "last_attempt_at",
            "last_checked_at",
            "last_success_at",
            "last_error",
            "version",
            "upstream_build",
            "build",
            "archive",
            "archive_size",
            "archive_sha256",
            "feed_version",
            "feed_build",
            "updated_at",
        }
        extra = {key: value for key, value in data.items() if key not in known}
        try:
            failure_count = max(0, int(data.get("failure_count", 0) or 0))
        except (TypeError, ValueError) as exc:
            raise SyncError("sync status failure_count is not an integer") from exc
        return cls(
            schema_version=SCHEMA_VERSION,
            status=str(data.get("status") or "unknown"),
            input_fingerprint=str(data.get("input_fingerprint") or ""),
            failure_count=failure_count,
            next_retry_at=_optional_float(data.get("next_retry_at")),
            last_attempt_at=_optional_float(data.get("last_attempt_at")),
            last_checked_at=_optional_float(data.get("last_checked_at")),
            last_success_at=_optional_float(data.get("last_success_at")),
            last_error=str(data.get("last_error") or ""),
            version=str(data.get("version") or ""),
            upstream_build=_optional_int(data.get("upstream_build")),
            build=_optional_int(data.get("build")),
            archive=str(data.get("archive") or ""),
            archive_size=_optional_int(data.get("archive_size")),
            archive_sha256=str(data.get("archive_sha256") or ""),
            feed_version=str(data.get("feed_version") or ""),
            feed_build=_optional_int(data.get("feed_build")),
            updated_at=str(data.get("updated_at") or ""),
            extra=extra,
        )


def _optional_float(value: Any) -> float | None:
    if value is None or value == "":
        return None
    try:
        return float(value)
    except (TypeError, ValueError) as exc:
        raise SyncError(f"invalid numeric status field: {value!r}") from exc


def _optional_int(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise SyncError(f"invalid integer status field: {value!r}") from exc


def new_sync_status(*, input_fingerprint: str = "") -> SyncStatus:
    return SyncStatus(input_fingerprint=input_fingerprint)


def coerce_sync_status(value: SyncStatus | dict[str, Any]) -> SyncStatus:
    if isinstance(value, SyncStatus):
        return value
    return SyncStatus.from_dict(value)


def load_sync_status(path: Path) -> SyncStatus:
    path = Path(path)
    if not path.exists():
        return new_sync_status()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SyncError(f"unable to read sync status {path}: {exc}") from exc
    return SyncStatus.from_dict(data)


def _atomic_write_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = path.stat().st_mode & 0o777 if path.exists() else None
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(value, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        if mode is not None:
            temp_path.chmod(mode)
        os.replace(temp_path, path)
    except BaseException:
        if temp_path.exists():
            temp_path.unlink()
        raise


def write_sync_status(path: Path, status: SyncStatus | dict[str, Any]) -> SyncStatus:
    normalized = coerce_sync_status(status)
    normalized.schema_version = SCHEMA_VERSION
    normalized.updated_at = _utc_now_iso()
    with timing.measure("sync.status_write"):
        _atomic_write_json(Path(path), normalized.to_dict())
    return normalized


def backoff_seconds(
    failure_count: int,
    *,
    interval: int = DEFAULT_INTERVAL_SECONDS,
    max_backoff: int = DEFAULT_MAX_BACKOFF_SECONDS,
) -> int:
    if failure_count <= 0:
        return 0
    interval = max(1, int(interval))
    max_backoff = max(1, int(max_backoff))
    exponent = min(max(failure_count - 1, 0), 20)
    return min(max_backoff, interval * (2**exponent))


def can_attempt(
    status: SyncStatus | dict[str, Any],
    fingerprint: str,
    *,
    now: float | int | datetime | None = None,
) -> bool:
    current = coerce_sync_status(status)
    if current.input_fingerprint and current.input_fingerprint != fingerprint:
        return True
    if current.failure_count <= 0 or current.next_retry_at is None:
        return True
    return _epoch(now) >= current.next_retry_at


def remaining_backoff(
    status: SyncStatus | dict[str, Any],
    *,
    now: float | int | datetime | None = None,
) -> float:
    current = coerce_sync_status(status)
    if current.failure_count <= 0 or current.next_retry_at is None:
        return 0.0
    return max(0.0, current.next_retry_at - _epoch(now))


def record_attempt(
    status: SyncStatus | dict[str, Any],
    fingerprint: str,
    *,
    now: float | int | datetime | None = None,
) -> SyncStatus:
    current = coerce_sync_status(status)
    current.input_fingerprint = fingerprint
    current.last_attempt_at = _epoch(now)
    current.status = "building"
    current.next_retry_at = None
    return current


def record_success(
    status: SyncStatus | dict[str, Any],
    fingerprint: str,
    *,
    version: str | None = None,
    upstream_build: int | None = None,
    build: int | None = None,
    archive: str | None = None,
    archive_size: int | None = None,
    archive_sha256: str | None = None,
    feed_version: str | None = None,
    feed_build: int | None = None,
    now: float | int | datetime | None = None,
) -> SyncStatus:
    current = coerce_sync_status(status)
    current.input_fingerprint = fingerprint
    current.failure_count = 0
    current.next_retry_at = None
    current.last_error = ""
    current.status = "healthy"
    current.last_success_at = _epoch(now)
    current.last_checked_at = _epoch(now)
    if version is not None:
        current.version = version
    if upstream_build is not None:
        current.upstream_build = upstream_build
    if build is not None:
        current.build = build
    if archive is not None:
        current.archive = archive
    if archive_size is not None:
        current.archive_size = archive_size
    if archive_sha256 is not None:
        current.archive_sha256 = archive_sha256
    if feed_version is not None:
        current.feed_version = feed_version
    if feed_build is not None:
        current.feed_build = feed_build
    return current


def record_healthy_check(
    status: SyncStatus | dict[str, Any],
    fingerprint: str,
    *,
    now: float | int | datetime | None = None,
) -> SyncStatus:
    current = coerce_sync_status(status)
    if current.input_fingerprint != fingerprint:
        current.failure_count = 0
    current.input_fingerprint = fingerprint
    current.status = "healthy"
    current.failure_count = 0
    current.next_retry_at = None
    current.last_error = ""
    current.last_checked_at = _epoch(now)
    return current


def record_failure(
    status: SyncStatus | dict[str, Any],
    fingerprint: str,
    error: str,
    *,
    now: float | int | datetime | None = None,
    interval: int = DEFAULT_INTERVAL_SECONDS,
    max_backoff: int = DEFAULT_MAX_BACKOFF_SECONDS,
) -> SyncStatus:
    current = coerce_sync_status(status)
    same_fingerprint = current.input_fingerprint == fingerprint
    current.input_fingerprint = fingerprint
    current.failure_count = current.failure_count + 1 if same_fingerprint else 1
    current.status = "backoff"
    current.last_error = str(error)[:8000]
    current.last_attempt_at = _epoch(now)
    current.last_checked_at = current.last_attempt_at
    current.next_retry_at = current.last_attempt_at + backoff_seconds(
        current.failure_count, interval=interval, max_backoff=max_backoff
    )
    return current


def is_healthy(
    status: SyncStatus | dict[str, Any],
    *,
    max_age: float | None = None,
    now: float | int | datetime | None = None,
) -> bool:
    current = coerce_sync_status(status)
    if current.status != "healthy" or current.failure_count:
        return False
    if max_age is None:
        return True
    last = current.last_success_at or current.last_checked_at
    return last is not None and (_epoch(now) - last) <= max_age


def rotate_log_file(
    path: Path,
    *,
    max_bytes: int = DEFAULT_LOG_MAX_BYTES,
    backups: int = DEFAULT_LOG_BACKUPS,
) -> bool:
    path = Path(path)
    if max_bytes <= 0 or backups < 0 or not path.is_file():
        return False
    try:
        if path.stat().st_size < max_bytes:
            return False
    except OSError:
        return False
    try:
        for stale in path.parent.glob(f"{path.name}.*"):
            suffix = stale.name[len(path.name) + 1 :]
            if suffix.isdigit() and int(suffix) > backups:
                stale.unlink()
        if backups == 0:
            path.unlink()
            return True
        for index in range(backups - 1, 0, -1):
            source = path.with_name(f"{path.name}.{index}")
            destination = path.with_name(f"{path.name}.{index + 1}")
            if source.exists():
                os.replace(source, destination)
        os.replace(path, path.with_name(f"{path.name}.1"))
        return True
    except OSError as exc:
        raise SyncError(f"failed to rotate log {path}: {exc}") from exc


def _read_json_object(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    if not path.is_file():
        return None, f"missing {path.name}"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"invalid {path.name}: {exc}"
    if not isinstance(data, dict):
        return None, f"{path.name} is not a JSON object"
    return data, None


def _sha256_file(path: Path) -> str:
    import hashlib

    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _check_feed(
    state: dict[str, Any] | None,
    feed_dir: Path,
    issues: list[str],
) -> dict[str, Any]:
    feed_dir = Path(feed_dir)
    appcast_path = feed_dir / "appcast.xml"
    feed: dict[str, Any] = {
        "path": str(feed_dir),
        "appcast": str(appcast_path),
        "exists": appcast_path.is_file(),
        "version": None,
        "build": None,
        "archive": None,
        "archive_exists": False,
        "archive_size": None,
        "archive_sha256": None,
    }
    if not appcast_path.is_file():
        issues.append("feed appcast.xml is missing")
        return feed
    try:
        root = ET.fromstring(appcast_path.read_bytes())
    except (OSError, ET.ParseError) as exc:
        issues.append(f"feed appcast.xml is invalid: {exc}")
        return feed
    feed["version"] = root.findtext(f".//{{{SPARKLE_NS}}}shortVersionString")
    build_text = root.findtext(f".//{{{SPARKLE_NS}}}version")
    if build_text and build_text.isdigit():
        feed["build"] = int(build_text)
    enclosure = root.find(".//enclosure")
    if enclosure is None or not enclosure.attrib.get("url"):
        issues.append("feed appcast.xml has no enclosure URL")
        return feed
    archive_name = Path(enclosure.attrib["url"]).name
    feed["archive"] = archive_name
    archive_path = feed_dir / archive_name
    feed["archive_exists"] = archive_path.is_file()
    if not archive_path.is_file():
        issues.append(f"feed archive is missing: {archive_name}")
        return feed
    feed["archive_size"] = archive_path.stat().st_size
    feed["archive_sha256"] = _sha256_file(archive_path)
    if state:
        if state.get("archive") and state.get("archive") != archive_name:
            issues.append(
                f"feed archive {archive_name} differs from state archive {state.get('archive')}"
            )
        if state.get("archive_size") is not None and state.get("archive_size") != feed["archive_size"]:
            issues.append("feed archive size differs from state")
        if state.get("archive_sha256") and state.get("archive_sha256") != feed["archive_sha256"]:
            issues.append("feed archive SHA-256 differs from state")
        if state.get("build") is not None and feed["build"] != int(state["build"]):
            issues.append(
                f"feed build {feed['build']} differs from state build {state['build']}"
            )
        if state.get("version") and feed["version"] != state["version"]:
            issues.append(
                f"feed version {feed['version']} differs from state version {state['version']}"
            )
    return feed


def _check_launch_agent(
    agent_label: str,
    run_fn: Callable[..., Any] | None,
    issues: list[str],
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "label": agent_label,
        "loaded": False,
        "running": False,
        "returncode": None,
        "detail": "",
    }
    if run_fn is None:
        return result
    command = ["launchctl", "print", f"gui/{os.getuid()}/{agent_label}"]
    try:
        completed = run_fn(command, check=False)
    except Exception as exc:
        issues.append(f"unable to inspect LaunchAgent {agent_label}: {exc}")
        result["detail"] = str(exc)
        return result
    returncode = getattr(completed, "returncode", 1)
    stdout = getattr(completed, "stdout", "") or ""
    stderr = getattr(completed, "stderr", "") or ""
    result["returncode"] = returncode
    result["detail"] = (stdout or stderr).strip()
    result["loaded"] = returncode == 0
    result["running"] = returncode == 0 and (
        "state = running" in stdout or "\npid =" in f"\n{stdout}"
    )
    if returncode != 0:
        issues.append(f"LaunchAgent {agent_label} is not loaded")
    elif not result["running"]:
        issues.append(f"LaunchAgent {agent_label} is loaded but not running")
    return result


def collect_status(
    state_dir: Path,
    feed_dir: Path,
    status_path: Path,
    agent_label: str,
    run_fn: Callable[..., Any] | None,
) -> dict[str, Any]:
    """Collect a read-only health snapshot without building, installing or launching."""

    state_dir = Path(state_dir)
    feed_dir = Path(feed_dir)
    status_path = Path(status_path)
    issues: list[str] = []
    state, state_error = _read_json_object(state_dir / "state.json")
    if state_error:
        issues.append(state_error)
    sync_status: SyncStatus | None = None
    status_error = None
    if not status_path.is_file():
        status_error = f"missing {status_path.name}"
    else:
        try:
            sync_status = load_sync_status(status_path)
        except SyncError as exc:
            status_error = str(exc)
    if status_error:
        issues.append(status_error)
    feed = _check_feed(state, feed_dir, issues)
    launch_agent = _check_launch_agent(agent_label, run_fn, issues)
    if sync_status is not None:
        if sync_status.status == "backoff":
            issues.append(
                f"sync is in backoff after {sync_status.failure_count} failure(s): "
                f"{sync_status.last_error}"
            )
        elif sync_status.status in {"error", "unknown"}:
            issues.append(f"sync status is {sync_status.status}")
        if (
            state
            and state.get("input_fingerprint")
            and sync_status.input_fingerprint
            and state["input_fingerprint"] != sync_status.input_fingerprint
        ):
            issues.append("sync status fingerprint differs from state fingerprint")
    return {
        "healthy": not issues,
        "issues": issues,
        "state": state,
        "sync_status": sync_status.to_dict() if sync_status is not None else None,
        "feed": feed,
        "launch_agent": launch_agent,
    }
