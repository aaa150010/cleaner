from __future__ import annotations

import json
import os
import shutil
import tempfile
import time
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from .errors import SyncError


SCHEMA_VERSION = 2


def schema_version(data: Mapping[str, Any]) -> int:
    raw = data.get("schema_version", 1)
    try:
        version = int(raw)
    except (TypeError, ValueError) as exc:
        raise SyncError(f"invalid schema_version: {raw!r}") from exc
    if version < 1:
        raise SyncError(f"invalid schema_version: {version}")
    return version


def is_legacy(data: Mapping[str, Any]) -> bool:
    return schema_version(data) < SCHEMA_VERSION


def load_json(path: Path, default: Mapping[str, Any] | None = None) -> dict[str, Any]:
    path = Path(path)
    if not path.exists():
        return dict(default or {})
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SyncError(f"unable to read JSON file {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise SyncError(f"JSON root must be an object: {path}")
    if "schema_version" in value:
        schema_version(value)
    return value


def backup_json_file(
    path: Path,
    backup_root: Path,
    *,
    label: str | None = None,
    force: bool = False,
) -> Path | None:
    path = Path(path)
    if not path.is_file():
        return None
    data = load_json(path)
    if not force and not is_legacy(data):
        return None
    backup_root = Path(backup_root)
    backup_root.mkdir(parents=True, exist_ok=True)
    stem = label or path.stem
    version = schema_version(data)
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    backup = backup_root / f"{stem}.v{version}.{stamp}.{time.time_ns()}.json"
    shutil.copy2(path, backup)
    return backup


def backup_legacy_files(
    paths: Iterable[Path],
    backup_root: Path,
) -> list[Path]:
    backups: list[Path] = []
    for path in paths:
        backup = backup_json_file(path, backup_root)
        if backup is not None:
            backups.append(backup)
    return backups


def _atomic_write_json(path: Path, value: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = path.stat().st_mode & 0o777 if path.exists() else None
    payload = json.dumps(value, indent=2, ensure_ascii=False) + "\n"
    fd, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        if mode is not None:
            temporary.chmod(mode)
        os.replace(temporary, path)
    except BaseException:
        if temporary.exists():
            temporary.unlink()
        raise


def write_json(
    path: Path,
    value: Mapping[str, Any],
    *,
    backup_root: Path | None = None,
    backup_label: str | None = None,
    version: int = SCHEMA_VERSION,
) -> Path:
    path = Path(path)
    if backup_root is not None:
        backup_json_file(path, backup_root, label=backup_label)
    payload = dict(value)
    payload["schema_version"] = version
    try:
        _atomic_write_json(path, payload)
    except OSError as exc:
        raise SyncError(f"unable to write JSON file {path}: {exc}") from exc
    return path
