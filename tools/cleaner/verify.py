from __future__ import annotations

import hashlib
import json
import os
import plistlib
import stat
import subprocess
from pathlib import Path
from typing import Callable

from .errors import SyncError


MACHO_MAGICS = {
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
    b"\xca\xfe\xba\xbf",
    b"\xbf\xba\xfe\xca",
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
}


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def tree_digest(root: Path) -> dict:
    root = Path(root)
    if not root.is_dir():
        raise SyncError(f"bundle directory missing: {root}")
    entries: list[dict] = []
    for path in sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()):
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            entries.append(
                {
                    "path": relative,
                    "type": "symlink",
                    "target": os.readlink(path),
                }
            )
            continue
        info = path.lstat()
        mode = stat.S_IMODE(info.st_mode)
        if path.is_dir():
            entries.append({"path": relative, "type": "dir", "mode": mode})
        elif path.is_file():
            entries.append(
                {
                    "path": relative,
                    "type": "file",
                    "mode": mode,
                    "size": info.st_size,
                    "sha256": _sha256_file(path),
                }
            )
        else:
            entries.append({"path": relative, "type": "other", "mode": mode})
    encoded = json.dumps(
        entries, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return {
        "sha256": hashlib.sha256(encoded).hexdigest(),
        "entries": len(entries),
    }


def _is_macho(path: Path) -> bool:
    if path.is_symlink() or not path.is_file():
        return False
    try:
        with path.open("rb") as handle:
            return handle.read(4) in MACHO_MAGICS
    except OSError:
        return False


def verify_nested_signatures(
    app: Path,
    root_sha1: str,
    *,
    run_fn: Callable[..., subprocess.CompletedProcess],
) -> list[str]:
    app = Path(app)
    expected = root_sha1.lower()
    verified: list[str] = []
    macho_files = sorted(
        path for path in app.rglob("*") if _is_macho(path)
    )
    if not macho_files:
        raise SyncError(f"no Mach-O components found in {app}")
    for path in macho_files:
        result = run_fn(["codesign", "-d", "-r-", str(path)], check=False)
        requirement = (result.stdout or "") + (result.stderr or "")
        if result.returncode != 0 or f'certificate root = h"{expected}"' not in requirement.lower():
            raise SyncError(
                f"nested component is not signed by Cleaner identity: {path.relative_to(app)}"
            )
        verified.append(path.relative_to(app).as_posix())
    return verified


def verify_manifest_against_app(
    app: Path,
    manifest: dict,
    *,
    release_dir: Path | None = None,
    root_sha1: str | None = None,
    run_fn: Callable[..., subprocess.CompletedProcess] | None = None,
) -> dict:
    app = Path(app)
    info_path = app / "Contents/Info.plist"
    if not info_path.is_file():
        raise SyncError(f"installed Info.plist missing: {info_path}")
    with info_path.open("rb") as handle:
        info = plistlib.load(handle)
    version = manifest.get("version")
    build = manifest.get("build")
    if version is not None and str(info.get("CFBundleShortVersionString")) != str(version):
        raise SyncError(
            f"installed version {info.get('CFBundleShortVersionString')} != release {version}"
        )
    if build is not None and str(info.get("CFBundleVersion")) != str(build):
        raise SyncError(
            f"installed build {info.get('CFBundleVersion')} != release {build}"
        )
    expected_minimum = manifest.get("minimum_system_version")
    if expected_minimum is not None and str(info.get("LSMinimumSystemVersion")) != str(
        expected_minimum
    ):
        raise SyncError(
            f"installed minimum system version {info.get('LSMinimumSystemVersion')} "
            f"!= release {expected_minimum}"
        )

    digest = tree_digest(app)
    expected_tree = manifest.get("app_tree")
    if isinstance(expected_tree, dict) and expected_tree.get("sha256"):
        if digest["sha256"] != expected_tree["sha256"]:
            raise SyncError("installed app tree hash differs from release manifest")
    if release_dir is not None:
        reference_app = Path(release_dir) / "Cleaner.app"
        if reference_app.is_dir():
            reference_digest = tree_digest(reference_app)
            if digest["sha256"] != reference_digest["sha256"]:
                raise SyncError("installed app tree differs from release Cleaner.app")

    expected_files = manifest.get("files") or {}
    checks = {
        "main_binary_sha256": app / "Contents/MacOS/Cleaner",
        "helper_sha256": app
        / "Contents/Library/LaunchServices"
        / "com.lwh.CleanerX.systemhelper",
        "info_plist_sha256": info_path,
    }
    for key, path in checks.items():
        expected = expected_files.get(key)
        if expected is None:
            continue
        if not path.is_file():
            raise SyncError(f"installed file missing for {key}: {path}")
        if _sha256_file(path) != expected:
            raise SyncError(f"installed {key} differs from release manifest")

    nested: list[str] = []
    if root_sha1:
        if run_fn is None:
            raise SyncError("run_fn is required when verifying nested signatures")
        nested = verify_nested_signatures(app, root_sha1, run_fn=run_fn)
    return {
        "tree": digest,
        "nested_components": nested,
    }
