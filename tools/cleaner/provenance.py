from __future__ import annotations

import importlib.metadata
import platform
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from .errors import SyncError


def _default_run(
    args: Sequence[str],
    *,
    cwd: Path | None = None,
    check: bool = True,
    timeout: float = 30,
) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run(
            list(args),
            cwd=cwd,
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        if check:
            raise SyncError(f"{' '.join(args)} failed: {exc}") from exc
        return subprocess.CompletedProcess(list(args), 127, "", str(exc))
    if check and result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise SyncError(
            f"{' '.join(args)} failed ({result.returncode}): {detail}"
        )
    return result


def _run(
    run_fn: Callable[..., subprocess.CompletedProcess[Any]] | None,
    args: Sequence[str],
    *,
    cwd: Path | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[Any]:
    runner = _default_run if run_fn is None else run_fn
    try:
        return runner(list(args), cwd=cwd, check=check)
    except TypeError:
        if check:
            return runner(list(args), cwd=cwd)
        try:
            return runner(list(args), cwd=cwd, check=False)
        except TypeError:
            return runner(list(args), cwd=cwd)


def _text(result: subprocess.CompletedProcess[Any]) -> str:
    value = result.stdout or ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").strip()
    return str(value).strip()


def git_state(
    root: Path,
    run_fn: Callable[..., subprocess.CompletedProcess[Any]] | None = None,
) -> dict[str, Any]:
    root = Path(root)
    branch = _text(_run(run_fn, ["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=root))
    status = _text(_run(run_fn, ["git", "status", "--porcelain"], cwd=root))
    head = _text(_run(run_fn, ["git", "rev-parse", "HEAD"], cwd=root))
    tree = _text(_run(run_fn, ["git", "rev-parse", "HEAD^{tree}"], cwd=root))
    if not head or not tree:
        raise SyncError("unable to determine git HEAD or tree")
    status_lines = [line for line in status.splitlines() if line.strip()]
    return {
        "branch": branch,
        "head": head,
        "tree": tree,
        "dirty": bool(status_lines),
        "status": status,
        "status_lines": status_lines,
    }


def require_clean_source(
    root: Path,
    run_fn: Callable[..., subprocess.CompletedProcess[Any]] | None = None,
    *,
    expected_branch: str | None = "main",
) -> dict[str, Any]:
    state = git_state(root, run_fn=run_fn)
    if expected_branch is not None and state["branch"] != expected_branch:
        raise SyncError(
            f"source requires branch {expected_branch}, current branch is {state['branch']}"
        )
    if state["dirty"]:
        raise SyncError(
            "working tree is not clean; commit source changes before building:\n"
            + state["status"]
        )
    return state


def manifest_source_fields(state: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "git_head_at_build": str(state["head"]),
        "git_tree_at_build": str(state["tree"]),
        "source_dirty": bool(state["dirty"]),
    }


def verify_manifest_source(
    manifest: Mapping[str, Any],
    state: Mapping[str, Any],
) -> None:
    head = manifest.get("git_head_at_build")
    tree = manifest.get("git_tree_at_build")
    if not head or not tree:
        raise SyncError(
            "release manifest is not bound to a git commit and tree; rebuild before publishing"
        )
    if manifest.get("source_dirty") is not False:
        raise SyncError("release manifest was built from a dirty working tree")
    if head != state.get("head") or tree != state.get("tree"):
        raise SyncError(
            f"release manifest source {head[:12]}/{tree[:12]} differs from "
            f"current HEAD {str(state.get('head', ''))[:12]}/{str(state.get('tree', ''))[:12]}"
        )


def _best_effort_text(
    run_fn: Callable[..., subprocess.CompletedProcess[Any]] | None,
    args: Sequence[str],
    *,
    timeout: float = 15,
) -> str | None:
    try:
        runner = _default_run if run_fn is None else run_fn
        try:
            result = runner(list(args), check=False, timeout=timeout)
        except TypeError:
            result = runner(list(args), check=False)
    except (SyncError, OSError, subprocess.TimeoutExpired):
        return None
    if getattr(result, "returncode", 1) != 0:
        return None
    text = _text(result)
    return text or None


def toolchain_metadata(
    run_fn: Callable[..., subprocess.CompletedProcess[Any]] | None = None,
) -> dict[str, Any]:
    dependencies: dict[str, str | None] = {}
    for name in ("cryptography", "macholib", "Pillow"):
        try:
            dependencies[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            dependencies[name] = None
        except Exception:
            dependencies[name] = None
    macos_version = _best_effort_text(run_fn, ["sw_vers", "-productVersion"])
    macos_build = _best_effort_text(run_fn, ["sw_vers", "-buildVersion"])
    xcode_text = _best_effort_text(run_fn, ["xcodebuild", "-version"])
    xcode_version = xcode_text.splitlines()[0].strip() if xcode_text else None
    clang_text = _best_effort_text(run_fn, ["clang", "--version"])
    clang_version = clang_text.splitlines()[0].strip() if clang_text else None
    return {
        "python": sys.version.split()[0],
        "python_implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "macos_version": macos_version,
        "macos_build": macos_build,
        "xcode_version": xcode_version,
        "clang_version": clang_version,
        "dependencies": dependencies,
    }
