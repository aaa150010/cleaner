from __future__ import annotations

import os
import sys
import time
from contextlib import contextmanager


def command_phase(args: list[str]) -> str | None:
    if not args:
        return None
    program = args[0]
    if program == "ditto":
        if "-c" in args:
            return "zip.create"
        if "-x" in args:
            return "zip.extract"
        return "bundle.copy"
    if program == "hdiutil" and len(args) > 1:
        return {
            "create": "dmg.create",
            "verify": "dmg.verify",
            "attach": "dmg.attach",
            "detach": "dmg.detach",
        }.get(args[1])
    if program == "codesign":
        if "--sign" in args or "-s" in args:
            return "codesign.sign"
        if "--verify" in args:
            return "codesign.verify"
        return "codesign.inspect"
    if program == "gh":
        if args[1:3] == ["release", "download"]:
            return "network.release_download"
        if args[1:3] == ["release", "create"]:
            return "network.release_create"
        return "network.github"
    if program == "curl":
        return "network.fetch"
    if program == "git" and ("fetch" in args or "ls-remote" in args):
        return "network.git"
    if program == "open":
        return "install.open"
    return None


@contextmanager
def measure(phase: str | None):
    stream = sys.stderr
    if phase is None or stream is None or os.environ.get("CLEANER_TIMINGS") != "1":
        yield
        return
    started = time.perf_counter()
    try:
        yield
    finally:
        elapsed_ms = 1000 * (time.perf_counter() - started)
        try:
            print(f"timing {phase} elapsed_ms={elapsed_ms:.3f}", file=stream, flush=True)
        except (OSError, ValueError):
            pass
