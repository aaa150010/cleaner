#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from cleaner import timing as cleaner_timing
from cleaner_sync import (
    INSTALLED_APP,
    RELEASE,
    SOURCE_APP,
    SyncError,
    current_identity,
    run,
    verify_installed_app,
    verify_public_feed,
    verify_release_directory,
)


def check(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"FAIL: {message}")
    print(f"ok: {message}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Static integrity checks for Cleaner builds")
    parser.add_argument(
        "--mode",
        choices=("installed", "release", "public"),
        default="installed",
        help="installed (default): verify /Applications/Cleaner.app; release: verify STATE/release; public: verify GitHub latest feed",
    )
    parser.add_argument("--release-dir", type=Path, default=RELEASE)
    parser.add_argument("--app", type=Path, default=INSTALLED_APP)
    parser.add_argument(
        "--require-current-fingerprint",
        action="store_true",
        help="release mode: also require the manifest fingerprint to match current scripts/assets",
    )
    args = parser.parse_args()

    try:
        if args.mode == "installed":
            info = verify_installed_app(args.app)
            check(args.app.is_dir(), "Cleaner.app exists")
            check(SOURCE_APP.is_dir(), "original Mole.app exists")
            check(
                run(["codesign", "--verify", "--deep", "--strict", str(SOURCE_APP)]).returncode == 0,
                "original Mole.app signature is unchanged",
            )
            check(info["arch"] == "arm64", "Cleaner.app is arm64-only")
            check(True, f"Cleaner Bundle ID, Helper requirement and patches verified ({info['version']} build {info['build']})")
            check(True, "installed static checks passed")
            return 0

        if args.mode == "release":
            info = verify_release_directory(
                args.release_dir,
                identity=current_identity(),
                require_current_fingerprint=args.require_current_fingerprint,
            )
            check(Path(info["zip"]).is_file(), f"release ZIP verified: {Path(info['zip']).name}")
            check(Path(info["dmg"]).is_file(), f"release DMG verified: {Path(info['dmg']).name}")
            check(True, f"appcast build and Ed25519 signature verified for build {info['build']}")
            check(True, f"manifest artifact hashes verified for tag {info['tag']}")
            if args.require_current_fingerprint:
                check(True, "current source fingerprint matches release manifest")
            else:
                check(
                    True,
                    "historical manifest verified; use --require-current-fingerprint for current source match",
                )
            print("all release checks passed")
            return 0

        manifest_json = args.release_dir / "manifest.json"
        if not manifest_json.is_file():
            raise SystemExit("FAIL: manifest.json missing; run release --build-only first")
        manifest = json.loads(manifest_json.read_text(encoding="utf-8"))
        tag = manifest["tag"]
        latest_info = run(
            [
                "gh",
                "api",
                "repos/aaa150010/cleaner/releases/latest",
                "--jq",
                "{tag_name,is_draft:.draft,is_prerelease:.prerelease}",
            ],
            check=False,
        )
        check(latest_info.returncode == 0, "GitHub latest release metadata is reachable")
        latest_data = json.loads(latest_info.stdout)
        check(latest_data.get("tag_name") == tag, f"GitHub latest tag is {tag}")
        check(not latest_data.get("is_draft") and not latest_data.get("is_prerelease"), "GitHub latest is a formal non-draft release")
        meta = verify_public_feed(
            manifest["build"],
            expected_version=manifest["version"],
            expected_tag=tag,
            attempts=3,
        )
        check(meta["build"] == manifest["build"], f"public appcast build is {meta['build']}")
        check(meta["version"] == manifest["version"], f"public appcast version is {meta['version']}")
        check(meta["url"].endswith(f"/{tag}/Cleaner-{manifest['version']}-{manifest['build']}-arm64.zip"), "public enclosure URL points to expected release ZIP")
        check(True, "public ZIP download length, Ed25519 signature and SHA-256 match local release")
        print("all public checks passed")
        return 0
    except SyncError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    with cleaner_timing.measure("verify_cleaner.total"):
        raise SystemExit(main())
