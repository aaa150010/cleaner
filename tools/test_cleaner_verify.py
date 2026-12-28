from __future__ import annotations

import plistlib
import subprocess
import tempfile
import unittest
from pathlib import Path

from cleaner.errors import SyncError
from cleaner.verify import (
    tree_digest,
    verify_manifest_against_app,
    verify_nested_signatures,
)


def make_app(root: Path, *, version="1.26.2", build="450007", marker="new") -> Path:
    app = root / "Cleaner.app"
    (app / "Contents/MacOS").mkdir(parents=True)
    (app / "Contents/Library/LaunchServices").mkdir(parents=True)
    (app / "Contents/MacOS/Cleaner").write_bytes(b"\xcf\xfa\xed\xfe" + marker.encode())
    (app / "Contents/Library/LaunchServices/com.lwh.CleanerX.systemhelper").write_bytes(
        b"\xcf\xfa\xed\xfehelper-" + marker.encode()
    )
    with (app / "Contents/Info.plist").open("wb") as handle:
        plistlib.dump(
            {
                "CFBundleShortVersionString": version,
                "CFBundleVersion": build,
                "LSMinimumSystemVersion": "14.0",
            },
            handle,
        )
    return app


class TreeDigestTests(unittest.TestCase):
    def test_tree_digest_is_deterministic_and_detects_content_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = make_app(root)
            first = tree_digest(app)
            second = tree_digest(app)
            self.assertEqual(first, second)
            (app / "Contents/MacOS/Cleaner").write_bytes(b"\xcf\xfa\xed\xfechanged")
            self.assertNotEqual(first, tree_digest(app))


class NestedSignatureTests(unittest.TestCase):
    def test_requires_cleaner_root_for_each_macho(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = make_app(Path(tmp))

            def fake_run(args, **kwargs):
                target = args[-1]
                if target.endswith("Cleaner") or target.endswith("systemhelper"):
                    return subprocess.CompletedProcess(
                        args,
                        0,
                        stdout='designated => identifier "x" and certificate root = H"aabbcc"',
                        stderr="",
                    )
                return subprocess.CompletedProcess(args, 1, stdout="", stderr="bad")

            verified = verify_nested_signatures(app, "AABBCC", run_fn=fake_run)
            self.assertEqual(len(verified), 2)

            def bad_run(args, **kwargs):
                return subprocess.CompletedProcess(
                    args,
                    0,
                    stdout='certificate root = H"other"',
                    stderr="",
                )

            with self.assertRaises(SyncError):
                verify_nested_signatures(app, "AABBCC", run_fn=bad_run)


class ManifestVerificationTests(unittest.TestCase):
    def test_manifest_version_tree_and_file_hashes_are_enforced(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = make_app(root)
            digest = tree_digest(app)
            import hashlib

            def sha(path: Path) -> str:
                return hashlib.sha256(path.read_bytes()).hexdigest()

            manifest = {
                "version": "1.26.2",
                "build": 450007,
                "minimum_system_version": "14.0",
                "app_tree": digest,
                "files": {
                    "main_binary_sha256": sha(app / "Contents/MacOS/Cleaner"),
                    "helper_sha256": sha(
                        app
                        / "Contents/Library/LaunchServices/com.lwh.CleanerX.systemhelper"
                    ),
                    "info_plist_sha256": sha(app / "Contents/Info.plist"),
                },
            }
            verify_manifest_against_app(app, manifest)

            bad = dict(manifest, version="1.26.1")
            with self.assertRaises(SyncError):
                verify_manifest_against_app(app, bad)
            bad = dict(manifest, app_tree={"sha256": "0" * 64})
            with self.assertRaises(SyncError):
                verify_manifest_against_app(app, bad)


if __name__ == "__main__":
    unittest.main()
