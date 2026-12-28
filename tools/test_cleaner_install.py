from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cleaner.install import (
    atomic_replace_dir,
    atomic_swap_dirs,
    install_bundle,
    recover_install_transaction,
)
from cleaner.errors import SyncError


def completed(args, returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(args, returncode, stdout=stdout, stderr=stderr)


def make_app(path: Path, marker: str) -> None:
    macos = path / "Contents/MacOS"
    macos.mkdir(parents=True)
    (macos / "Cleaner").write_text(marker)
    (macos / "Cleaner").chmod(0o755)
    (path / "marker").write_text(marker)


class AtomicSwapTests(unittest.TestCase):
    def test_atomic_replace_dir_restores_backup_on_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            destination = base / "Cleaner.app"
            make_app(destination, "old")
            with self.assertRaises(FileNotFoundError):
                atomic_replace_dir(base / "missing.app", destination)
            self.assertEqual((destination / "marker").read_text(), "old")

    def test_atomic_swap_uses_fallback_and_returns_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            destination = base / "Cleaner.app"
            source = base / "staging.app"
            make_app(destination, "old")
            make_app(source, "new")
            backup = atomic_swap_dirs(source, destination, swap_fn=lambda _a, _b: False)
            self.assertIsNotNone(backup)
            self.assertEqual((destination / "marker").read_text(), "new")
            self.assertEqual((backup / "marker").read_text(), "old")

    def test_atomic_swap_uses_platform_swap_when_supported(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            destination = base / "Cleaner.app"
            source = base / "staging.app"
            make_app(destination, "old")
            make_app(source, "new")
            try:
                backup = atomic_swap_dirs(source, destination)
            except OSError:
                self.skipTest("filesystem does not support RENAME_SWAP")
            self.assertEqual((destination / "marker").read_text(), "new")
            self.assertEqual((backup / "marker").read_text(), "old")


class InstallBundleTests(unittest.TestCase):
    def test_running_quit_failure_aborts_without_replacing_old_app(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source = base / "new.app"
            destination = base / "Cleaner.app"
            make_app(source, "new")
            make_app(destination, "old")
            calls = []

            def run_fn(args, **kwargs):
                calls.append(args)
                if args[0] == "pgrep":
                    return completed(args, stdout="123\n")
                if args[0] == "osascript":
                    return completed(args)
                return completed(args)

            with mock.patch("cleaner.install.time.sleep", return_value=None):
                with self.assertRaises(SyncError):
                    install_bundle(
                        source,
                        destination,
                        bundle_id="com.lwh.CleanerX",
                        journal_path=base / "install.json",
                        run_fn=run_fn,
                        quit_timeout=0.01,
                        monotonic_fn=mock.Mock(side_effect=[0, 0, 1]),
                    )
            self.assertEqual((destination / "marker").read_text(), "old")
            self.assertFalse((base / "install.json").exists())

    def test_install_copies_swaps_validates_and_launches(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source = base / "new.app"
            destination = base / "Cleaner.app"
            make_app(source, "new")
            make_app(destination, "old")
            launched = []
            refreshed = []

            def run_fn(args, **kwargs):
                if args[0] == "pgrep":
                    return completed(args, returncode=1)
                return completed(args)

            def validate(path):
                if (path / "marker").read_text() != "new":
                    raise SyncError("wrong build")

            result = install_bundle(
                source,
                destination,
                bundle_id="com.lwh.CleanerX",
                journal_path=base / "install.json",
                validate_fn=validate,
                run_fn=run_fn,
                launch_fn=launched.append,
                refresh_fn=refreshed.append,
                launch_timeout=0,
            )
            self.assertTrue(result["launched"])
            self.assertEqual((destination / "marker").read_text(), "new")
            self.assertEqual(launched, [destination])
            self.assertEqual(refreshed, [destination])
            self.assertFalse((base / "install.json").exists())

    def test_validation_failure_restores_old_app(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source = base / "new.app"
            destination = base / "Cleaner.app"
            make_app(source, "new")
            make_app(destination, "old")
            launched = []

            def run_fn(args, **kwargs):
                if args[0] == "pgrep":
                    return completed(args, returncode=1)
                return completed(args)

            def validate(path):
                if (path / "marker").read_text() != "new":
                    raise SyncError("wrong build")
                if path == destination:
                    raise SyncError("post-install validation failed")

            with self.assertRaises(SyncError):
                install_bundle(
                    source,
                    destination,
                    bundle_id="com.lwh.CleanerX",
                    journal_path=base / "install.json",
                    validate_fn=validate,
                    run_fn=run_fn,
                    launch_fn=launched.append,
                    launch_timeout=0,
                )
            self.assertEqual((destination / "marker").read_text(), "old")


class RecoveryTests(unittest.TestCase):
    def test_recovers_backup_when_destination_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            destination = base / "Cleaner.app"
            backup = base / ".Cleaner.app.old"
            staging = base / ".Cleaner.app.install"
            make_app(backup, "old")
            make_app(staging, "new")
            journal = base / "install.json"
            journal.write_text(
                json.dumps(
                    {
                        "destination": str(destination),
                        "staging": str(staging),
                        "backup": str(backup),
                        "phase": "backup_moved",
                    }
                )
            )
            recover_install_transaction(journal)
            self.assertEqual((destination / "marker").read_text(), "old")
            self.assertFalse(staging.exists())
            self.assertFalse(journal.exists())

    def test_recovers_fallback_backup_after_crash_during_swap(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            destination = base / "Cleaner.app"
            fallback = base / ".Cleaner.app.old"
            staging = base / ".Cleaner.app.install"
            make_app(fallback, "old")
            make_app(staging, "new")
            journal = base / "install.json"
            journal.write_text(
                json.dumps(
                    {
                        "destination": str(destination),
                        "staging": str(staging),
                        "backup": "",
                        "fallback_backup": str(fallback),
                        "phase": "swapping",
                    }
                )
            )
            recover_install_transaction(journal)
            self.assertEqual((destination / "marker").read_text(), "old")
            self.assertFalse(staging.exists())
            self.assertFalse(fallback.exists())

    def test_prepared_journal_removes_orphaned_staging(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            destination = base / "Cleaner.app"
            staging = base / ".Cleaner.app.install"
            make_app(destination, "old")
            make_app(staging, "new")
            journal = base / "install.json"
            journal.write_text(
                json.dumps(
                    {
                        "destination": str(destination),
                        "staging": str(staging),
                        "backup": "",
                        "phase": "prepared",
                    }
                )
            )
            recover_install_transaction(
                journal,
                validate_fn=lambda path: (_ for _ in ()).throw(SyncError("not installed"))
                if path == destination
                else None,
            )
            self.assertEqual((destination / "marker").read_text(), "old")
            self.assertFalse(staging.exists())


if __name__ == "__main__":
    unittest.main()
