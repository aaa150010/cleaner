from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest import mock

import cleaner_sync as cs


def completed(args, returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(args, returncode, stdout=stdout, stderr=stderr)


class DaemonTests(unittest.TestCase):
    def test_failure_backoff_skips_retry_and_fingerprint_change_reloads(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            state = base / "state"
            feed = state / "feed"
            server = mock.Mock()
            thread = mock.Mock()
            sleeps = []
            with mock.patch.object(cs, "STATE", state), mock.patch.object(
                cs, "FEED", feed
            ), mock.patch.object(
                cs, "LOGS", state / "logs"
            ), mock.patch.object(
                cs, "SIGNING", state / "signing"
            ), mock.patch.object(
                cs, "KEYS", state / "keys"
            ), mock.patch.object(
                cs, "BUILD_APP", state / "build/Cleaner.app"
            ), mock.patch.object(
                cs, "ThreadingHTTPServer", return_value=server
            ), mock.patch.object(
                cs.threading, "Thread", return_value=thread
            ), mock.patch.object(
                cs, "log"
            ), mock.patch.object(
                cs,
                "input_fingerprint",
                side_effect=[
                    {"digest": "fp1"},
                    {"digest": "fp1"},
                    {"digest": "fp1"},
                    {"digest": "fp2"},
                ],
            ), mock.patch.object(
                cs, "needs_rebuild", return_value=True
            ) as needs_rebuild, mock.patch.object(
                cs, "build_once", side_effect=cs.SyncError("anchor mismatch")
            ) as build_once, mock.patch.object(
                cs.time, "time", return_value=1000.0
            ), mock.patch.object(
                cs.time, "sleep", side_effect=sleeps.append
            ), mock.patch.object(
                cs.os, "execv"
            ) as execv:
                cs.daemon(20)
            self.assertEqual(needs_rebuild.call_count, 1)
            self.assertEqual(build_once.call_count, 1)
            self.assertEqual(len(sleeps), 2)
            self.assertEqual(execv.call_count, 1)
            self.assertTrue(server.shutdown.called)
            status = json.loads((state / "sync-status.json").read_text())
            self.assertEqual(status["failure_count"], 1)
            self.assertEqual(status["status"], "backoff")
            self.assertIn("anchor mismatch", status["last_error"])


class CommandTests(unittest.TestCase):
    def test_patch_audit_command_adds_disassembly_context(self):
        with tempfile.TemporaryDirectory() as tmp:
            mole = Path(tmp) / "Mole.app"
            exe = mole / "Contents/MacOS/Mole"
            exe.parent.mkdir(parents=True)
            exe.write_bytes(b"mole")
            report = {
                "ok": True,
                "specs": [
                    {
                        "name": "demo",
                        "arch": "arm64",
                        "masked_count": 1,
                        "expected_count": 1,
                        "matches": [{"vm_address": 0x1000}],
                    }
                ],
            }
            with mock.patch.object(
                cs.cleaner_patches, "audit_specs", return_value=report
            ) as audit, mock.patch.object(
                cs, "_disassembly_context", return_value=["0x1000: ret"]
            ):
                result = cs.patch_audit_command(mole, "all", context=3)
            audit.assert_called_once_with(
                exe, arches=("arm64", "x86_64"), context_bytes=12
            )
            self.assertEqual(
                result["specs"][0]["matches"][0]["disassembly"],
                ["0x1000: ret"],
            )
            self.assertEqual(result["context_instructions"], 3)

    def test_doctor_report_combines_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            state.mkdir()
            with mock.patch.object(cs, "STATE", state), mock.patch.object(
                cs,
                "upstream_metadata",
                return_value={"version": "1.26.2", "build": 450, "minimum_system_version": "14.0"},
            ), mock.patch.object(
                cs.cleaner_patches,
                "audit_specs",
                return_value={"ok": True, "specs": []},
            ), mock.patch.object(
                cs,
                "verify_identity_materials",
                return_value={"root_sha1": "aabb"},
            ), mock.patch.object(
                cs,
                "verify_installed_app",
                return_value={"version": "1.26.2", "build": 450007, "profile": "release"},
            ), mock.patch.object(
                cs,
                "status_report",
                return_value={"healthy": True, "issues": [], "sync_status": {"status": "healthy"}, "feed": {"build": 450007}},
            ), mock.patch.object(
                cs, "network_proxy", return_value=None
            ), mock.patch.object(
                cs.cleaner_provenance,
                "git_state",
                return_value={"branch": "main", "head": "abc", "tree": "def", "dirty": False},
            ):
                report = cs.doctor_report()
            self.assertTrue(report["healthy"], report)
            self.assertEqual(len(report["checks"]), 8)

    def test_build_release_rejects_dirty_source(self):
        with mock.patch.object(
            cs.cleaner_provenance,
            "require_clean_source",
            side_effect=cs.SyncError("working tree is not clean"),
        ):
            with self.assertRaises(cs.SyncError):
                cs.build_release_bundle(
                    "v1.26.2-cleaner.7",
                    {},
                    {"version": "1.26.2", "build": 450},
                )

    def test_appcast_uses_requested_minimum_system_version(self):
        xml = cs.make_appcast(
            "1.26.2",
            450007,
            "Cleaner.zip",
            "sig",
            123,
            minimum_system_version="15.2",
        )
        self.assertIn("<sparkle:minimumSystemVersion>15.2</sparkle:minimumSystemVersion>", xml)


class ReleaseInstallTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        release_dir = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.release_dir = release_dir
        self.app = release_dir / "Cleaner.app"
        app_files = {
            "main_binary_sha256": self.app / "Contents/MacOS/Cleaner",
            "helper_sha256": self.app / "Contents/Library/LaunchServices" / cs.HELPER_ID,
            "info_plist_sha256": self.app / "Contents/Info.plist",
        }
        for name, path in app_files.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(name)

        artifacts = release_dir / "artifacts"
        artifacts.mkdir()
        self.zip = artifacts / "Cleaner-1.26.2-450007-arm64.zip"
        self.dmg = artifacts / "Cleaner-1.26.2-450007-arm64.dmg"
        self.appcast = artifacts / "appcast.xml"
        artifacts_bytes = {self.zip: b"zip", self.dmg: b"dmg", self.appcast: b"xml"}
        for path, content in artifacts_bytes.items():
            path.write_bytes(content)
        (release_dir / "sparkle_ed25519.pub").write_text("test-public-key")

        self.tag = "v1.26.2-cleaner.7"
        app_meta = {
            "version": "1.26.2",
            "build": 450007,
            "patch_revision": 7,
            "minimum_system_version": "14.0",
        }
        manifest = {
            **app_meta,
            "schema_version": 2,
            "source_dirty": False,
            "git_head_at_build": "head",
            "git_tree_at_build": "tree",
            "tag": self.tag,
            "app_tree": cs.cleaner_verify.tree_digest(self.app),
            "files": {name: cs.sha256_file(path) for name, path in app_files.items()},
            "artifacts": {
                path.relative_to(release_dir).as_posix(): {
                    "size": path.stat().st_size,
                    "sha256": cs.sha256_file(path),
                }
                for path in (self.zip, self.dmg, self.appcast)
            },
        }
        (release_dir / "manifest.json").write_text(json.dumps(manifest))
        self.hdiutil = []
        self.mounted_images = []
        stack.enter_context(mock.patch.object(cs, "RELEASE", release_dir))
        stack.enter_context(mock.patch.object(cs, "KEYS", release_dir))
        stack.enter_context(
            mock.patch.object(cs, "current_identity", return_value={"root_sha1": "aabb"})
        )
        stack.enter_context(mock.patch.object(cs, "verify_app_bundle", return_value=app_meta))
        stack.enter_context(mock.patch.object(cs, "run", side_effect=self.fake_run))
        self.verify_appcast = stack.enter_context(
            mock.patch.object(cs, "parse_and_verify_appcast")
        )
        self.sha256_file = stack.enter_context(
            mock.patch.object(cs, "sha256_file", wraps=cs.sha256_file)
        )
        self.install_copy = stack.enter_context(
            mock.patch.object(cs, "install_copy", side_effect=self.fake_install)
        )
        self.verify_installed = stack.enter_context(
            mock.patch.object(cs, "verify_installed_app", return_value=app_meta)
        )

    def fake_run(self, args, **kwargs):
        if args[0] == "ditto":
            shutil.copytree(self.app, Path(args[-1]) / "Cleaner.app")
        elif args[0] == "hdiutil":
            self.hdiutil.append(args[1])
            if args[1] == "verify":
                metadata = self.dmg.stat()
                os.utime(
                    self.dmg,
                    ns=(metadata.st_atime_ns, metadata.st_mtime_ns + 1_000_000_000),
                )
            if args[1] == "attach":
                self.assertIn("-readonly", args)
                self.mounted_images.append(Path(args[-1]))
                mount = Path(args[args.index("-mountpoint") + 1])
                shutil.copytree(self.app, mount / "Cleaner.app")
                (mount / "Applications").symlink_to("/Applications")
                (mount / "使用说明.txt").write_text("instructions")
        return completed(args)

    def fake_install(self, source, target, *, launch, validate_fn, expected_build):
        self.assertTrue(source.is_dir())
        self.assertEqual(self.hdiutil[-1], "attach")
        self.assertTrue(launch)
        self.assertEqual(expected_build, 450007)
        return {"launched": True}

    def test_default_install_reuses_verified_mount_and_artifact_hashes(self):
        result = cs.install_release(self.tag)
        self.assertTrue(result["launched"])
        self.assertEqual(self.hdiutil, ["verify", "attach", "detach"])
        self.install_copy.assert_called_once()
        self.verify_installed.assert_called_once()
        paths = [call.args[0] for call in self.sha256_file.call_args_list]
        self.assertEqual(paths.count(self.zip), 1)
        self.assertEqual(paths.count(self.dmg), 1)
        self.assertNotIn(self.appcast, paths)

    def test_default_install_detaches_verified_mount_on_copy_failure(self):
        self.install_copy.side_effect = cs.SyncError("copy failed")
        with self.assertRaisesRegex(cs.SyncError, "copy failed"):
            cs.install_release(self.tag)
        self.assertEqual(self.hdiutil, ["verify", "attach", "detach"])
        self.verify_installed.assert_not_called()

    def test_explicit_dmg_is_checked_and_used_as_the_install_source(self):
        custom_dmg = self.release_dir / self.dmg.name
        custom_dmg.write_bytes(b"bad")
        with self.assertRaisesRegex(cs.SyncError, "DMG hash/size mismatch"):
            cs.install_release(self.tag, custom_dmg)
        self.assertEqual(self.mounted_images, [self.dmg])
        self.install_copy.assert_not_called()

        custom_dmg.write_bytes(self.dmg.read_bytes())
        self.mounted_images.clear()
        result = cs.install_release(self.tag, custom_dmg)
        self.assertEqual(self.mounted_images, [self.dmg, custom_dmg, custom_dmg])
        self.assertEqual(result["dmg"], str(custom_dmg))
        self.install_copy.assert_called_once()

    def test_release_verification_rejects_archive_replaced_during_verification(self):
        def replace_archive(*args, **kwargs):
            replacement = self.zip.with_suffix(".replacement")
            replacement.write_bytes(self.zip.read_bytes())
            replacement.replace(self.zip)

        self.verify_appcast.side_effect = replace_archive
        with self.assertRaisesRegex(cs.SyncError, "release artifact changed during verification"):
            cs.install_release(self.tag)
        self.assertEqual(self.hdiutil, ["verify", "attach", "detach"])
        self.install_copy.assert_not_called()

    def test_release_verification_retains_manifest_hash_check(self):
        self.dmg.write_bytes(b"bad")
        with self.assertRaisesRegex(cs.SyncError, "manifest hash/size mismatch for artifacts/.*dmg"):
            cs.install_release(self.tag)
        self.install_copy.assert_not_called()


if __name__ == "__main__":
    unittest.main()
