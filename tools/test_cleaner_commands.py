from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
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

    def test_install_release_mounts_dmg_and_uses_launching_install(self):
        with tempfile.TemporaryDirectory() as tmp:
            release_dir = Path(tmp) / "release"
            artifacts = release_dir / "artifacts"
            artifacts.mkdir(parents=True)
            dmg = artifacts / "Cleaner-1.26.2-450007-arm64.dmg"
            dmg.write_bytes(b"dmg")
            manifest = {
                "schema_version": 2,
                "tag": "v1.26.2-cleaner.7",
                "version": "1.26.2",
                "build": 450007,
                "upstream_build": 450,
                "artifacts": {},
            }
            (release_dir / "manifest.json").write_text(json.dumps(manifest))
            verified = {
                "tag": "v1.26.2-cleaner.7",
                "version": "1.26.2",
                "build": 450007,
                "dmg": str(dmg),
                "zip": str(artifacts / "Cleaner.zip"),
                "appcast": str(artifacts / "appcast.xml"),
            }

            def fake_run(args, **kwargs):
                if args[0] == "hdiutil" and "attach" in args:
                    mount = Path(args[args.index("-mountpoint") + 1])
                    app = mount / "Cleaner.app"
                    (app / "Contents/MacOS").mkdir(parents=True)
                    (app / "Contents/MacOS/Cleaner").write_text("new")
                return completed(args)

            with mock.patch.object(cs, "RELEASE", release_dir), mock.patch.object(
                cs, "current_identity", return_value={"root_sha1": "aabb"}
            ), mock.patch.object(
                cs, "verify_release_directory", return_value=verified
            ), mock.patch.object(
                cs, "run", side_effect=fake_run
            ), mock.patch.object(
                cs, "install_copy", return_value={"launched": True}
            ) as install_copy, mock.patch.object(
                cs,
                "verify_installed_app",
                return_value={"version": "1.26.2", "build": 450007},
            ):
                result = cs.install_release("v1.26.2-cleaner.7")
            self.assertTrue(result["launched"])
            install_copy.assert_called_once()
            self.assertTrue(install_copy.call_args.kwargs["launch"])
            self.assertEqual(install_copy.call_args.kwargs["expected_build"], 450007)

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


if __name__ == "__main__":
    unittest.main()
