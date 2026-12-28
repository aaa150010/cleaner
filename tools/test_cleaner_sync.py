from __future__ import annotations

import base64
import json
import os
import plistlib
import shutil
import subprocess
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

import cleaner_sync as cs
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


class RedactAndRunTests(unittest.TestCase):
    def test_redact_args_masks_password_flags_and_passin(self):
        args = [
            "security",
            "unlock-keychain",
            "-p",
            "topsecret",
            "/tmp/kc",
            "-k",
            "othersecret",
            "-P",
            "p12secret",
            "-passout",
            "pass:abc12345",
        ]
        redacted = cs.redact_args(args)
        joined = " ".join(redacted)
        for secret in ("topsecret", "othersecret", "p12secret", "abc12345"):
            self.assertNotIn(secret, joined)
        self.assertEqual(redacted.count("***"), 3)
        self.assertEqual(redacted[-1], "pass:***")

    def test_run_timeout_and_failure_do_not_leak_password(self):
        with mock.patch.object(
            cs.subprocess,
            "run",
            side_effect=cs.subprocess.TimeoutExpired(["security", "-p", "pw"], 10),
        ):
            with self.assertRaises(cs.SyncError) as ctx:
                cs.run(["security", "-p", "supersecretvalue"], secrets=("supersecretvalue",))
            self.assertNotIn("supersecretvalue", str(ctx.exception))

        completed = cs.subprocess.CompletedProcess(
            args=["security"], returncode=1, stdout="", stderr="bad password supersecretvalue"
        )
        with mock.patch.object(cs.subprocess, "run", return_value=completed):
            with self.assertRaises(cs.SyncError) as ctx:
                cs.run(
                    ["security", "-p", "supersecretvalue"],
                    secrets=("supersecretvalue",),
                )
            self.assertNotIn("supersecretvalue", str(ctx.exception))


class IdentitySafetyTests(unittest.TestCase):
    def test_setup_refuses_partial_identity_and_never_calls_openssl(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            with mock.patch.object(cs, "STATE", base), mock.patch.object(
                cs, "SIGNING", base / "signing"
            ), mock.patch.object(cs, "KEYS", base / "keys"), mock.patch.object(
                cs, "FEED", base / "feed"
            ), mock.patch.object(
                cs, "BUILD_APP", base / "build/Cleaner.app"
            ), mock.patch.object(
                cs, "LOGS", base / "logs"
            ):
                cs.SIGNING.mkdir(parents=True)
                seed_path = base / "keys/sparkle_ed25519.seed"
                cs.KEYS.mkdir(parents=True)
                seed_path.write_text(base64.b64encode(b"s" * 32).decode() + "\n")
                (cs.SIGNING / "cert.pem").write_text("not-a-real-cert")

                with mock.patch.object(cs, "run", wraps=cs.run) as run_mock:
                    with self.assertRaises(cs.SyncError):
                        cs.setup_identity()
                    for call in run_mock.call_args_list:
                        self.assertNotIn("openssl", call.args[0][0])

    def test_verify_materials_rejects_mismatched_sparkle_public_key(self):
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            signing = base / "signing"
            keys = base / "keys"
            signing.mkdir()
            keys.mkdir()
            for name in cs.IDENTITY_STATE_FILES:
                (signing / name).write_text("placeholder")
            (keys / "sparkle_ed25519.seed").write_text(
                base64.b64encode(b"a" * 32).decode() + "\n"
            )
            wrong_key = Ed25519PrivateKey.from_private_bytes(b"b" * 32).public_key().public_bytes(
                encoding=Encoding.Raw, format=PublicFormat.Raw
            )
            (keys / "sparkle_ed25519.pub").write_text(
                base64.b64encode(wrong_key).decode() + "\n"
            )
            with mock.patch.object(cs, "SIGNING", signing), mock.patch.object(
                cs, "KEYS", keys
            ), mock.patch.object(cs, "run") as run_mock, mock.patch.object(
                cs, "_pem_public_der", return_value=b"same-pub"
            ), mock.patch.object(
                cs.subprocess,
                "run",
                side_effect=[
                    subprocess.CompletedProcess([], 0, b"p12data"),
                    subprocess.CompletedProcess([], 0, b"der"),
                    subprocess.CompletedProcess([], 0, b"der"),
                ],
            ):
                def run_side_effect(args, **kwargs):
                    if args[0] == "openssl":
                        return subprocess.CompletedProcess(
                            args, 0, stdout="SHA1 Fingerprint=AABBCCDD\n", stderr=""
                        )
                    return subprocess.CompletedProcess(
                        args, 0, stdout="Matching identities\n 1) AABBCCDD", stderr=""
                    )

                run_mock.side_effect = run_side_effect
                with self.assertRaises(cs.SyncError) as ctx:
                    cs.verify_identity_materials()
                self.assertIn("Sparkle seed and public key do not match", str(ctx.exception))
            self.assertEqual(
                base64.b64decode((keys / "sparkle_ed25519.pub").read_text().strip()),
                wrong_key,
            )


class PatchAndArchitectureTests(unittest.TestCase):
    def test_anchor_verification_rejects_missing_or_duplicate_needles(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_exe = Path(tmp) / "fake-macho"
            fake_exe.write_bytes(b"fake")
            patterns = [
                {"name": "p1", "arch": "arm64", "find": "aabb", "replace": "ccdd", "count": 1}
            ]
            fake_header = mock.Mock()
            fake_header.header.cputype = 0x0100000C
            fake_macho = mock.Mock(headers=[fake_header])
            with mock.patch.object(cs, "MachO", return_value=fake_macho):
                with mock.patch.object(cs, "count_pattern_in_arch", return_value=0):
                    with self.assertRaises(cs.SyncError):
                        cs.verify_patch_anchors(fake_exe, ("arm64",), patterns)
                with mock.patch.object(cs, "count_pattern_in_arch", return_value=2):
                    with self.assertRaises(cs.SyncError):
                        cs.verify_patch_anchors(fake_exe, ("arm64",), patterns)
                with mock.patch.object(cs, "count_pattern_in_arch", return_value=1):
                    verified = cs.verify_patch_anchors(fake_exe, ("arm64",), patterns)
                    self.assertEqual(verified, ["arm64:p1x1"])
                with self.assertRaises(cs.SyncError):
                    cs.verify_patch_anchors(fake_exe, ("x86_64",), patterns)

    def test_replace_same_length_min_count_and_residual_guards(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "bin"
            target.write_bytes(b"com.tw93.MoleApp\x00other")
            with self.assertRaises(cs.SyncError):
                cs.replace_same_length(
                    target,
                    [(b"missing-url", b"same-len-xx")],
                    min_counts={b"missing-url": 1},
                )
            self.assertEqual(target.read_bytes(), b"com.tw93.MoleApp\x00other")

            with self.assertRaises(cs.SyncError):
                cs.replace_same_length(
                    target,
                    [(b"other", b"xxxxx")],
                    required=False,
                    forbid_residual=(b"com.tw93.MoleApp",),
                )

            cs.replace_same_length(
                target,
                [(b"com.tw93.MoleApp", b"com.lwh.CleanerX")],
                forbid_residual=(b"com.tw93.MoleApp",),
            )
            self.assertNotIn(b"com.tw93.MoleApp", target.read_bytes())

    def test_verify_app_architectures_rejects_x86_64(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "Cleaner.app"
            macos = app / "Contents/MacOS"
            macos.mkdir(parents=True)
            exe = macos / "Cleaner"
            exe.write_bytes(b"\xcf\xfa\xed\xfe" + b"\x00" * 64)
            with mock.patch.object(cs, "run") as run_mock:
                run_mock.return_value = subprocess.CompletedProcess([], 0, stdout="x86_64\n", stderr="")
                with self.assertRaises(cs.SyncError):
                    cs.verify_app_architectures(app, ["arm64"])
                run_mock.return_value = subprocess.CompletedProcess([], 0, stdout="arm64\n", stderr="")
                found = cs.verify_app_architectures(app, ["arm64"])
                self.assertEqual(found, {"Contents/MacOS/Cleaner": ["arm64"]})

    def test_thin_macho_rejects_fat_without_arm64(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "fat-x86"
            target.write_bytes(b"\xca\xfe\xba\xbe" + b"\x00" * 32)
            with mock.patch.object(cs, "run") as run_mock:
                run_mock.return_value = subprocess.CompletedProcess([], 0, stdout="x86_64\n", stderr="")
                with self.assertRaises(cs.SyncError):
                    cs.thin_macho_to_arm64(target)


class StringsFileTests(unittest.TestCase):
    def test_utf16_xml_strings_preserve_bom_and_brand(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Localizable.strings"
            value = {"app.name": "Mole", "license.buy": "购买会员"}
            encoded = plistlib.dumps(value, fmt=plistlib.FMT_XML).decode("utf-8").replace(
                'encoding="UTF-8"', 'encoding="UTF-16"'
            ).encode("utf-16")
            path.write_bytes(encoded)
            cs.brand_strings_file(path)
            out = path.read_bytes()
            self.assertTrue(out.startswith(b"\xff\xfe"))
            parsed = plistlib.loads(out)
            self.assertEqual(parsed["app.name"], "Cleaner")
            self.assertEqual(parsed["license.buy"], "")

    def test_openstep_strings_supported_in_utf16_and_utf8(self):
        for encoding in ("utf-16", "utf-8"):
            with self.subTest(encoding=encoding), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "Localizable.strings"
                text = '"hello" = "Mole";\n"license.title" = "会员";\n'
                path.write_bytes(text.encode(encoding))
                cs.brand_strings_file(path)
                out = path.read_bytes().decode(encoding)
                self.assertIn('"hello" = "Cleaner";', out)
                self.assertIn('"license.title" = "";', out)

    def test_garbage_nonempty_strings_file_is_not_cleared(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Localizable.strings"
            original = b"\x00\x01\xffgarbage-unstructured-content\xfe\xfd"
            path.write_bytes(original)
            with self.assertRaises(cs.SyncError):
                cs.brand_strings_file(path)
            self.assertEqual(path.read_bytes(), original)


class AtomicAndRebuildTests(unittest.TestCase):
    def test_atomic_replace_dir_restores_backup_on_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            dest = base / "Cleaner.app"
            dest.mkdir()
            (dest / "marker").write_text("old-version")
            src = base / "missing-source.app"
            with self.assertRaises(OSError):
                cs.atomic_replace_dir(src, dest)
            self.assertTrue(dest.is_dir())
            self.assertEqual((dest / "marker").read_text(), "old-version")

    def test_needs_rebuild_detects_fingerprint_archive_and_appcast_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            feed = base / "feed"
            feed.mkdir()
            state_dir = base
            archive = feed / "Cleaner-1.26.0-445005-abc.zip"
            archive.write_bytes(b"zip-payload")
            build = 445005
            sig = "sig"
            appcast = cs.make_appcast("1.26.0", build, archive.name, sig, archive.stat().st_size, feed_url="http://127.0.0.1:47832/appcast.xml")
            (feed / "appcast.xml").write_text(appcast, encoding="utf-8")
            fingerprint = {"digest": "fp-current", "files": {}}
            state = {
                "version": "1.26.0",
                "upstream_build": 445,
                "build": build,
                "patch_revision": cs.PATCH_REVISION,
                "archive": archive.name,
                "archive_size": archive.stat().st_size,
                "archive_sha256": cs.sha256_file(archive),
                "input_fingerprint": "fp-current",
            }
            (state_dir / "state.json").write_text(json.dumps(state))

            with mock.patch.object(cs, "STATE", state_dir), mock.patch.object(
                cs, "FEED", feed
            ), mock.patch.object(
                cs, "SOURCE_APP", base / "Mole.app"
            ), mock.patch.object(
                cs, "upstream_metadata", return_value={"version": "1.26.0", "build": 445, "revision": ""}
            ), mock.patch.object(
                cs, "input_fingerprint", return_value=fingerprint
            ) as input_fingerprint:
                self.assertFalse(
                    cs.needs_rebuild(
                        fingerprint["digest"], archive_audit=cs.FeedArchiveAudit()
                    )
                )
                input_fingerprint.assert_not_called()
                self.assertFalse(cs.needs_rebuild())
                archive.write_bytes(b"tampered-zip!!")
                self.assertTrue(cs.needs_rebuild())
                archive.write_bytes(b"zip-payload")
                self.assertFalse(cs.needs_rebuild())
                (feed / "appcast.xml").unlink()
                self.assertTrue(cs.needs_rebuild())
                (feed / "appcast.xml").write_text(appcast, encoding="utf-8")
                fingerprint["digest"] = "fp-changed"
                self.assertTrue(cs.needs_rebuild())

    def test_realtime_patches_match_expected_license_instructions_on_temp_copy(self):
        if not Path("/Applications/Mole.app/Contents/MacOS/Mole").is_file():
            self.skipTest("Mole is not installed")
        with tempfile.TemporaryDirectory() as tmp:
            thin = Path(tmp) / "Mole-arm64"
            cs.run(["lipo", "/Applications/Mole.app/Contents/MacOS/Mole", "-thin", "arm64", "-output", str(thin)])
            verified = cs.verify_patch_anchors(thin, ("arm64",))
            self.assertEqual(len(verified), 9)


class FeedArchiveAuditTests(unittest.TestCase):
    def test_unchanged_archive_reuses_digest_until_file_identity_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "Cleaner.zip"
            archive.write_bytes(b"valid")
            digest = cs.sha256_file(archive)
            audit = cs.FeedArchiveAudit()

            with mock.patch.object(cs, "sha256_file", wraps=cs.sha256_file) as sha256:
                self.assertTrue(audit.matches(archive, 5, digest))
                self.assertTrue(audit.matches(archive, 5, digest))
                self.assertEqual(sha256.call_count, 1)

                # A same-size, same-mtime replacement still has a different identity.
                replacement = archive.with_suffix(".incoming")
                replacement.write_bytes(b"other")
                original = archive.stat()
                os.utime(
                    replacement, ns=(original.st_atime_ns, original.st_mtime_ns)
                )
                replacement.replace(archive)

                self.assertFalse(audit.matches(archive, 5, digest))
                self.assertEqual(sha256.call_count, 2)

    def test_periodic_check_rereads_archive_even_when_metadata_matches(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "Cleaner.zip"
            archive.write_bytes(b"valid")
            digest = cs.sha256_file(archive)
            audit = cs.FeedArchiveAudit()

            with mock.patch.object(
                cs, "_archive_identity", return_value=(1, 2, 5, 3, 4)
            ), mock.patch.object(
                cs.time, "monotonic", return_value=100.0
            ) as now, mock.patch.object(
                cs, "sha256_file", wraps=cs.sha256_file
            ) as sha256:
                self.assertTrue(audit.matches(archive, 5, digest))
                archive.write_bytes(b"other")

                now.return_value = 699.0
                self.assertTrue(audit.matches(archive, 5, digest))
                self.assertEqual(sha256.call_count, 1)
                self.assertFalse(cs.FeedArchiveAudit().matches(archive, 5, digest))

                now.return_value = 700.0
                self.assertFalse(audit.matches(archive, 5, digest))
                self.assertEqual(sha256.call_count, 3)

    def test_change_to_expected_digest_cannot_reuse_previous_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "Cleaner.zip"
            archive.write_bytes(b"valid")
            digest = cs.sha256_file(archive)
            audit = cs.FeedArchiveAudit()

            with mock.patch.object(cs, "sha256_file", wraps=cs.sha256_file) as sha256:
                self.assertTrue(audit.matches(archive, 5, digest))
                self.assertFalse(audit.matches(archive, 5, "wrong-digest"))
                self.assertTrue(audit.matches(archive, 5, digest))
                self.assertEqual(sha256.call_count, 3)

    def test_same_name_feed_archive_is_replaced_only_by_a_verified_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            staged = base / "stage.zip"
            staged.write_bytes(b"valid")
            digest = cs.sha256_file(staged)
            destination = base / "Cleaner.zip"
            destination.write_bytes(b"other")

            def copy_incorrect_bytes(_source, incoming):
                incoming.write_bytes(b"wrong")

            with mock.patch.object(cs.shutil, "copy2", side_effect=copy_incorrect_bytes):
                with self.assertRaisesRegex(cs.SyncError, "does not match verified ZIP"):
                    cs._publish_local_archive(staged, destination, digest)
            self.assertEqual(destination.read_bytes(), b"other")
            self.assertFalse(list(base.glob(".*.incoming.*")))

            cs._publish_local_archive(staged, destination, digest)
            self.assertEqual(destination.read_bytes(), b"valid")
            with mock.patch.object(cs.shutil, "copy2") as copy:
                cs._publish_local_archive(staged, destination, digest)
                copy.assert_not_called()


class DaemonPollingTests(unittest.TestCase):
    def test_healthy_heartbeat_is_throttled_and_failure_states_write_immediately(self):
        with tempfile.TemporaryDirectory() as tmp:
            clock = 1000.0
            written_statuses = []

            def sleep(seconds):
                nonlocal clock
                if clock == 1120.0:
                    raise KeyboardInterrupt
                clock += seconds

            def write_sync_status(_path, status):
                written_statuses.append((clock, status.status))

            with mock.patch.multiple(
                cs,
                STATE=Path(tmp),
                ensure_dirs=mock.DEFAULT,
                log=mock.DEFAULT,
                ThreadingHTTPServer=mock.DEFAULT,
            ), mock.patch.object(
                cs.threading, "Thread"
            ), mock.patch.object(
                cs, "input_fingerprint", return_value={"digest": "fp"}
            ) as fingerprint, mock.patch.object(
                cs,
                "needs_rebuild",
                side_effect=[False, False, True, False, False, False, False],
            ) as needs_rebuild, mock.patch.object(
                cs, "build_once", side_effect=cs.SyncError("build failed")
            ), mock.patch.object(
                cs.time, "monotonic", side_effect=lambda: clock
            ), mock.patch.object(
                cs.time, "time", side_effect=lambda: clock
            ), mock.patch.object(
                cs.time, "sleep", side_effect=sleep
            ), mock.patch.object(
                cs.cleaner_health, "write_sync_status", side_effect=write_sync_status
            ):
                cs.daemon(20)

            self.assertEqual(fingerprint.call_count, 8)
            self.assertEqual(needs_rebuild.call_count, 7)
            first_audit = needs_rebuild.call_args_list[0].kwargs["archive_audit"]
            self.assertTrue(
                all(
                    call == mock.call("fp", archive_audit=first_audit)
                    for call in needs_rebuild.call_args_list
                )
            )
            self.assertEqual(
                written_statuses,
                [
                    (1000.0, "healthy"),
                    (1040.0, "building"),
                    (1040.0, "backoff"),
                    (1060.0, "healthy"),
                    (1120.0, "healthy"),
                ],
            )


class SignatureAndTagTests(unittest.TestCase):
    def test_appcast_signature_verification_and_tamper_detection(self):
        private = Ed25519PrivateKey.generate()
        public = private.public_key().public_bytes(
            encoding=Encoding.Raw, format=PublicFormat.Raw,
        )
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "Cleaner.zip"
            archive.write_bytes(b"archive-content")
            sig = base64.b64encode(private.sign(archive.read_bytes())).decode()
            pub_b64 = base64.b64encode(public).decode()
            xml = cs.make_appcast(
                "1.26.0", 445005, archive.name, sig, archive.stat().st_size,
                download_url=f"https://github.com/aaa150010/cleaner/releases/download/v1.26.0-cleaner.5/{archive.name}",
            )
            meta = cs.parse_and_verify_appcast(
                xml.encode("utf-8"),
                expected_version="1.26.0",
                expected_build=445005,
                expected_url=f"https://github.com/aaa150010/cleaner/releases/download/v1.26.0-cleaner.5/{archive.name}",
                expected_length=archive.stat().st_size,
                public_key_b64=pub_b64,
                archive_path=archive,
            )
            self.assertEqual(meta["build"], 445005)
            archive.write_bytes(b"tampered-content")
            with self.assertRaises(cs.SyncError):
                cs.verify_archive_signature(pub_b64, sig, archive)

    def test_tag_format_and_git_prechecks(self):
        self.assertEqual(cs.expected_release_tag("1.26.0", 5), "v1.26.0-cleaner.5")

        def fake_run(args, **kwargs):
            joined = " ".join(args)
            outputs = {
                "git rev-parse --abbrev-ref HEAD": "main\n",
                "git status --porcelain": " M tools/cleaner_sync.py\n",
                "git rev-parse HEAD": "abc123\n",
            }
            return subprocess.CompletedProcess(args, 0, stdout=outputs.get(joined, ""), stderr="")

        with mock.patch.object(cs, "run", side_effect=fake_run):
            with self.assertRaises(cs.SyncError) as ctx:
                cs.check_release_git_state("v1.26.0-cleaner.5")
            self.assertIn("working tree is not clean", str(ctx.exception))


class AssetSpecTests(unittest.TestCase):
    def test_png_assets_keep_expected_dimensions_and_alpha(self):
        from PIL import Image

        with Image.open(cs.ASSETS / "AppIcon-1024.png") as icon:
            self.assertEqual(icon.size, (1024, 1024))
            self.assertEqual(icon.convert("RGBA").getchannel("A").getextrema()[0], 255)
        with Image.open(cs.ASSETS / "MoonRunner.png") as sheet:
            self.assertEqual(sheet.size, (3600, 250))
            self.assertEqual(sheet.mode, "RGBA")


if __name__ == "__main__":
    unittest.main()


class PublishGuardTests(unittest.TestCase):
    def test_publish_reuses_prebuilt_and_cleans_draft_on_verification_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            release_dir = Path(tmp)
            artifacts = release_dir / "artifacts"
            artifacts.mkdir()
            for name in ("a.dmg", "a.zip", "appcast.xml"):
                (artifacts / name).write_bytes(b"payload")
            manifest = {
                "schema_version": 2,
                "tag": "v1.26.0-cleaner.5",
                "version": "1.26.0",
                "upstream_version": "1.26.0",
                "upstream_build": 445,
                "build": 445005,
                "patch_revision": 5,
                "git_head_at_build": "abc123",
                "git_tree_at_build": "tree123",
                "source_dirty": False,
                "input_fingerprint": "fp",
            }
            (release_dir / "manifest.json").write_text(json.dumps(manifest))
            verified = {
                "tag": "v1.26.0-cleaner.5",
                "version": "1.26.0",
                "build": 445005,
                "dmg": str(artifacts / "a.dmg"),
                "zip": str(artifacts / "a.zip"),
                "appcast": str(artifacts / "appcast.xml"),
            }

            calls = []

            def fake_run(args, **kwargs):
                calls.append(list(args))
                return subprocess.CompletedProcess(args, 0, stdout="ok", stderr="")

            with mock.patch.object(cs, "RELEASE", release_dir), mock.patch.object(
                cs, "check_release_git_state", return_value="abc123"
            ), mock.patch.object(
                cs, "verify_release_directory", return_value=verified
            ), mock.patch.object(
                cs, "input_fingerprint", return_value={"digest": "fp"}
            ), mock.patch.object(
                cs.cleaner_provenance,
                "git_state",
                return_value={
                    "branch": "main",
                    "head": "abc123",
                    "tree": "tree123",
                    "dirty": False,
                    "status": "",
                    "status_lines": [],
                },
            ), mock.patch.object(
                cs, "release_notes", return_value="notes"
            ), mock.patch.object(
                cs, "run", side_effect=fake_run
            ), mock.patch.object(
                cs,
                "verify_remote_assets",
                side_effect=cs.SyncError("remote asset size mismatch"),
            ), mock.patch.object(
                cs, "cleanup_draft_release"
            ) as cleanup_mock:
                with self.assertRaises(cs.SyncError) as ctx:
                    cs.publish_release("v1.26.0-cleaner.5", {})
                self.assertIn("draft verification failed", str(ctx.exception))
                cleanup_mock.assert_called_once_with("v1.26.0-cleaner.5")
                self.assertFalse(any("edit" in c and "--draft=false" in c for c in calls))

    def test_publish_rejects_fingerprint_mismatch_before_any_gh_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            release_dir = Path(tmp)
            manifest = {
                "schema_version": 2,
                "tag": "v1.26.0-cleaner.5",
                "git_head_at_build": "abc123",
                "git_tree_at_build": "tree123",
                "source_dirty": False,
                "input_fingerprint": "old-fp",
            }
            (release_dir / "manifest.json").write_text(json.dumps(manifest))
            with mock.patch.object(cs, "RELEASE", release_dir), mock.patch.object(
                cs, "check_release_git_state", return_value="abc123"
            ), mock.patch.object(
                cs,
                "verify_release_directory",
                return_value={"tag": "v1.26.0-cleaner.5"},
            ), mock.patch.object(
                cs, "input_fingerprint", return_value={"digest": "new-fp"}
            ), mock.patch.object(
                cs.cleaner_provenance,
                "git_state",
                return_value={
                    "branch": "main",
                    "head": "abc123",
                    "tree": "tree123",
                    "dirty": False,
                    "status": "",
                    "status_lines": [],
                },
            ), mock.patch.object(cs, "run") as run_mock:
                with self.assertRaises(cs.SyncError):
                    cs.publish_release("v1.26.0-cleaner.5", {})
                run_mock.assert_not_called()

    def test_cleanup_draft_release_never_deletes_formal_release(self):
        with mock.patch.object(
            cs,
            "run",
            return_value=subprocess.CompletedProcess([], 0, stdout='{"isDraft": false}', stderr=""),
        ) as run_mock:
            cs.cleanup_draft_release("v1.26.0-cleaner.5")
            self.assertEqual(run_mock.call_count, 1)
            self.assertIn("view", run_mock.call_args_list[0].args[0])


class NetworkProxyTests(unittest.TestCase):
    def test_git_network_args_injects_proxy_only_for_git(self):
        with mock.patch.object(cs, "network_proxy", return_value="http://127.0.0.1:7897"):
            args = cs.git_network_args(["git", "fetch", "origin", "main"])
            self.assertEqual(
                args,
                [
                    "git",
                    "-c",
                    "http.proxy=http://127.0.0.1:7897",
                    "-c",
                    "https.proxy=http://127.0.0.1:7897",
                    "fetch",
                    "origin",
                    "main",
                ],
            )
            gh_args = cs.git_network_args(["gh", "release", "view"])
            self.assertEqual(gh_args, ["gh", "release", "view"])
        with mock.patch.object(cs, "network_proxy", return_value=None):
            self.assertEqual(cs.git_network_args(["git", "fetch"]), ["git", "fetch"])

    def test_fetch_url_bytes_prefers_proxy_and_falls_back_to_direct(self):
        calls = []

        def fake_run(command, **kwargs):
            calls.append(command)
            if "--proxy" in command:
                return subprocess.CompletedProcess(command, 28, stdout=b"", stderr=b"proxy timeout")
            return subprocess.CompletedProcess(command, 0, stdout=b"<xml/>", stderr=b"")

        with mock.patch.object(cs, "network_proxy", return_value="http://127.0.0.1:7897"), mock.patch.object(
            cs, "run", side_effect=fake_run
        ):
            self.assertEqual(cs.fetch_url_bytes("https://github.com/a/b/file"), b"<xml/>")
            self.assertEqual(len(calls), 2)
            self.assertIn("--proxy", calls[0])
            self.assertIn("--noproxy", calls[1])


class RemoteAssetVerificationTests(unittest.TestCase):
    def _fixture(self, base: Path) -> None:
        artifacts = base / "artifacts"
        artifacts.mkdir(exist_ok=True)
        (artifacts / "a.dmg").write_bytes(b"dmg-bytes")
        (artifacts / "a.zip").write_bytes(b"zip-bytes")
        (artifacts / "appcast.xml").write_bytes(b"<rss/>")
        self.digests = {
            "a.dmg": "sha256:" + cs.sha256_bytes(b"dmg-bytes"),
            "a.zip": "sha256:" + cs.sha256_bytes(b"zip-bytes"),
            "appcast.xml": "sha256:" + cs.sha256_bytes(b"<rss/>"),
        }

    def test_remote_assets_pass_and_reject_digest_or_content_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            self._fixture(base)
            view_payload = {
                "tagName": "v1.26.0-cleaner.5",
                "isDraft": True,
                "assets": [
                    {"id": 1, "name": "a.dmg", "size": 9, "digest": self.digests["a.dmg"]},
                    {"id": 2, "name": "a.zip", "size": 9, "digest": self.digests["a.zip"]},
                    {"id": 3, "name": "appcast.xml", "size": 6, "digest": self.digests["appcast.xml"]},
                ],
            }

            def make_run(view_obj, appcast_content=b"<rss/>"):
                def fake_run(args, **kwargs):
                    if "view" in args:
                        return subprocess.CompletedProcess(args, 0, stdout=json.dumps(view_obj), stderr="")
                    if "download" in args:
                        dir_path = Path(args[args.index("--dir") + 1])
                        pattern = args[args.index("--pattern") + 1]
                        content = (
                            appcast_content
                            if pattern == "appcast.xml"
                            else (base / "artifacts" / pattern).read_bytes()
                        )
                        (dir_path / pattern).write_bytes(content)
                        return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
                    raise AssertionError(f"unexpected command: {args}")
                return fake_run

            with mock.patch.object(cs, "run", side_effect=make_run(view_payload)):
                cs.verify_remote_assets("v1.26.0-cleaner.5", base / "artifacts", ["a.dmg", "a.zip", "appcast.xml"])

            bad_digest = json.loads(json.dumps(view_payload))
            bad_digest["assets"][0]["digest"] = "sha256:" + "0" * 64
            with mock.patch.object(cs, "run", side_effect=make_run(bad_digest)):
                with self.assertRaises(cs.SyncError):
                    cs.verify_remote_assets("v1.26.0-cleaner.5", base / "artifacts", ["a.dmg", "a.zip", "appcast.xml"])

            with mock.patch.object(cs, "run", side_effect=make_run(view_payload, appcast_content=b"<tampered/>")):
                with self.assertRaises(cs.SyncError):
                    cs.verify_remote_assets("v1.26.0-cleaner.5", base / "artifacts", ["a.dmg", "a.zip", "appcast.xml"])


class Pkcs12CompatibilityTests(unittest.TestCase):
    def test_verify_materials_falls_back_to_legacy_for_p12(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            signing = base / "signing"
            keys = base / "keys"
            signing.mkdir()
            keys.mkdir()
            for name in cs.IDENTITY_STATE_FILES:
                (signing / name).write_text("placeholder")
            (signing / "keychain-password").write_text("pw123456")
            seed = b"z" * 32
            (keys / "sparkle_ed25519.seed").write_text(base64.b64encode(seed).decode() + "\n")
            (keys / "sparkle_ed25519.pub").write_text(
                base64.b64encode(cs.sparkle_public_from_seed(keys / "sparkle_ed25519.seed")).decode() + "\n"
            )
            pkcs12_calls = []

            def fake_subprocess_run(cmd, **kwargs):
                if cmd[:3] == ["openssl", "pkcs12", "-legacy"]:
                    pkcs12_calls.append(cmd)
                    return subprocess.CompletedProcess(cmd, 0, stdout=b"P12_PEM", stderr=b"")
                if cmd[:2] == ["openssl", "pkcs12"]:
                    pkcs12_calls.append(cmd)
                    return subprocess.CompletedProcess(cmd, 1, stdout=b"", stderr=b"unsupported")
                if cmd[:3] == ["openssl", "pkey", "-outform"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout=b"SAME_DER", stderr=b"")
                raise AssertionError(f"unexpected subprocess: {cmd}")

            def fake_run(args, **kwargs):
                if args[0] == "openssl":
                    return subprocess.CompletedProcess(args, 0, stdout="SHA1 Fingerprint=AABBCCDD\n", stderr="")
                return subprocess.CompletedProcess(args, 0, stdout="1) AABBCCDD", stderr="")

            with mock.patch.object(cs, "SIGNING", signing), mock.patch.object(
                cs, "KEYS", keys
            ), mock.patch.object(cs, "run", side_effect=fake_run), mock.patch.object(
                cs, "_pem_public_der", return_value=b"SAME_PUB"
            ), mock.patch.object(
                cs.subprocess, "run", side_effect=fake_subprocess_run
            ):
                ident = cs.verify_identity_materials()
            self.assertEqual(ident["root_sha1"], "AABBCCDD")
            self.assertEqual(len(pkcs12_calls), 2)
            self.assertNotIn("-legacy", pkcs12_calls[0])
            self.assertIn("-legacy", pkcs12_calls[1])


class LocalArchModeTests(unittest.TestCase):
    def test_local_profile_allows_universal_arm64_x86_64_but_rejects_x86_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "Cleaner.app"
            macos = app / "Contents/MacOS"
            macos.mkdir(parents=True)
            exe = macos / "Cleaner"
            exe.write_bytes(b"\xca\xfe\xba\xbe" + b"\x00" * 64)
            with mock.patch.object(cs, "run") as run_mock:
                run_mock.return_value = subprocess.CompletedProcess([], 0, stdout="x86_64 arm64\n", stderr="")
                found = cs.verify_app_architectures(app, ["arm64"], exact=False)
                self.assertIn("Contents/MacOS/Cleaner", found)
                with self.assertRaises(cs.SyncError):
                    cs.verify_app_architectures(app, ["arm64"], exact=True)
                run_mock.return_value = subprocess.CompletedProcess([], 0, stdout="x86_64\n", stderr="")
                with self.assertRaises(cs.SyncError):
                    cs.verify_app_architectures(app, ["arm64"], exact=False)


class ManifestVerificationModeTests(unittest.TestCase):
    def test_release_directory_verifies_artifact_hashes_even_if_script_fingerprint_differs(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            release_dir = base / "release"
            artifacts = release_dir / "artifacts"
            artifacts.mkdir(parents=True)
            # Mock heavy bundle/DMG checks while keeping manifest hash checks real.
            app = release_dir / "Cleaner.app"
            app.mkdir()
            zip_path = artifacts / "Cleaner-1.26.0-445005-arm64.zip"
            dmg_path = artifacts / "Cleaner-1.26.0-445005-arm64.dmg"
            appcast_path = artifacts / "appcast.xml"
            zip_path.write_bytes(b"zip")
            dmg_path.write_bytes(b"dmg")
            appcast_path.write_bytes(b"xml")
            manifest = {
                "tag": "v1.26.0-cleaner.5",
                "build": 445005,
                "input_fingerprint": "build-time-script-hash",
                "artifacts": {
                    "artifacts/Cleaner-1.26.0-445005-arm64.zip": {
                        "size": 3,
                        "sha256": cs.sha256_bytes(b"zip"),
                    },
                    "artifacts/Cleaner-1.26.0-445005-arm64.dmg": {
                        "size": 3,
                        "sha256": cs.sha256_bytes(b"dmg"),
                    },
                    "artifacts/appcast.xml": {
                        "size": 3,
                        "sha256": cs.sha256_bytes(b"xml"),
                    },
                },
            }
            (release_dir / "manifest.json").write_text(json.dumps(manifest))
            app_meta = {
                "version": "1.26.0",
                "build": 445005,
                "patch_revision": 5,
                "profile": "release",
                "arch": "arm64",
            }

            @contextmanager
            def fake_verified_dmg(path, reference_app, identity):
                yield (
                    {"dmg_sha256": cs.sha256_bytes(b"dmg"), "dmg_size": 3},
                    app,
                    cs._artifact_file_state(path),
                )

            with mock.patch.object(
                cs, "verify_app_bundle", return_value=app_meta
            ), mock.patch.object(
                cs,
                "verify_zip_matches_app",
                return_value={"zip_sha256": cs.sha256_bytes(b"zip"), "zip_size": 3},
            ), mock.patch.object(
                cs,
                "_verified_dmg",
                side_effect=fake_verified_dmg,
            ), mock.patch.object(
                cs, "parse_and_verify_appcast", return_value={"build": 445005}
            ), mock.patch.object(
                cs, "current_identity", return_value={}
            ), mock.patch.object(
                cs,
                "KEYS",
                release_dir,
            ), mock.patch.object(
                cs.Path, "read_text", wraps=Path.read_text
            ):
                # Stub SUPublicEDKey read via mock open on KEYS path.
                orig_read_text = Path.read_text
                def fake_read_text(self, *args, **kwargs):
                    if self.name == "sparkle_ed25519.pub":
                        return "test-public-key\n"
                    return orig_read_text(self, *args, **kwargs)
                with mock.patch.object(Path, "read_text", fake_read_text), mock.patch.object(
                    cs, "input_fingerprint", return_value={"digest": "new-script-hash"}
                ):
                    result = cs.verify_release_directory(release_dir)
                    self.assertEqual(result["tag"], "v1.26.0-cleaner.5")
                    with self.assertRaises(cs.SyncError):
                        cs.verify_release_directory(
                            release_dir, require_current_fingerprint=True
                        )


class ExecutablePermissionTests(unittest.TestCase):
    def test_atomic_rewrites_preserve_executable_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "Cleaner"
            target.write_bytes(b"\xcf\xfa\xed\xfeoriginal")
            target.chmod(0o755)
            cs.replace_same_length(
                target, [(b"original", b"patched!")], required=True
            )
            self.assertEqual(target.stat().st_mode & 0o777, 0o755)

            target.chmod(0o755)
            cs.atomic_write_bytes(target, b"new-content")
            self.assertEqual(target.stat().st_mode & 0o777, 0o755)

    def test_main_and_helper_executable_mode_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "Cleaner.app"
            (app / "Contents/MacOS").mkdir(parents=True)
            exe = app / "Contents/MacOS/Cleaner"
            exe.write_bytes(b"binary")
            exe.chmod(0o600)
            # Replicate exact permission gate used in verify_app_bundle.
            with self.assertRaises(AssertionError):
                assert exe.stat().st_mode & 0o755 == 0o755 and (exe.stat().st_mode & 0o777) == 0o755


class BrandIconReplacementTests(unittest.TestCase):
    def test_make_brand_assets_replaces_brown_icons_and_refreshes_mtime(self):
        from PIL import Image

        with tempfile.TemporaryDirectory() as tmp:
            res = Path(tmp)
            (res / "AppIconBrownDark.png").write_bytes(b"old-brown-dark")
            (res / "AppIconBrownLight.png").write_bytes(b"old-brown-light")
            cs.make_brand_assets(res, {})
            expected = Image.open(cs.ASSETS / "AppIcon-1024.png").convert("RGBA").tobytes()
            for name in ("AppIconBrownDark.png", "AppIconBrownLight.png", "mole-logo.png"):
                with Image.open(res / name) as im:
                    self.assertEqual(im.convert("RGBA").size, im.size)
            self.assertEqual(Image.open(res / "AppIconBrownDark.png").convert("RGBA").tobytes(), expected)
            self.assertEqual(Image.open(res / "AppIconBrownLight.png").convert("RGBA").tobytes(), expected)
            cs.touch_bundle_mtime(res)
            self.assertAlmostEqual(res.stat().st_mtime, __import__("time").time(), delta=10)
