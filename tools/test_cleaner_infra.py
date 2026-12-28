from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cleaner import network, provenance, schema
from cleaner.errors import SyncError


class NetworkTests(unittest.TestCase):
    def test_detect_proxy_prefers_explicit_then_environment_then_system(self):
        env = {
            "CLEANER_PROXY": "http://explicit:1",
            "HTTPS_PROXY": "http://env:2",
        }
        self.assertEqual(network.detect_proxy(env, {"https": "http://system:3"}), "http://explicit:1")
        self.assertEqual(
            network.detect_proxy({"HTTPS_PROXY": "http://env:2"}, {"https": "http://system:3"}),
            "http://env:2",
        )
        self.assertEqual(network.detect_proxy({}, {"https": "http://system:3"}), "http://system:3")
        self.assertIsNone(network.detect_proxy({}, {}))

    def test_local_url_and_proxy_redaction(self):
        self.assertTrue(network.is_local_url("http://127.0.0.1:47832/appcast.xml"))
        self.assertTrue(network.is_local_url("http://localhost/test"))
        self.assertFalse(network.is_local_url("https://github.com/test"))
        proxy = "http://alice:topsecret@127.0.0.1:7897"
        self.assertEqual(network.redact_proxy_url(proxy), "http://***@127.0.0.1:7897")
        text = f"failed using {proxy}; password=topsecret"
        redacted = network.redact_proxy_text(text, (proxy,))
        self.assertNotIn("topsecret", redacted)
        self.assertNotIn("alice", redacted)

    def test_proxy_environment_sets_both_cases_and_keeps_local_bypass(self):
        env = network.proxy_environment(
            "http://127.0.0.1:7897",
            {"PATH": "/usr/bin", "NO_PROXY": "example.com"},
        )
        self.assertEqual(env["HTTP_PROXY"], "http://127.0.0.1:7897")
        self.assertEqual(env["HTTPS_PROXY"], "http://127.0.0.1:7897")
        self.assertEqual(env["http_proxy"], "http://127.0.0.1:7897")
        self.assertEqual(env["https_proxy"], "http://127.0.0.1:7897")
        self.assertIn("example.com", env["NO_PROXY"])
        self.assertIn("127.0.0.1", env["NO_PROXY"])
        self.assertIn("localhost", env["NO_PROXY"])
        self.assertEqual(env["PATH"], "/usr/bin")

    def test_git_network_args_injects_http_and_https_only_for_git(self):
        args = network.git_network_args(
            ["git", "fetch", "origin", "main"],
            "http://127.0.0.1:7897",
        )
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
        self.assertEqual(
            network.git_network_args(["gh", "release", "view"], "http://proxy"),
            ["gh", "release", "view"],
        )
        self.assertEqual(network.git_network_args(["git", "fetch"], None), ["git", "fetch"])

    def test_curl_attempts_use_proxy_first_then_direct_and_bypass_local(self):
        commands = network.curl_attempts(
            "https://github.com/a/b",
            "http://127.0.0.1:7897",
            connect_timeout=3,
            max_time=7,
        )
        self.assertEqual(len(commands), 2)
        self.assertIn("--proxy", commands[0])
        self.assertEqual(commands[0][-1], "https://github.com/a/b")
        self.assertIn("--noproxy", commands[1])
        self.assertEqual(commands[1][commands[1].index("--noproxy") + 1], "*")
        local = network.curl_attempts("http://127.0.0.1:47832/appcast.xml", "http://proxy")
        self.assertEqual(len(local), 1)
        self.assertNotIn("--proxy", local[0])

    def test_fetch_bytes_falls_back_to_direct_after_proxy_failure(self):
        calls = []

        def fake_run(command, **kwargs):
            calls.append(command)
            if "--proxy" in command:
                return subprocess.CompletedProcess(
                    command, 28, b"", b"proxy password=topsecret timed out"
                )
            return subprocess.CompletedProcess(command, 0, b"payload", b"")

        data = network.fetch_bytes(
            "https://github.com/a/b",
            proxy="http://user:topsecret@127.0.0.1:7897",
            run_fn=fake_run,
        )
        self.assertEqual(data, b"payload")
        self.assertEqual(len(calls), 2)
        self.assertIn("--proxy", calls[0])
        self.assertIn("--noproxy", calls[1])

        def always_fail(command, **kwargs):
            return subprocess.CompletedProcess(
                command, 28, b"", b"proxy password=topsecret timed out"
            )

        with self.assertRaises(SyncError) as ctx:
            network.fetch_bytes(
                "https://github.com/a/b",
                proxy="http://user:topsecret@127.0.0.1:7897",
                run_fn=always_fail,
            )
        self.assertNotIn("topsecret", str(ctx.exception))


class SchemaTests(unittest.TestCase):
    def test_load_json_and_schema_version_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json"
            self.assertEqual(schema.load_json(path, {"default": True}), {"default": True})
            path.write_text(json.dumps({"version": "1.0"}), encoding="utf-8")
            data = schema.load_json(path)
            self.assertEqual(schema.schema_version(data), 1)
            self.assertTrue(schema.is_legacy(data))
            path.write_text(json.dumps({"schema_version": "bad"}), encoding="utf-8")
            with self.assertRaises(SyncError):
                schema.load_json(path)
            path.write_text(json.dumps([]), encoding="utf-8")
            with self.assertRaises(SyncError):
                schema.load_json(path)

    def test_write_json_backs_up_legacy_file_and_sets_schema_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            path = base / "state.json"
            backups = base / "backups"
            path.write_text(json.dumps({"version": "1.0"}), encoding="utf-8")
            path.chmod(0o640)
            schema.write_json(path, {"version": "2.0"}, backup_root=backups)
            written = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(written["schema_version"], schema.SCHEMA_VERSION)
            self.assertEqual(written["version"], "2.0")
            self.assertEqual(path.stat().st_mode & 0o777, 0o640)
            backups_found = list(backups.glob("state.v1.*.json"))
            self.assertEqual(len(backups_found), 1)
            self.assertEqual(json.loads(backups_found[0].read_text()), {"version": "1.0"})

            schema.write_json(path, {"version": "3.0"}, backup_root=backups)
            self.assertEqual(len(list(backups.glob("state.v1.*.json"))), 1)
            self.assertEqual(
                json.loads(path.read_text(encoding="utf-8"))["version"],
                "3.0",
            )

    def test_backup_legacy_files_skips_missing_and_current_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            legacy = base / "legacy.json"
            current = base / "current.json"
            legacy.write_text(json.dumps({"a": 1}), encoding="utf-8")
            current.write_text(json.dumps({"schema_version": 2}), encoding="utf-8")
            backups = schema.backup_legacy_files(
                [legacy, current, base / "missing.json"], base / "backups"
            )
            self.assertEqual(len(backups), 1)
            self.assertTrue(backups[0].is_file())
            self.assertTrue(backups[0].name.startswith("legacy.v1."))


class ProvenanceTests(unittest.TestCase):
    def _fake_git(self, *, branch="main", status="", head="abc123", tree="tree123"):
        outputs = {
            "git rev-parse --abbrev-ref HEAD": branch + "\n",
            "git status --porcelain": status,
            "git rev-parse HEAD": head + "\n",
            "git rev-parse HEAD^{tree}": tree + "\n",
        }

        def fake_run(args, **kwargs):
            key = " ".join(args)
            return subprocess.CompletedProcess(args, 0, outputs[key], "")

        return fake_run

    def test_git_state_and_clean_source_checks(self):
        state = provenance.git_state(Path("/tmp/repo"), run_fn=self._fake_git())
        self.assertEqual(state["branch"], "main")
        self.assertEqual(state["head"], "abc123")
        self.assertEqual(state["tree"], "tree123")
        self.assertFalse(state["dirty"])
        self.assertEqual(
            provenance.require_clean_source(Path("/tmp/repo"), self._fake_git())["head"],
            "abc123",
        )

        dirty = self._fake_git(status=" M tools/cleaner_sync.py\n")
        with self.assertRaises(SyncError) as ctx:
            provenance.require_clean_source(Path("/tmp/repo"), dirty)
        self.assertIn("working tree is not clean", str(ctx.exception))

        wrong_branch = self._fake_git(branch="feature")
        with self.assertRaises(SyncError):
            provenance.require_clean_source(Path("/tmp/repo"), wrong_branch)

    def test_manifest_source_fields_and_verification(self):
        state = {
            "head": "abc123",
            "tree": "tree123",
            "dirty": False,
        }
        fields = provenance.manifest_source_fields(state)
        manifest = {**fields, "tag": "v1.0-cleaner.1"}
        provenance.verify_manifest_source(manifest, state)

        with self.assertRaises(SyncError):
            provenance.verify_manifest_source({}, state)
        with self.assertRaises(SyncError):
            provenance.verify_manifest_source(
                {**manifest, "source_dirty": True}, state
            )
        with self.assertRaises(SyncError):
            provenance.verify_manifest_source(
                {**manifest, "git_head_at_build": "other"}, state
            )

    def test_toolchain_metadata_collects_versions(self):
        outputs = {
            "sw_vers -productVersion": ("15.0\n", 0),
            "sw_vers -buildVersion": ("24A1\n", 0),
            "xcodebuild -version": ("Xcode 16.0\nBuild 16A1\n", 0),
            "clang --version": ("Apple clang version 16.0\n", 0),
        }

        def fake_run(args, **kwargs):
            key = " ".join(args)
            stdout, code = outputs[key]
            return subprocess.CompletedProcess(args, code, stdout, "")

        def fake_version(name):
            return {"cryptography": "45.0", "macholib": "1.16", "Pillow": "11.0"}[name]

        with mock.patch.object(
            provenance.importlib.metadata, "version", side_effect=fake_version
        ):
            meta = provenance.toolchain_metadata(run_fn=fake_run)
        self.assertEqual(meta["macos_version"], "15.0")
        self.assertEqual(meta["macos_build"], "24A1")
        self.assertEqual(meta["xcode_version"], "Xcode 16.0")
        self.assertEqual(meta["clang_version"], "Apple clang version 16.0")
        self.assertEqual(meta["dependencies"]["cryptography"], "45.0")
        self.assertEqual(meta["dependencies"]["Pillow"], "11.0")
        self.assertTrue(meta["python"])


if __name__ == "__main__":
    unittest.main()
