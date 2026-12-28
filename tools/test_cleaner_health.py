from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from cleaner import health
from cleaner.errors import SyncError


class HealthStatusTests(unittest.TestCase):
    def test_backoff_progression_and_maximum(self):
        self.assertEqual(health.backoff_seconds(0), 0)
        self.assertEqual(health.backoff_seconds(1), 20)
        self.assertEqual(health.backoff_seconds(2), 40)
        self.assertEqual(health.backoff_seconds(3), 80)
        self.assertEqual(health.backoff_seconds(10), 600)
        self.assertEqual(health.backoff_seconds(1, interval=5, max_backoff=30), 5)

    def test_failure_backoff_resets_for_new_fingerprint(self):
        status = health.new_sync_status(input_fingerprint="fp-a")
        status = health.record_failure(status, "fp-a", "anchor mismatch", now=100)
        self.assertEqual(status.failure_count, 1)
        self.assertEqual(status.next_retry_at, 120)
        self.assertFalse(health.can_attempt(status, "fp-a", now=119))
        self.assertTrue(health.can_attempt(status, "fp-a", now=120))
        self.assertTrue(health.can_attempt(status, "fp-b", now=101))
        status = health.record_failure(status, "fp-a", "again", now=121)
        self.assertEqual(status.failure_count, 2)
        self.assertEqual(status.next_retry_at, 161)
        status = health.record_success(
            status,
            "fp-b",
            version="1.26.2",
            upstream_build=450,
            build=450007,
            archive="Cleaner.zip",
            archive_size=12,
            archive_sha256="abc",
            now=200,
        )
        self.assertEqual(status.status, "healthy")
        self.assertEqual(status.failure_count, 0)
        self.assertIsNone(status.next_retry_at)
        self.assertEqual(status.last_error, "")
        self.assertTrue(health.is_healthy(status, now=200))

    def test_record_attempt_clears_pending_retry_without_resetting_failures(self):
        status = health.new_sync_status(input_fingerprint="fp")
        status = health.record_failure(status, "fp", "failed", now=10)
        status = health.record_attempt(status, "fp", now=11)
        self.assertEqual(status.status, "building")
        self.assertEqual(status.failure_count, 1)
        self.assertIsNone(status.next_retry_at)
        self.assertTrue(health.can_attempt(status, "fp", now=11))

    def test_status_round_trip_and_atomic_write_preserve_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sync-status.json"
            path.write_text("old", encoding="utf-8")
            path.chmod(0o640)
            status = health.new_sync_status(input_fingerprint="fp")
            status = health.record_failure(status, "fp", "broken", now=50)
            written = health.write_sync_status(path, status)
            self.assertEqual(written.schema_version, health.SCHEMA_VERSION)
            loaded = health.load_sync_status(path)
            self.assertEqual(loaded.input_fingerprint, "fp")
            self.assertEqual(loaded.failure_count, 1)
            self.assertEqual(loaded.last_error, "broken")
            self.assertEqual(path.stat().st_mode & 0o777, 0o640)
            raw = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(raw["schema_version"], 2)
            self.assertFalse(list(Path(tmp).glob(".sync-status.json.*")))

    def test_missing_status_is_unknown_but_malformed_is_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "missing.json"
            self.assertEqual(health.load_sync_status(path).status, "unknown")
            path.write_text("{bad json", encoding="utf-8")
            with self.assertRaises(SyncError):
                health.load_sync_status(path)


class LogRotationTests(unittest.TestCase):
    def test_rotate_log_keeps_requested_backups(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sync.log"
            path.write_text("current", encoding="utf-8")
            (Path(tmp) / "sync.log.1").write_text("one", encoding="utf-8")
            (Path(tmp) / "sync.log.2").write_text("two", encoding="utf-8")
            (Path(tmp) / "sync.log.3").write_text("three", encoding="utf-8")
            rotated = health.rotate_log_file(path, max_bytes=1, backups=2)
            self.assertTrue(rotated)
            self.assertFalse(path.exists())
            self.assertEqual((Path(tmp) / "sync.log.1").read_text(), "current")
            self.assertEqual((Path(tmp) / "sync.log.2").read_text(), "one")
            self.assertFalse((Path(tmp) / "sync.log.3").exists())
            path.write_text("small", encoding="utf-8")
            self.assertFalse(health.rotate_log_file(path, max_bytes=100, backups=2))


class CollectStatusTests(unittest.TestCase):
    def _fixture(self, base: Path) -> tuple[Path, Path, Path]:
        state_dir = base / "state"
        feed_dir = base / "feed"
        state_dir.mkdir()
        feed_dir.mkdir()
        archive = feed_dir / "Cleaner-1.26.2-450007-abc.zip"
        archive.write_bytes(b"zip")
        digest = health._sha256_file(archive)
        state = {
            "version": "1.26.2",
            "upstream_build": 450,
            "build": 450007,
            "archive": archive.name,
            "archive_size": archive.stat().st_size,
            "archive_sha256": digest,
            "input_fingerprint": "fp",
        }
        (state_dir / "state.json").write_text(json.dumps(state), encoding="utf-8")
        appcast = f"""<?xml version="1.0"?>
<rss version="2.0" xmlns:sparkle="{health.SPARKLE_NS}">
  <channel><item>
    <sparkle:version>450007</sparkle:version>
    <sparkle:shortVersionString>1.26.2</sparkle:shortVersionString>
    <enclosure url="http://127.0.0.1:47832/{archive.name}" length="3" />
  </item></channel>
</rss>"""
        (feed_dir / "appcast.xml").write_text(appcast, encoding="utf-8")
        status_path = state_dir / "sync-status.json"
        status = health.record_success(
            health.new_sync_status(input_fingerprint="fp"),
            "fp",
            version="1.26.2",
            upstream_build=450,
            build=450007,
            archive=archive.name,
            archive_size=3,
            archive_sha256=digest,
            feed_version="1.26.2",
            feed_build=450007,
            now=100,
        )
        health.write_sync_status(status_path, status)
        return state_dir, feed_dir, status_path

    def test_collect_status_is_healthy_for_matching_state_feed_and_agent(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_dir, feed_dir, status_path = self._fixture(Path(tmp))
            calls = []

            def fake_run(args, **kwargs):
                calls.append(args)
                return subprocess.CompletedProcess(
                    args, 0, stdout="state = running\npid = 123\n", stderr=""
                )

            result = health.collect_status(
                state_dir,
                feed_dir,
                status_path,
                "com.lwh.CleanerX.Sync",
                fake_run,
            )
            self.assertTrue(result["healthy"], result["issues"])
            self.assertTrue(result["launch_agent"]["running"])
            self.assertEqual(result["feed"]["build"], 450007)
            self.assertEqual(calls[0][:2], ["launchctl", "print"])
            self.assertFalse(list(state_dir.glob("*.tmp")))

    def test_collect_status_reports_tampered_archive_and_failed_agent(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_dir, feed_dir, status_path = self._fixture(Path(tmp))
            archive = next(feed_dir.glob("*.zip"))
            archive.write_bytes(b"bad")

            def fake_run(args, **kwargs):
                return subprocess.CompletedProcess(args, 1, stdout="", stderr="not found")

            result = health.collect_status(
                state_dir,
                feed_dir,
                status_path,
                "com.lwh.CleanerX.Sync",
                fake_run,
            )
            self.assertFalse(result["healthy"])
            joined = "\n".join(result["issues"])
            self.assertIn("archive SHA-256 differs", joined)
            self.assertIn("not loaded", joined)

    def test_collect_status_reports_backoff(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_dir, feed_dir, status_path = self._fixture(Path(tmp))
            status = health.record_failure(
                health.load_sync_status(status_path), "fp", "anchor mismatch", now=100
            )
            health.write_sync_status(status_path, status)
            result = health.collect_status(
                state_dir,
                feed_dir,
                status_path,
                "com.lwh.CleanerX.Sync",
                lambda args, **kwargs: subprocess.CompletedProcess(
                    args, 0, stdout="state = running\npid = 1\n", stderr=""
                ),
            )
            self.assertFalse(result["healthy"])
            self.assertTrue(any("backoff" in issue for issue in result["issues"]))


if __name__ == "__main__":
    unittest.main()
