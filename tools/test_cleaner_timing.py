import io
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

import cleaner_sync as sync
from cleaner import timing


class TimingTests(unittest.TestCase):
    def test_command_timing_is_opt_in_and_excludes_arguments(self):
        command = ["ditto", "-x", "-k", "private-input.zip", "private-output"]
        completed = subprocess.CompletedProcess(command, 0, stdout="result")

        for flag in ("0", "1"):
            with self.subTest(flag=flag):
                stderr = io.StringIO()
                stdout = io.StringIO()
                with mock.patch.dict("os.environ", {"CLEANER_TIMINGS": flag}), mock.patch.object(
                    sync.subprocess, "run", return_value=completed
                ), redirect_stderr(stderr), redirect_stdout(stdout):
                    self.assertIs(sync.run(command), completed)
                self.assertEqual(stdout.getvalue(), "")
                if flag == "1":
                    self.assertRegex(stderr.getvalue(), r"^timing zip\.extract elapsed_ms=\d+\.\d{3}\n$")
                else:
                    self.assertEqual(stderr.getvalue(), "")

    def test_failed_operation_still_reports_elapsed_time(self):
        stderr = io.StringIO()
        with mock.patch.dict("os.environ", {"CLEANER_TIMINGS": "1"}), redirect_stderr(stderr):
            with self.assertRaisesRegex(ValueError, "operation failed"):
                with timing.measure("dmg.verify"):
                    raise ValueError("operation failed")
        self.assertRegex(stderr.getvalue(), r"^timing dmg\.verify elapsed_ms=\d+\.\d{3}\n$")

    def test_unavailable_stderr_does_not_mask_operation_failure(self):
        closed_stderr = io.StringIO()
        closed_stderr.close()
        for stream in (None, closed_stderr):
            with mock.patch.dict("os.environ", {"CLEANER_TIMINGS": "1"}), mock.patch.object(
                sys, "stderr", stream
            ), redirect_stdout(io.StringIO()) as stdout:
                with self.assertRaisesRegex(ValueError, "operation failed"):
                    with timing.measure("dmg.verify"):
                        raise ValueError("operation failed")
                self.assertEqual(stdout.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
