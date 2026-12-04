import importlib.util
import os
import shutil
import signal
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]

PROBE_TEST = """\
import os
import sys
import time
import unittest
from pathlib import Path


class Probe(unittest.TestCase):
    def test_probe(self):
        Path(os.environ["PROBE_OUT"]).write_text(f"{os.environ['TMPDIR']}\\n{os.getpid()}\\n")
        mode = os.environ["PROBE_MODE"]
        if mode == "sleep":
            time.sleep(60)
        elif mode == "litter":
            (Path(__file__).resolve().parents[1] / "litter.txt").write_text("x")
            return
        elif mode == "stdin":
            self.assertEqual(sys.stdin.read(), "from-caller")
            return
        self.assertEqual(mode, "pass")
"""

L1_TEST = """\
import unittest


class L1Probe(unittest.TestCase):
    def test_probe(self):
        {body}
"""


class RunTestsEntryTests(unittest.TestCase):
    """Run a copy of scripts/run_tests.sh against a one-test fixture tree."""

    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)
        root = self.work / "repo"
        (root / "scripts").mkdir(parents=True)
        (root / "tests").mkdir()
        (root / "src").mkdir()
        shutil.copy2(REPO_ROOT / "scripts/run_tests.sh", root / "scripts/run_tests.sh")
        (root / "tests/l1").mkdir()
        shutil.copy2(REPO_ROOT / "tests/l1/harness.py", root / "tests/l1/harness.py")
        (root / "tests/test_probe.py").write_text(PROBE_TEST, encoding="utf-8")
        self.script = root / "scripts/run_tests.sh"
        self.probe_out = self.work / "probe.out"

    def _env(self, mode, path_prefix=None):
        env = dict(os.environ, PROBE_MODE=mode, PROBE_OUT=str(self.probe_out))
        if path_prefix is not None:
            env["PATH"] = f"{path_prefix}{os.pathsep}{env['PATH']}"
        return env

    def _probe(self):
        tmpdir, pid = self.probe_out.read_text(encoding="utf-8").split()
        return Path(tmpdir), int(pid)

    def _run(self, mode, path_prefix=None, stdin_text="", args=()):
        return subprocess.run(
            ["sh", str(self.script), *args],
            env=self._env(mode, path_prefix),
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def _shim_mktemp(self, body):
        shim = self.work / "shim"
        shim.mkdir()
        mktemp = shim / "mktemp"
        mktemp.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        mktemp.chmod(0o700)
        return shim

    def test_exit_status_is_the_test_status_and_tmpdir_is_removed(self):
        for mode, expected in (("pass", 0), ("fail", 1)):
            with self.subTest(mode=mode):
                completed = self._run(mode)
                self.assertEqual(completed.returncode, expected, completed.stderr)
                tmpdir, _ = self._probe()
                self.assertEqual(tmpdir.parent, Path("/tmp"))
                self.assertTrue(tmpdir.name.startswith("loha-tests."))
                self.assertFalse(tmpdir.exists())

    def test_signal_stops_the_tests_and_removes_tmpdir(self):
        for signum, expected in ((signal.SIGTERM, 143), (signal.SIGINT, 130)):
            with self.subTest(signal=signum.name):
                self.probe_out.unlink(missing_ok=True)
                # A shell cannot trap a signal ignored on entry, and this suite
                # itself runs as a background job with SIGINT ignored; start the
                # entry the way a terminal would.
                process = subprocess.Popen(
                    ["sh", str(self.script)],
                    env=self._env("sleep"),
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL),
                )
                self.addCleanup(process.wait, timeout=90)
                self.addCleanup(process.kill)
                deadline = time.monotonic() + 30
                while not self.probe_out.exists() or len(self.probe_out.read_text(encoding="utf-8").split()) != 2:
                    self.assertLess(time.monotonic(), deadline, "probe test did not start")
                    time.sleep(0.05)
                tmpdir, child_pid = self._probe()
                process.send_signal(signum)
                self.assertEqual(process.wait(timeout=30), expected)
                self.assertFalse(tmpdir.exists())
                with self.assertRaises(ProcessLookupError):
                    os.kill(child_pid, 0)

    def test_fails_when_the_run_adds_entries_to_the_repository_root(self):
        completed = self._run("litter")
        self.assertEqual(completed.returncode, 1)
        self.assertIn("added or removed entries", completed.stderr)
        self.assertIn("> litter.txt", completed.stderr)
        self.assertTrue((self.script.parents[1] / "litter.txt").exists())

    def test_tests_read_the_callers_stdin(self):
        completed = self._run("stdin", stdin_text="from-caller")
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def _l1_test(self, body):
        (self.script.parents[1] / "tests/l1/test_l1_probe.py").write_text(L1_TEST.format(body=body), encoding="utf-8")

    def test_l1_passes_with_the_marker_as_the_last_line(self):
        self._l1_test("pass")
        completed = self._run("pass", args=["--l1"])
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout.splitlines()[-1], "run_tests.sh: l1: ran 1 tests")
        self.assertFalse(self.probe_out.exists(), "--l1 must not run the L0 tests")

    def test_l1_fails_without_the_marker(self):
        cases = (
            (None, "no tests collected"),
            ("self.skipTest('no root')", "1 tests skipped"),
            ("self.fail('broken')", "tests failed"),
        )
        for body, message in cases:
            with self.subTest(message=message):
                if body is not None:
                    self._l1_test(body)
                completed = self._run("pass", args=["--l1"])
                self.assertEqual(completed.returncode, 1)
                self.assertIn(f"run_tests.sh: l1: {message}", completed.stderr)
                self.assertNotIn("run_tests.sh: l1: ran", completed.stdout)

    def test_l1_interrupted_run_reports_and_prints_no_marker(self):
        self._l1_test("import os, pathlib, time; pathlib.Path(os.environ['PROBE_OUT']).write_text('started'); "
                      "time.sleep(60)")
        # As the L1 entry stops a run: TERM to the whole group, which run_tests.sh then
        # forwards to the harness a second time.
        process = subprocess.Popen(["sh", str(self.script), "--l1"], env=self._env("pass"),
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                   start_new_session=True)
        self.addCleanup(self._kill_group, process)
        deadline = time.monotonic() + 30
        while not self.probe_out.exists():
            self.assertLess(time.monotonic(), deadline, "L1 probe did not start")
            time.sleep(0.05)
        os.killpg(process.pid, signal.SIGTERM)
        stdout, stderr = process.communicate(timeout=30)
        self.assertEqual(process.returncode, 143)
        self.assertIn("run_tests.sh: l1: interrupted by signal 15", stderr)
        self.assertNotIn("Traceback", stderr)
        self.assertNotIn("run_tests.sh: l1: ran", stdout)

    def test_l1_harness_handles_a_second_signal_without_touching_handlers(self):
        spec = importlib.util.spec_from_file_location("l1_harness", REPO_ROOT / "tests" / "l1" / "harness.py")
        spec.loader.exec_module(harness := importlib.util.module_from_spec(spec))
        with patch.object(signal, "signal") as installed, patch.object(signal, "pthread_sigmask") as mask:
            self.assertRaises(harness.Interrupted, harness._interrupt, signal.SIGTERM, None)
            try:  # Interrupted is a KeyboardInterrupt: a regression must fail here, not stop the run
                harness._interrupt(signal.SIGTERM, None)
            except harness.Interrupted:
                self.fail("a second signal interrupted the cleanup")
        installed.assert_not_called()  # the cleanup's children inherit the block instead
        mask.assert_called_once_with(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGHUP})

    @staticmethod
    def _kill_group(process):
        # The group may outlive its leader, so signal it whether or not sh has exited.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()

    def test_l0_does_not_collect_l1_tests(self):
        self._l1_test("self.fail('collected by L0')")
        completed = self._run("pass")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("Ran 1 test", completed.stderr)
        self.assertNotIn("run_tests.sh: l1:", completed.stdout)

    def test_refuses_any_other_argument_before_creating_tmpdir(self):
        called = self.work / "mktemp.called"
        shim = self._shim_mktemp(f'touch "{called}"; exit 1')
        for args, rejected in ((["--l2"], "--l2"), (["--"], "--"), (["--l1", "extra"], "extra"),
                               (["extra", "--l1"], "extra")):
            with self.subTest(args=args):
                completed = self._run("pass", path_prefix=shim, args=args)
                self.assertEqual(completed.returncode, 2)
                self.assertIn(f"run_tests.sh: unsupported argument: {rejected}\n", completed.stderr)
                self.assertFalse(called.exists())
                self.assertFalse(self.probe_out.exists())

    def test_refuses_to_run_when_mktemp_fails(self):
        shim = self._shim_mktemp("exit 1")
        completed = self._run("pass", path_prefix=shim)
        self.assertEqual(completed.returncode, 1)
        self.assertIn("cannot create a private directory under /tmp", completed.stderr)
        self.assertFalse(self.probe_out.exists())

    @unittest.skipIf(os.geteuid() == 0, "root can write to a 0500 directory")
    def test_refuses_to_run_when_tempfile_falls_back_elsewhere(self):
        real_mktemp = shutil.which("mktemp")
        shim = self._shim_mktemp(f'dir=$("{real_mktemp}" "$@") && chmod 0500 "$dir" && echo "$dir"')
        completed = self._run("pass", path_prefix=shim)
        self.assertEqual(completed.returncode, 1)
        self.assertIn("tempfile.gettempdir() resolved to", completed.stderr)
        self.assertFalse(self.probe_out.exists())
        leftover = completed.stderr.rsplit("not ", 1)[1].strip()
        self.assertTrue(leftover.startswith("/tmp/loha-tests."))
        self.assertFalse(Path(leftover).exists())


if __name__ == "__main__":
    unittest.main()
