import functools
import multiprocessing
import os
import stat
import tempfile
import time
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import call, patch

from loha import cli_service
from loha.exceptions import ControlLockError, UnsafePathError
from loha.models import Paths
from loha.control_tx import saved_texts
from loha.locks import control_lock, remove_lock_directory, update_check_lock
import runtime_helpers
import test_behavior
import test_system_apply
from runtime_helpers import RuntimeAdapter, assert_control_lock_free, make_directory


def _try_control_lock(paths, ready, go, result):
    ready.set()
    go.wait(5)
    try:
        with control_lock(paths, timeout_seconds=0.2, poll_interval_seconds=0.01):
            result.put("acquired")
    except ControlLockError:
        result.put("blocked")


def _hold_control_lock_then_exit(paths, ready, release=None):
    with control_lock(paths, timeout_seconds=1.0):
        ready.set()
        if release is not None:
            release.wait(10)
        os._exit(0)


def _hold_update_lock_then_exit(paths, ready, release):
    with update_check_lock(paths, timeout_seconds=1.0) as acquired:
        if acquired:
            ready.set()
            release.wait(10)
        os._exit(0 if acquired else 1)


@contextmanager
def _held_by_another_process(test, holder, paths):
    """Hold a lock with ``holder`` in a forked process for the block; then release it and check that it exited."""
    context = multiprocessing.get_context("fork")
    ready, release = context.Event(), context.Event()
    process = context.Process(target=holder, args=(paths, ready, release))
    process.start()
    try:
        test.assertTrue(ready.wait(5))
        yield
    finally:
        release.set()
        process.join(5)
    test.assertEqual(0, process.exitcode)


class ControlLockTests(unittest.TestCase):
    def _paths(self):
        root = Path(tempfile.mkdtemp())
        return Paths(owner_uid=os.getuid(), etc_dir=root / "etc", run_dir=root / "run")

    def test_lock_is_stable_private_sibling_and_release_does_not_unlink(self):
        paths = self._paths()
        paths.run_dir.mkdir()
        paths.run_dir.chmod(0o755)

        with control_lock(paths):
            lock_file = paths.control_lock_file
            self.assertNotEqual(paths.run_dir, lock_file.parent)
            self.assertTrue(lock_file.exists())
            self.assertEqual(os.geteuid(), lock_file.stat().st_uid)
            self.assertEqual(1, lock_file.stat().st_nlink)
            inode = lock_file.stat().st_ino
            self.assertEqual(0o700, lock_file.parent.stat().st_mode & 0o777)
            self.assertEqual(0o755, paths.run_dir.stat().st_mode & 0o777)

        self.assertTrue(lock_file.exists())
        self.assertEqual(inode, lock_file.stat().st_ino)

    def test_separate_process_cannot_enter_held_lock(self):
        paths = self._paths()
        context = multiprocessing.get_context("fork")
        ready = context.Event()
        go = context.Event()
        result = context.Queue()
        process = context.Process(target=_try_control_lock, args=(paths, ready, go, result))
        process.start()
        self.assertTrue(ready.wait(5))
        with control_lock(paths, timeout_seconds=0.2):
            go.set()
            self.assertEqual("blocked", result.get(timeout=5))
        process.join(5)
        self.assertEqual(0, process.exitcode)

    def test_etc_dirs_with_one_parent_share_the_conservative_control_lock(self):
        root = Path(tempfile.mkdtemp())
        first = Paths(owner_uid=os.getuid(), etc_dir=root / "first-etc", run_dir=root / "first-run")
        second = Paths(owner_uid=os.getuid(), etc_dir=root / "second-etc", run_dir=root / "second-run")
        self.assertEqual(first.control_lock_file, second.control_lock_file)
        with control_lock(first):
            # The same lock: taking it again in this process is refused at once.
            with self.assertRaisesRegex(RuntimeError, "already holds the control lock"):
                with control_lock(second, timeout_seconds=0.01, poll_interval_seconds=0.001):
                    pass

    def test_kernel_releases_lock_after_process_crash(self):
        paths = self._paths()
        context = multiprocessing.get_context("fork")
        ready = context.Event()
        process = context.Process(target=_hold_control_lock_then_exit, args=(paths, ready))
        process.start()
        self.assertTrue(ready.wait(5))
        process.join(5)
        self.assertEqual(0, process.exitcode)
        with control_lock(paths, timeout_seconds=0.2):
            self.assertTrue(paths.control_lock_file.exists())

    def _temporary_paths(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        return root, Paths(owner_uid=os.getuid(), etc_dir=root / "etc", run_dir=root / "run")

    def test_the_lock_directory_is_deleted_only_while_no_other_process_holds_a_lock_in_it(self):
        for holder in (_hold_control_lock_then_exit, _hold_update_lock_then_exit):
            with self.subTest(holder.__name__):
                _root, paths = self._temporary_paths()
                with _held_by_another_process(self, holder, paths):
                    self.assertFalse(remove_lock_directory(paths))
                    self.assertTrue(paths.control_lock_file.exists())
                self.assertTrue(remove_lock_directory(paths))
                self.assertFalse(os.path.lexists(paths.lock_dir))

    def test_deleting_the_lock_directory_creates_none_and_deletes_a_link_in_its_place_but_not_its_target(self):
        root, paths = self._temporary_paths()
        self.assertTrue(remove_lock_directory(paths))
        self.assertFalse(os.path.lexists(paths.lock_dir))
        directory = root / "elsewhere"
        directory.mkdir()
        directory.chmod(0o755)
        (directory / "kept").write_text("kept\n", encoding="utf-8")
        regular_file = root / "a-file"
        regular_file.write_text("file\n", encoding="utf-8")
        for name, target in (("directory", directory), ("dangling", root / "missing"), ("file", regular_file)):
            with self.subTest(name):
                paths.lock_dir.symlink_to(target)
                self.assertTrue(remove_lock_directory(paths))
                self.assertFalse(os.path.lexists(paths.lock_dir))
        self.assertEqual(0o755, stat.S_IMODE(directory.stat().st_mode))
        self.assertEqual(["kept"], os.listdir(directory))
        self.assertEqual("file\n", regular_file.read_text(encoding="utf-8"))
        self.assertFalse(os.path.lexists(root / "missing"))

    def test_a_busy_control_lock_leaves_no_new_update_check_lock(self):
        _root, paths = self._temporary_paths()
        with _held_by_another_process(self, _hold_control_lock_then_exit, paths):
            self.assertFalse(remove_lock_directory(paths))
            self.assertEqual(["control.lock"], os.listdir(paths.lock_dir))

    def test_every_level_above_the_lock_directory_is_checked(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        paths = Paths(owner_uid=os.getuid(), etc_dir=root / "host" / "etc" / "loha", run_dir=root / "run")
        make_directory(root / "host" / "etc")
        (root / "host").chmod(0o775)
        with self.assertRaises(UnsafePathError) as caught:
            with control_lock(paths, timeout_seconds=0.1):
                pass
        self.assertEqual(root / "host", caught.exception.level)
        self.assertFalse(paths.lock_dir.exists())


    def test_taking_the_lock_again_in_this_process_is_refused_at_once(self):
        paths = self._paths()
        with control_lock(paths):
            started = time.monotonic()
            with self.assertRaisesRegex(RuntimeError, "already holds the control lock"):
                with control_lock(paths):
                    pass
            self.assertLess(time.monotonic() - started, 1.0)
        with control_lock(paths, timeout_seconds=0.1):
            pass

    def test_the_proof_of_holding_the_lock_is_void_once_it_is_released(self):
        paths = self._paths()
        with control_lock(paths) as lock:
            self.assertEqual(("", ""), saved_texts(lock))
        with self.assertRaisesRegex(RuntimeError, "released"):
            saved_texts(lock)


class LockPrimitiveUsageTests(unittest.TestCase):
    """Every flock LOHA takes goes through loha.locks, and only it makes a proof of holding the control lock."""

    SOURCE = Path(__file__).resolve().parents[1] / "src" / "loha"

    def test_only_the_lock_module_takes_a_flock_or_makes_a_proof(self):
        for path in sorted(self.SOURCE.glob("*.py")):
            if path.name == "locks.py":
                continue
            text = path.read_text(encoding="utf-8")
            with self.subTest(path.name):
                self.assertNotRegex(text, r"\bfcntl\b|\blockf\b|\bflock\b")
                self.assertNotRegex(text, r"\bControlLock\(")
                self.assertNotIn("assume_locked", text)

    def test_the_storage_layers_never_take_the_control_lock_themselves(self):
        # They act for a caller that holds it and receive its proof instead.
        for name in ("history.py", "system_apply.py", "secure_fs.py"):
            with self.subTest(name):
                self.assertNotIn("control_lock(", (self.SOURCE / name).read_text(encoding="utf-8"))


class SystemctlWithoutControlLockTests(unittest.TestCase):
    """The CLI releases the control lock before systemd runs the loader.

    The test helpers make every start, stop, reload and reload-or-restart LOHA
    runs fail while the lock is held; RuntimeAdapter then runs the real
    loader, which takes the lock itself.
    """

    setUp = test_system_apply.SystemApplyTests.setUp

    def test_the_probe_sees_a_lock_held_by_this_process(self):
        with control_lock(self.paths):
            for action in ("start", "stop", "reload", "reload-or-restart"):
                with self.subTest(action=action), self.assertRaisesRegex(AssertionError, "control lock was held"):
                    assert_control_lock_free(action)
            assert_control_lock_free("daemon-reload")
        assert_control_lock_free("reload-or-restart")

    def test_reload_runs_the_loader_without_the_cli_holding_the_lock(self):
        adapter = RuntimeAdapter(self.paths)
        cli_service._apply_desired_runtime(self.paths, adapter=adapter)
        self.assertIn(("reload", "loha.service"), adapter.systemctl_calls)

    def test_start_runs_the_loader_without_the_cli_holding_the_lock(self):
        adapter = RuntimeAdapter(self.paths)
        adapter.active = False
        result = cli_service._service_start_result(self.paths, adapter=adapter)
        self.assertTrue(result["changed"])
        self.assertIn(("start", "loha.service"), adapter.systemctl_calls)

    def test_stop_runs_the_loader_without_the_cli_holding_the_lock(self):
        adapter = RuntimeAdapter(self.paths)
        cli_service._apply_desired_runtime(self.paths, adapter=adapter)
        result = cli_service._service_stop_result(self.paths, adapter=adapter)
        self.assertFalse(result["service_active"])
        self.assertIn(("stop", "loha.service"), adapter.systemctl_calls)


class ConfigSetUnderAHeldLockTests(test_behavior.ControlPlaneBehaviourTest):
    def test_config_set_reports_busy_and_writes_nothing_while_another_process_holds_the_lock(self):
        paths, host = self.install()
        root = paths.etc_dir.parents[1]
        before = test_behavior.SetupTests.tree(root, ignore=(paths.lock_dir,))
        # Only the wait is shortened; the lock is the same kernel lock, held by another process.
        short_wait = functools.partial(control_lock, timeout_seconds=0.2, poll_interval_seconds=0.01)
        with _held_by_another_process(self, _hold_control_lock_then_exit, paths), patch(
            "loha.cli_state.control_lock", short_wait
        ):
            status, output = self.loha(paths, host, "config", "set", "ENABLE_HAIRPIN", "off")
        self.assertEqual(test_behavior.EXIT_BUSY, status, output)
        self.assertIn("Timed out waiting for exclusive access", output)
        self.assertEqual(before, test_behavior.SetupTests.tree(root, ignore=(paths.lock_dir,)))


class InstallerSystemctlWithoutControlLockTests(test_behavior.ControlPlaneBehaviourTest):
    """The installer starts and the uninstaller stops the service without the lock."""

    def probe(self):
        return patch(
            "runtime_helpers.assert_control_lock_free", wraps=runtime_helpers.assert_control_lock_free
        )

    def test_install_starts_the_service_without_the_lock(self):
        with self.probe() as probe:
            self.install()
        self.assertIn(call("reload-or-restart"), probe.call_args_list)

    def test_uninstall_stops_the_service_without_the_lock(self):
        paths, host = self.install()
        with self.probe() as probe:
            status, out, err = test_behavior.run_entry(
                "install", ["--uninstall", "--non-interactive"], paths, host
            )
        self.assertEqual(0, status, out + err)
        self.assertIn(call("stop"), probe.call_args_list)


if __name__ == "__main__":
    unittest.main()
