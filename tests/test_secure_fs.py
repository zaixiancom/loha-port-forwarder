import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import loha.secure_fs as secure_fs
from loha.secure_fs import (
    ensure_private_directory,
    remove_empty_directory,
    remove_children_except,
    remove_path,
    SHARED_FILE_MARKER,
    remove_shared_file,
    require_trusted_path,
    require_trusted_tree,
    write_private_text_atomic,
    with_marker,
    write_shared_text_atomic,
)
from loha.exceptions import UnmarkedFileError, UnsafePathError
from runtime_helpers import make_directory

# The tests run as an ordinary user, who stands in for root as the owner of
# the directories they create.
OWNER = os.getuid()


def _record_error(operation, errors: list) -> None:
    try:
        operation()
    except BaseException as exc:
        errors.append(exc)


class SecureFileWriterTests(unittest.TestCase):
    def test_shared_writer_preserves_parent_and_neighbor_modes(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        shared = root / "sysctl.d"
        shared.mkdir(mode=0o755)
        shared.chmod(0o755)
        neighbor = shared / "99-other.conf"
        neighbor.write_text("other\n", encoding="utf-8")
        neighbor.chmod(0o644)
        target = shared / "90-loha.conf"

        write_shared_text_atomic(target, with_marker("net.ipv4.ip_forward = 1\n"), mode=0o644, owner=OWNER)

        self.assertEqual(0o755, stat.S_IMODE(shared.stat().st_mode))
        self.assertEqual(0o644, stat.S_IMODE(neighbor.stat().st_mode))
        self.assertEqual("other\n", neighbor.read_text(encoding="utf-8"))
        self.assertEqual(0o644, stat.S_IMODE(target.stat().st_mode))

    def test_private_writer_keeps_private_directory_contract(self):
        root = Path(tempfile.mkdtemp())
        private = root / "state"
        write_private_text_atomic(private / "state.json", "{}\n", owner=OWNER)
        self.assertEqual(0o700, stat.S_IMODE(private.stat().st_mode))
        self.assertEqual(0o600, stat.S_IMODE((private / "state.json").stat().st_mode))

    def test_private_writer_removes_temporary_file_after_interrupt(self):
        root = Path(tempfile.mkdtemp())
        private = root / "state"
        def interrupt(*args, **kwargs):
            raise KeyboardInterrupt("interrupted")

        with patch("loha.secure_fs.os.fdopen", side_effect=interrupt):
            with self.assertRaises(KeyboardInterrupt):
                write_private_text_atomic(private / "state.json", "{}\n", owner=OWNER)
        self.assertEqual([], list(private.glob("*.tmp")))

    def test_shared_writer_rejects_a_group_or_world_writable_parent(self):
        root = Path(tempfile.mkdtemp())
        shared = root / "shared"
        shared.mkdir(mode=0o777)
        shared.chmod(0o777)

        with self.assertRaises(OSError):
            write_shared_text_atomic(shared / "target", with_marker("changed\n"), owner=OWNER)

    def test_shared_writer_rejects_a_sticky_world_writable_final_parent(self):
        root = Path(tempfile.mkdtemp())
        shared = root / "shared"
        shared.mkdir(mode=0o1777)
        shared.chmod(0o1777)

        with self.assertRaises(OSError):
            write_shared_text_atomic(shared / "target", with_marker("changed\n"), owner=OWNER)

    def test_shared_writer_rejects_a_symbolic_link_target(self):
        root = Path(tempfile.mkdtemp())
        shared = root / "shared"
        shared.mkdir()
        shared.chmod(0o755)
        outside = root / "outside"
        outside.write_text("untouched\n", encoding="utf-8")
        (shared / "target").symlink_to(outside)

        with self.assertRaises(OSError):
            write_shared_text_atomic(shared / "target", with_marker("changed\n"), owner=OWNER)
        self.assertEqual("untouched\n", outside.read_text(encoding="utf-8"))

    def test_shared_writer_rejects_directory_target(self):
        root = Path(tempfile.mkdtemp())
        shared = root / "shared"
        shared.mkdir(mode=0o755)
        target = shared / "target"
        target.mkdir()

        with self.assertRaises(OSError):
            write_shared_text_atomic(target, with_marker("changed\n"), owner=OWNER)
        self.assertTrue(target.is_dir())

    def test_shared_writer_rejects_fifo_target(self):
        root = Path(tempfile.mkdtemp())
        shared = root / "shared"
        shared.mkdir(mode=0o755)
        target = shared / "target"
        os.mkfifo(target, 0o644)

        with self.assertRaises(OSError):
            write_shared_text_atomic(target, with_marker("changed\n"), owner=OWNER)
        self.assertTrue(stat.S_ISFIFO(target.stat().st_mode))

    def test_shared_writer_removes_temporary_file_after_interrupt(self):
        root = Path(tempfile.mkdtemp())
        shared = root / "shared"
        shared.mkdir(mode=0o755)

        with patch("loha.secure_fs.os.fdopen", side_effect=KeyboardInterrupt("interrupted")):
            with self.assertRaises(KeyboardInterrupt):
                write_shared_text_atomic(shared / "target", with_marker("changed\n"), owner=OWNER)
        self.assertEqual([], list(shared.glob(".loha-atomic-*")))

    def test_shared_writer_preserves_a_preexisting_temporary_file_when_create_fails(self):
        root = Path(tempfile.mkdtemp())
        shared = root / "shared"
        shared.mkdir(mode=0o755)
        temporary = shared / ".loha-atomic-123-456"
        temporary.write_text("keep\n", encoding="utf-8")

        with patch("loha.secure_fs.os.getpid", return_value=123), patch(
            "loha.secure_fs.time.time_ns", return_value=456
        ), self.assertRaises(FileExistsError):
            write_shared_text_atomic(shared / "target", with_marker("changed\n"), owner=OWNER)
        self.assertEqual("keep\n", temporary.read_text(encoding="utf-8"))

    def test_remove_shared_file_rejects_symlink_without_touching_external_target(self):
        root = Path(tempfile.mkdtemp())
        shared = root / "shared"
        shared.mkdir(mode=0o755)
        outside = root / "outside"
        outside.write_text("untouched\n", encoding="utf-8")
        target = shared / "target"
        target.symlink_to(outside)

        with self.assertRaisesRegex(OSError, f"refusing to remove {target}: it is a symbolic link"):
            remove_shared_file(target, owner=OWNER)
        self.assertTrue(target.is_symlink())
        self.assertEqual("untouched\n", outside.read_text(encoding="utf-8"))

    def test_remove_shared_file_rejects_nonregular_targets(self):
        root = Path(tempfile.mkdtemp())
        shared = root / "shared"
        shared.mkdir(mode=0o755)
        directory = shared / "directory"
        directory.mkdir()
        fifo = shared / "fifo"
        os.mkfifo(fifo, 0o644)

        for target in (directory, fifo):
            with self.subTest(target=target.name), self.assertRaisesRegex(
                OSError, f"refusing to remove {target}: it is not a regular file"
            ):
                remove_shared_file(target, owner=OWNER)
            self.assertTrue(target.exists())

    def test_remove_shared_file_removes_regular_target_and_leaves_neighbor(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        shared = root / "shared"
        shared.mkdir(mode=0o755)
        shared.chmod(0o755)
        target = shared / "target"
        neighbor = shared / "neighbor"
        target.write_text(with_marker("remove\n"), encoding="utf-8")
        neighbor.write_text("keep\n", encoding="utf-8")
        neighbor.chmod(0o640)

        remove_shared_file(target, owner=OWNER)

        self.assertFalse(target.exists())
        self.assertEqual("keep\n", neighbor.read_text(encoding="utf-8"))
        self.assertEqual(0o640, stat.S_IMODE(neighbor.stat().st_mode))
        self.assertEqual(0o755, stat.S_IMODE(shared.stat().st_mode))

    def test_shared_file_write_and_remove_are_idempotent(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        shared = root / "shared"
        shared.mkdir(mode=0o755)
        shared.chmod(0o755)
        target = shared / "target"

        write_shared_text_atomic(target, with_marker("same\n"), owner=OWNER)
        write_shared_text_atomic(target, with_marker("same\n"), owner=OWNER)
        remove_shared_file(target, owner=OWNER)
        remove_shared_file(target, owner=OWNER)

        self.assertFalse(target.exists())
        self.assertEqual(0o755, stat.S_IMODE(shared.stat().st_mode))

    def _shared_directory_fixture(self) -> tuple[Path, Path]:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        host = Path(temporary.name) / "libexec"
        host.mkdir(mode=0o755)
        host.chmod(0o755)
        target = host / "loha"
        target.mkdir(mode=0o755)
        target.chmod(0o755)
        return host, target

    def test_remove_empty_directory_removes_only_the_empty_target(self):
        host, target = self._shared_directory_fixture()
        neighbor = host / "other"
        neighbor.mkdir()

        self.assertTrue(remove_empty_directory(target, owner=OWNER))

        self.assertFalse(target.exists())
        self.assertTrue(neighbor.is_dir())
        self.assertEqual(0o755, stat.S_IMODE(host.stat().st_mode))
        self.assertFalse(remove_empty_directory(target, owner=OWNER))
        self.assertFalse(remove_empty_directory(host / "missing" / "loha", owner=OWNER))

    def test_remove_empty_directory_keeps_a_nonempty_target(self):
        _host, target = self._shared_directory_fixture()
        (target / "foreign").write_text("keep\n", encoding="utf-8")

        self.assertFalse(remove_empty_directory(target, owner=OWNER))

        self.assertEqual("keep\n", (target / "foreign").read_text(encoding="utf-8"))

    def test_remove_empty_directory_rejects_unsafe_targets(self):
        host, target = self._shared_directory_fixture()
        target.chmod(0o775)
        with self.assertRaisesRegex(OSError, "writable by group or others"):
            remove_empty_directory(target, owner=OWNER)
        self.assertTrue(target.is_dir())

    def test_remove_empty_directory_removes_a_link_but_not_what_it_points_to(self):
        host, target = self._shared_directory_fixture()
        outside = host.parent / "outside"
        outside.mkdir()
        (outside / "keep").write_text("keep\n", encoding="utf-8")
        target.rmdir()
        target.symlink_to(outside, target_is_directory=True)

        self.assertTrue(remove_empty_directory(target, owner=OWNER))

        self.assertFalse(os.path.lexists(target))
        self.assertEqual(["keep"], os.listdir(outside))

    def test_shared_operations_ignore_a_foreign_lock_on_the_directory(self):
        # Shared directories are world-readable, and flock needs no write
        # permission, so any local user can hold an exclusive lock on them.
        _host, root = self._shared_directory_fixture()
        (root / "old").write_text(with_marker("old\n"), encoding="utf-8")
        empty = root / "empty"
        empty.mkdir(mode=0o755)
        empty.chmod(0o755)
        operations = (
            ("write", root, lambda: write_shared_text_atomic(root / "new", with_marker("new\n"), owner=OWNER)),
            ("remove", root, lambda: remove_shared_file(root / "old", owner=OWNER)),
            ("rmdir", empty, lambda: remove_empty_directory(empty, owner=OWNER)),
        )
        holder_code = (
            "import fcntl, os, sys\n"
            "fd = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY)\n"
            "fcntl.flock(fd, fcntl.LOCK_EX)\n"
            "print('locked', flush=True)\n"
            "sys.stdin.read()\n"
        )
        for name, locked_directory, operation in operations:
            with self.subTest(operation=name):
                holder = subprocess.Popen(
                    [sys.executable, "-c", holder_code, str(locked_directory)],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    text=True,
                )
                errors = []
                worker = threading.Thread(target=lambda: _record_error(operation, errors), daemon=True)
                try:
                    self.assertEqual("locked\n", holder.stdout.readline())
                    worker.start()
                    worker.join(timeout=5)
                    self.assertFalse(worker.is_alive(), "shared operation waited for a foreign directory lock")
                finally:
                    holder.communicate(timeout=10)
                    if worker.is_alive():
                        worker.join(timeout=10)
                self.assertEqual([], errors)

    def test_shared_writer_removes_temporary_file_after_replace_failure(self):
        root = Path(tempfile.mkdtemp())
        shared = root / "shared"
        shared.mkdir()
        shared.chmod(0o755)
        target = shared / "target"
        with patch("loha.secure_fs.os.link", side_effect=OSError("link failed")):
            with self.assertRaises(OSError):
                write_shared_text_atomic(target, with_marker("changed\n"), owner=OWNER)
        self.assertEqual([], list(shared.glob(".loha-atomic-*")))

    def test_shared_writer_reports_directory_fsync_failure(self):
        root = Path(tempfile.mkdtemp())
        shared = root / "shared"
        shared.mkdir()
        shared.chmod(0o755)
        target = shared / "target"
        with patch("loha.secure_fs.os.fsync", side_effect=[None, OSError("directory fsync failed")]):
            with self.assertRaises(OSError):
                write_shared_text_atomic(target, with_marker("changed\n"), owner=OWNER)
        self.assertEqual([], list(shared.glob(".loha-atomic-*")))

    def test_shared_writer_reports_directory_open_failure(self):
        root = Path(tempfile.mkdtemp())
        shared = root / "shared"
        shared.mkdir()
        target = shared / "target"
        with patch("loha.secure_fs._open_trusted_directory", side_effect=OSError("directory open failed")):
            with self.assertRaises(OSError):
                write_shared_text_atomic(target, with_marker("changed\n"), owner=OWNER)


class MarkerLineTests(unittest.TestCase):
    """A file in a shared directory is LOHA's to replace or remove only when it carries the marker."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.shared = Path(temporary.name) / "shared"
        self.shared.mkdir()
        self.shared.chmod(0o755)

    def test_the_marker_is_the_first_line_or_the_second_after_a_script_line(self):
        conf, script = self.shared / "90-loha.conf", self.shared / "loha"
        write_shared_text_atomic(conf, with_marker("net.ipv4.ip_forward = 1\n"), owner=OWNER)
        write_shared_text_atomic(script, with_marker("#!/bin/sh\nexec true\n"), owner=OWNER, mode=0o755)
        self.assertEqual(f"{SHARED_FILE_MARKER}\nnet.ipv4.ip_forward = 1\n", conf.read_text(encoding="utf-8"))
        self.assertEqual(f"#!/bin/sh\n{SHARED_FILE_MARKER}\nexec true\n", script.read_text(encoding="utf-8"))
        write_shared_text_atomic(script, with_marker("#!/bin/sh\nexec false\n"), owner=OWNER, mode=0o755)
        self.assertEqual(f"#!/bin/sh\n{SHARED_FILE_MARKER}\nexec false\n", script.read_text(encoding="utf-8"))
        self.assertEqual(0o755, stat.S_IMODE(script.stat().st_mode))

    def test_the_writer_refuses_text_without_the_marker(self):
        target = self.shared / "90-loha.conf"
        with self.assertRaisesRegex(ValueError, "lacks the marker line"):
            write_shared_text_atomic(target, "net.ipv4.ip_forward = 1\n", owner=OWNER)
        self.assertFalse(target.exists())

    def test_a_file_without_the_marker_in_its_first_two_lines_is_left_alone(self):
        unmarked = {
            "plain": "net.ipv4.ip_forward = 1\n",
            "third-line-after-script": f"#!/bin/sh\n# two\n{SHARED_FILE_MARKER}\n",
            "second-line-without-script": f"# one\n{SHARED_FILE_MARKER}\n",
            "changed-marker": f"{SHARED_FILE_MARKER} \n",
            "past-the-read-limit": "#!" + "x" * 5000 + f"\n{SHARED_FILE_MARKER}\n",
        }
        for name, text in unmarked.items():
            with self.subTest(name=name):
                target = self.shared / name
                target.write_text(text, encoding="utf-8")
                with self.assertRaisesRegex(UnmarkedFileError, "refusing to replace"):
                    write_shared_text_atomic(target, with_marker("changed\n"), owner=OWNER)
                with self.assertRaisesRegex(UnmarkedFileError, "refusing to remove"):
                    remove_shared_file(target, owner=OWNER)
                self.assertEqual(text, target.read_text(encoding="utf-8"))
        self.assertEqual([], list(self.shared.glob(".loha-atomic-*")))

    def test_a_new_file_does_not_replace_one_that_appears_after_the_check(self):
        target = self.shared / "90-loha.conf"
        real_link = os.link

        def appear_then_link(source, destination, **kwargs):
            target.write_text("another program\n", encoding="utf-8")
            return real_link(source, destination, **kwargs)

        with patch("loha.secure_fs.os.link", side_effect=appear_then_link):
            with self.assertRaisesRegex(OSError, "appeared before creation"):
                write_shared_text_atomic(target, with_marker("value\n"), owner=OWNER)
        self.assertEqual("another program\n", target.read_text(encoding="utf-8"))
        self.assertEqual([], list(self.shared.glob(".loha-atomic-*")))


class PathRuleTests(unittest.TestCase):
    """Only root may be able to change a directory on the way to a path LOHA writes."""

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def directory(self, relative: str, mode: int = 0o755) -> Path:
        path = self.root / relative
        make_directory(path)
        path.chmod(mode)
        return path

    def assert_refused(self, path: Path, level: Path, reason: str, owner: int = OWNER) -> UnsafePathError:
        with self.assertRaises(UnsafePathError) as caught:
            require_trusted_path(path, owner=owner)
        self.assertEqual((level, reason), (caught.exception.level, caught.exception.reason))
        self.assertIn(str(level), str(caught.exception))
        return caught.exception

    def test_a_group_writable_ancestor_is_refused_at_that_level(self):
        writable = self.directory("a", 0o775)
        self.directory("a/b")
        self.assert_refused(writable / "b" / "loha", writable, "writable")

    def test_an_ancestor_not_owned_by_root_is_refused_at_that_level(self):
        stranger = self.directory("stranger")
        expected = 0
        if os.geteuid() == 0:
            os.chown(stranger, 65534, 65534)
            first_foreign = stranger
        else:
            # As an ordinary user, expect root: the first level this user owns is refused.
            first_foreign = next(
                level for level in (*reversed(self.root.parents), self.root) if level.stat().st_uid != 0
            )
        error = self.assert_refused(stranger / "loha", first_foreign, "owner", owner=expected)
        self.assertEqual(first_foreign.stat().st_uid, error.fields["uid"])

    def test_a_symbolic_link_in_a_trusted_directory_is_followed_and_its_target_checked(self):
        target = self.directory("usr/lib")
        (self.root / "lib").symlink_to("usr/lib")
        require_trusted_path(self.root / "lib" / "loha", owner=OWNER)

        writable = self.directory("open", 0o777)
        (self.root / "into-open").symlink_to(writable)
        self.assert_refused(self.root / "into-open" / "loha", writable, "writable")
        self.assertTrue(target.is_dir())

    def test_a_symbolic_link_in_a_writable_directory_is_refused(self):
        sticky = self.directory("tmp", 0o1777)
        self.directory("safe")
        (sticky / "link").symlink_to(self.root / "safe")
        self.assert_refused(sticky / "link" / "loha", sticky / "link", "symlink_below_sticky")

        writable = self.directory("open", 0o777)
        (writable / "link").symlink_to(self.root / "safe")
        self.assert_refused(writable / "link" / "loha", writable, "writable")

    def test_below_a_sticky_directory_the_next_level_must_exist_as_a_trusted_directory(self):
        sticky = self.directory("tmp", 0o1777)
        self.assert_refused(sticky / "missing" / "loha", sticky / "missing", "missing_below_sticky")
        stage = self.directory("tmp/stage", 0o700)
        require_trusted_path(stage / "missing" / "loha", owner=OWNER)
        loose = self.directory("tmp/loose", 0o1777)
        self.assert_refused(loose / "loha", loose, "writable")

    def test_loha_does_not_create_anything_directly_in_a_sticky_directory(self):
        sticky = self.directory("tmp", 0o1777)
        self.assert_refused(sticky, sticky, "sticky_target")
        with self.assertRaises(UnsafePathError):
            write_private_text_atomic(sticky / "state.json", "{}\n", owner=OWNER)
        with self.assertRaises(UnsafePathError):
            ensure_private_directory(sticky / "missing" / "run", owner=OWNER)
        self.assertEqual([], os.listdir(sticky))

    def test_a_link_target_that_goes_back_up_to_a_sticky_directory_is_refused(self):
        sticky = self.directory("tmp", 0o1777)
        self.directory("tmp/stage", 0o700)
        self.directory("safe")
        (self.root / "safe" / "up").symlink_to(sticky / "stage" / "..")
        self.assert_refused(self.root / "safe" / "up", sticky, "sticky_target")

    def test_a_path_that_goes_up_with_dot_dot_is_refused(self):
        # The rule would fold ok/lnk2/.. to ok, but the kernel follows lnk2
        # first and lands in the group-writable directory.
        self.directory("ok")
        self.directory("ok2")
        writable = self.directory("gw", 0o775)
        self.directory("gw/inner")
        (self.root / "ok" / "lnk2").symlink_to(writable / "inner")
        given = self.root / "ok" / "lnk2" / ".." / "ok2"
        self.assert_refused(given, self.root / "ok" / "lnk2" / "..", "parent_reference")
        with self.assertRaises(UnsafePathError):
            write_private_text_atomic(given / "state.json", "{}\n", owner=OWNER)
        self.assertEqual(["inner"], os.listdir(writable))

    def test_a_level_that_is_not_a_directory_is_refused(self):
        regular = self.root / "file"
        regular.write_text("", encoding="utf-8")
        self.assert_refused(regular / "loha", regular, "not_directory")

    def test_a_write_below_a_writable_ancestor_changes_nothing(self):
        writable = self.directory("etc", 0o775)
        target = writable / "loha" / "loha.conf"
        with self.assertRaises(UnsafePathError):
            write_private_text_atomic(target, "changed\n", owner=OWNER)
        self.assertEqual([], os.listdir(writable))

    def test_missing_levels_are_created_with_the_requested_mode(self):
        ensure_private_directory(self.root / "run" / "state" / "loha", owner=OWNER)
        for level in ("run", "run/state", "run/state/loha"):
            self.assertEqual(0o700, stat.S_IMODE((self.root / level).stat().st_mode), level)

    def test_a_directory_is_not_created_through_a_symbolic_link_to_nothing(self):
        self.directory("ok")
        dangling = self.root / "ok" / "run"
        dangling.symlink_to(self.root / "missing")
        for target in (dangling, dangling / "loha"):
            with self.subTest(target=target), self.assertRaises(UnsafePathError) as caught:
                ensure_private_directory(target, owner=OWNER)
            self.assertEqual((dangling, "dangling_symlink"), (caught.exception.level, caught.exception.reason))
        self.assertFalse(os.path.lexists(self.root / "missing"))

    def test_the_children_of_an_untrusted_directory_are_not_listed_or_removed(self):
        writable = self.directory("gw", 0o775)
        (writable / "generated").write_text("x\n", encoding="utf-8")
        with patch("loha.secure_fs.os.listdir", side_effect=AssertionError("listed")), self.assertRaises(
            UnsafePathError
        ) as caught:
            remove_children_except(writable, frozenset(), owner=OWNER)
        self.assertEqual((writable, "writable"), (caught.exception.level, caught.exception.reason))
        self.assertTrue((writable / "generated").exists())


class TrustedTreeTests(unittest.TestCase):
    """A tree to install from may hold no link and nothing another user could change."""

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.tree = self.root / "tree"
        (self.tree / "sub").mkdir(parents=True)
        for directory in (self.tree, self.tree / "sub"):
            directory.chmod(0o755)
        (self.tree / "sub" / "module.py").write_text("x = 1\n", encoding="utf-8")
        (self.tree / "sub" / "module.py").chmod(0o644)
        self.outside = self.root / "outside"
        self.outside.mkdir()
        self.outside.chmod(0o755)
        (self.outside / "other.py").write_text("x = 2\n", encoding="utf-8")

    def assert_refused(self, level: Path, reason: str, owner: int = OWNER) -> None:
        with self.assertRaises(UnsafePathError) as caught:
            require_trusted_tree(self.tree, owner=owner)
        self.assertEqual((level, reason), (caught.exception.level, caught.exception.reason))

    def test_a_tree_of_trusted_files_passes(self):
        require_trusted_tree(self.tree, owner=OWNER)

    def test_a_link_to_a_file_is_refused(self):
        link = self.tree / "sub" / "linked.py"
        link.symlink_to(self.outside / "other.py")
        self.assert_refused(link, "symlink_in_tree")

    def test_a_link_to_a_directory_is_refused(self):
        link = self.tree / "linked"
        link.symlink_to(self.outside, target_is_directory=True)
        self.assert_refused(link, "symlink_in_tree")

    def test_a_file_another_user_owns_is_refused(self):
        module = self.tree / "sub" / "module.py"
        original_lstat = secure_fs.os.lstat

        def foreign_module_lstat(path, *args, **kwargs):
            info = original_lstat(path, *args, **kwargs)
            if Path(path) == module:
                fields = list(info)
                fields[4] = OWNER + 1
                return os.stat_result(fields)
            return info

        with patch("loha.secure_fs.os.lstat", side_effect=foreign_module_lstat):
            self.assert_refused(module, "owner")

    @unittest.skipIf(os.geteuid() == 0, "root reads a directory whatever its mode")
    def test_a_directory_that_cannot_be_read_is_refused(self):
        unreadable = self.tree / "sub"
        unreadable.chmod(0o000)
        self.addCleanup(unreadable.chmod, 0o755)
        with self.assertRaises(PermissionError):
            require_trusted_tree(self.tree, owner=OWNER)

    def test_a_group_writable_file_is_refused(self):
        module = self.tree / "sub" / "module.py"
        module.chmod(0o664)
        self.assert_refused(module, "writable")

    def test_a_group_writable_directory_below_the_top_is_refused(self):
        (self.tree / "sub").chmod(0o775)
        self.assert_refused(self.tree / "sub", "writable")


class PrivateFileTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_a_leftover_temporary_file_does_not_block_a_write(self):
        private = self.root / "state"
        write_private_text_atomic(private / "state.json", "old\n", owner=OWNER)
        leftover = private / ".state.json.left.tmp"
        leftover.write_text("crashed\n", encoding="utf-8")
        (private / "state.json.tmp").write_text("crashed\n", encoding="utf-8")

        write_private_text_atomic(private / "state.json", "new\n", owner=OWNER)

        self.assertEqual("new\n", (private / "state.json").read_text(encoding="utf-8"))
        self.assertEqual(0o600, stat.S_IMODE((private / "state.json").stat().st_mode))

    def test_removing_a_tree_removes_a_link_inside_it_but_not_what_it_points_to(self):
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "keep").write_text("keep\n", encoding="utf-8")
        tree = self.root / "share" / "loha"
        make_directory(tree)
        (tree / "linked-dir").symlink_to(outside, target_is_directory=True)
        (tree / "linked-file").symlink_to(outside / "keep")

        remove_path(tree, owner=OWNER)

        self.assertFalse(tree.exists())
        self.assertEqual(["keep"], os.listdir(outside))
        self.assertEqual("keep\n", (outside / "keep").read_text(encoding="utf-8"))

    def test_removing_a_link_removes_only_the_link(self):
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "keep").write_text("keep\n", encoding="utf-8")
        link = self.root / "run"
        link.symlink_to(outside, target_is_directory=True)

        remove_path(link, owner=OWNER)

        self.assertFalse(link.is_symlink())
        self.assertEqual(["keep"], os.listdir(outside))


if __name__ == "__main__":
    unittest.main()
