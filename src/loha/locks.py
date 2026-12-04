"""LOHA's two kernel file locks: the control lock and the update-check lock.

This is the only module that takes a flock.  Everything that must run under
the control lock takes a ``ControlLock``, the proof of holding it, instead of
the paths: calling such a function without the lock is a type error, and
using a proof after its lock was released is a runtime error.
"""

from __future__ import annotations

import errno
import fcntl
import os
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Set

from .exceptions import ControlLockError, UnsafePathError
from .models import Paths
from .secure_fs import ensure_private_directory, remove_path


PRIVATE_LOCK_FILE_MODE = 0o600
CONTROL_LOCK_TIMEOUT_SECONDS = 10.0
_POLL_INTERVAL_SECONDS = 0.1

# The control lock files this process holds.  A flock belongs to an open file
# description, so taking the lock again in the same process would wait on
# itself until the timeout; it is refused at once instead.
_held: Set[Path] = set()


def holds_control_lock() -> bool:
    """Whether this process holds the control lock."""
    return bool(_held)


class ControlLock:
    """Proof that this process holds the control lock; only ``control_lock`` creates one."""

    def __init__(self, paths: Paths) -> None:
        self._paths = paths
        self._valid = True

    @property
    def paths(self) -> Paths:
        if not self._valid:
            raise RuntimeError("the control lock this proof stood for has been released")
        return self._paths

    def _release(self) -> None:
        self._valid = False


def _open_lock_file(path: Path, *, owner: int) -> int:
    # The lock directory passes the path rule and is 0700, so only root can
    # put anything in it and the lock file needs no checks of its own.
    try:
        ensure_private_directory(path.parent, owner=owner)
        return os.open(path, os.O_RDWR | os.O_CREAT, PRIVATE_LOCK_FILE_MODE)
    except UnsafePathError:
        raise
    except OSError as exc:
        raise ControlLockError(f"Cannot open private lock file {path}: {exc}") from exc


def _try_lock(descriptor: int) -> bool:
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EAGAIN):
            return False
        raise ControlLockError(f"Kernel lock operation failed: {exc}") from exc
    return True


@contextmanager
def _flock(path: Path, *, owner: int, timeout_seconds: float, poll_interval_seconds: float) -> Iterator[bool]:
    """Hold an exclusive flock on ``path`` without ever removing its stable inode.

    Yields False when the lock cannot be had within ``timeout_seconds`` (0 tries
    once).  Path and kernel errors raise, so callers fail closed.
    """

    descriptor = _open_lock_file(path, owner=owner)
    acquired = False
    deadline = time.monotonic() + max(0.0, timeout_seconds)
    try:
        while not _try_lock(descriptor):
            if time.monotonic() >= deadline:
                break
            time.sleep(max(0.0, poll_interval_seconds))
        else:
            acquired = True
        if not acquired:
            yield False
            return
        yield True
    finally:
        try:
            if acquired:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)


@contextmanager
def control_lock(
    paths: Paths,
    *,
    timeout_seconds: float = CONTROL_LOCK_TIMEOUT_SECONDS,
    poll_interval_seconds: float = _POLL_INTERVAL_SECONDS,
) -> Iterator[ControlLock]:
    """Hold the control lock, which serializes every change to LOHA's saved and runtime state."""

    path = paths.control_lock_file
    if path in _held:
        raise RuntimeError("this process already holds the control lock; pass its ControlLock instead")
    with _flock(
        path, owner=paths.owner_uid, timeout_seconds=timeout_seconds, poll_interval_seconds=poll_interval_seconds
    ) as acquired:
        if not acquired:
            raise ControlLockError(
                f"Timed out waiting for exclusive access to {paths.etc_dir}. "
                "Another LOHA control-plane update may still be running."
            )
        proof = ControlLock(paths)
        _held.add(path)
        try:
            yield proof
        finally:
            _held.discard(path)
            proof._release()


@contextmanager
def update_check_lock(paths: Paths, *, timeout_seconds: float) -> Iterator[bool]:
    """Hold the update-check lock, so two checks never run or write their state at once; False when busy."""

    with _flock(
        paths.update_lock_file,
        owner=paths.owner_uid,
        timeout_seconds=timeout_seconds,
        poll_interval_seconds=_POLL_INTERVAL_SECONDS,
    ) as acquired:
        yield acquired


def remove_lock_directory(paths: Paths) -> bool:
    """Delete the lock directory unless another process holds a lock in it; return whether it is gone.

    Only a purging uninstall calls this, once its own hold has ended and the
    program files are gone.  Each lock is taken once without waiting, and the
    directory is deleted while both are held: Linux unlinks a file that is
    open and locked, so no other process can take a lock between the check
    and the deletion.  A process that opened a lock file before the deletion
    and takes the lock afterwards holds it on an inode no path leads to, and
    finds no LOHA left to change.
    """

    if not os.path.lexists(paths.lock_dir):
        return True
    owner = paths.owner_uid
    if os.path.islink(paths.lock_dir):
        # LOHA only ever creates a real directory here, so whatever the link
        # points to is not its lock directory: deleting the link releases no
        # one's lock, and taking the locks through it would follow the link,
        # tighten the target's mode and create lock files inside it.
        remove_path(paths.lock_dir, owner=owner)
        return True
    with _flock(paths.control_lock_file, owner=owner, timeout_seconds=0.0, poll_interval_seconds=0.0) as control_free:
        if not control_free:
            # Checked before the update-check lock, so a busy control lock
            # does not leave a new, empty update-check.lock behind.
            return False
        with _flock(
            paths.update_lock_file, owner=owner, timeout_seconds=0.0, poll_interval_seconds=0.0
        ) as update_free:
            if not update_free:
                return False
            remove_path(paths.lock_dir, owner=owner)
    return True
