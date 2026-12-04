"""File operations behind one path rule.

Every directory LOHA writes into, removes from or installs from must satisfy
the rule checked by ``require_trusted_path``: from ``/`` down, each directory
belongs to root and cannot be written by group or others. Only root can then
change any level of the path, so plain path-based reads, writes, copies and
removals cannot be raced by another local user, and one check per operation
is enough.
"""

from __future__ import annotations

import contextlib
import errno
import os
import shutil
import stat
import tempfile
import time
from pathlib import Path

from .exceptions import NotUtf8Error, UnmarkedFileError, UnsafePathError


PRIVATE_DIRECTORY_MODE = 0o700
# The kernel's own limit on symbolic links followed while resolving a path.
_MAX_SYMLINKS = 40
# The line that marks a file in a shared directory as one LOHA wrote. LOHA
# replaces or removes a file there only when one of its first two lines is
# exactly this one (the second when the first is a "#!" line), so a file
# another program or the administrator put at the same path is left alone,
# and an administrator who deletes the line takes the file over.
SHARED_FILE_MARKER = (
    "# Managed by LOHA Port Forwarder: LOHA replaces and removes this file. "
    "Delete this line to keep LOHA from touching it."
)
_MARKER_BYTES = SHARED_FILE_MARKER.encode("ascii")
# How much of a file is read to look for the marker.
_MARKER_READ_LIMIT = 4096


def _absolute_path(path: Path) -> Path:
    return Path(os.path.abspath(os.fspath(path)))


def require_trusted_path(path: Path, *, owner: int) -> None:
    """Refuse ``path`` unless only root can change any directory leading to it.

    Walk from ``/`` without following symbolic links. Each existing level
    must be a directory owned by root or by ``owner`` (root on a host; a test
    passes its own uid) and not writable by group or others. A symbolic link
    is accepted because the directory holding it already passed, and the walk
    continues through its target. A sticky directory such as ``/tmp`` may be
    passed through, but the entry below it must already exist and be a real
    directory that passes; ``path`` itself must not be a sticky directory,
    since LOHA never creates anything directly in one. The walk stops at the
    first missing level: LOHA creates the rest inside a directory that passed.

    ``path`` itself must not contain ``..``: the walk would fold it away, but
    the operation that follows would let the kernel resolve it after any
    symbolic link before it, which can lead somewhere else.
    """

    given = Path(path)
    if ".." in given.parts:
        index = given.parts.index("..")
        raise UnsafePathError(given, Path(*given.parts[: index + 1]), "parent_reference")
    requested = _absolute_path(given)
    pending = list(reversed(requested.parts[1:]))
    current = Path(os.path.sep)
    below_sticky = _check_level(requested, current, os.lstat(current), owner, final=not pending, below_sticky=False)
    links_followed = 0
    while pending:
        name = pending.pop()
        if name == "..":
            current = current.parent
            below_sticky = _is_sticky_writable(os.lstat(current))
            continue
        level = current / name
        try:
            info = os.lstat(level)
        except FileNotFoundError:
            if below_sticky:
                raise UnsafePathError(requested, level, "missing_below_sticky") from None
            return
        if stat.S_ISLNK(info.st_mode):
            if below_sticky:
                raise UnsafePathError(requested, level, "symlink_below_sticky")
            links_followed += 1
            if links_followed > _MAX_SYMLINKS:
                raise UnsafePathError(requested, level, "symlink_loop")
            target = Path(os.readlink(level))
            if target.is_absolute():
                current = Path(os.path.sep)
                below_sticky = False
                pending.extend(reversed(target.parts[1:]))
            else:
                pending.extend(reversed(target.parts))
            continue
        below_sticky = _check_level(requested, level, info, owner, final=not pending, below_sticky=below_sticky)
        current = level
    if below_sticky:
        # A link target ending in ".." can stop on a sticky directory.
        raise UnsafePathError(requested, current, "sticky_target")


def _raise(error: OSError) -> None:
    # os.walk skips a directory it cannot read unless told otherwise; an
    # unread directory would still be copied, so refuse instead.
    raise error


def require_trusted_tree(top: Path, *, owner: int) -> None:
    """Refuse a tree to copy from unless only root can change anything in it.

    ``top`` passes the path rule, and every directory and file below it is
    owned by root or ``owner`` and not writable by group or others. The tree
    must hold no symbolic link at all: a copy would follow it to content the
    rule never saw.
    """

    require_trusted_path(top, owner=owner)
    for directory, subdirectories, files in os.walk(top, onerror=_raise):
        for name in (*subdirectories, *files):
            entry = Path(directory) / name
            info = os.lstat(entry)
            if stat.S_ISLNK(info.st_mode):
                raise UnsafePathError(Path(top), entry, "symlink_in_tree")
            if info.st_uid not in (0, owner):
                raise UnsafePathError(Path(top), entry, "owner", uid=info.st_uid)
            if info.st_mode & 0o022:
                raise UnsafePathError(Path(top), entry, "writable")


def _is_sticky_writable(info: os.stat_result) -> bool:
    return bool(info.st_mode & 0o022 and info.st_mode & stat.S_ISVTX)


def _check_level(
    requested: Path,
    level: Path,
    info: os.stat_result,
    owner: int,
    *,
    final: bool,
    below_sticky: bool,
) -> bool:
    """Check one directory level; return whether it is a sticky directory to pass through."""

    if not stat.S_ISDIR(info.st_mode):
        raise UnsafePathError(requested, level, "not_directory")
    if info.st_uid not in (0, owner):
        raise UnsafePathError(requested, level, "owner", uid=info.st_uid)
    if not info.st_mode & 0o022:
        return False
    if below_sticky or not info.st_mode & stat.S_ISVTX:
        raise UnsafePathError(requested, level, "writable")
    if final:
        raise UnsafePathError(requested, level, "sticky_target")
    return True


def _ensure_directory(path: Path, *, owner: int, mode: int, final_mode: int | None) -> None:
    require_trusted_path(path, owner=owner)
    missing = []
    probe = _absolute_path(path)
    while not os.path.lexists(probe):
        missing.append(probe)
        probe = probe.parent
    if not os.path.exists(probe):
        # A symbolic link to nothing: creating below it would follow the link
        # to wherever it points, and skipping it would leave no directory.
        raise UnsafePathError(_absolute_path(path), probe, "dangling_symlink")
    for directory in reversed(missing):
        os.mkdir(directory, mode)
        # mkdir applies the umask; set the intended mode explicitly.
        os.chmod(directory, mode)
    if final_mode is not None:
        os.chmod(path, final_mode)


def ensure_private_directory(path: Path, *, owner: int) -> None:
    """Create a private directory, or tighten an existing one, to 0700."""

    _ensure_directory(path, owner=owner, mode=PRIVATE_DIRECTORY_MODE, final_mode=PRIVATE_DIRECTORY_MODE)


def ensure_shared_directory(path: Path, *, owner: int, mode: int = 0o755, tighten: bool = False) -> None:
    """Create a shared directory with ``mode``; change an existing one only when ``tighten``."""

    if mode & ~0o777:
        raise ValueError("shared directory mode must be a Unix permission mode")
    _ensure_directory(path, owner=owner, mode=mode, final_mode=mode if tighten else None)


def read_private_bytes(path: Path) -> bytes:
    """A private management file's content; empty when it or its directory is missing."""

    try:
        return Path(path).read_bytes()
    except FileNotFoundError:
        return b""


def utf8_text(path: Path, data: bytes) -> str:
    """``data``, read from ``path``, as text; an error names the file."""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise NotUtf8Error(path, exc) from None


def read_private_text(path: Path) -> str:
    return utf8_text(path, read_private_bytes(path))


def fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _write_private_atomic(path: Path, data: bytes, *, owner: int) -> None:
    path = Path(path)
    ensure_private_directory(path.parent, owner=owner)
    # A unique name created exclusively and 0600: a temporary file left by a
    # crash never blocks a later write, and nothing is readable while written.
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary)
        raise
    fsync_directory(path.parent)


def write_private_text_atomic(path: Path, text: str, *, owner: int) -> None:
    """Atomically replace a private management file with a 0600 file."""

    _write_private_atomic(path, text.encode("utf-8"), owner=owner)


def copy_private_file(source: Path, destination: Path, *, owner: int) -> None:
    _write_private_atomic(destination, Path(source).read_bytes(), owner=owner)


def remove_path(path: Path, *, owner: int) -> None:
    """Remove a file, link or directory tree; never follows a symbolic link."""

    path = Path(path)
    require_trusted_path(path.parent, owner=owner)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISDIR(info.st_mode):
        # rmtree removes a symbolic link inside the tree, not what it points to.
        shutil.rmtree(path)
    else:
        os.unlink(path)


def remove_empty_directory(path: Path, *, owner: int) -> bool:
    """Remove ``path`` if it is an empty directory; return whether it was removed.

    The rule is checked on ``path`` itself, not only its parent, so a target
    another user could write is refused rather than removed. A symbolic link
    in its place is removed as the link only, as ``remove_path`` does, and
    whether or not what it points to is empty; the target is never touched.
    """

    path = Path(path)
    if os.path.islink(path):
        require_trusted_path(path.parent, owner=owner)
        os.unlink(path)
        return True
    require_trusted_path(path, owner=owner)
    try:
        os.rmdir(path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        if exc.errno in (errno.ENOTEMPTY, errno.EEXIST):
            return False
        raise
    return True


def remove_children_except(path: Path, preserved_names: set[str] | frozenset[str], *, owner: int) -> bool:
    """Remove the entries of ``path`` not named in ``preserved_names``; return whether it is now empty."""

    path = Path(path)
    require_trusted_path(path, owner=owner)
    try:
        names = os.listdir(path)
    except FileNotFoundError:
        return False
    for name in names:
        if name not in preserved_names:
            remove_path(path / name, owner=owner)
    return not os.listdir(path)


def _open_trusted_directory(path: Path, *, owner: int) -> int:
    require_trusted_path(path, owner=owner)
    return os.open(path, os.O_RDONLY | os.O_DIRECTORY)


def _open_regular_at(
    directory_descriptor: int,
    name: str,
    *,
    flags: int,
    mode: int = 0o600,
    description: str | None = None,
    action: str = "replace",
) -> int:
    description = name if description is None else description
    _reject_nonregular_target(directory_descriptor, name, description=description, action=action)
    descriptor = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, mode, dir_fd=directory_descriptor)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise OSError(f"refusing to {action} {description}: it is not a regular file")
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _reject_nonregular_target(
    directory_descriptor: int, name: str, *, description: str, action: str = "replace"
) -> None:
    try:
        info = os.stat(name, dir_fd=directory_descriptor, follow_symlinks=False)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(info.st_mode):
        raise OSError(f"refusing to {action} {description}: it is a symbolic link")
    if not stat.S_ISREG(info.st_mode):
        raise OSError(f"refusing to {action} {description}: it is not a regular file")


def _remove_temporary(directory_descriptor: int, name: str) -> None:
    try:
        os.unlink(name, dir_fd=directory_descriptor)
    except FileNotFoundError:
        pass


def with_marker(text: str) -> str:
    """``text`` with the marker line: first, or second after a ``#!`` line."""

    if text.startswith("#!"):
        first, _newline, rest = text.partition("\n")
        return f"{first}\n{SHARED_FILE_MARKER}\n{rest}"
    return f"{SHARED_FILE_MARKER}\n{text}"


def _carries_marker(head: bytes) -> bool:
    lines = head.split(b"\n", 2)
    if lines[0] == _MARKER_BYTES:
        return True
    return lines[0].startswith(b"#!") and len(lines) > 1 and lines[1] == _MARKER_BYTES


def _marked_at(directory_descriptor: int, path: Path, *, action: str) -> bool | None:
    """Whether the file at ``path`` carries the marker; None when it does not exist.

    Only the first ``_MARKER_READ_LIMIT`` bytes are read, so a huge file
    costs no more than a small one.  Anything but a regular file is refused
    with an error naming ``path`` and ``action``.
    """

    try:
        descriptor = _open_regular_at(
            directory_descriptor, path.name, flags=os.O_RDONLY, description=str(path), action=action
        )
    except FileNotFoundError:
        return None
    try:
        head = b""
        while len(head) < _MARKER_READ_LIMIT:
            chunk = os.read(descriptor, _MARKER_READ_LIMIT - len(head))
            if not chunk:
                break
            head += chunk
    finally:
        os.close(descriptor)
    return _carries_marker(head)


def _require_marker_at(directory_descriptor: int, path: Path, *, action: str) -> bool:
    """Whether a file LOHA may ``action`` exists at ``path``; refuse one without the marker."""

    marked = _marked_at(directory_descriptor, path, action=action)
    if marked is False:
        raise UnmarkedFileError(path, action)
    return marked is True


def write_shared_text_atomic(path: Path, text: str, *, owner: int, mode: int = 0o644) -> None:
    """Write ``text``, which must carry the marker line, as a file in an existing shared directory.

    Callers render the marker into the text themselves (``with_marker``), so
    what LOHA compares a file against is exactly what it wrote.  The
    directory must pass the path rule and is never chmod'ed: the caller
    arranges for it to exist, so a typo cannot create a system directory with
    LOHA's private permissions.  A file already at the path is replaced only
    when it carries the marker.  A new file is published with link(), which,
    unlike rename, cannot replace a file another program created after the
    check.  No lock is taken on the parent: shared directories are
    world-readable, so any local user could hold one and stall LOHA.  Callers
    hold the control lock, which serializes LOHA's own writers.
    """

    path = Path(path)
    if mode & ~0o777:
        raise ValueError("shared file mode must be a Unix permission mode")
    data = text.encode("utf-8")
    if not _carries_marker(data[:_MARKER_READ_LIMIT]):
        raise ValueError(f"shared file text lacks the marker line: {path}")
    directory_descriptor = _open_trusted_directory(path.parent, owner=owner)
    temporary_name = f".loha-atomic-{os.getpid()}-{time.time_ns()}"
    descriptor = -1
    temporary_created = False
    try:
        replacing = _require_marker_at(directory_descriptor, path, action="replace")
        descriptor = os.open(
            temporary_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            mode,
            dir_fd=directory_descriptor,
        )
        temporary_created = True
        with os.fdopen(descriptor, "wb") as stream:
            descriptor = -1
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            os.fchmod(stream.fileno(), mode)
        if replacing:
            os.replace(
                temporary_name,
                path.name,
                src_dir_fd=directory_descriptor,
                dst_dir_fd=directory_descriptor,
            )
        else:
            try:
                os.link(
                    temporary_name,
                    path.name,
                    src_dir_fd=directory_descriptor,
                    dst_dir_fd=directory_descriptor,
                    follow_symlinks=False,
                )
            except FileExistsError as exc:
                raise OSError(f"shared file appeared before creation: {path}") from exc
            os.unlink(temporary_name, dir_fd=directory_descriptor)
        temporary_created = False
        os.fsync(directory_descriptor)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if temporary_created:
            _remove_temporary(directory_descriptor, temporary_name)
        os.close(directory_descriptor)


def remove_shared_file(path: Path, *, owner: int) -> None:
    """Remove a file LOHA wrote, after checking its parent and its marker.

    When nothing is at the path, nothing is checked: a file that appears
    after this test is left alone.
    """

    path = Path(path)
    if not os.path.lexists(path):
        return
    directory_descriptor = _open_trusted_directory(path.parent, owner=owner)
    try:
        if not _require_marker_at(directory_descriptor, path, action="remove"):
            return
        os.unlink(path.name, dir_fd=directory_descriptor)
        os.fsync(directory_descriptor)
    finally:
        os.close(directory_descriptor)
