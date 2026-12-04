"""Rolling the saved configuration back to a snapshot, and recovering when applying it fails."""

import os
import re
import stat
import tempfile
from pathlib import Path
from typing import Callable, NoReturn, Optional, Tuple

from .control_tx import build_desired_snapshot_from_texts, commit_desired_state, saved_texts
from .exceptions import HistoryError, LohaError
from .history import (
    clear_rollback_checkpoint,
    list_snapshots,
    load_rollback_checkpoint,
    write_rollback_checkpoint,
)
from .input_parsing import is_ascii_digits
from .locks import ControlLock, control_lock
from .models import HistoryEntry, Paths, RollbackOutcome
from .secure_fs import copy_private_file, read_private_text, remove_path, require_trusted_path


# A rollback that cannot finish keeps the files from before it in a rescue
# directory under /etc/loha that tempfile.mkdtemp names: this prefix and eight
# characters from its alphabet.
RESCUE_DIR_PREFIX = "loha-rollback-"
_RESCUE_DIR_NAME = re.compile(re.escape(RESCUE_DIR_PREFIX) + r"[a-z0-9_]{8}")


def rescue_dir_names(etc_dir: Path) -> Tuple[str, ...]:
    """The rescue directories in ``etc_dir``, sorted; a link or file with such a name is not one."""
    try:
        names = os.listdir(etc_dir)
    except (FileNotFoundError, NotADirectoryError):
        return ()
    return tuple(
        sorted(
            name
            for name in names
            if _RESCUE_DIR_NAME.fullmatch(name) and stat.S_ISDIR(os.lstat(etc_dir / name).st_mode)
        )
    )


def _select(lock: ControlLock, selector: str) -> Tuple[HistoryEntry, str]:
    """The snapshot ``selector`` names, and whether it is a snapshot or the rollback checkpoint."""
    snapshots = list_snapshots(lock)
    if selector == "latest":
        checkpoint = load_rollback_checkpoint(lock)
        if checkpoint is not None:
            return checkpoint, "rollback_checkpoint"
        if snapshots:
            return snapshots[0], "snapshot"
        raise HistoryError("no configuration snapshots are available")
    if not is_ascii_digits(selector):
        raise HistoryError("rollback selector must be latest or a 1-based index")
    index = int(selector, 10) - 1
    if index < 0 or index >= len(snapshots):
        raise HistoryError("rollback index is out of range")
    return snapshots[index], "snapshot"


def _snapshot_pair(target: HistoryEntry) -> Tuple[str, str]:
    """The snapshot's configuration and rules, refused unless they load together."""
    snapshot_conf = target.path / "loha.conf"
    snapshot_rules = target.path / "rules.conf"
    if not snapshot_conf.exists():
        raise HistoryError("rollback snapshot is missing loha.conf")
    pair = (
        read_private_text(snapshot_conf),
        read_private_text(snapshot_rules) if snapshot_rules.exists() else "",
    )
    # A snapshot the current rules refuse (for example one written by 0.7.x) is
    # rejected before anything changes, so there is nothing to rescue.
    build_desired_snapshot_from_texts(*pair)
    return pair


def _back_up_saved_pair(paths: Paths, backup_dir: Path) -> None:
    if paths.loha_conf.exists():
        copy_private_file(paths.loha_conf, backup_dir / "loha.conf", owner=paths.owner_uid)
    if paths.rules_conf.exists():
        copy_private_file(paths.rules_conf, backup_dir / "rules.conf", owner=paths.owner_uid)


def rollback_snapshot(
    paths: Paths,
    selector: str,
    *,
    apply_callback: Optional[Callable[[], str]] = None,
) -> RollbackOutcome:
    """Restore a snapshot, then run ``apply_callback`` with the control lock released.

    The callback hands the restored files to the service manager, whose loader
    takes the control lock itself.  The snapshot is chosen under the lock, so
    a concurrent change cannot shift the index between choosing and restoring
    it, and nothing is created before it is chosen.
    """

    backup_dir: Optional[Path] = None
    previous: Tuple[str, str] = ("", "")
    preserve_backup = False
    apply_message = ""
    try:
        with control_lock(paths) as lock:
            target, restored_from = _select(lock, selector)
            rolled_back = _snapshot_pair(target)
            require_trusted_path(paths.etc_dir, owner=paths.owner_uid)
            backup_dir = Path(tempfile.mkdtemp(prefix=RESCUE_DIR_PREFIX, dir=str(paths.etc_dir)))
            previous = saved_texts(lock)
            _back_up_saved_pair(paths, backup_dir)
            # Once mutation starts, retain rescue until an explicit terminal result.
            preserve_backup = True
            commit_desired_state(
                lock,
                config_text=rolled_back[0],
                rules_text=rolled_back[1],
                source="rollback",
                reason=f"rollback-{selector}",
                discard_rollback_checkpoint=False,
            )
            write_rollback_checkpoint(
                lock, conf_path=backup_dir / "loha.conf", rules_path=backup_dir / "rules.conf"
            )
        if apply_callback is not None:
            try:
                apply_message = apply_callback() or ""
            except BaseException as exc:
                try:
                    _recover_after_failed_apply(paths, backup_dir, rolled_back, apply_callback, failure=exc)
                except HistoryError as error:
                    preserve_backup = not error.recovered
                    raise
        preserve_backup = False
    except BaseException as exc:
        if preserve_backup and not (isinstance(exc, HistoryError) and exc.rescue_dir is not None):
            raise HistoryError(
                f"rollback interrupted or recovery failed; rescue files kept in {backup_dir}",
                rescue_dir=backup_dir,
            ) from exc
        raise
    finally:
        if backup_dir is not None and not preserve_backup:
            try:
                remove_path(backup_dir, owner=paths.owner_uid)
            except BaseException as exc:
                # Cleanup can fail after a verified product outcome. Report the
                # remaining path explicitly; partial removal is not full rescue.
                raise HistoryError(
                    f"rollback backup cleanup failed; inspect remaining rescue files in {backup_dir}",
                    rescue_dir=backup_dir,
                ) from exc
    return RollbackOutcome(
        entry=target,
        apply_message=apply_message,
        restored_from=restored_from,
        previous_texts=previous,
        restored_texts=rolled_back,
    )


def _restore_previous_pair(
    paths: Paths, backup_dir: Path, rolled_back: Tuple[str, str], failure: BaseException
) -> Tuple[bool, Optional[Exception]]:
    """Put back the pair from before the rollback, unless it changed meanwhile or does not load.

    Return whether another command changed the configuration meanwhile, and
    why the previous pair does not load, if it does not.
    """
    with control_lock(paths) as lock:
        if not (backup_dir / "loha.conf").exists():
            raise HistoryError("rollback recovery failed; previous loha.conf is unavailable") from failure
        # The apply ran without the control lock; a change another command
        # saved meanwhile is newer than both, so it stays.
        if saved_texts(lock) != rolled_back:
            return True, None
        previous = (
            read_private_text(backup_dir / "loha.conf"),
            read_private_text(backup_dir / "rules.conf") if (backup_dir / "rules.conf").exists() else "",
        )
        # A previous pair that does not load, for example one a cut save left
        # not fitting together, is not put back.
        try:
            build_desired_snapshot_from_texts(*previous)
        except LohaError as load_error:
            return False, load_error
        commit_desired_state(
            lock,
            config_text=previous[0],
            rules_text=previous[1],
            source="rollback",
            reason="rollback-recovery",
            discard_rollback_checkpoint=False,
            expected_texts=rolled_back,
        )
        clear_rollback_checkpoint(lock)
    return False, None


def _recover_after_failed_apply(
    paths: Paths,
    backup_dir: Path,
    rolled_back: Tuple[str, str],
    apply_callback: Callable[[], str],
    *,
    failure: BaseException,
) -> NoReturn:
    """Recover from a rollback whose apply failed, then raise what became of the files.

    The raised HistoryError is ``recovered`` when the previous files were put
    back and applied; otherwise it names the rescue files kept in
    ``backup_dir``.
    """
    try:
        changed_meanwhile, previous_load_error = _restore_previous_pair(paths, backup_dir, rolled_back, failure)
        if not changed_meanwhile and previous_load_error is None:
            apply_callback()
    except BaseException:
        raise HistoryError(
            f"rollback apply failed and automatic recovery also failed; rescue files kept in {backup_dir}",
            rescue_dir=backup_dir,
        ) from failure
    if previous_load_error is not None:
        raise HistoryError(
            "rollback apply failed; the files from before the rollback do not load "
            f"({previous_load_error}), so they were not restored; rescue files kept in {backup_dir}",
            rescue_dir=backup_dir,
        ) from failure
    if changed_meanwhile:
        raise HistoryError(
            "rollback apply failed, and the configuration was changed by another command "
            f"meanwhile, so it was not restored automatically; rescue files kept in {backup_dir}",
            rescue_dir=backup_dir,
        ) from failure
    raise HistoryError("rollback apply failed; previous files were restored", recovered=True) from failure
