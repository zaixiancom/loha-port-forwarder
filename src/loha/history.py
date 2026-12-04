"""Configuration snapshots: writing, listing and pruning them, and the rollback checkpoint.

Each function that reads or writes the snapshots or the checkpoint takes the
proof of holding the control lock: a change prunes snapshots under it, so a
listing read without it could find a snapshot removed between reading its
name and its metadata.  ``history_enabled`` only reads the history switch in
loha.conf, which is replaced whole, and takes the paths.  What a rollback
does with them is in ``rollback``.
"""

import hashlib
import json
import os
import time
from pathlib import Path
from typing import List, Optional

from .config import normalize_mapping, parse_canonical_text
from .exceptions import HistoryError
from .locks import ControlLock
from .models import HistoryEntry, Paths
from .secure_fs import (
    copy_private_file,
    ensure_private_directory,
    read_private_bytes,
    read_private_text,
    remove_path,
    write_private_text_atomic,
)

ROLLBACK_CHECKPOINT_DIRNAME = "_rollback_checkpoint"
REGULAR_SNAPSHOT_LIMIT = 20


def _state_exists(paths: Paths) -> bool:
    return paths.loha_conf.exists() or paths.rules_conf.exists()


def _hash_path(path: Path) -> str:
    if not path.exists():
        return "missing"
    digest = hashlib.sha256()
    digest.update(read_private_bytes(path))
    return digest.hexdigest()


def _meta_path(snapshot_dir: Path) -> Path:
    return snapshot_dir / "meta.json"


def _snapshot_dir_name(created_at_ns: int, source: str, reason: str) -> str:
    """The directory name; listing sorts by it, newest first.

    In UTC, because local time repeats an hour when daylight saving time
    ends, and a snapshot taken in that hour would sort before older ones.
    """
    seconds, nanoseconds = divmod(created_at_ns, 1_000_000_000)
    timestamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(seconds))
    return f"{timestamp}-{nanoseconds:09d}_{source}-{reason}"


def _entry_from_snapshot_dir(directory: Path) -> Optional[HistoryEntry]:
    meta_file = _meta_path(directory)
    if not meta_file.exists():
        return None
    try:
        data = json.loads(read_private_text(meta_file))
        return HistoryEntry(
            path=directory,
            created_at_epoch=int(data["created_at_epoch"]),
            source=data["source"],
            reason=data["reason"],
            config_hash=data["config_hash"],
            rules_hash=data["rules_hash"],
        )
    # Damaged metadata: bad JSON or bytes that are not UTF-8 (ValueError), a
    # missing field (KeyError), or a null or a list where a value or an object
    # belongs (TypeError).
    except (ValueError, KeyError, TypeError) as exc:
        raise HistoryError(str(exc)) from exc


def list_snapshots(lock: ControlLock) -> List[HistoryEntry]:
    paths = lock.paths
    entries: List[HistoryEntry] = []
    if not paths.history_dir.is_dir():
        return entries
    for name in sorted(os.listdir(paths.history_dir), reverse=True):
        if name == ROLLBACK_CHECKPOINT_DIRNAME:
            continue
        directory = paths.history_dir / name
        entry = _entry_from_snapshot_dir(directory)
        if entry is not None:
            entries.append(entry)
    return entries


def load_rollback_checkpoint(lock: ControlLock) -> Optional[HistoryEntry]:
    checkpoint_dir = lock.paths.rollback_checkpoint_dir
    if not checkpoint_dir.is_dir():
        return None
    return _entry_from_snapshot_dir(checkpoint_dir)


def _write_snapshot(
    snapshot_dir: Path,
    *,
    source: str,
    reason: str,
    conf_path: Path,
    rules_path: Path,
    config_hash: str,
    rules_hash: str,
    created_at_epoch: int,
    owner: int,
) -> None:
    ensure_private_directory(snapshot_dir, owner=owner)
    if conf_path.exists():
        copy_private_file(conf_path, snapshot_dir / "loha.conf", owner=owner)
    if rules_path.exists():
        copy_private_file(rules_path, snapshot_dir / "rules.conf", owner=owner)
    payload = {
        "created_at_epoch": created_at_epoch,
        "source": source,
        "reason": reason,
        "config_hash": config_hash,
        "rules_hash": rules_hash,
    }
    write_private_text_atomic(_meta_path(snapshot_dir), json.dumps(payload, indent=2, sort_keys=True), owner=owner)


def write_rollback_checkpoint(
    lock: ControlLock,
    *,
    conf_path: Path,
    rules_path: Path,
) -> Optional[Path]:
    paths = lock.paths
    if not conf_path.exists() and not rules_path.exists():
        clear_rollback_checkpoint(lock)
        return None
    config_hash = _hash_path(conf_path)
    rules_hash = _hash_path(rules_path)
    _write_snapshot(
        paths.rollback_checkpoint_dir,
        source="rollback",
        reason="checkpoint",
        conf_path=conf_path,
        rules_path=rules_path,
        config_hash=config_hash,
        rules_hash=rules_hash,
        created_at_epoch=int(time.time()),
        owner=paths.owner_uid,
    )
    return paths.rollback_checkpoint_dir


def clear_rollback_checkpoint(lock: ControlLock) -> None:
    remove_path(lock.paths.rollback_checkpoint_dir, owner=lock.paths.owner_uid)


def capture_snapshot(
    lock: ControlLock,
    *,
    source: str,
    reason: str,
    limit: int = REGULAR_SNAPSHOT_LIMIT,
) -> Optional[Path]:
    """Keep the current state as its own snapshot before a change.

    A snapshot is written once and never rewritten, so its name, metadata and
    content always describe the same state.
    """
    paths = lock.paths
    if not _state_exists(paths):
        return None
    config_hash = _hash_path(paths.loha_conf)
    rules_hash = _hash_path(paths.rules_conf)
    ensure_private_directory(paths.history_dir, owner=paths.owner_uid)
    # One reading for both, so the seconds and the fraction in the name agree.
    now_ns = time.time_ns()
    now = now_ns // 1_000_000_000
    current = list_snapshots(lock)
    latest = current[0] if current else None
    if latest is not None and latest.config_hash == config_hash and latest.rules_hash == rules_hash:
        return latest.path
    target = paths.history_dir / _snapshot_dir_name(now_ns, source, reason)
    _write_snapshot(
        target,
        source=source,
        reason=reason,
        conf_path=paths.loha_conf,
        rules_path=paths.rules_conf,
        config_hash=config_hash,
        rules_hash=rules_hash,
        created_at_epoch=now,
        owner=paths.owner_uid,
    )
    snapshots = list_snapshots(lock)
    for entry in snapshots[limit:]:
        remove_path(entry.path, owner=paths.owner_uid)
    return target


def capture_snapshot_if_enabled(
    lock: ControlLock,
    *,
    source: str,
    reason: str,
    limit: int = REGULAR_SNAPSHOT_LIMIT,
) -> Optional[Path]:
    if not _state_exists(lock.paths):
        return None
    if not history_enabled(lock.paths):
        return None
    return capture_snapshot(
        lock,
        source=source,
        reason=reason,
        limit=limit,
    )


def history_enabled(paths: Paths) -> bool:
    if not paths.loha_conf.exists():
        return True
    try:
        config = normalize_mapping(
            parse_canonical_text(read_private_text(paths.loha_conf)),
            materialize_defaults=False,
        )
    except OSError:
        raise
    except Exception:
        return True
    return config["ENABLE_CONFIG_HISTORY"] == "on"
