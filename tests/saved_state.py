"""Reading and saving the desired state in tests, each in its own hold of the control lock."""

from typing import Tuple

from loha import control_tx
from loha.locks import control_lock
from loha.models import Paths
from loha.secure_fs import read_private_text


def commit_saved(paths: Paths, **fields):
    """Save a pair as a command does."""
    with control_lock(paths) as lock:
        return control_tx.commit_desired_state(lock, **fields)


def read_saved_state(paths: Paths, **fields):
    with control_lock(paths) as lock:
        return control_tx.read_desired_state(lock, **fields)


def read_saved_texts(paths: Paths) -> Tuple[str, str]:
    with control_lock(paths) as lock:
        return control_tx.read_desired_texts(lock)


def saved_state_under_held_lock(paths: Paths):
    """The saved pair, for a fake command the loader runs while this process holds the control lock."""
    return control_tx.build_desired_snapshot_from_texts(
        read_private_text(paths.loha_conf), read_private_text(paths.rules_conf)
    )


def holding(paths: Paths, action):
    """Run ``action`` with the proof of holding the control lock, as a command does under it."""
    with control_lock(paths) as lock:
        return action(lock)
