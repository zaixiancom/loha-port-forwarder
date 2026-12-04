from dataclasses import replace
from typing import Callable, Optional, Tuple

from .config import listen_addresses, normalize_mapping, parse_canonical_text
from .constants import LOHA_NFT_TABLE_NAME
from .exceptions import (
    CommandTimeoutError,
    ConfigMissingError,
    ControlStateError,
    HistoryError,
    LohaError,
    RulesValidationError,
    StalePlanError,
)
from .history import (
    capture_snapshot_if_enabled,
    clear_rollback_checkpoint,
    list_snapshots,
    load_rollback_checkpoint,
)
from .locks import ControlLock, control_lock
from .models import (
    UNSYNCED,
    CanonicalConfig,
    ControlPlaneStatus,
    DesiredStateSnapshot,
    Paths,
    RulesFile,
)
from .rules import check_listen_addresses, parse_rules_text
from .nft_semantics import (
    NftSemanticError,
    judge_nft_sync,
    load_nft_drift_record,
    parse_nft_table_document,
    text_sha256,
)
from .render import render_desired
from .system import STATUS_OBSERVATION_TIMEOUT_SECONDS, SystemAdapter
from .sysctl_readback import verify_managed_sysctl_values
from . import service_manager
from .secure_fs import (
    ensure_private_directory,
    read_private_bytes,
    read_private_text,
    write_private_text_atomic,
)


def parse_desired_texts(config_text: str, rules_text: str) -> DesiredStateSnapshot:
    """Parse each file of a configuration and rules pair on its own, without checking that they fit together."""
    if not config_text:
        raise ConfigMissingError()
    config = normalize_mapping(parse_canonical_text(config_text), materialize_defaults=False)
    rules = parse_rules_text(rules_text) if rules_text else RulesFile()
    return DesiredStateSnapshot(config=config, rules=rules, config_text=config_text, rules_text=rules_text)


def build_desired_snapshot_from_texts(config_text: str, rules_text: str) -> DesiredStateSnapshot:
    """Parse a configuration and rules pair and check that the two fit together."""
    snapshot = parse_desired_texts(config_text, rules_text)
    check_listen_addresses(snapshot.rules, listen_addresses(snapshot.config))
    return snapshot


def _load_saved_pair(lock: ControlLock, config_text: str, rules_text: str) -> DesiredStateSnapshot:
    """The saved pair, or an error that says how to repair a pair that does not fit together.

    A save renames loha.conf into place and then rules.conf, with nothing to
    recover a save cut off between the two: that leaves a new loha.conf next
    to the old rules.conf, and when they no longer fit, loading stops here.
    """
    snapshot = parse_desired_texts(config_text, rules_text)
    try:
        check_listen_addresses(snapshot.rules, listen_addresses(snapshot.config))
    except RulesValidationError as exc:
        raise ControlStateError.coded(_saved_pair_mismatch_code(lock), error=exc) from exc
    return snapshot


def _saved_pair_mismatch_code(lock: ControlLock) -> str:
    """The error for a saved pair that does not fit together, by how it can be repaired.

    Whether there is a snapshot to restore decides it, not what the new
    loha.conf says: the cut save may itself have switched history on or off.
    A history that cannot be read must not hide the error about the pair, so
    it falls back to naming both ways out.
    """
    try:
        has_snapshot = bool(list_snapshots(lock)) or load_rollback_checkpoint(lock) is not None
    except (OSError, HistoryError):
        return "saved_pair_mismatch_either"
    return "saved_pair_mismatch_rollback" if has_snapshot else "saved_pair_mismatch_by_hand"


def read_desired_state(
    lock: ControlLock,
    *,
    default_config: Optional[CanonicalConfig] = None,
) -> DesiredStateSnapshot:
    """The saved pair, checked to fit together.

    With ``default_config``, for the wizard's first plan, a missing loha.conf
    reads as that configuration, and a saved one is taken as written, without
    filling in defaults or checking it against the rules.
    """

    paths = lock.paths
    config_present = paths.loha_conf.exists()
    if config_present:
        config_text = read_private_text(paths.loha_conf)
        if not config_text:
            raise ConfigMissingError()
    elif default_config is None:
        raise ConfigMissingError()
    else:
        config_text = ""
    # A first wizard plan may start before either managed file exists; an
    # existing desired state must retain its rules file contract.
    rules_text = read_private_text(paths.rules_conf)
    rules = parse_rules_text(rules_text) if rules_text else RulesFile()
    if default_config is None:
        return _load_saved_pair(lock, config_text, rules_text)
    return DesiredStateSnapshot(
        config=CanonicalConfig(parse_canonical_text(config_text)) if config_present else default_config,
        rules=rules,
        config_text=config_text,
        rules_text=rules_text,
    )


def read_desired_texts(lock: ControlLock) -> Tuple[str, str]:
    """The saved configuration and rules; a missing or empty loha.conf is an error."""
    config_text, rules_text = saved_texts(lock)
    if not config_text:
        raise ConfigMissingError()
    return config_text, rules_text


def saved_texts(lock: ControlLock) -> Tuple[str, str]:
    """The saved configuration and rules as they are now, empty when absent."""
    paths = lock.paths
    return read_private_text(paths.loha_conf), read_private_text(paths.rules_conf)


def commit_desired_state(
    lock: ControlLock,
    *,
    config_text: str,
    rules_text: str,
    source: str,
    reason: str,
    discard_rollback_checkpoint: bool = True,
    capture_history: bool = True,
    expected_texts: Optional[Tuple[str, str]] = None,
) -> DesiredStateSnapshot:
    """Save a configuration and rules pair.

    ``expected_texts`` is the pair a plan started from; the commit is refused
    when the saved files no longer hold exactly that pair, so a plan never
    overwrites a change another command saved meanwhile.

    The pair is checked as a whole before anything changes, then the files
    are renamed into place one after the other. Nothing recovers a save cut
    off between the two renames; the snapshot of the previous pair, taken
    first, is what ``loha config rollback`` restores. The rollback checkpoint
    is discarded before the renames, not after them, so that after such a cut
    ``rollback latest`` picks that snapshot rather than the state before an
    earlier rollback.
    """

    paths = lock.paths
    if expected_texts is not None and saved_texts(lock) != tuple(expected_texts):
        raise StalePlanError.coded("stale_plan")
    snapshot = build_desired_snapshot_from_texts(config_text, rules_text)
    if capture_history:
        capture_snapshot_if_enabled(lock, source=source, reason=reason)
    if discard_rollback_checkpoint:
        clear_rollback_checkpoint(lock)
    ensure_private_directory(paths.etc_dir, owner=paths.owner_uid)
    write_private_text_atomic(paths.loha_conf, config_text, owner=paths.owner_uid)
    write_private_text_atomic(paths.rules_conf, rules_text, owner=paths.owner_uid)
    return snapshot


StatusInputs = Tuple[str, str, bytes]


def _status_inputs(lock: ControlLock) -> StatusInputs:
    """What the status query judges from disk, read in one hold of the lock."""
    return (*saved_texts(lock), read_private_bytes(lock.paths.nft_drift_file))


def recorded_listen_local_check(paths: Paths) -> Optional[bool]:
    """What the drift record says the last completed load did with the fixed mode's local-address check.

    None without a usable record, including one that cannot be read: callers
    only word a warning or a rendering by it, and say when it is unknown.
    """
    try:
        return load_nft_drift_record(read_private_bytes(paths.nft_drift_file)).listen_local_check
    except (NftSemanticError, OSError):
        return None


def _runtime_observation_failure_reason(exc: Exception, fallback: str) -> str:
    """Map timeout errors consistently across bounded runtime observations."""
    if isinstance(exc, CommandTimeoutError):
        return "observation_timeout"
    return fallback


def inspect_control_plane_status(
    paths: Paths,
    *,
    adapter: Optional[SystemAdapter] = None,
    timeout_seconds: float = STATUS_OBSERVATION_TIMEOUT_SECONDS,
) -> ControlPlaneStatus:
    """Judge runtime sync afresh from the saved files, the drift record and bounded live observations.

    The files are read twice, each time in a short hold of the control lock,
    and the live state is observed in between without it.  The drift
    record, written by the last completed reconcile, is the only trace of
    earlier applies that is consulted.
    """

    def read_inputs() -> StatusInputs:
        with control_lock(paths) as lock:
            return _status_inputs(lock)

    return _judge_status(paths, read_inputs, adapter=adapter, timeout_seconds=timeout_seconds)


def inspect_control_plane_status_held(
    lock: ControlLock,
    *,
    adapter: Optional[SystemAdapter] = None,
    timeout_seconds: float = STATUS_OBSERVATION_TIMEOUT_SECONDS,
) -> ControlPlaneStatus:
    """The status query for a caller that holds the control lock throughout."""
    return _judge_status(lock.paths, lambda: _status_inputs(lock), adapter=adapter, timeout_seconds=timeout_seconds)


def _judge_status(
    paths: Paths,
    read_inputs: Callable[[], StatusInputs],
    *,
    adapter: Optional[SystemAdapter],
    timeout_seconds: float,
) -> ControlPlaneStatus:
    inputs = read_inputs()
    config_text, rules_text, drift_text = inputs
    status = ControlPlaneStatus()
    try:
        record = load_nft_drift_record(drift_text)
    except NftSemanticError:
        # Never applied, an apply that failed or was interrupted, a stop, or a
        # record this version does not write.
        return replace(status, sync_reason="apply_unrecorded")
    status = replace(status, listen_local_check=record.listen_local_check)
    try:
        desired = build_desired_snapshot_from_texts(config_text, rules_text)
        rendered = render_desired(desired, listen_local_check=record.listen_local_check)
        expected = parse_nft_table_document(rendered.expected_nft_structure, "ip", LOHA_NFT_TABLE_NAME)
    except (FileNotFoundError, LohaError, NftSemanticError):
        # A saved state that cannot be loaded is not what the table holds.
        return replace(status, sync_reason="config_not_applied")
    if text_sha256(rendered.full_ruleset) != record.ruleset_sha256:
        return replace(status, sync_reason="config_not_applied")

    if adapter is None:
        return replace(status, sync_reason="adapter_unavailable")

    try:
        if not service_manager.available(adapter):
            return replace(status, sync_reason="service_state_unknown")
        service_active = service_manager.is_active(
            adapter, paths.service_unit.name, timeout_seconds=timeout_seconds
        )
    except Exception as exc:
        reason = _runtime_observation_failure_reason(exc, "service_state_unknown")
        return replace(status, sync_reason=reason)
    if service_active is not True:
        reason = "service_inactive" if service_active is False else "service_state_unknown"
        return replace(status, sync_reason=reason)

    # Managed sysctl, then nft.
    try:
        verify_managed_sysctl_values(
            adapter,
            desired.config,
            timeout_seconds=timeout_seconds,
        )
    except Exception as exc:
        reason = _runtime_observation_failure_reason(exc, "sysctl_unverified")
        return replace(status, sync_reason=reason)

    try:
        live_document = adapter.nft_table_listing(
            "ip",
            LOHA_NFT_TABLE_NAME,
            timeout_seconds=timeout_seconds,
        )
    except Exception as exc:
        reason = _runtime_observation_failure_reason(exc, "nft_observation_unknown")
        return replace(status, sync_reason=reason)
    try:
        verdict = judge_nft_sync(expected, live_document, applied_nft_hash=record.nft_sha256)
    except NftSemanticError:
        return replace(status, sync_reason="nft_observation_unknown")
    if verdict.status == UNSYNCED:
        return replace(status, sync_reason=verdict.reason)
    if read_inputs() != inputs:
        return replace(status, sync_reason="state_changed_during_observation")
    return replace(status, sync_status=verdict.status)
