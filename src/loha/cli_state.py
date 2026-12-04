"""Reading and changing the desired state for CLI commands: loading the
configuration and rules, planning and committing rule and configuration
changes, and the files those changes write. The CLI builds its system
adapter here.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from functools import partial
from pathlib import Path
from typing import AbstractSet, Any, Callable, Iterable, Iterator, Mapping, NamedTuple, Optional

from .config_access import normalize_management_state, parse_management_config_text
from .constants import CONFIG_KEYS
from .capability import require_dynamic_capability
from .config import LISTEN_DYNAMIC, listen_addresses, normalize_mapping, recommended_config, render_canonical_text
from .control_tx import (
    build_desired_snapshot_from_texts,
    commit_desired_state,
    inspect_control_plane_status,
    read_desired_state,
    read_desired_texts,
    recorded_listen_local_check,
    saved_texts,
)
from .exceptions import (
    ApplyError,
    CommandTimeoutError,
    ConfigValidationError,
    ConfigValueError,
    ControlLockError,
    LohaError,
    RulesValidationError,
)
from .locks import ControlLock, control_lock
from .models import (
    CanonicalConfig,
    ControlPlaneStatus,
    ConfigUpdateResult,
    DesiredStateSnapshot,
    LocalizedMessage,
    Paths,
    RulesFile,
)
from .nft_semantics import NftSemanticError, text_sha256
from .render import render_desired
from .runtime_binding import sync_runtime_binding_state, sync_toggle_shortcut_state
from .secure_fs import remove_shared_file, write_shared_text_atomic
from .system_apply import SYSCTL_CONFIG_KEYS, sync_system_features
from .sysctl_readback import verify_managed_sysctl_values
from .rules import (
    check_listen_addresses,
    load_rules,
    render_rules_text,
)
from .system import COMMAND_ERRORS, STATUS_OBSERVATION_TIMEOUT_SECONDS, SubprocessSystemAdapter, SystemAdapter
from . import service_manager
from .system_features import (
    SYSCTL_FILE_NAMES,
    sysctl_policy_file_names_for_changed_keys,
    system_feature_file_paths,
    system_feature_file_payloads,
)


# The adapter of the CLI entry point's runtime environment, while it runs.
_injected_adapter: ContextVar[Optional[SystemAdapter]] = ContextVar("loha_injected_adapter", default=None)


@contextmanager
def system_adapter_for_commands(adapter: SystemAdapter) -> Iterator[None]:
    """Make every command and menu run in this block use ``adapter``."""
    token = _injected_adapter.set(adapter)
    try:
        yield
    finally:
        _injected_adapter.reset(token)


def command_system_adapter() -> SystemAdapter:
    """The adapter the entry point injected, or a new SubprocessSystemAdapter when there is none.

    The CLI gets its system adapter here and nowhere else, so the entry
    point's adapter covers every command and menu.
    """
    injected = _injected_adapter.get()
    return SubprocessSystemAdapter() if injected is None else injected


def _saved_config_text(lock: ControlLock) -> Optional[str]:
    """loha.conf's text, None when there is none; a loha.conf that exists but is empty is an error."""
    return read_desired_texts(lock)[0] if lock.paths.loha_conf.exists() else None


def _management_config(
    paths: Paths, config_text: Optional[str], adapter: SystemAdapter
) -> tuple[CanonicalConfig, tuple[LocalizedMessage, ...]]:
    """The saved configuration as management commands see it, or the recommended one when there is none."""
    if config_text is None:
        return recommended_config(), ()
    return normalize_management_state(
        parse_management_config_text(config_text), adapter, local_check=recorded_listen_local_check(paths)
    )


def _load_management_config_or_default(
    paths: Paths,
    *,
    adapter: Optional[SystemAdapter] = None,
) -> tuple[CanonicalConfig, tuple[LocalizedMessage, ...]]:
    """Read in a short hold of the control lock; the interfaces are probed after it is released."""
    with control_lock(paths) as lock:
        config_text = _saved_config_text(lock)
    return _management_config(paths, config_text, adapter or command_system_adapter())


def _load_or_default_config(paths: Paths, *, adapter: Optional[SystemAdapter] = None) -> CanonicalConfig:
    return _load_management_config_or_default(paths, adapter=adapter)[0]


def _read_config_wizard_plan(
    paths: Paths,
    *,
    adapter: SystemAdapter,
) -> tuple[DesiredStateSnapshot, CanonicalConfig, tuple[LocalizedMessage, ...]]:
    """Read the wizard's initial state as one protected snapshot."""

    with control_lock(paths) as lock:
        snapshot = read_desired_state(lock, default_config=recommended_config())
    if not snapshot.config_text:
        return snapshot, snapshot.config, ()
    config, notices = normalize_management_state(
        parse_management_config_text(snapshot.config_text),
        adapter,
        local_check=recorded_listen_local_check(paths),
    )
    return snapshot, config, notices


def _resolve_config_key(raw_key: str) -> str:
    candidate = raw_key.strip().upper().replace("-", "_")
    if candidate not in CONFIG_KEYS:
        raise ConfigValidationError(f"unsupported config key: {raw_key}")
    return candidate


def _preview_text_artifact(path: Path, content: str, *, empty_means_remove: bool = False) -> dict[str, Any]:
    current = path.read_text(encoding="utf-8") if path.exists() else ""
    if content == "" and empty_means_remove:
        return {
            "path": str(path),
            "action": "remove",
            "would_change": path.exists(),
            "content": "",
        }
    return {
        "path": str(path),
        "action": "write",
        "would_change": current != content,
        "content": content,
    }


def _preview_transaction_artifacts(paths: Paths, *, config_text: str, rules_text: str) -> dict[str, dict[str, Any]]:
    return {
        "loha_conf": _preview_text_artifact(paths.loha_conf, config_text),
        "rules_conf": _preview_text_artifact(paths.rules_conf, rules_text),
    }


def _preview_config_side_effect_artifacts(
    paths: Paths, config: CanonicalConfig, *, changed_keys: Iterable[str], adapter: SystemAdapter
) -> tuple[dict[str, dict[str, Any]], dict[str, bool], bool]:
    """Preview the tuning files a change implies; return them, the actions and whether to synchronize.

    ``sysctl_system`` says whether the change removes a sysctl file, the one
    case that reloads the host's whole sysctl configuration.
    """
    artifacts: dict[str, dict[str, Any]] = {}
    selected = sysctl_policy_file_names_for_changed_keys(changed_keys)
    payloads = system_feature_file_payloads(config)
    target_paths = system_feature_file_paths(paths)
    for name in selected:
        artifacts[name] = _preview_text_artifact(target_paths[name], payloads[name], empty_means_remove=True)
    should_sync = _artifacts_would_change(artifacts)
    if selected and not should_sync:
        # The files already say so, but an earlier sync may have failed before
        # the kernel took the values; repeating the same request repairs that.
        try:
            verify_managed_sysctl_values(adapter, config, include_forwarding=False)
        except CommandTimeoutError:
            # A readback that hung says nothing about the values; it fails at once.
            raise
        except ApplyError:
            should_sync = True
    removes_sysctl = any(
        artifacts[name]["action"] == "remove" and artifacts[name]["would_change"]
        for name in selected
        if name in SYSCTL_FILE_NAMES
    )
    return artifacts, {"sysctl_system": removes_sysctl}, should_sync


def _artifacts_would_change(artifacts: Mapping[str, Mapping[str, Any]]) -> bool:
    return any(item["would_change"] for item in artifacts.values())


# The sync reasons for which the status query, and so doctor, say to run
# `loha reload`: the saved pair is not the one the live table was loaded from,
# or no completed load is on record.
_RELOAD_REASONS = frozenset({"config_not_applied", "apply_unrecorded"})


class SaveFollowup(NamedTuple):
    """What a command that saved the desired state tells the operator next."""

    # None when the status could not be read: the save stands, only this answer is unknown.
    reload_required: Optional[bool]
    # The service is stopped and the saved change alters the table it loads.
    service_stopped: bool
    # What the one status query after the save found, for a command that
    # also reports it; None when it could not be read.
    status: Optional[ControlPlaneStatus]


def _ruleset_differs(before: tuple[str, str], after: tuple[str, str]) -> bool:
    """Whether two saved configuration and rules pairs load different nftables tables.

    Settings that only LOHA itself reads, such as the snapshot and
    update-check switches, change loha.conf but not the table, so comparing
    the files cannot tell. A pair that cannot be rendered counts as
    different: then the loader's next result is what decides.
    """

    def digest(texts: tuple[str, str]) -> Optional[str]:
        try:
            desired = build_desired_snapshot_from_texts(*texts)
            # Both sides are rendered alike, so the probe's result does not matter here.
            return text_sha256(render_desired(desired, listen_local_check=True).full_ruleset)
        except (FileNotFoundError, LohaError, NftSemanticError):
            return None

    previous = digest(before)
    return previous is None or previous != digest(after)


def _save_followup(paths: Paths, adapter: SystemAdapter, *, reaches_table: bool) -> SaveFollowup:
    """Judge, after a save, whether the running service has to be reloaded.

    The judgement is the status query's, the one doctor reports, so the two
    never disagree. A stop removes the drift record, so a stopped service
    always reads as "no completed load": only then is the service asked
    whether it is running. When it cannot say, reloading is suggested, since
    a reload of a stopped service fails and says so.
    """

    try:
        status = inspect_control_plane_status(paths, adapter=adapter)
    # The query takes the control lock again, which another command may hold
    # past the wait, and rereads the saved files. The change is committed by
    # now, so such a failure must not turn the command into a failure: a
    # caller would take the save as not done and repeat it. Whether a reload
    # is needed is then unknown, so it is suggested.
    except (ControlLockError, OSError, UnicodeDecodeError):
        return SaveFollowup(reload_required=None, service_stopped=False, status=None)
    if status.sync_reason not in _RELOAD_REASONS:
        return SaveFollowup(reload_required=False, service_stopped=False, status=status)
    active: Optional[bool] = None
    try:
        if service_manager.available(adapter):
            active = service_manager.is_active(
                adapter, paths.service_unit.name, timeout_seconds=STATUS_OBSERVATION_TIMEOUT_SECONDS
            )
    except COMMAND_ERRORS:
        pass
    if active is False:
        return SaveFollowup(reload_required=False, service_stopped=reaches_table, status=status)
    return SaveFollowup(reload_required=True, service_stopped=False, status=status)


def _plan_rules_mutation(
    lock: ControlLock,
    *,
    mutate: Callable[[RulesFile], RulesFile],
) -> tuple[CanonicalConfig, RulesFile, dict[str, dict[str, Any]]]:
    paths = lock.paths
    config = _management_config(paths, _saved_config_text(lock), command_system_adapter())[0]
    rules = load_rules(paths.rules_conf)
    updated_rules = mutate(rules)
    check_listen_addresses(updated_rules, listen_addresses(config))
    artifacts = _preview_transaction_artifacts(
        paths,
        config_text=render_canonical_text(config),
        rules_text=render_rules_text(updated_rules),
    )
    return config, updated_rules, artifacts


def _apply_rules_mutation(
    paths: Paths,
    *,
    source: str,
    reason: str,
    mutate: Callable[[RulesFile], RulesFile],
) -> tuple[CanonicalConfig, RulesFile, dict[str, dict[str, Any]], bool, bool]:
    """Save a rules change; also returns whether it changed and whether it changes the table."""
    with control_lock(paths) as lock:
        config, updated_rules, artifacts = _plan_rules_mutation(lock, mutate=mutate)
        changed = _artifacts_would_change(artifacts)
        after = (artifacts["loha_conf"]["content"], artifacts["rules_conf"]["content"])
        reaches_table = changed and _ruleset_differs(saved_texts(lock), after)
        if changed:
            commit_desired_state(
                lock,
                config_text=after[0],
                rules_text=after[1],
                source=source,
                reason=reason,
            )
        return config, updated_rules, artifacts, changed, reaches_table


def _config_key_label(raw_key: str) -> str:
    return raw_key.strip().lower().replace("-", "_")


def _check_dynamic_listen_update(
    base_config: CanonicalConfig, state: Mapping[str, str], changed_keys: AbstractSet[str]
) -> None:
    """Refuse the updates the dynamic listen mode would otherwise drop or reject without saying why.

    DEFAULT_SNAT_IP is cleared in that mode, so setting it there would be
    silently undone. Leaving the mode for several addresses needs
    DEFAULT_SNAT_IP as well, which one key at a time cannot give.
    """
    listen = state.get("LISTEN_IPS", "").strip().lower()
    if "DEFAULT_SNAT_IP" in changed_keys and state.get("DEFAULT_SNAT_IP", "").strip() and listen == LISTEN_DYNAMIC:
        raise ConfigValidationError.coded("default_snat_dynamic")
    if (
        listen_addresses(base_config) is None
        and "LISTEN_IPS" in changed_keys
        and "DEFAULT_SNAT_IP" not in changed_keys
        and len([item for item in listen.split(",") if item.strip()]) > 1
    ):
        raise ConfigValidationError.coded("default_snat_leaving_dynamic")


def _resolve_config_update(
    lock: ControlLock,
    updates: Mapping[str, str],
    *,
    adapter: SystemAdapter,
) -> tuple[ConfigUpdateResult, set[str]]:
    paths = lock.paths
    # An error loading the saved loha.conf is about the file; any later one
    # is about the values this change gives, and says so.
    base_config, base_notices = _management_config(paths, _saved_config_text(lock), adapter)
    original_state = base_config.as_dict()
    state = dict(original_state)
    changed_keys: set[str] = set()
    notices = list(base_notices)
    try:
        for key, value in updates.items():
            canonical_key = _resolve_config_key(key)
            state[canonical_key] = value
            changed_keys.add(canonical_key)
        state = sync_toggle_shortcut_state(state)
        _check_dynamic_listen_update(base_config, state, changed_keys)
        if changed_keys & {"EXTERNAL_IFS", "LISTEN_IPS", "DEFAULT_SNAT_IP"}:
            state, runtime_notices = sync_runtime_binding_state(
                state, adapter, local_check=recorded_listen_local_check(paths)
            )
            notices.extend(runtime_notices)
        config = normalize_mapping(state)
    except ConfigValidationError as exc:
        raise ConfigValueError(exc, keys=list(updates)) from exc
    resolved_state = config.as_dict()
    changed_keys.update(
        key
        for key in SYSCTL_CONFIG_KEYS
        if original_state.get(key) != resolved_state.get(key)
    )
    return ConfigUpdateResult(config=config, notices=tuple(notices)), changed_keys


class ConfigUpdatePlan(NamedTuple):
    result: ConfigUpdateResult
    changed_keys: set[str]
    rules: RulesFile
    # The configuration and rules files alone, which decide whether to commit.
    transaction_artifacts: dict[str, dict[str, Any]]
    actions: dict[str, bool]
    # Whether the tuning files or the kernel's values differ from the change.
    sync_sysctl: bool
    # Every file the change would write, the sysctl files included.
    artifacts: dict[str, dict[str, Any]]


def _check_rules_fit_listen_ips(rules: RulesFile, config: CanonicalConfig, *, listen_changed: bool) -> None:
    """Refuse rules that name an address ``config`` does not allow.

    When the change is to LISTEN_IPS, the refusal says how to change the rule
    first, as setup does: each code check_listen_addresses raises has such a
    ``_change`` variant.
    """
    try:
        check_listen_addresses(rules, listen_addresses(config))
    except RulesValidationError as exc:
        if not listen_changed:
            raise
        raise RulesValidationError(f"{exc.code}_change", lineno=exc.lineno, **exc.fields) from exc


def _plan_config_update(
    lock: ControlLock,
    updates: Mapping[str, str],
    *,
    adapter: SystemAdapter,
) -> ConfigUpdatePlan:
    paths = lock.paths
    result, changed_keys = _resolve_config_update(lock, updates, adapter=adapter)
    rules = load_rules(paths.rules_conf)
    _check_rules_fit_listen_ips(rules, result.config, listen_changed="LISTEN_IPS" in changed_keys)
    transaction_artifacts = _preview_transaction_artifacts(
        paths,
        config_text=render_canonical_text(result.config),
        rules_text=render_rules_text(rules),
    )
    side_effect_artifacts, actions, sync_sysctl = _preview_config_side_effect_artifacts(
        paths,
        result.config,
        changed_keys=changed_keys,
        adapter=adapter,
    )
    return ConfigUpdatePlan(
        result,
        changed_keys,
        rules,
        transaction_artifacts,
        actions,
        sync_sysctl,
        {**transaction_artifacts, **side_effect_artifacts},
    )


def _plan_config_normalize(
    lock: ControlLock,
    *,
    adapter: SystemAdapter,
) -> tuple[ConfigUpdateResult, set[str], RulesFile, dict[str, dict[str, Any]]]:
    paths = lock.paths
    config_text, _rules_text = read_desired_texts(lock)
    state = parse_management_config_text(config_text)
    config, notices = normalize_management_state(state, adapter, local_check=recorded_listen_local_check(paths))
    rules = load_rules(paths.rules_conf)
    check_listen_addresses(rules, listen_addresses(config))
    transaction_artifacts = _preview_transaction_artifacts(
        paths,
        config_text=render_canonical_text(config),
        rules_text=render_rules_text(rules),
    )
    changed_keys = {
        key
        for key in set(state) | set(config.as_dict())
        if state.get(key, "") != config.as_dict().get(key, "")
    }
    return (
        ConfigUpdateResult(config=config, notices=tuple(notices)),
        changed_keys,
        rules,
        transaction_artifacts,
    )


def _write_config_only(
    paths: Paths,
    config: CanonicalConfig,
    reason: str,
    *,
    expected_texts: Optional[tuple[str, str]] = None,
    rules_text: Optional[str] = None,
) -> bool:
    """Save ``config`` with the rules; False when the saved pair already is exactly that, and nothing is written.

    A pair that matches needs no snapshot.  Any other pair goes through the
    commit, which refuses it when the saved files no longer hold
    ``expected_texts``.
    """
    config_text = render_canonical_text(config)
    with control_lock(paths) as lock:
        if rules_text is None:
            if paths.loha_conf.exists():
                _config_text, rules_text = read_desired_texts(lock)
            else:
                rules_text = render_rules_text(load_rules(paths.rules_conf))
        if saved_texts(lock) == (config_text, rules_text):
            return False
        commit_desired_state(
            lock,
            config_text=config_text,
            rules_text=rules_text,
            source="cli",
            reason=reason,
            expected_texts=expected_texts,
        )
    return True


def _apply_config_side_effects(
    lock: ControlLock,
    config: CanonicalConfig,
    *,
    changed_keys: Iterable[str],
    adapter: SystemAdapter,
) -> bool:
    """Write and apply the sysctl files for a configuration change.

    Returns whether it reloaded the host's whole sysctl configuration.
    """
    paths = lock.paths
    return sync_system_features(
        lock,
        config,
        changed_keys=changed_keys,
        adapter=adapter,
        write_text=partial(write_shared_text_atomic, owner=paths.owner_uid),
        remove_path=partial(remove_shared_file, owner=paths.owner_uid),
    )


def _apply_config_update(
    paths: Paths,
    updates: Mapping[str, str],
    reason: str,
    *,
    adapter: Optional[SystemAdapter] = None,
) -> tuple[ConfigUpdateResult, set[str], dict[str, bool], dict[str, dict[str, Any]], bool]:
    """Save a configuration change and apply the sysctl files it implies.

    Returns the result, the keys that changed, the actions taken, every
    file the change wrote or would have left alone, and whether the saved
    change alters the nftables table.
    """
    adapter = adapter or command_system_adapter()
    # One lock covers the commit and the sysctl files it implies, so no other
    # command sees the new configuration without them.
    with control_lock(paths) as lock:
        plan = _plan_config_update(lock, updates, adapter=adapter)
        result, changed_keys = plan.result, plan.changed_keys
        # Probed only when saving: like a dry run, --check loads nothing.
        if "LISTEN_IPS" in changed_keys and listen_addresses(result.config) is None:
            require_dynamic_capability(adapter, result.config)
        after = (render_canonical_text(result.config), render_rules_text(plan.rules))
        reaches_table = False
        if _artifacts_would_change(plan.transaction_artifacts):
            reaches_table = _ruleset_differs(saved_texts(lock), after)
            commit_desired_state(
                lock,
                config_text=after[0],
                rules_text=after[1],
                source="cli",
                reason=reason,
            )
        reloaded = plan.sync_sysctl and _apply_config_side_effects(
            lock,
            result.config,
            changed_keys=changed_keys,
            adapter=adapter,
        )
    return result, changed_keys, {"sysctl_system": reloaded}, plan.artifacts, reaches_table
