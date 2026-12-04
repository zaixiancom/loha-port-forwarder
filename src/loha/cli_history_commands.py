"""Configuration history and rollback commands."""

from __future__ import annotations

import argparse
from typing import Any, List, Optional, Tuple

from .exceptions import HistoryError
from .history import history_enabled, list_snapshots, load_rollback_checkpoint
from .locks import control_lock
from .rollback import rollback_snapshot
from .i18n import RuntimeI18N, build_runtime_i18n_for_paths, runtime_translate as _t
from .models import HistoryEntry, Paths, RollbackOutcome
from .system import SystemAdapter
from .cli_protocol import _emit_json, _exit_code_for_exception, _json_result_payload
from .cli_state import (
    SaveFollowup,
    _apply_config_update,
    _artifacts_would_change,
    _ruleset_differs,
    _save_followup,
    command_system_adapter,
)
from .cli_service import _apply_desired_runtime
from .cli_views import (
    _format_local_time,
    _history_status_text,
    _json_control_plane_payload,
    _print_save_followup,
)


def _read_history(paths: Paths) -> Tuple[List[HistoryEntry], Optional[HistoryEntry]]:
    """The snapshots and the rollback checkpoint, read in one short hold of the control lock."""
    with control_lock(paths) as lock:
        return list_snapshots(lock), load_rollback_checkpoint(lock)


def _json_history_status_payload(paths: Paths) -> dict[str, Any]:
    snapshots, checkpoint = _read_history(paths)
    control_plane = _json_control_plane_payload(paths, adapter=command_system_adapter())
    return _json_result_payload(
        "history_status",
        ok=True,
        enabled=history_enabled(paths),
        snapshot_count=len(snapshots),
        has_rollback_checkpoint=checkpoint is not None,
        control_plane=control_plane,
    )


def _json_history_show_payload(paths: Paths) -> dict[str, Any]:
    snapshots, checkpoint = _read_history(paths)
    control_plane = _json_control_plane_payload(paths, adapter=command_system_adapter())
    return _json_result_payload(
        "history_show",
        ok=True,
        snapshots=[
            {
                "index": index,
                "name": entry.path.name,
                "created_at_epoch": entry.created_at_epoch,
                "source": entry.source,
                "reason": entry.reason,
                "config_hash": entry.config_hash,
                "rules_hash": entry.rules_hash,
            }
            for index, entry in enumerate(snapshots, start=1)
        ],
        rollback_checkpoint=(
            {
                "created_at_epoch": checkpoint.created_at_epoch,
                "source": checkpoint.source,
                "reason": checkpoint.reason,
                "config_hash": checkpoint.config_hash,
                "rules_hash": checkpoint.rules_hash,
            }
            if checkpoint is not None
            else None
        ),
        control_plane=control_plane,
    )


def _json_rollback_payload(
    *,
    selector: str,
    outcome: RollbackOutcome,
    followup: SaveFollowup,
    apply_message: str = "",
) -> dict[str, Any]:
    # The status the follow-up already read: a second query could fail after
    # the restore and turn it into a failure. When none could be read, the
    # three fields are null, as control_plane is in an error document then.
    status = followup.status
    payload = _json_result_payload(
        "rollback",
        ok=True,
        selector=selector,
        restored_from=outcome.restored_from,
        sync_status=status.sync_status if status is not None else None,
        sync_reason=status.sync_reason if status is not None else None,
        reload_required=followup.reload_required,
    )
    if apply_message:
        payload["apply_message"] = apply_message
    return payload


def _print_history_listing(paths: Paths, runtime: Optional[RuntimeI18N] = None) -> None:
    snapshots, checkpoint = _read_history(paths)
    if runtime is None:
        runtime = build_runtime_i18n_for_paths(paths)
    print(_t(runtime, "history.list.title", "Configuration History"))
    if not snapshots and checkpoint is None:
        print(f"  {_t(runtime, 'history.list.empty', 'No snapshots.')}")
        return
    for index, entry in enumerate(snapshots, start=1):
        print(f"{index}. {entry.path.name}")
        print(f"  {_t(runtime, 'history.list.created', 'Created')}: {_format_local_time(entry.created_at_epoch)}")
        print(f"  {_t(runtime, 'history.list.source', 'Source')}: {entry.source}")
        print(f"  {_t(runtime, 'history.list.reason', 'Reason')}: {entry.reason}")
        print(f"  {_t(runtime, 'history.list.config_hash', 'Config hash')}: {entry.config_hash}")
        print(f"  {_t(runtime, 'history.list.rules_hash', 'Rules hash')}: {entry.rules_hash}")
    if checkpoint is not None:
        if snapshots:
            print()
        print(_t(runtime, "history.list.checkpoint_title", "Rollback checkpoint"))
        print(f"  {_t(runtime, 'history.list.checkpoint_note', 'Not counted in regular history limit.')}")
        print(f"  {_t(runtime, 'history.list.source', 'Source')}: {checkpoint.source}")
        print(f"  {_t(runtime, 'history.list.reason', 'Reason')}: {checkpoint.reason}")
        print(f"  {_t(runtime, 'history.list.config_hash', 'Config hash')}: {checkpoint.config_hash}")
        print(f"  {_t(runtime, 'history.list.rules_hash', 'Rules hash')}: {checkpoint.rules_hash}")


def _print_rollback_rescue(runtime: Optional[RuntimeI18N], exc: HistoryError) -> None:
    if exc.rescue_dir is None:
        return
    message = (
        _t(runtime, "history.rollback.rescue_files", "Rollback rescue files were kept in: {path}", path=str(exc.rescue_dir))
        if runtime is not None
        else f"Rollback rescue files were kept in: {exc.rescue_dir}"
    )
    print(message)
    if runtime is not None:
        print(
            _t(
                runtime,
                "history.rollback.rescue_hint",
                "Review or copy the full rescue paths from the terminal output above if manual recovery is needed.",
            )
        )


def _run_rollback(
    paths: Paths,
    selector: str,
    *,
    apply_after: bool,
    runtime: Optional[RuntimeI18N] = None,
    json_enabled: bool = False,
    adapter: Optional[SystemAdapter] = None,
) -> int:
    runtime = runtime or build_runtime_i18n_for_paths(paths)
    adapter = adapter or command_system_adapter()
    try:
        outcome = rollback_snapshot(
            paths,
            selector,
            apply_callback=(
                lambda: _apply_desired_runtime(paths, adapter=adapter, runtime=runtime)
            )
            if apply_after
            else None,
        )
    except HistoryError as exc:
        if json_enabled:
            raise
        print(str(exc))
        _print_rollback_rescue(runtime, exc)
        return _exit_code_for_exception(exc)
    followup = _save_followup(
        paths, adapter, reaches_table=_ruleset_differs(outcome.previous_texts, outcome.restored_texts)
    )
    if json_enabled:
        _emit_json(
            _json_rollback_payload(
                selector=selector,
                outcome=outcome,
                followup=followup,
                apply_message=outcome.apply_message,
            )
        )
        return 0
    if outcome.restored_from == "rollback_checkpoint":
        print(_t(runtime, "history.rollback.checkpoint_restored", "The rollback checkpoint has been restored."))
    elif selector == "latest":
        print(_t(runtime, "history.rollback.latest_restored", "The latest configuration snapshot has been restored."))
    else:
        print(
            _t(
                runtime,
                "history.rollback.index_restored",
                "Configuration history entry {selector} has been restored.",
                selector=selector,
            )
        )
    if apply_after and outcome.apply_message:
        print(outcome.apply_message)
    else:
        _print_save_followup(runtime, followup)
    if outcome.rescue_dir is not None:
        print(
            _t(
                runtime,
                "history.rollback.rescue_files",
                "Rollback rescue files were kept in: {path}",
                path=str(outcome.rescue_dir),
            )
        )
    return 0


def cmd_config_history(args: argparse.Namespace, paths: Paths) -> int:
    runtime = build_runtime_i18n_for_paths(paths)
    if args.subcommand == "status":
        if getattr(args, "json", False):
            _emit_json(_json_history_status_payload(paths))
            return 0
        print(_t(runtime, "history.command.status", "Automatic snapshots: {status}", status=_history_status_text(paths, runtime)))
        return 0
    if args.subcommand in ("enable", "disable"):
        enable = args.subcommand == "enable"
        adapter = command_system_adapter()
        _result, _keys, _actions, artifacts, reaches_table = _apply_config_update(
            paths,
            {"ENABLE_CONFIG_HISTORY": "on" if enable else "off"},
            f"config-history-{args.subcommand}",
            adapter=adapter,
        )
        changed = _artifacts_would_change(artifacts)
        followup = _save_followup(paths, adapter, reaches_table=reaches_table)
        if getattr(args, "json", False):
            _emit_json(
                _json_result_payload(
                    "config_history_update",
                    ok=True,
                    subcommand=args.subcommand,
                    changed=changed,
                    reload_required=followup.reload_required,
                )
            )
            return 0
        if not changed:
            print(_t(runtime, "common.already_applied", "Already applied."))
        elif enable:
            print(_t(runtime, "history.command.enabled", "Automatic configuration snapshots have been enabled."))
        else:
            print(_t(runtime, "history.command.disabled", "Automatic configuration snapshots have been disabled."))
        _print_save_followup(runtime, followup)
        return 0
    if getattr(args, "json", False):
        _emit_json(_json_history_show_payload(paths))
        return 0
    _print_history_listing(paths, runtime)
    return 0


def cmd_config_rollback(args: argparse.Namespace, paths: Paths) -> int:
    adapter = command_system_adapter()
    return _run_rollback(
        paths,
        args.selector,
        apply_after=args.apply,
        runtime=build_runtime_i18n_for_paths(paths),
        json_enabled=getattr(args, "json", False),
        adapter=adapter,
    )
