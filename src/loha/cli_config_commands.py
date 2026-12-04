"""Configuration commands and the standard configuration-update flow (plan,
then check or commit, then report), which the rp_filter, conntrack and
automatic-update commands also use.
"""

from __future__ import annotations

import argparse
import io
import sys
from contextlib import redirect_stdout
from typing import Any, Iterable, Mapping, Optional

from .config import normalize_mapping, render_canonical_text
from .control_tx import recorded_listen_local_check, saved_texts
from .locks import control_lock
from .config_view import build_config_show_sections
from .exceptions import ConfigSyntaxError, ConfigValidationError, ConfigValueError
from .i18n import (
    RuntimeI18N,
    build_runtime_i18n,
    build_runtime_i18n_for_paths,
    render_localized_messages,
    runtime_template,
    runtime_translate as _t,
    resolve_locale_directory,
)
from .input_parsing import read_answer
from .models import CanonicalConfig, ConfigUpdateResult, LocalizedMessage, Paths
from .runtime_binding import describe_binding_status
from .system import COMMAND_ERRORS, SystemAdapter
from . import service_manager
from .conntrack_status import collect_conntrack_status, format_conntrack_status_lines
from .rp_filter_status import collect_rp_filter_status, format_rp_filter_status_lines
from .update import load_update_settings
from .wizard import run_config_wizard_flow
from .wizard_summary import print_summary
from .cli_protocol import (
    EXIT_CODE_CANCELLED,
    _emit_json,
    _exit_code_for_exception,
    _json_localized_message,
    _json_result_payload,
    _jsonable,
    _localized_exception_message,
)
from .cli_service import _apply_desired_runtime
from .cli_state import (
    _apply_config_update,
    _artifacts_would_change,
    _check_rules_fit_listen_ips,
    _config_key_label,
    _load_management_config_or_default,
    _load_or_default_config,
    command_system_adapter,
    _plan_config_normalize,
    _plan_config_update,
    _read_config_wizard_plan,
    _resolve_config_key,
    _ruleset_differs,
    _save_followup,
    _write_config_only,
)
from .cli_views import (
    _history_status_text,
    _json_check_payload,
    _json_conntrack_report_payload,
    _json_control_plane_payload,
    _json_rpfilter_report_payload,
    _print_check_result,
    _print_config_command_invalid,
    _print_conntrack_report,
    _print_rpfilter_report,
    _print_save_followup,
    _print_save_result,
    _update_check_status_text,
)


def _json_binding_status_payload(binding_kind: str, configured_value: str) -> dict[str, Any]:
    description = describe_binding_status(binding_kind, configured_value)
    payload: dict[str, Any] = _jsonable(description)
    payload["configured_value"] = configured_value
    return payload


def _json_config_show_payload(
    paths: Paths,
    config: CanonicalConfig,
    notices: Iterable[LocalizedMessage],
    *,
    adapter: Optional[SystemAdapter] = None,
) -> dict[str, Any]:
    adapter = adapter or command_system_adapter()
    rpfilter_report = collect_rp_filter_status(paths, config, adapter)
    conntrack_report = collect_conntrack_status(paths, config, adapter)
    return _json_result_payload(
        "config_show",
        ok=True,
        config=config.as_dict(),
        runtime={
            "external_binding": _json_binding_status_payload("external", config["EXTERNAL_IFS"]),
            "listen_binding": _json_binding_status_payload("listen", config["LISTEN_IPS"]),
            "rp_filter": _json_rpfilter_report_payload(rpfilter_report),
            "conntrack": _json_conntrack_report_payload(conntrack_report),
        },
        control_plane=_json_control_plane_payload(paths, adapter=adapter),
        notices=[_json_localized_message(message) for message in notices],
    )


def _json_config_update_payload(
    paths: Paths,
    result: ConfigUpdateResult,
    *,
    category: str = "config_update",
    changed_keys: Iterable[str],
    changed: Optional[bool] = None,
    artifacts: Optional[Mapping[str, Mapping[str, Any]]] = None,
    actions: Optional[Mapping[str, bool]] = None,
    adapter: Optional[SystemAdapter] = None,
    reload_required: Optional[bool],
) -> dict[str, Any]:
    adapter = adapter or command_system_adapter()
    changed_keys = set(changed_keys)
    payload = _json_result_payload(
        category,
        ok=True,
        config=result.config.as_dict(),
        changed=bool(changed) if changed is not None else None,
        reload_required=reload_required,
        changed_keys=sorted(changed_keys),
        artifacts=artifacts or {},
        actions=actions or {},
        notices=[_json_localized_message(message) for message in result.notices],
    )
    if "RP_FILTER_MODE" in changed_keys:
        payload["rp_filter"] = _json_rpfilter_report_payload(
            collect_rp_filter_status(paths, result.config, adapter)
        )
    if changed_keys & {"CONNTRACK_MODE", "CONNTRACK_TARGET_MAX"}:
        payload["conntrack"] = _json_conntrack_report_payload(
            collect_conntrack_status(paths, result.config, adapter)
        )
    if payload["changed"] is None:
        payload.pop("changed")
    if not payload["artifacts"]:
        payload.pop("artifacts")
    if not payload["actions"]:
        payload.pop("actions")
    return payload


def _print_config_get_invalid(runtime: RuntimeI18N, raw_key: str, exc: Exception) -> None:
    print(
        _t(
            runtime,
            "config.get.invalid_current",
            "The current value of {key_name} in loha.conf is invalid.",
            key_name=_config_key_label(raw_key),
        )
    )
    print(_t(runtime, "config.get.detail", "Detail: {message}", message=_localized_exception_message(runtime, exc)))


def cmd_update_auto(args: argparse.Namespace, paths: Paths) -> int:
    runtime = build_runtime_i18n_for_paths(paths)
    subcommand = getattr(args, "subcommand", "status")
    if subcommand == "status":
        if getattr(args, "json", False):
            _emit_json(
                _json_result_payload(
                    "update_auto",
                    ok=True,
                    automatic_checks_enabled=load_update_settings(paths).auto_enabled,
                    control_plane=_json_control_plane_payload(paths, adapter=command_system_adapter()),
                )
            )
            return 0
        print(
            _t(
                runtime,
                "update.status.auto",
                "Automatic update checks: {status}",
                status=_update_check_status_text(paths, runtime),
            )
        )
        return 0
    return _run_standard_config_update_command(
        paths,
        runtime,
        updates={"ENABLE_UPDATE_CHECK": "on" if subcommand == "enable" else "off"},
        reason=f"update-auto-{subcommand}",
        check_category="update_auto_check",
        update_category="update_auto",
        followup_changed_keys={"ENABLE_UPDATE_CHECK"},
        json_enabled=getattr(args, "json", False),
        check_only=False,
    )


def cmd_config_show(args: argparse.Namespace, paths: Paths) -> int:
    runtime = build_runtime_i18n_for_paths(paths)
    adapter = command_system_adapter()
    try:
        config, notices = _load_management_config_or_default(
            paths,
            adapter=adapter,
        )
    except (ConfigSyntaxError, ConfigValidationError) as exc:
        if getattr(args, "json", False):
            raise
        _print_config_command_invalid(runtime, exc)
        return _exit_code_for_exception(exc)
    if getattr(args, "json", False):
        _emit_json(_json_config_show_payload(paths, config, notices, adapter=adapter))
        return 0
    print(_t(runtime, "config.show.title", "Current Core Configuration"))
    print_summary(config, i18n=runtime)
    sections = build_config_show_sections(
        paths,
        config,
        adapter,
        translate=lambda key, default, **values: _t(runtime, key, default, **values),
        template=lambda key, default: runtime_template(runtime, key, default),
    )
    for title, lines in sections:
        print(title)
        for line in lines:
            print(f"  {line}")
        print("")
    for notice in render_localized_messages(notices, runtime):
        print(notice)
    return 0


def cmd_config_get(args: argparse.Namespace, paths: Paths) -> int:
    runtime = build_runtime_i18n_for_paths(paths)
    key = _resolve_config_key(args.key)
    try:
        config, _notices = _load_management_config_or_default(paths)
    except (ConfigSyntaxError, ConfigValidationError) as exc:
        if getattr(args, "json", False):
            raise
        _print_config_get_invalid(runtime, args.key, exc)
        return _exit_code_for_exception(exc)
    if getattr(args, "json", False):
        _emit_json(
            _json_result_payload(
                "config_get",
                ok=True,
                key=key,
                value=config[key],
                control_plane=_json_control_plane_payload(paths, adapter=command_system_adapter()),
            )
        )
        return 0
    print(config[key])
    return 0


def _print_config_update_followup(
    paths: Paths,
    config: CanonicalConfig,
    runtime: RuntimeI18N,
    *,
    changed_keys: Iterable[str],
    adapter: Optional[SystemAdapter] = None,
) -> None:
    changed_keys = set(changed_keys)
    if "ENABLE_CONFIG_HISTORY" in changed_keys:
        print(_t(runtime, "history.command.status", "Automatic snapshots: {status}", status=_history_status_text(paths, runtime)))
    if "ENABLE_UPDATE_CHECK" in changed_keys:
        print(
            _t(
                runtime,
                "update.status.auto",
                "Automatic update checks: {status}",
                status=_update_check_status_text(paths, runtime),
            )
        )
    if "RP_FILTER_MODE" in changed_keys:
        _print_rpfilter_report(paths, config, runtime, adapter=adapter)
    if changed_keys & {"CONNTRACK_MODE", "CONNTRACK_TARGET_MAX"}:
        _print_conntrack_report(paths, config, runtime, adapter=adapter)


def _reload_after_global_sysctl(
    paths: Paths, adapter: SystemAdapter, runtime: RuntimeI18N
) -> tuple[Optional[str], Optional[LocalizedMessage]]:
    """Reload a running service after `sysctl -e --system`; the reload's message, or the warning instead.

    The global reload applies every sysctl file on the host, and another
    package's may set net.ipv4.ip_forward to 0.  Forwarding goes on only once
    the loader has verified its rules, so the command does not set it: a
    running service is reloaded, which applies the whole saved state, and a
    stopped one is left as it is.
    """
    unit = paths.service_unit.name
    try:
        active = service_manager.is_active(adapter, unit) if service_manager.available(adapter) else None
    except COMMAND_ERRORS:
        active = None
    if active:
        return _apply_desired_runtime(paths, adapter=adapter, runtime=runtime), None
    if active is False:
        return None, LocalizedMessage(
            "mutation.sysctl_reload_service_stopped",
            "WARNING: `sysctl -e --system` reloaded the host's sysctl configuration, which can turn "
            "net.ipv4.ip_forward off; {unit} is not running, so forwarding was left as it is. "
            "Run `sudo loha start` to load the rules and turn forwarding back on.",
            {"unit": unit},
        )
    return None, LocalizedMessage(
        "mutation.sysctl_reload_service_unknown",
        "WARNING: `sysctl -e --system` reloaded the host's sysctl configuration, which can turn "
        "net.ipv4.ip_forward off; whether {unit} is running could not be determined, so it was not reloaded. "
        "Run `sudo loha reload` to turn forwarding back on.",
        {"unit": unit},
    )


def _run_standard_config_update_command(
    paths: Paths,
    runtime: RuntimeI18N,
    *,
    updates: Mapping[str, str],
    reason: str,
    check_category: str,
    update_category: str,
    followup_changed_keys: Iterable[str],
    adapter: Optional[SystemAdapter] = None,
    json_enabled: bool = False,
    check_only: bool = False,
) -> int:
    adapter = adapter or command_system_adapter()
    if check_only:
        with control_lock(paths) as lock:
            plan = _plan_config_update(lock, updates, adapter=adapter)
        changed = _artifacts_would_change(plan.artifacts)
        if json_enabled:
            # No reload_required here: nothing was saved, and the current
            # sync state is already in control_plane.
            _emit_json(
                _json_check_payload(
                    category=check_category,
                    config=plan.result.config,
                    would_change=changed,
                    artifacts=plan.artifacts,
                    actions=plan.actions,
                    notices=plan.result.notices,
                    changed_keys=plan.changed_keys,
                    rules=plan.rules,
                    paths=paths,
                )
            )
            return 0
        for notice in render_localized_messages(plan.result.notices, runtime):
            print(notice)
        _print_check_result(runtime, would_change=changed)
        return 0

    result, changed_keys, actions, artifacts, reaches_table = _apply_config_update(
        paths, updates, reason, adapter=adapter
    )
    # The control lock is released by now, as the reload needs.
    reload_message, warning = None, None
    if actions["sysctl_system"]:
        reload_message, warning = _reload_after_global_sysctl(paths, adapter, runtime)
        actions["service_reload"] = reload_message is not None
    changed = _artifacts_would_change(artifacts)
    followup = _save_followup(paths, adapter, reaches_table=reaches_table)
    if json_enabled:
        payload = _json_config_update_payload(
            paths,
            result,
            category=update_category,
            changed_keys=changed_keys,
            changed=changed,
            artifacts=artifacts,
            actions=actions,
            adapter=adapter,
            reload_required=followup.reload_required,
        )
        if warning is not None:
            payload["warnings"] = [_json_localized_message(warning)]
        _emit_json(payload)
        return 0
    _print_save_result(runtime, changed=changed, followup=followup)
    if reload_message is not None:
        print(reload_message)
    for line in render_localized_messages(() if warning is None else (warning,), runtime):
        print(line, file=sys.stderr)
    for notice in render_localized_messages(result.notices, runtime):
        print(notice)
    _print_config_update_followup(paths, result.config, runtime, changed_keys=followup_changed_keys, adapter=adapter)
    return 0


def cmd_config_set(args: argparse.Namespace, paths: Paths) -> int:
    runtime = build_runtime_i18n_for_paths(paths)
    key = _resolve_config_key(args.key)
    json_enabled = getattr(args, "json", False)
    try:
        return _run_standard_config_update_command(
            paths,
            runtime,
            updates={key: args.value},
            reason=f"config-set-{key.lower()}",
            check_category="config_check",
            update_category="config_update",
            followup_changed_keys={key},
            json_enabled=json_enabled,
            check_only=getattr(args, "check", False),
        )
    except ConfigValueError as exc:
        if json_enabled:
            raise
        print(
            _t(
                runtime,
                "config.set.invalid_value",
                "The value given for {key_name} was not saved: {message}",
                key_name=key,
                message=_localized_exception_message(runtime, exc),
            )
        )
        return _exit_code_for_exception(exc)
    except (ConfigSyntaxError, ConfigValidationError) as exc:
        if json_enabled:
            raise
        _print_config_command_invalid(runtime, exc)
        return _exit_code_for_exception(exc)


def cmd_config_normalize(args: argparse.Namespace, paths: Paths) -> int:
    runtime = build_runtime_i18n_for_paths(paths)
    adapter = command_system_adapter()
    json_enabled = getattr(args, "json", False)
    try:
        with control_lock(paths) as lock:
            # Planned from the pair it is compared with when saved.
            expected_texts = saved_texts(lock)
            result, changed_keys, rules, transaction_artifacts = _plan_config_normalize(lock, adapter=adapter)
    except (ConfigSyntaxError, ConfigValidationError) as exc:
        if json_enabled:
            raise
        _print_config_command_invalid(runtime, exc)
        return _exit_code_for_exception(exc)
    changed = _artifacts_would_change(transaction_artifacts)
    if getattr(args, "check", False):
        if json_enabled:
            _emit_json(
                _json_check_payload(
                    category="config_check",
                    config=result.config,
                    would_change=changed,
                    artifacts=transaction_artifacts,
                    notices=result.notices,
                    changed_keys=changed_keys,
                    rules=rules,
                    paths=paths,
                )
            )
            return 0
        for notice in render_localized_messages(result.notices, runtime):
            print(notice)
        _print_check_result(runtime, would_change=changed)
        return 0
    reaches_table = False
    if changed:
        _write_config_only(
            paths,
            result.config,
            "config-normalize",
            expected_texts=expected_texts,
        )
        # The commit refuses any pair but expected_texts, and keeps its rules.
        reaches_table = _ruleset_differs(expected_texts, (render_canonical_text(result.config), expected_texts[1]))
    followup = _save_followup(paths, adapter, reaches_table=reaches_table)
    if json_enabled:
        _emit_json(
            _json_config_update_payload(
                paths,
                result,
                category="config_update",
                changed_keys=changed_keys,
                changed=changed,
                artifacts=transaction_artifacts,
                adapter=adapter,
                reload_required=followup.reload_required,
            )
        )
        return 0
    for notice in render_localized_messages(result.notices, runtime):
        print(notice)
    if changed:
        print(_t(runtime, "config.normalize.completed", "Canonical loha.conf has been rewritten."))
    else:
        print(_t(runtime, "common.already_applied", "Already applied."))
    _print_save_followup(runtime, followup)
    return 0


def cmd_config_wizard(args: argparse.Namespace, paths: Paths) -> int:
    adapter = command_system_adapter()
    initial_snapshot, initial, _initial_notices = _read_config_wizard_plan(
        paths,
        adapter=adapter,
    )
    runtime = build_runtime_i18n(
        resolve_locale_directory(paths),
        requested_locale=initial.get("LOCALE", ""),
    )
    expected_texts = (initial_snapshot.config_text, initial_snapshot.rules_text)
    json_enabled = getattr(args, "json", False)
    try:
        if json_enabled:
            with redirect_stdout(io.StringIO()):
                outcome = run_config_wizard_flow(
                    adapter,
                    initial=initial,
                    i18n=runtime,
                    surface="cli",
                    input_func=read_answer,
                    local_check=recorded_listen_local_check(paths),
                )
        else:
            outcome = run_config_wizard_flow(
                adapter,
                initial=initial,
                i18n=runtime,
                surface="cli",
                input_func=read_answer,
                local_check=recorded_listen_local_check(paths),
            )
    except KeyboardInterrupt:
        if json_enabled:
            raise
        print(_t(runtime, "wizard.command.cancelled", "The configuration wizard was cancelled."))
        return EXIT_CODE_CANCELLED
    state = outcome.config.as_dict()
    state["LOCALE"] = runtime.locale
    config = normalize_mapping(state)
    _check_rules_fit_listen_ips(
        initial_snapshot.rules, config, listen_changed=config["LISTEN_IPS"] != initial["LISTEN_IPS"]
    )
    changed = _write_config_only(
        paths,
        config,
        "config-wizard",
        expected_texts=expected_texts,
        rules_text=initial_snapshot.rules_text,
    )
    reaches_table = changed and _ruleset_differs(
        expected_texts, (render_canonical_text(config), initial_snapshot.rules_text)
    )
    followup = _save_followup(paths, adapter, reaches_table=reaches_table)
    if json_enabled:
        _emit_json(
            _json_result_payload(
                "config_wizard",
                ok=True,
                changed=changed,
                reload_required=followup.reload_required,
                config=config.as_dict(),
                notices=[_json_localized_message(notice) for notice in outcome.persist_notices],
            )
        )
        return 0
    for notice in render_localized_messages(outcome.persist_notices, runtime):
        print(notice)
    if changed:
        print(_t(runtime, "wizard.command.saved", "Core configuration has been written."))
    else:
        print(_t(runtime, "common.already_applied", "Already applied."))
    _print_save_followup(runtime, followup)
    return 0


def cmd_rpfilter(args: argparse.Namespace, paths: Paths) -> int:
    runtime = build_runtime_i18n_for_paths(paths)
    json_enabled = getattr(args, "json", False)
    return _run_standard_config_update_command(
        paths,
        runtime,
        # `rpfilter set` spells loose_scoped with a hyphen; the menu passes the
        # config spelling, which this leaves unchanged.
        updates={"RP_FILTER_MODE": args.mode.replace("-", "_")},
        reason="rpfilter-set",
        check_category="rpfilter_check",
        update_category="rpfilter_update",
        followup_changed_keys={"RP_FILTER_MODE"},
        adapter=command_system_adapter(),
        json_enabled=json_enabled,
        check_only=getattr(args, "check", False),
    )


def cmd_rpfilter_status(args: argparse.Namespace, paths: Paths) -> int:
    runtime = build_runtime_i18n_for_paths(paths)
    config = _load_or_default_config(paths)
    adapter = command_system_adapter()
    report = collect_rp_filter_status(paths, config, adapter)
    if getattr(args, "json", False):
        _emit_json(
            _json_result_payload(
                "rpfilter_status",
                ok=True,
                rp_filter=_json_rpfilter_report_payload(report),
                control_plane=_json_control_plane_payload(paths, adapter=adapter),
            )
        )
        return 0
    for line in format_rp_filter_status_lines(report, translate=lambda key, default: runtime_template(runtime, key, default)):
        print(line)
    return 0


def cmd_conntrack_status(args: argparse.Namespace, paths: Paths) -> int:
    runtime = build_runtime_i18n_for_paths(paths)
    config = _load_or_default_config(paths)
    adapter = command_system_adapter()
    report = collect_conntrack_status(paths, config, adapter)
    if getattr(args, "json", False):
        _emit_json(
            _json_result_payload(
                "conntrack_status",
                ok=True,
                conntrack=_json_conntrack_report_payload(report),
                control_plane=_json_control_plane_payload(paths, adapter=adapter),
            )
        )
        return 0
    for line in format_conntrack_status_lines(report, translate=lambda key, default: runtime_template(runtime, key, default)):
        print(line)
    return 0


def cmd_conntrack_profile(args: argparse.Namespace, paths: Paths) -> int:
    runtime = build_runtime_i18n_for_paths(paths)
    return _run_standard_config_update_command(
        paths,
        runtime,
        updates={
            "CONNTRACK_MODE": args.profile,
            "CONNTRACK_TARGET_MAX": "",
        },
        reason="conntrack-set",
        check_category="conntrack_check",
        update_category="conntrack_update",
        followup_changed_keys={"CONNTRACK_MODE", "CONNTRACK_TARGET_MAX"},
        adapter=command_system_adapter(),
        json_enabled=getattr(args, "json", False),
        check_only=getattr(args, "check", False),
    )


def cmd_conntrack_set(args: argparse.Namespace, paths: Paths) -> int:
    runtime = build_runtime_i18n_for_paths(paths)
    return _run_standard_config_update_command(
        paths,
        runtime,
        updates={
            "CONNTRACK_MODE": "custom",
            "CONNTRACK_TARGET_MAX": str(args.max_value),
        },
        reason="conntrack-set",
        check_category="conntrack_check",
        update_category="conntrack_update",
        followup_changed_keys={"CONNTRACK_MODE", "CONNTRACK_TARGET_MAX"},
        adapter=command_system_adapter(),
        json_enabled=getattr(args, "json", False),
        check_only=getattr(args, "check", False),
    )


def cmd_conntrack_system(args: argparse.Namespace, paths: Paths) -> int:
    runtime = build_runtime_i18n_for_paths(paths)
    return _run_standard_config_update_command(
        paths,
        runtime,
        updates={
            "CONNTRACK_MODE": "system",
            "CONNTRACK_TARGET_MAX": "",
        },
        reason="conntrack-set",
        check_category="conntrack_check",
        update_category="conntrack_update",
        followup_changed_keys={"CONNTRACK_MODE", "CONNTRACK_TARGET_MAX"},
        adapter=command_system_adapter(),
        json_enabled=getattr(args, "json", False),
        check_only=getattr(args, "check", False),
    )
