"""Rule, runtime, diagnostic, version and update-query commands, with their
JSON and text output.
"""

from __future__ import annotations

import argparse
import sys
from typing import Any, Callable, Iterable, Mapping, Optional, Sequence

from .config import external_interface, listen_addresses, parse_csv
from .control_tx import inspect_control_plane_status
from .locks import control_lock
from .doctor import format_doctor_result_lines, run_doctor, summarize_doctor_results
from .exceptions import ApplyError, RulesValidationError
from .i18n import (
    RuntimeI18N,
    build_runtime_i18n_for_paths,
    render_localized_messages,
    runtime_template,
    runtime_translate as _t,
)
from .models import CanonicalConfig, DoctorResult, LocalizedMessage, Paths, RulesFile, UpdateState
from .rules import (
    add_backend,
    add_port_rule,
    exposure_summary_lines,
    load_rules,
    parse_listen_spec,
    prune_port_rules,
    remove_backend,
    remove_port_rule,
    validate_backend_ip,
    validate_backend_name,
)
from .runtime_binding import listener_conflicts
from .update import check_for_updates, load_update_settings, read_update_state
from .version import __version__
from .cli_protocol import (
    EXIT_CODE_APPLY,
    _emit_json,
    _json_result_payload,
    _jsonable,
)
from .cli_state import (
    _apply_rules_mutation,
    _artifacts_would_change,
    _load_or_default_config,
    command_system_adapter,
    _plan_rules_mutation,
    _save_followup,
)
from .cli_service import (
    _apply_desired_runtime,
    _reload_dropping_connections,
    _missing_listen_ips,
    _render_as_loaded,
    _service_start_result,
    _service_stop_result,
)
from .cli_views import (
    _format_epoch_text,
    _json_check_payload,
    _json_control_plane_payload,
    _json_rules_payload,
    _print_check_result,
    _print_save_result,
    _update_banner_text,
    _update_check_status_text,
)


# What a command adds to the standard rules output: given whether this is a
# check, the extra JSON fields and the extra text lines.
RulesReportExtra = Callable[[bool], tuple[Mapping[str, Any], Sequence[str]]]


def _run_standard_rules_mutation_command(
    paths: Paths,
    runtime: RuntimeI18N,
    *,
    mutate: Callable[[RulesFile], RulesFile],
    reason: str,
    source: str = "cli",
    json_enabled: bool = False,
    check_only: bool = False,
    extra: Optional[RulesReportExtra] = None,
) -> int:
    if check_only:
        with control_lock(paths) as lock:
            config, rules, artifacts = _plan_rules_mutation(lock, mutate=mutate)
        changed = _artifacts_would_change(artifacts)
        extra_fields, extra_lines = extra(True) if extra is not None else ({}, ())
        if json_enabled:
            # No reload_required here: nothing was saved, and the current
            # sync state is already in control_plane.
            payload = _json_check_payload(
                category="rules_check",
                config=config,
                would_change=changed,
                artifacts=artifacts,
                rules=rules,
                paths=paths,
            )
            payload.update(extra_fields)
            _emit_json(payload)
            return 0
        for line in extra_lines:
            print(line)
        _print_check_result(runtime, would_change=changed)
        return 0
    config, rules, artifacts, changed, reaches_table = _apply_rules_mutation(
        paths,
        source=source,
        reason=reason,
        mutate=mutate,
    )
    followup = _save_followup(paths, command_system_adapter(), reaches_table=reaches_table)
    extra_fields, extra_lines = extra(False) if extra is not None else ({}, ())
    if json_enabled:
        payload = _json_rules_update_payload(
            category="rules_update",
            config=config,
            rules=rules,
            changed=changed,
            artifacts=artifacts,
            reload_required=followup.reload_required,
        )
        payload.update(extra_fields)
        _emit_json(payload)
        return 0
    for line in extra_lines:
        print(line)
    _print_save_result(runtime, changed=changed, followup=followup)
    return 0


def _json_doctor_result(result: DoctorResult) -> dict[str, Any]:
    def render(method: Callable[[], str], fallback: str) -> str:
        try:
            return method()
        except (KeyError, IndexError, ValueError):
            # A third-party or test-produced DoctorResult may name a catalog
            # template without supplying all of its placeholders. Keep the
            # JSON contract usable and preserve the result's raw text.
            return fallback

    return {
        "level": result.level,
        "summary_key": result.summary_key,
        "summary": render(result.render_summary, result.summary),
        "detail_key": result.detail_key,
        "detail": render(result.render_detail, result.detail),
        "hint_key": result.hint_key,
        "hint": render(result.render_hint, result.hint),
        "values": _jsonable(result.values),
    }


def _json_list_payload(config: CanonicalConfig, rules: RulesFile, *, paths: Optional[Paths] = None) -> dict[str, Any]:
    return _json_result_payload(
        "state_summary",
        ok=True,
        summary={
            "external_interface": external_interface(config),
            # Empty in the dynamic listen mode, which has no address list.
            "listen_ips": list(listen_addresses(config) or ()),
            "lan_nets": parse_csv(config["LAN_NETS"], kind="cidr"),
            "listen_mode": "dynamic" if listen_addresses(config) is None else "static",
            # Given in both modes; the fixed mode keeps it but does not use it.
            "hairpin_exclude_nets": parse_csv(config["HAIRPIN_EXCLUDE_NETS"], kind="cidr", allow_empty=True),
        },
        rules=_json_rules_payload(rules),
        control_plane=_json_control_plane_payload(paths, adapter=command_system_adapter()) if paths is not None else None,
    )


def _json_doctor_payload(results: list[DoctorResult], *, exit_code: int) -> dict[str, Any]:
    fail_count = sum(1 for result in results if result.level == "fail")
    warn_count = sum(1 for result in results if result.level == "warn")
    pass_count = sum(1 for result in results if result.level == "pass")
    return _json_result_payload(
        "doctor_report",
        ok=exit_code == 0,
        summary={
            "text": summarize_doctor_results(results),
            "exit_code": exit_code,
            "pass": pass_count,
            "warn": warn_count,
            "fail": fail_count,
        },
        results=[_json_doctor_result(result) for result in results],
    )


def _json_reload_payload(result: Mapping[str, object]) -> dict[str, Any]:
    return _json_result_payload(
        "reload",
        ok=True,
        sync_status=result["sync_status"],
        sync_reason=result["sync_reason"],
        missing_listen_ips=result["missing_listen_ips"],
        listen_local_check=result["listen_local_check"],
    )


def _json_service_action_payload(category: str, result: Mapping[str, object]) -> dict[str, Any]:
    return _json_result_payload(
        category,
        ok=True,
        changed=result["changed"],
        service_active=result["service_active"],
        sync_status=result["sync_status"],
        sync_reason=result["sync_reason"],
    )


def _json_update_state_payload(paths: Paths, state: UpdateState, *, include_settings: bool = True) -> dict[str, Any]:
    payload = _json_result_payload(
        "update_status",
        ok=not bool(state.error_code),
        current_version=state.current_version or __version__,
        checked_at_epoch=state.checked_at_epoch,
        source=state.source,
        repo_status=state.repo_status,
        latest_version=state.latest_version,
        latest_tag=state.latest_tag,
        published_at=state.published_at,
        release_notes_url=state.release_notes_url,
        update_available=state.update_available,
        error_code=state.error_code,
        error_message=state.error_message,
        control_plane=_json_control_plane_payload(paths, adapter=command_system_adapter()),
    )
    if include_settings:
        settings = load_update_settings(paths)
        payload["automatic_checks_enabled"] = settings.auto_enabled
        payload["fallback_url"] = settings.fallback_url
    return payload


def _json_rules_update_payload(
    *,
    category: str = "rules_update",
    config: CanonicalConfig,
    rules: RulesFile,
    changed: bool,
    artifacts: Mapping[str, Mapping[str, Any]],
    reload_required: Optional[bool],
) -> dict[str, Any]:
    return _json_result_payload(
        category,
        ok=True,
        changed=changed,
        reload_required=reload_required,
        config=config.as_dict() if hasattr(config, "as_dict") else config,
        rules=_json_rules_payload(rules),
        artifacts=artifacts,
    )


def cmd_version(args: argparse.Namespace) -> int:
    if getattr(args, "json", False):
        _emit_json(_json_result_payload("version", ok=True, version=__version__))
        return 0
    print(__version__)
    return 0


def cmd_update_status(args: argparse.Namespace, paths: Paths) -> int:
    runtime = build_runtime_i18n_for_paths(paths)
    state = read_update_state(paths)
    if getattr(args, "json", False):
        _emit_json(_json_update_state_payload(paths, state))
        return 0
    _print_update_status(runtime, paths, state)
    return 0


def cmd_update_check(args: argparse.Namespace, paths: Paths) -> int:
    runtime = build_runtime_i18n_for_paths(paths)
    automatic = bool(getattr(args, "auto", False))
    quiet = bool(getattr(args, "quiet", False))
    state = check_for_updates(paths, automatic=automatic, raise_on_error=not automatic and not quiet)
    if getattr(args, "json", False):
        payload = _json_update_state_payload(paths, state)
        payload["result"]["category"] = "update_check"
        payload["result"]["code"] = "check"
        _emit_json(payload)
        return 0 if not state.error_code else EXIT_CODE_APPLY
    if quiet:
        return 0
    _print_update_status(runtime, paths, state)
    return 0


def _listen_text(config: CanonicalConfig, runtime: RuntimeI18N) -> str:
    """LISTEN_IPS as saved; in the dynamic listen mode with the addresses the interface has now, when they can be read."""
    if listen_addresses(config) is not None:
        return config["LISTEN_IPS"]
    interface = external_interface(config)
    try:
        current = command_system_adapter().global_ipv4s(interface)
    except ApplyError:
        current = ()
    if current:
        return _t(runtime, "list.listen_dynamic_now", "dynamic (now on {interface}: {addresses})",
                  interface=interface, addresses=", ".join(current))
    return _t(runtime, "list.listen_dynamic", "dynamic (follows the addresses on {interface})", interface=interface)


def cmd_list(args: argparse.Namespace, paths: Paths) -> int:
    json_enabled = getattr(args, "json", False)
    if not json_enabled:
        runtime = build_runtime_i18n_for_paths(paths)
    config = _load_or_default_config(paths)
    rules = load_rules(paths.rules_conf)
    if json_enabled:
        _emit_json(_json_list_payload(config, rules, paths=paths))
        return 0
    print(_t(runtime, "list.title", "LOHA summary"))
    print(f"  {_t(runtime, 'list.external_interface', 'External interface')}: {external_interface(config)}")
    print(f"  {_t(runtime, 'list.listen_ips', 'External IPv4 addresses used for exposure')}: {_listen_text(config, runtime)}")
    print(f"  {_t(runtime, 'list.lan_nets', 'Internal networks')}: {config['LAN_NETS']}")
    if listen_addresses(config) is None:
        print(f"  {_t(runtime, 'list.hairpin_exclude_nets', 'Networks excluded from hairpin')}: "
              f"{config['HAIRPIN_EXCLUDE_NETS'] or _t(runtime, 'list.none', '(none)')}")
    print(_t(runtime, "list.backends", "Backends"))
    if rules.backends:
        for backend in rules.backends:
            print(f"  {backend.name} -> {backend.ip}")
    else:
        print(f"  {_t(runtime, 'list.none', '(none)')}")
    print(_t(runtime, "list.ports", "Ports"))
    if rules.ports:
        for record in rules.ports:
            print(
                f"  {record.proto} {record.listen_text} -> {record.destination}:{record.destination_port.canonical}"
            )
    else:
        print(f"  {_t(runtime, 'list.none', '(none)')}")
    print(_t(runtime, "list.exposure", "Open ports by listen address"))
    for line in exposure_summary_lines(
        rules,
        listen_addresses(config),
        external_interface(config),
        translate=lambda key, default: runtime_template(runtime, key, default),
    ):
        print(f"  {line}")
    return 0


def cmd_backend_add(args: argparse.Namespace, paths: Paths) -> int:
    runtime = build_runtime_i18n_for_paths(paths)
    # Adding an existing name is how its address is changed, so the old
    # address is reported rather than refused. The saved spellings are
    # compared, so "web" finds WEB.
    name = ip = ""
    previous: Optional[str] = None

    def _mutation(current: RulesFile) -> RulesFile:
        nonlocal name, ip, previous
        name, ip = validate_backend_name(args.name), validate_backend_ip(args.ip)
        previous = current.backend_map().get(name)
        return add_backend(current, name, ip)

    def _report(check: bool) -> tuple[Mapping[str, Any], Sequence[str]]:
        lines: list[str] = []
        if previous is not None and previous != ip:
            key, default = (
                ("rules.backend.would_change", "Backend {name} would change from {old} to {new}.")
                if check
                else ("rules.backend.changed", "Backend {name} changed from {old} to {new}.")
            )
            lines.append(_t(runtime, key, default, name=name, old=previous, new=ip))
        return {"previous": previous}, lines

    return _run_standard_rules_mutation_command(
        paths,
        runtime,
        reason="backend-add",
        mutate=_mutation,
        json_enabled=getattr(args, "json", False),
        check_only=getattr(args, "check", False),
        extra=_report,
    )


def cmd_backend_rm(args: argparse.Namespace, paths: Paths) -> int:
    runtime = build_runtime_i18n_for_paths(paths)
    return _run_standard_rules_mutation_command(
        paths,
        runtime,
        reason="backend-rm",
        mutate=lambda current: remove_backend(current, args.name),
        json_enabled=getattr(args, "json", False),
        check_only=getattr(args, "check", False),
    )


def cmd_port_add(args: argparse.Namespace, paths: Paths) -> int:
    runtime = build_runtime_i18n_for_paths(paths)
    adapter = command_system_adapter()
    # Read before the mutation takes the control lock; the check only advises.
    config = None if args.force else _load_or_default_config(paths, adapter=adapter)

    def _mutation(current: RulesFile) -> RulesFile:
        if config is not None:
            listen_ip, listen = parse_listen_spec(args.orig_port_spec, allow_plus=True)
            conflicts = listener_conflicts(config, adapter, [(args.proto, listen_ip, listen)])
            if conflicts is None:
                raise RulesValidationError("listener_scan_unavailable")
            if conflicts:
                raise RulesValidationError(
                    "listener_conflict", proto=args.proto.lower(), ports=",".join(str(port) for _proto, port in conflicts)
                )
        return add_port_rule(
            current,
            args.proto,
            args.orig_port_spec,
            args.dest_addr,
            args.dest_port_spec,
        )

    return _run_standard_rules_mutation_command(
        paths,
        runtime,
        reason="port-add",
        mutate=_mutation,
        json_enabled=getattr(args, "json", False),
        check_only=getattr(args, "check", False),
    )


def cmd_port_rm(args: argparse.Namespace, paths: Paths) -> int:
    runtime = build_runtime_i18n_for_paths(paths)
    return _run_standard_rules_mutation_command(
        paths,
        runtime,
        reason="port-rm",
        mutate=lambda current: remove_port_rule(current, args.proto, args.orig_port_spec),
        json_enabled=getattr(args, "json", False),
        check_only=getattr(args, "check", False),
    )


def cmd_port_prune(args: argparse.Namespace, paths: Paths) -> int:
    runtime = build_runtime_i18n_for_paths(paths)
    return _run_standard_rules_mutation_command(
        paths,
        runtime,
        reason="port-prune",
        mutate=lambda current: prune_port_rules(
            current,
            destination=args.dest,
            proto=args.proto,
            range_spec=args.range,
        ),
        json_enabled=getattr(args, "json", False),
        check_only=getattr(args, "check", False),
    )


def _print_warnings(messages: Iterable[LocalizedMessage], runtime: RuntimeI18N) -> None:
    for line in render_localized_messages(messages, runtime):
        print(line, file=sys.stderr)


def cmd_reload(args: argparse.Namespace, paths: Paths) -> int:
    runtime = build_runtime_i18n_for_paths(paths)
    adapter = command_system_adapter()
    connections = None
    if getattr(args, "drop_connections", False):
        message, connections = _reload_dropping_connections(paths, adapter=adapter, runtime=runtime)
    else:
        message = _apply_desired_runtime(paths, runtime=runtime, adapter=adapter)
    status = inspect_control_plane_status(paths, adapter=adapter)
    missing, warnings = _missing_listen_ips(paths, adapter, status.listen_local_check)
    result = {
        "message": message,
        "sync_status": status.sync_status,
        "sync_reason": status.sync_reason,
        "missing_listen_ips": missing,
        "listen_local_check": status.listen_local_check,
        "warnings": warnings,
    }
    if getattr(args, "json", False):
        payload = _json_reload_payload(result)
        if connections is not None:
            payload["connections"] = connections
        _emit_json(payload)
        return 0
    print(result["message"])
    _print_warnings(warnings, runtime)
    if connections is not None:
        print(
            _t(
                runtime,
                "reload.drop_connections.done",
                "Dropped {deleted} connections of {revoked} removed mappings",
                deleted=connections["deleted"],
                revoked=connections["revoked_mappings"],
            )
        )
    return 0


def cmd_start(args: argparse.Namespace, paths: Paths) -> int:
    runtime = build_runtime_i18n_for_paths(paths)
    result = _service_start_result(paths, runtime=runtime)
    if getattr(args, "json", False):
        payload = _json_service_action_payload("start", result)
        payload["missing_listen_ips"] = result["missing_listen_ips"]
        payload["listen_local_check"] = result["listen_local_check"]
        _emit_json(payload)
        return 0
    print(result["message"])
    _print_warnings(result["warnings"], runtime)
    return 0


def cmd_stop(args: argparse.Namespace, paths: Paths) -> int:
    runtime = build_runtime_i18n_for_paths(paths)
    result = _service_stop_result(paths, runtime=runtime)
    if getattr(args, "json", False):
        _emit_json(_json_service_action_payload("stop", result))
        return 0
    print(result["message"])
    if result["changed"]:
        # Stop does not turn forwarding off: other software may depend on it.
        print(
            _t(
                runtime,
                "service.command.stop_protection_removed",
                "WARNING: LOHA's forward protection is removed, and net.ipv4.ip_forward is left as it is: "
                "if it is 1, this host now forwards without LOHA's filtering. "
                'See "Host Firewall Fallback When LOHA Is Stopped" in the manual.',
            ),
            file=sys.stderr,
        )
    return 0


def cmd_doctor(args: argparse.Namespace, paths: Paths) -> int:
    runtime = build_runtime_i18n_for_paths(paths)
    results = run_doctor(paths=paths, adapter=command_system_adapter())
    exit_code = 0
    for result in results:
        if result.level == "fail":
            exit_code = 1
    if getattr(args, "json", False):
        _emit_json(_json_doctor_payload(results, exit_code=exit_code))
        return exit_code
    for result in results:
        for line in format_doctor_result_lines(result, translate=lambda key, default: runtime_template(runtime, key, default)):
            print(line)
    print(summarize_doctor_results(results, translate=lambda key, default: runtime_template(runtime, key, default)))
    return exit_code


def _print_update_status(runtime: RuntimeI18N, paths: Paths, state: UpdateState) -> None:
    settings = load_update_settings(paths)
    print(_t(runtime, "update.status.current_version", "Current version: {version}", version=state.current_version or __version__))
    print(
        _t(
            runtime,
            "update.status.auto",
            "Automatic update checks: {status}",
            status=_update_check_status_text(paths, runtime),
        )
    )
    print(
        _t(
            runtime,
            "update.status.last_checked",
            "Last checked: {value}",
            value=_format_epoch_text(state.checked_at_epoch, runtime),
        )
    )
    if settings.fallback_url:
        print(
            _t(
                runtime,
                "update.status.fallback",
                "Fallback metadata URL: {url}",
                url=settings.fallback_url,
            )
        )
    if state.source:
        print(_t(runtime, "update.status.source", "Last source: {source}", source=state.source))
    if state.repo_status and state.repo_status != "unknown":
        print(
            _t(
                runtime,
                "update.status.repo_status",
                "GitHub repository status: {status}",
                status=state.repo_status,
            )
        )
    if state.error_code:
        print(_t(runtime, "update.status.error", "Last check error: {message}", message=state.error_message))
        return
    if state.update_available:
        print(_update_banner_text(runtime, state))
        if state.published_at:
            print(
                _t(
                    runtime,
                    "update.status.published_at",
                    "Published at: {value}",
                    value=state.published_at,
                )
            )
        if state.release_notes_url:
            print(
                _t(
                    runtime,
                    "update.status.release_notes",
                    "Release notes: {url}",
                    url=state.release_notes_url,
                )
            )
        return
    if state.checked_at_epoch > 0:
        print(_t(runtime, "update.status.up_to_date", "Current version is up to date."))
    else:
        print(_t(runtime, "update.status.never_checked", "No cached update check is available yet."))


def cmd_rules_render(args: argparse.Namespace, paths: Paths) -> int:
    rendered, notes = _render_as_loaded(paths, command_system_adapter())
    if getattr(args, "json", False):
        # control_plane.listen_local_check is null when the note applies.
        _emit_json(
            _json_result_payload(
                "rules_render",
                ok=True,
                ruleset=rendered.full_ruleset,
                control_plane=_json_control_plane_payload(paths, adapter=command_system_adapter()),
            )
        )
        return 0
    sys.stdout.write(rendered.full_ruleset)
    # On stderr, so the rules on stdout stay a file nft can load.
    _print_warnings(notes, build_runtime_i18n_for_paths(paths))
    return 0
