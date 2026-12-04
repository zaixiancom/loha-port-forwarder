"""Output pieces several CLI commands and menus share: control-plane JSON,
check-mode results, rule JSON, rp_filter and
conntrack reports, and short status phrases.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Iterable, Mapping, Optional

from .config import LISTEN_DYNAMIC, listen_addresses
from .control_tx import inspect_control_plane_status
from .exceptions import LohaError
from .history import history_enabled
from .i18n import RuntimeI18N, runtime_template, runtime_translate as _t
from .models import (
    CanonicalConfig,
    ConntrackStatusReport,
    LocalizedMessage,
    Paths,
    PortSpec,
    RPFilterStatusReport,
    RulesFile,
    UpdateState,
)
from .rules import exposure_by_listen_ip, load_rules
from .system import SystemAdapter
from .conntrack_status import (
    collect_conntrack_status,
    describe_conntrack_runtime,
    format_conntrack_status_lines,
)
from .rp_filter_status import (
    collect_rp_filter_status,
    describe_rp_filter_runtime,
    describe_rp_filter_source,
    format_rp_filter_status_lines,
)
from .update import load_update_settings
from .version import __version__
from .cli_protocol import (
    _json_localized_message,
    _json_result_payload,
    _jsonable,
    _localized_exception_message,
)
from .cli_service import _missing_listen_ips
from .cli_state import SaveFollowup, _load_or_default_config, command_system_adapter


def _check_message(runtime: RuntimeI18N, *, would_change: bool) -> str:
    if would_change:
        return _t(
            runtime,
            "common.check.would_change",
            "Check mode: changes would be applied, but nothing was written.",
        )
    return _t(
        runtime,
        "common.check.no_change",
        "Check mode: no changes would be needed.",
    )


def _print_check_result(runtime: RuntimeI18N, *, would_change: bool) -> None:
    print(_check_message(runtime, would_change=would_change))


def _print_save_followup(runtime: RuntimeI18N, followup: SaveFollowup) -> None:
    # Also when it is unknown (None): a needless reload is harmless, a missed one is not.
    if followup.reload_required is not False:
        print(_t(runtime, "mutation.reload_hint", "Run `sudo loha reload` to apply it."))
    elif followup.service_stopped:
        print(
            _t(
                runtime,
                "mutation.service_stopped",
                "The LOHA service is not running; the change takes effect when it next starts.",
            )
        )


def _print_save_result(runtime: RuntimeI18N, *, changed: bool, followup: SaveFollowup) -> None:
    if changed:
        print(_t(runtime, "mutation.saved", "Saved."))
    else:
        print(_t(runtime, "mutation.unchanged", "No change: the saved files already hold this."))
    _print_save_followup(runtime, followup)


def _json_port_spec(spec: PortSpec) -> dict[str, Any]:
    return {
        "start": spec.start,
        "end": spec.end,
        "length": spec.length,
        "is_range": spec.is_range,
        "canonical": spec.canonical,
    }


def _json_rules_payload(rules: RulesFile) -> dict[str, Any]:
    return {
        "backends": [
            {
                "name": backend.name,
                "ip": backend.ip,
            }
            for backend in rules.backends
        ],
        "ports": [
            {
                "proto": record.proto,
                "listen_ip": record.listen_ip,
                "listen": _json_port_spec(record.listen),
                "destination": record.destination,
                "destination_port": _json_port_spec(record.destination_port),
            }
            for record in rules.ports
        ],
    }


def _json_rpfilter_report_payload(report: RPFilterStatusReport) -> dict[str, Any]:
    payload: dict[str, Any] = _jsonable(report)
    payload["source_description"] = describe_rp_filter_source(report)
    payload["runtime_description"] = describe_rp_filter_runtime(report)
    return payload


def _json_conntrack_report_payload(report: ConntrackStatusReport) -> dict[str, Any]:
    payload: dict[str, Any] = _jsonable(report)
    payload["runtime_description"] = describe_conntrack_runtime(report)
    return payload


def _json_control_plane_payload(paths: Paths, *, adapter: SystemAdapter) -> dict[str, Any]:
    """The control_plane field: the same live status query as `config show`.

    Without an adapter the query can only fail closed, as adapter_unavailable,
    so every JSON document must observe the system to report a synced runtime.
    """
    status = inspect_control_plane_status(paths, adapter=adapter)
    return {
        "sync_status": status.sync_status,
        "sync_reason": status.sync_reason,
        "exposed_ports": _json_exposed_ports(paths),
        "missing_listen_ips": _missing_listen_ips(paths, adapter, status.listen_local_check)[0],
        "listen_local_check": status.listen_local_check,
    }


def _json_exposed_ports(paths: Paths) -> Optional[dict[str, list[str]]]:
    """Each listen address and the ports it opens under the desired rules, or None.

    The dynamic listen mode has no addresses to key by; its one entry is keyed ``dynamic``.
    None when the saved state cannot be read or parsed, or the lock is not
    acquired in time, so that this auxiliary field never turns the result of
    the command it accompanies into a failure.
    """
    try:
        config = _load_or_default_config(paths)
        rules = load_rules(paths.rules_conf)
    except (LohaError, OSError, UnicodeDecodeError):
        return None
    return {
        address or LISTEN_DYNAMIC: ports for address, ports in exposure_by_listen_ip(rules, listen_addresses(config))
    }


def _json_control_plane_payload_if_available(paths: Optional[Paths]) -> Optional[dict[str, Any]]:
    if paths is None:
        return None
    try:
        return _json_control_plane_payload(paths, adapter=command_system_adapter())
    except Exception:
        return None


def _json_check_payload(
    *,
    category: str = "config_check",
    config: CanonicalConfig,
    would_change: bool,
    artifacts: Mapping[str, Mapping[str, Any]],
    actions: Optional[Mapping[str, bool]] = None,
    notices: Iterable[LocalizedMessage] = (),
    warnings: Iterable[LocalizedMessage] = (),
    changed_keys: Iterable[str] = (),
    rules: Optional[RulesFile] = None,
    paths: Optional[Paths] = None,
) -> dict[str, Any]:
    payload = _json_result_payload(
        category,
        ok=True,
        check=True,
        would_change=would_change,
        config=config.as_dict() if hasattr(config, "as_dict") else config,
        artifacts=artifacts,
        actions=actions or {},
        changed_keys=sorted(changed_keys),
        notices=[_json_localized_message(message) for message in notices],
        warnings=[_json_localized_message(message) for message in warnings],
    )
    if rules is not None:
        payload["rules"] = _json_rules_payload(rules)
    if paths is not None:
        payload["control_plane"] = _json_control_plane_payload(paths, adapter=command_system_adapter())
    if not payload["warnings"]:
        payload.pop("warnings")
    return payload


def _print_config_command_invalid(runtime: RuntimeI18N, exc: Exception) -> None:
    print(_t(runtime, "config.command.invalid", "loha.conf is invalid for this command."))
    print(_t(runtime, "config.command.detail", "Detail: {message}", message=_localized_exception_message(runtime, exc)))


def _print_rpfilter_report(paths: Paths, config: CanonicalConfig, runtime: RuntimeI18N, *, adapter: Optional[SystemAdapter] = None) -> None:
    adapter = adapter or command_system_adapter()
    report = collect_rp_filter_status(paths, config, adapter)
    for line in format_rp_filter_status_lines(report, translate=lambda key, default: runtime_template(runtime, key, default)):
        print(line)


def _print_conntrack_report(paths: Paths, config: CanonicalConfig, runtime: RuntimeI18N, *, adapter: Optional[SystemAdapter] = None) -> None:
    adapter = adapter or command_system_adapter()
    report = collect_conntrack_status(paths, config, adapter)
    for line in format_conntrack_status_lines(report, translate=lambda key, default: runtime_template(runtime, key, default)):
        print(line)


def _history_status_text(paths: Paths, runtime: Optional[RuntimeI18N] = None) -> str:
    status = "enabled" if history_enabled(paths) else "disabled"
    if runtime is None:
        return status
    return _t(runtime, f"history.status.{status}", status)


def _update_check_status_text(paths: Paths, runtime: Optional[RuntimeI18N] = None) -> str:
    status = "enabled" if load_update_settings(paths).auto_enabled else "disabled"
    if runtime is None:
        return status
    return _t(runtime, f"history.status.{status}", status)


def _format_local_time(epoch: int) -> str:
    """Local time with its UTC offset, so history entries read unambiguously."""
    return datetime.fromtimestamp(epoch).astimezone().strftime("%Y-%m-%d %H:%M:%S %z")


def _format_epoch_text(epoch: int, runtime: Optional[RuntimeI18N] = None) -> str:
    if epoch <= 0:
        if runtime is None:
            return "never"
        return _t(runtime, "update.status.never", "never")
    return datetime.fromtimestamp(epoch).strftime("%Y-%m-%d %H:%M:%S")


def _update_banner_text(runtime: RuntimeI18N, state: UpdateState) -> str:
    return _t(
        runtime,
        "update.banner.available",
        "Update available: {current} -> {latest}",
        current=state.current_version or __version__,
        latest=state.latest_version,
    )
