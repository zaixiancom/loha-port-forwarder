"""The advanced-settings menus: rp_filter, conntrack, WAN-to-WAN forwarding,
TCP MSS clamping, counters, strict validation, history and updates.
"""

from __future__ import annotations

import argparse
from typing import Callable, Optional

from .config_view import build_runtime_integration_lines
from .exceptions import ConfigSyntaxError, ConfigValidationError
from .history import history_enabled
from .i18n import (
    RuntimeI18N,
    build_runtime_i18n_for_paths,
    runtime_template,
    runtime_translate as _t,
)
from .input_parsing import is_ascii_digits, read_answer
from .models import CanonicalConfig, ConntrackStatusReport, Paths, RPFilterStatusReport
from .system import SystemAdapter
from .conntrack_status import collect_conntrack_status, format_conntrack_status_lines
from .rp_filter_status import collect_rp_filter_status, format_rp_filter_status_lines
from .update import load_update_settings, read_update_state
from .cli_protocol import _localized_exception_message
from .cli_state import (
    _load_management_config_or_default,
    _load_or_default_config,
    command_system_adapter,
)
from .cli_prompts import (
    _counter_mode_text,
    _normalize_cidr_csv_text,
    _normalize_iface_csv_text,
    _print_status_option_menu,
    _prompt_history_apply,
    _prompt_positive_int,
    _prompt_submenu_choice,
    _prompt_validated_text,
    _run_menu_action,
    _toggle_status_text,
)
from .cli_views import _history_status_text, _update_banner_text, _update_check_status_text
from .cli_commands import cmd_update_check, cmd_update_status
from .cli_config_commands import (
    cmd_config_set,
    cmd_config_wizard,
    cmd_conntrack_profile,
    cmd_conntrack_set,
    cmd_conntrack_system,
    cmd_rpfilter,
    cmd_update_auto,
)
from .cli_history_commands import _print_history_listing, _run_rollback, cmd_config_history


def _build_advanced_status_lines(
    paths: Paths,
    runtime: RuntimeI18N,
    *,
    adapter: Optional[SystemAdapter] = None,
) -> tuple[str, ...]:
    adapter = adapter or command_system_adapter()
    lines = [
        _t(
            runtime,
            "history.menu.status",
            "Automatic snapshots: {status}",
            status=_history_status_text(paths, runtime),
        ),
        _t(
            runtime,
            "update.status.auto",
            "Automatic update checks: {status}",
            status=_update_check_status_text(paths, runtime),
        ),
    ]
    try:
        config, _notices = _load_management_config_or_default(
            paths,
            adapter=adapter,
        )
    except (ConfigSyntaxError, ConfigValidationError) as exc:
        lines.append(_t(runtime, "config.command.invalid", "loha.conf is invalid for this command."))
        lines.append(
            _t(
                runtime,
                "config.command.detail",
                "Detail: {message}",
                message=_localized_exception_message(runtime, exc),
            )
        )
        return tuple(lines)
    lines.extend(
        build_runtime_integration_lines(
            paths,
            config,
            adapter,
            translate=lambda key, default, **values: _t(runtime, key, default, **values),
            template=lambda key, default: runtime_template(runtime, key, default),
        )
    )
    return tuple(lines)


def _collect_rpfilter_report(paths: Paths, adapter: Optional[SystemAdapter] = None) -> RPFilterStatusReport:
    adapter = adapter or command_system_adapter()
    return collect_rp_filter_status(paths, _load_or_default_config(paths), adapter)


def _collect_conntrack_report(paths: Paths, adapter: Optional[SystemAdapter] = None) -> ConntrackStatusReport:
    adapter = adapter or command_system_adapter()
    return collect_conntrack_status(paths, _load_or_default_config(paths), adapter)


def _rpfilter_selection_is_applied(config: CanonicalConfig, report: RPFilterStatusReport, selected_mode: str) -> bool:
    return selected_mode == config["RP_FILTER_MODE"] and report.runtime_state in {"system", "match"}


def _conntrack_selection_is_applied(
    config: CanonicalConfig,
    report: ConntrackStatusReport,
    *,
    mode: str,
    target_max: str = "",
) -> bool:
    if config["CONNTRACK_MODE"] != mode:
        return False
    if mode == "custom":
        if config["CONNTRACK_TARGET_MAX"] != target_max:
            return False
    return report.runtime_state in {"system", "match"}


def _menu_rpfilter(paths: Paths, runtime: RuntimeI18N) -> None:
    adapter = command_system_adapter()
    options = {
        "1": ("system", "wizard.steps.rp_filter_mode.options.system", "Keep system defaults"),
        "2": ("loose_scoped", "wizard.steps.rp_filter_mode.options.loose_scoped", "Loose (managed interfaces only)"),
    }
    while True:
        config = _load_or_default_config(paths)
        report = _collect_rpfilter_report(paths, adapter)
        _print_status_option_menu(
            runtime,
            title_key="wizard.steps.rp_filter_mode.title",
            title_default="Advanced NAT Support (rp_filter)",
            description_key="wizard.steps.rp_filter_mode.description",
            description_default="Hairpin NAT and WAN-to-WAN forwarding may require a different rp_filter handling mode. Choose how LOHA should manage rp_filter.",
            status_lines=format_rp_filter_status_lines(
                report,
                translate=lambda key, default: runtime_template(runtime, key, default),
            ),
            options=options,
        )
        choice = _prompt_submenu_choice(runtime)
        if choice in {"", "0"}:
            return
        selected = options.get(choice)
        if selected is None:
            print(_t(runtime, "common.invalid_choice", "Invalid choice."))
            continue
        mode = selected[0]
        if _rpfilter_selection_is_applied(config, report, mode):
            print(_t(runtime, "common.already_applied", "Already applied."))
            continue
        _run_menu_action(runtime, cmd_rpfilter, argparse.Namespace(mode=mode), paths)


def _menu_conntrack(paths: Paths, runtime: RuntimeI18N) -> None:
    adapter = command_system_adapter()
    options = {
        "1": ("system", "wizard.steps.conntrack_mode.options.system", "Keep system defaults"),
        "2": ("conservative", "wizard.steps.conntrack_mode.options.conservative", "[Conservative] 65k concurrent connections (better for low-memory systems)"),
        "3": ("standard", "wizard.steps.conntrack_mode.options.standard", "[Standard] 262k concurrent connections (fits most deployments)"),
        "4": ("high", "wizard.steps.conntrack_mode.options.high", "[High] 1,048k concurrent connections (better for high-memory gateways)"),
        "5": ("custom", "wizard.steps.conntrack_mode.options.custom", "[Custom] Enter the maximum concurrent connections manually"),
    }
    while True:
        config = _load_or_default_config(paths)
        report = _collect_conntrack_report(paths, adapter)
        _print_status_option_menu(
            runtime,
            title_key="wizard.steps.conntrack_mode.title",
            title_default="Connection Capacity Tuning (conntrack)",
            description_key="wizard.steps.conntrack_mode.description",
            description_default="Choose how LOHA manages concurrent connection capacity and conntrack tuning.",
            status_lines=format_conntrack_status_lines(
                report,
                translate=lambda key, default: runtime_template(runtime, key, default),
            ),
            options=options,
        )
        choice = _prompt_submenu_choice(runtime)
        if choice in {"", "0"}:
            return
        selected = options.get(choice)
        if selected is None:
            print(_t(runtime, "common.invalid_choice", "Invalid choice."))
            continue
        mode = selected[0]
        if mode in {"system", "conservative", "standard", "high"}:
            if _conntrack_selection_is_applied(config, report, mode=mode):
                print(_t(runtime, "common.already_applied", "Already applied."))
                continue
            if mode == "system":
                _run_menu_action(runtime, cmd_conntrack_system, argparse.Namespace(), paths)
            else:
                _run_menu_action(
                    runtime,
                    cmd_conntrack_profile,
                    argparse.Namespace(profile=mode),
                    paths,
                )
        elif mode == "custom":
            max_value = _prompt_positive_int(
                runtime,
                "menu.conntrack.max_prompt",
                "Maximum concurrent connections",
                validation_key="CONNTRACK_TARGET_MAX",
                default_value=config["CONNTRACK_TARGET_MAX"],
                maximum=1048576,
            )
            if _conntrack_selection_is_applied(
                config,
                report,
                mode="custom",
                target_max=str(max_value),
            ):
                print(_t(runtime, "common.already_applied", "Already applied."))
                continue
            _run_menu_action(
                runtime,
                cmd_conntrack_set,
                argparse.Namespace(max_value=max_value),
                paths,
            )
        else:
            print(_t(runtime, "common.invalid_choice", "Invalid choice."))


def _run_standard_config_selection_menu(
    paths: Paths,
    runtime: RuntimeI18N,
    *,
    config_key: str,
    title_key: str,
    title_default: str,
    description_key: str,
    description_default: str,
    render_current_line: Callable[[RuntimeI18N, str], str],
    options: dict[str, tuple[str, str, str]],
) -> None:
    while True:
        config = _load_or_default_config(paths)
        print(_t(runtime, title_key, title_default))
        print(_t(runtime, description_key, description_default))
        print(render_current_line(runtime, config[config_key]))
        for token, (_value, key, default_text) in options.items():
            print(f" {token}. {_t(runtime, key, default_text)}")
        print(f" 0. {_t(runtime, 'common.back', 'Back')}")
        choice = _prompt_submenu_choice(runtime)
        if choice in {"", "0"}:
            return
        selected = options.get(choice)
        if selected is None:
            print(_t(runtime, "common.invalid_choice", "Invalid choice."))
            continue
        value = selected[0]
        _menu_apply_config_value(paths, runtime, config, key=config_key, value=value)


def _menu_apply_config_value(
    paths: Paths,
    runtime: RuntimeI18N,
    config: CanonicalConfig,
    *,
    key: str,
    value: str,
) -> bool:
    if config[key] == value:
        print(_t(runtime, "common.already_applied", "Already applied."))
        return False
    _run_menu_action(
        runtime,
        cmd_config_set,
        argparse.Namespace(key=key, value=value),
        paths,
    )
    return True


def _menu_wan_to_wan(paths: Paths, runtime: RuntimeI18N) -> None:
    _run_standard_config_selection_menu(
        paths,
        runtime,
        config_key="ENABLE_WAN_TO_WAN",
        title_key="wizard.steps.enable_wan_to_wan.title",
        title_default="Allow WAN-to-WAN Forwarding",
        description_key="wizard.steps.enable_wan_to_wan.description",
        description_default="Enable this only when external clients must use port forwarding on this gateway's exposure address to reach services on other external hosts. Most deployments can leave this disabled.",
        render_current_line=lambda runtime_value, current: _t(
            runtime_value,
            "menu.setting.current_status",
            "Current status: {status}",
            status=_toggle_status_text(runtime_value, current),
        ),
        options={
            "1": ("on", "wizard.steps.enable_wan_to_wan.options.on", "Enable"),
            "2": ("off", "wizard.steps.enable_wan_to_wan.options.off", "Disable"),
        },
    )


def _menu_tcpmss_clamp(paths: Paths, runtime: RuntimeI18N) -> None:
    _run_standard_config_selection_menu(
        paths,
        runtime,
        config_key="ENABLE_TCPMSS_CLAMP",
        title_key="wizard.steps.enable_tcpmss_clamp.title",
        title_default="Automatic TCP MSS Adjustment",
        description_key="wizard.steps.enable_tcpmss_clamp.description",
        description_default="Enable this when PMTU black holes are a risk; LOHA will adjust WAN egress TCP MSS to avoid stalled connections.",
        render_current_line=lambda runtime_value, current: _t(
            runtime_value,
            "menu.setting.current_status",
            "Current status: {status}",
            status=_toggle_status_text(runtime_value, current),
        ),
        options={
            "1": ("on", "wizard.steps.enable_tcpmss_clamp.options.on", "Enable"),
            "2": ("off", "wizard.steps.enable_tcpmss_clamp.options.off", "Disable"),
        },
    )


def _menu_counter_mode(paths: Paths, runtime: RuntimeI18N) -> None:
    _run_standard_config_selection_menu(
        paths,
        runtime,
        config_key="COUNTER_MODE",
        title_key="wizard.steps.counter_mode.title",
        title_default="Rule Counters",
        description_key="wizard.steps.counter_mode.description",
        description_default="Choose how many nft rule counters to keep for troubleshooting and traffic observation.",
        render_current_line=lambda runtime_value, current: _t(
            runtime_value,
            "menu.setting.current_value",
            "Current setting: {value}",
            value=_counter_mode_text(runtime_value, current),
        ),
        options={
            "1": ("off", "wizard.steps.counter_mode.options.off", "Off"),
            "2": ("minimal", "wizard.steps.counter_mode.options.minimal", "Minimal (important rules only)"),
            "3": ("all", "wizard.steps.counter_mode.options.all", "All rules"),
        },
    )


def _menu_strict_validation(paths: Paths, runtime: RuntimeI18N) -> None:
    while True:
        config = _load_or_default_config(paths)
        print(_t(runtime, "wizard.steps.enable_strict_validation.title", "Strict Internal Source Validation"))
        print(
            _t(
                runtime,
                "wizard.steps.enable_strict_validation.description",
                "Drop internal traffic early when its source address does not match the expected trusted networks. Enable this only when you know which interfaces and IPv4 CIDRs should be trusted.",
            )
        )
        print(
            _t(
                runtime,
                "menu.setting.current_status",
                "Current status: {status}",
                status=_toggle_status_text(runtime, config["ENABLE_STRICT_LAN_VALIDATION"]),
            )
        )
        print(
            f"{_t(runtime, 'wizard.summary.fields.internal_ifs', 'Interfaces to validate')}: "
            f"{config['INTERNAL_IFS'] or _t(runtime, 'list.none', '(none)')}"
        )
        print(
            f"{_t(runtime, 'wizard.summary.fields.trusted_internal_nets', 'Trusted source networks')}: "
            f"{config['TRUSTED_INTERNAL_NETS'] or _t(runtime, 'list.none', '(none)')}"
        )
        print(f" 1. {_t(runtime, 'wizard.steps.enable_strict_validation.options.on', 'Enable')}")
        print(f" 2. {_t(runtime, 'wizard.steps.enable_strict_validation.options.off', 'Disable')}")
        print(f" 3. {_t(runtime, 'wizard.steps.internal_ifs.title', 'Interfaces to Validate')}")
        print(f" 4. {_t(runtime, 'wizard.steps.trusted_internal_nets.title', 'Trusted Source Networks')}")
        print(f" 0. {_t(runtime, 'common.back', 'Back')}")
        choice = _prompt_submenu_choice(runtime)
        if choice in {"", "0"}:
            return
        if choice in {"1", "2"}:
            selected = "on" if choice == "1" else "off"
            _menu_apply_config_value(
                paths,
                runtime,
                config,
                key="ENABLE_STRICT_LAN_VALIDATION",
                value=selected,
            )
            continue
        if choice == "3":
            value = _prompt_validated_text(
                runtime,
                "wizard.steps.internal_ifs.title",
                "Interfaces to Validate",
                default_value=config["INTERNAL_IFS"] or config["LAN_IFS"],
                validator=_normalize_iface_csv_text,
            )
            _menu_apply_config_value(
                paths,
                runtime,
                config,
                key="INTERNAL_IFS",
                value=value,
            )
            continue
        if choice == "4":
            value = _prompt_validated_text(
                runtime,
                "wizard.steps.trusted_internal_nets.title",
                "Trusted Source Networks",
                default_value=config["TRUSTED_INTERNAL_NETS"] or config["LAN_NETS"],
                validator=_normalize_cidr_csv_text,
            )
            _menu_apply_config_value(
                paths,
                runtime,
                config,
                key="TRUSTED_INTERNAL_NETS",
                value=value,
            )
            continue
        print(_t(runtime, "common.invalid_choice", "Invalid choice."))


def _menu_advanced(paths: Paths, runtime: RuntimeI18N) -> None:
    adapter = command_system_adapter()
    while True:
        runtime = build_runtime_i18n_for_paths(paths)
        print(_t(runtime, "menu.advanced.title", "Advanced Settings"))
        print(_t(runtime, "menu.advanced.current_status", "Current Status"))
        for line in _build_advanced_status_lines(paths, runtime, adapter=adapter):
            print(f"  {line}")
        print(f" 1. {_t(runtime, 'menu.advanced.config_wizard', 'Configuration Wizard')}")
        print(f" 2. {_t(runtime, 'menu.advanced.config_history', 'Configuration History / Rollback')}")
        print(f" 3. {_t(runtime, 'menu.advanced.updates', 'Version Updates')}")
        print(f" 4. {_t(runtime, 'menu.advanced.rpfilter', 'Advanced NAT Support (rp_filter)')}")
        print(f" 5. {_t(runtime, 'menu.advanced.conntrack', 'Connection Capacity Tuning (conntrack)')}")
        print(f" 6. {_t(runtime, 'menu.advanced.wan_to_wan', 'WAN-to-WAN Forwarding')}")
        print(f" 7. {_t(runtime, 'menu.advanced.tcpmss_clamp', 'Automatic TCP MSS Adjustment')}")
        print(f" 8. {_t(runtime, 'menu.advanced.counter_mode', 'nftables Rule Counters')}")
        print(f" 9. {_t(runtime, 'menu.advanced.strict_validation', 'Strict Internal Source Validation')}")
        print(f" 0. {_t(runtime, 'common.back', 'Back')}")
        sub = _prompt_submenu_choice(runtime)
        if sub in {"", "0"}:
            return
        if sub == "1":
            _run_menu_action(runtime, cmd_config_wizard, argparse.Namespace(), paths)
        elif sub == "2":
            _menu_config_history(paths, runtime)
        elif sub == "3":
            _menu_updates(paths, runtime)
        elif sub == "4":
            _menu_rpfilter(paths, runtime)
        elif sub == "5":
            _menu_conntrack(paths, runtime)
        elif sub == "6":
            _menu_wan_to_wan(paths, runtime)
        elif sub == "7":
            _menu_tcpmss_clamp(paths, runtime)
        elif sub == "8":
            _menu_counter_mode(paths, runtime)
        elif sub == "9":
            _menu_strict_validation(paths, runtime)
        else:
            print(_t(runtime, "common.invalid_choice", "Invalid choice."))


def _menu_config_history(paths: Paths, runtime: RuntimeI18N) -> None:
    while True:
        enabled = history_enabled(paths)
        print(_t(runtime, "history.menu.title", "Configuration History / Rollback"))
        print(
            _t(
                runtime,
                "history.menu.status",
                "Automatic snapshots: {status}",
                status=_history_status_text(paths, runtime),
            )
        )
        print(
            f" 1. {_t(runtime, 'history.menu.toggle_disable', 'Disable automatic configuration snapshots') if enabled else _t(runtime, 'history.menu.toggle_enable', 'Enable automatic configuration snapshots')}"
        )
        print(f" 2. {_t(runtime, 'history.menu.show', 'View configuration history')}")
        print(f" 3. {_t(runtime, 'history.menu.rollback_latest', 'Roll back latest snapshot')}")
        print(f" 4. {_t(runtime, 'history.menu.rollback_index', 'Roll back by history index')}")
        print(f" 0. {_t(runtime, 'common.back', 'Back')}")
        choice = _prompt_submenu_choice(runtime)
        if choice in {"", "0"}:
            return
        if choice == "1":
            subcommand = "disable" if enabled else "enable"
            _run_menu_action(runtime, cmd_config_history, argparse.Namespace(subcommand=subcommand), paths)
            continue
        if choice == "2":
            _print_history_listing(paths, runtime)
            continue
        if choice == "3":
            apply_after = _prompt_history_apply(runtime)
            _run_rollback(paths, "latest", apply_after=apply_after, runtime=runtime)
            continue
        if choice == "4":
            _print_history_listing(paths, runtime)
            selector = read_answer(
                _t(runtime, "history.menu.index_prompt", "Enter history index to restore")
                + ": "
            ).strip()
            if not selector:
                continue
            if not is_ascii_digits(selector):
                print(_t(runtime, "history.menu.index_invalid", "History index must be a positive integer."))
                continue
            apply_after = _prompt_history_apply(runtime)
            _run_rollback(paths, selector, apply_after=apply_after, runtime=runtime)
            continue
        print(_t(runtime, "common.invalid_choice", "Invalid choice."))


def _menu_updates(paths: Paths, runtime: RuntimeI18N) -> None:
    while True:
        state = read_update_state(paths)
        auto_enabled = load_update_settings(paths).auto_enabled
        print(_t(runtime, "update.menu.title", "Version Updates"))
        if state.update_available:
            print(_update_banner_text(runtime, state))
        else:
            print(
                _t(
                    runtime,
                    "update.status.auto",
                    "Automatic update checks: {status}",
                    status=_update_check_status_text(paths, runtime),
                )
            )
        print(f" 1. {_t(runtime, 'update.menu.status', 'Show cached update status')}")
        print(f" 2. {_t(runtime, 'update.menu.check', 'Check now')}")
        print(
            f" 3. "
            f"{_t(runtime, 'update.menu.disable_auto', 'Disable automatic update checks') if auto_enabled else _t(runtime, 'update.menu.enable_auto', 'Enable automatic update checks')}"
        )
        print(f" 0. {_t(runtime, 'common.back', 'Back')}")
        choice = _prompt_submenu_choice(runtime)
        if choice in {"", "0"}:
            return
        if choice == "1":
            _run_menu_action(runtime, cmd_update_status, argparse.Namespace(json=False), paths)
            continue
        if choice == "2":
            _run_menu_action(runtime, cmd_update_check, argparse.Namespace(json=False, auto=False, quiet=False), paths)
            continue
        if choice == "3":
            subcommand = "disable" if auto_enabled else "enable"
            _run_menu_action(runtime, cmd_update_auto, argparse.Namespace(json=False, subcommand=subcommand), paths)
            continue
        print(_t(runtime, "common.invalid_choice", "Invalid choice."))
