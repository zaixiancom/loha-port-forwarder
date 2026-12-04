"""The configuration summary: its sections, how it is printed, and the menu
that confirms it or goes back to a section.
"""

from typing import Callable, List, Optional, Sequence, Tuple

from .config import external_interface, listen_addresses, protection_scope, protection_warnings
from .i18n import RuntimeI18N, render_localized_messages, runtime_translate as _t
from .input_parsing import read_answer
from .models import CanonicalConfig, MenuOption
from .runtime_binding import runtime_binding_summary_lines
from .wizard_prompts import prompt_menu_single


RECOMMENDED_ADVANCED = {
    "ENABLE_WAN_TO_WAN": "off",
    "ENABLE_TCPMSS_CLAMP": "off",
    "COUNTER_MODE": "minimal",
    "ENABLE_STRICT_LAN_VALIDATION": "off",
    "RP_FILTER_MODE": "system",
    "CONNTRACK_MODE": "system",
    "CONNTRACK_TARGET_MAX": "",
}

PROTECTION_SUMMARY = {
    "backends": "Protection scope: exposed backends only",
    "nets": "Protection scope: protected networks",
    "both": "Protection scope: exposed backends and protected networks",
    "all": "Protection scope: strict mode; every new connection from the external interface that LOHA did not authorize is dropped",
}
PROTECTED_NETS_SUMMARY = {
    "derived": "Protected networks (private parts of the internal networks): {nets}",
    "explicit": "Protected networks (set explicitly): {nets}",
}


def build_summary(
    config: CanonicalConfig,
    *,
    advanced_checked: bool = False,
    i18n: Optional[RuntimeI18N] = None,
) -> List[Tuple[str, List[str]]]:
    return [
        (_t(i18n, "wizard.summary.sections.network", "Network Topology"), _network_lines(config, i18n)),
        (_t(i18n, "wizard.summary.sections.exposure", "Exposure and Protection"), _exposure_lines(config, i18n)),
        (_t(i18n, "wizard.summary.sections.egress", "Default Egress NAT"), _egress_lines(config, i18n)),
        (
            _t(i18n, "wizard.summary.sections.advanced", "Advanced Settings"),
            _advanced_lines(config, advanced_checked, i18n),
        ),
    ]


def _network_lines(config: CanonicalConfig, i18n: Optional[RuntimeI18N]) -> List[str]:
    dynamic = listen_addresses(config) is None
    interface = external_interface(config)
    listen_label = _t(i18n, "wizard.summary.fields.listen_ips", "External IPv4 addresses used for exposure")
    lines = [
        f"{_t(i18n, 'wizard.summary.fields.external_interface', 'External interface')}: {interface}",
        f"{listen_label}: "
        + (_t(i18n, "wizard.summary.listen_dynamic", "dynamic (follows the addresses on {interface})", interface=interface)
           if dynamic else config["LISTEN_IPS"]),
    ]
    if not dynamic:
        lines.append(
            f"{_t(i18n, 'wizard.summary.fields.default_snat_ip', 'Primary external IP')}: {config['DEFAULT_SNAT_IP']}"
        )
    lines.extend(
        (
            f"{_t(i18n, 'wizard.summary.fields.lan_ifs', 'Internal interfaces')}: {config['LAN_IFS']}",
            f"{_t(i18n, 'wizard.summary.fields.lan_nets', 'Internal networks')}: {config['LAN_NETS']}",
        )
    )
    if dynamic:
        lines.append(
            f"{_t(i18n, 'wizard.summary.fields.hairpin_exclude_nets', 'Networks excluded from hairpin')}: "
            f"{config['HAIRPIN_EXCLUDE_NETS'] or _t(i18n, 'list.none', '(none)')}"
        )
    lines.extend(
        runtime_binding_summary_lines(
            config.as_dict(),
            translate=lambda key, default: _t(i18n, key, default),
        )
    )
    return lines


def _exposure_lines(config: CanonicalConfig, i18n: Optional[RuntimeI18N]) -> List[str]:
    scope = protection_scope(config)
    hairpin_state = config["ENABLE_HAIRPIN"]
    lines = [_t(i18n, f"wizard.summary.protection.{scope.mode}", PROTECTION_SUMMARY[scope.mode])]
    if scope.nets:
        source = "derived" if scope.derived else "explicit"
        lines.append(
            _t(i18n, f"wizard.summary.protected_nets.{source}", PROTECTED_NETS_SUMMARY[source], nets=", ".join(scope.nets))
        )
    lines.append(
        f"{_t(i18n, 'wizard.summary.fields.hairpin', 'Hairpin NAT')}: "
        f"{_t(i18n, f'common.state.{hairpin_state}', hairpin_state)}"
    )
    lines.extend(
        _t(i18n, "wizard.summary.warning", "Warning: {message}", message=line)
        for line in render_localized_messages(protection_warnings(config, scope), i18n)
    )
    return lines


def _egress_lines(config: CanonicalConfig, i18n: Optional[RuntimeI18N]) -> List[str]:
    if config["ENABLE_EGRESS_SNAT"] == "off":
        return [_t(i18n, "wizard.summary.egress.disabled", "Managed by LOHA: disabled")]
    source = (
        _t(i18n, "wizard.summary.egress.masquerade", "the address {interface} has at the time (masquerade)",
           interface=external_interface(config))
        if listen_addresses(config) is None
        else config["DEFAULT_SNAT_IP"]
    )
    return [
        _t(i18n, "wizard.summary.egress.enabled", "Managed by LOHA: enabled"),
        f"{_t(i18n, 'wizard.summary.fields.egress_nets', 'Networks')}: {config['EGRESS_NETS']}",
        f"{_t(i18n, 'wizard.summary.fields.egress_ip', 'Default egress source IP')}: {source}",
    ]


def _advanced_lines(config: CanonicalConfig, advanced_checked: bool, i18n: Optional[RuntimeI18N]) -> List[str]:
    changed = {key for key, value in RECOMMENDED_ADVANCED.items() if config[key] != value}
    if not changed:
        return [
            _t(
                i18n,
                "wizard.summary.advanced.recommended_checked"
                if advanced_checked
                else "wizard.summary.advanced.recommended",
                "Advanced settings: checked, kept recommended values"
                if advanced_checked
                else "Advanced settings: using recommended values",
            )
        ]
    labels = {
        "ENABLE_WAN_TO_WAN": _t(i18n, "wizard.summary.fields.enable_wan_to_wan", "WAN-to-WAN forwarding"),
        "ENABLE_TCPMSS_CLAMP": _t(i18n, "wizard.summary.fields.enable_tcpmss_clamp", "Automatic TCP MSS adjustment"),
        "COUNTER_MODE": _t(i18n, "wizard.summary.fields.counter_mode", "Rule counters"),
        "ENABLE_STRICT_LAN_VALIDATION": _t(
            i18n,
            "wizard.summary.fields.enable_strict_lan_validation",
            "Strict internal source validation",
        ),
        "INTERNAL_IFS": _t(i18n, "wizard.summary.fields.internal_ifs", "Interfaces to validate"),
        "TRUSTED_INTERNAL_NETS": _t(
            i18n,
            "wizard.summary.fields.trusted_internal_nets",
            "Trusted source networks",
        ),
        "RP_FILTER_MODE": _t(i18n, "wizard.summary.fields.rp_filter_mode", "rp_filter handling"),
        "CONNTRACK_MODE": _t(i18n, "wizard.summary.fields.conntrack_mode", "Connection capacity tuning"),
        "CONNTRACK_TARGET_MAX": _t(
            i18n,
            "wizard.summary.fields.conntrack_target_max",
            "Maximum concurrent connections",
        ),
    }
    lines: List[str] = []
    for key, label in labels.items():
        include = key in changed
        if key in {"INTERNAL_IFS", "TRUSTED_INTERNAL_NETS"} and config["ENABLE_STRICT_LAN_VALIDATION"] == "on":
            include = True
        if include and config[key]:
            lines.append(f"{label}: {config[key]}")
    return lines


def print_summary(
    config: CanonicalConfig,
    *,
    advanced_checked: bool = False,
    i18n: Optional[RuntimeI18N] = None,
) -> None:
    for title, lines in build_summary(config, advanced_checked=advanced_checked, i18n=i18n):
        print(title)
        for line in lines:
            print(f"  {line}")
        print("")


def prompt_summary_action(
    config: CanonicalConfig,
    *,
    advanced_checked: bool = False,
    i18n: Optional[RuntimeI18N] = None,
    input_func: Callable[[str], str] = read_answer,
    footer_lines: Sequence[str] = (),
    title_key: str = "wizard.confirm.title",
    title_default: str = "Confirm Configuration",
    description_key: str = "wizard.confirm.description",
    description_default: str = "Choose how to proceed.",
    option_key_prefix: str = "wizard.confirm.options",
    confirm_default: str = "Confirm",
    actions: Optional[Sequence[MenuOption]] = None,
) -> str:
    print_summary(
        config,
        advanced_checked=advanced_checked,
        i18n=i18n,
    )
    for line in footer_lines:
        print(f"  {line}")
    if actions is None:
        actions = (
            MenuOption(
                "1",
                _t(i18n, f"{option_key_prefix}.confirm", confirm_default),
                "confirm",
                recommended=True,
            ),
            MenuOption(
                "2",
                _t(i18n, f"{option_key_prefix}.network", "Back to network topology"),
                "network",
            ),
            MenuOption(
                "3",
                _t(i18n, f"{option_key_prefix}.exposure", "Back to exposure and protection"),
                "exposure",
            ),
            MenuOption(
                "4",
                _t(i18n, f"{option_key_prefix}.egress", "Back to default egress NAT"),
                "egress",
            ),
            MenuOption(
                "5",
                _t(i18n, f"{option_key_prefix}.advanced", "Back to advanced settings"),
                "advanced",
            ),
            MenuOption(
                "0",
                _t(i18n, f"{option_key_prefix}.cancel", "Cancel"),
                "cancel",
            ),
        )
    return prompt_menu_single(
        _t(i18n, title_key, title_default),
        _t(i18n, description_key, description_default),
        actions,
        default_value="confirm",
        input_func=input_func,
        i18n=i18n,
        allow_cancel=False,
    )


def prompt_cli_summary_action(
    config: CanonicalConfig,
    *,
    advanced_checked: bool,
    i18n: Optional[RuntimeI18N],
    input_func: Callable[[str], str],
    footer_lines: Sequence[str],
) -> str:
    """The summary menu of ``loha config wizard``: save, go back to a section, or cancel."""
    return prompt_summary_action(
        config,
        advanced_checked=advanced_checked,
        i18n=i18n,
        input_func=input_func,
        footer_lines=footer_lines,
        title_key="wizard.cli_confirm.title",
        title_default="Save Configuration",
        description_key="wizard.cli_confirm.description",
        description_default="Review the configuration and choose how to proceed.",
        actions=(
            MenuOption(
                "1",
                _t(i18n, "wizard.cli_confirm.options.confirm", "Save configuration"),
                "confirm",
                recommended=True,
            ),
            MenuOption(
                "2",
                _t(i18n, "wizard.cli_confirm.options.network", "Back to network topology"),
                "network",
            ),
            MenuOption(
                "3",
                _t(i18n, "wizard.cli_confirm.options.exposure", "Back to exposure and protection"),
                "exposure",
            ),
            MenuOption(
                "4",
                _t(i18n, "wizard.cli_confirm.options.forwarding", "Back to forwarding settings"),
                "forwarding",
            ),
            MenuOption(
                "5",
                _t(i18n, "wizard.cli_confirm.options.gateway", "Back to advanced gateway settings"),
                "gateway",
            ),
            MenuOption(
                "0",
                _t(i18n, "wizard.cli_confirm.options.cancel", "Cancel"),
                "cancel",
            ),
        ),
    )
