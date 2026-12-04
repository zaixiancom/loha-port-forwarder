"""The configuration wizard: the questions of each section and the order it asks them in."""

from typing import Callable, Dict, List, Optional, Sequence, Tuple

from .capability import require_dynamic_capability
from .config import (
    LISTEN_DYNAMIC,
    NETS_NOTHING_TO_PROTECT,
    derived_protected_nets,
    external_interface,
    listen_addresses,
    merge_cidrs,
    normalize_integer_value,
    normalize_mapping,
    parse_csv,
    recommended_config,
    validate_iface,
)
from .exceptions import ApplyError, CapabilityMissing, ConfigValidationError
from .i18n import RuntimeI18N, render_localized_messages, runtime_translate as _t
from .input_parsing import read_answer
from .models import CanonicalConfig, LocalizedMessage, MenuOption, WizardOutcome
from .runtime_binding import (
    hairpin_reachable_addresses,
    missing_listen_ips,
    sync_runtime_binding_state,
    sync_toggle_shortcut_state,
)
from .system import SystemAdapter
from .wizard_prompts import (
    prompt_candidates_or_text_multi,
    prompt_menu_multi,
    prompt_menu_single,
    prompt_text,
    step_description,
    step_options,
    step_title,
)
from .wizard_summary import RECOMMENDED_ADVANCED, prompt_cli_summary_action, prompt_summary_action


def _csv_items(value: str) -> Tuple[str, ...]:
    return tuple(item.strip() for item in value.split(",") if item.strip())


def _materialize_runtime_binding_shortcuts(
    state: Dict[str, str],
    *,
    adapter: SystemAdapter,
    local_check: Optional[bool],
) -> Tuple[Dict[str, str], Tuple[LocalizedMessage, ...]]:
    state = sync_toggle_shortcut_state(state)
    return sync_runtime_binding_state(state, adapter, local_check=local_check, only_if_shortcuts=True)


def _gateway_settings_active(state: Dict[str, str]) -> bool:
    return any(
        (
            state["ENABLE_EGRESS_SNAT"] == "on",
            state["ENABLE_STRICT_LAN_VALIDATION"] == "on",
            state["RP_FILTER_MODE"] != "system",
            state["CONNTRACK_MODE"] != "system",
        )
    )


def _validate_iface_csv(value: str) -> str:
    return ",".join(parse_csv(value, kind="iface"))


def _validate_ipv4_csv(value: str) -> str:
    return ",".join(parse_csv(value, kind="ipv4"))


def _validate_cidr_csv(value: str) -> str:
    return ",".join(parse_csv(value, kind="cidr"))


def _validate_protected_nets(value: str, state: Dict[str, str]) -> str:
    if value.strip().lower() != "auto":
        return _validate_cidr_csv(value)
    # Checked here so the wizard asks again instead of failing at the summary.
    if state["PROTECTION_MODE"] == "nets" and not derived_protected_nets(state.get("LAN_NETS", "")):
        raise ConfigValidationError(NETS_NOTHING_TO_PROTECT)
    return ""


def _validate_conntrack_target_max(value: str) -> str:
    return normalize_integer_value(value, "CONNTRACK_TARGET_MAX", maximum=1048576)


def _probe_defaults(adapter: SystemAdapter, state: Dict[str, str]) -> Dict[str, Sequence[str]]:
    external_candidates = tuple(item for item in adapter.default_ipv4_ifaces() if item)
    interfaces = tuple(item for item in adapter.list_interfaces() if item and item != "lo")
    selected_external = external_interface(state) or (external_candidates[0] if external_candidates else "")
    listen_candidates = adapter.global_ipv4s(selected_external) if selected_external else ()
    lan_candidates = tuple(candidate for candidate in interfaces if candidate != selected_external)
    default_lan_ifs = state.get("LAN_IFS", "")
    if not _csv_items(default_lan_ifs) and lan_candidates:
        default_lan_ifs = next((candidate for candidate in lan_candidates if adapter.ipv4_networks(candidate)), lan_candidates[0])
    return {
        "external_candidates": external_candidates or interfaces,
        "listen_candidates": listen_candidates,
        "default_lan_nets": _detected_lan_nets(adapter, default_lan_ifs),
    }


def _detected_lan_nets(adapter: SystemAdapter, lan_ifs: str) -> Tuple[str, ...]:
    # One interface may hold a network inside another, which LAN_NETS may not.
    return merge_cidrs(*(adapter.ipv4_networks(iface) for iface in _csv_items(lan_ifs)))


def _run_network_section(
    state: Dict[str, str],
    *,
    adapter: SystemAdapter,
    input_func: Callable[[str], str],
    i18n: Optional[RuntimeI18N],
) -> None:
    probes = _probe_defaults(adapter, state)
    previous_external = external_interface(state)
    previous_lan_ifs = state.get("LAN_IFS", "")
    external_candidates = tuple(probes["external_candidates"])
    if external_candidates:
        external_value = prompt_menu_single(
            step_title("external_ifs", i18n),
            step_description("external_ifs", i18n),
            tuple(
                MenuOption(str(index), value, value, recommended=index == 1)
                for index, value in enumerate(external_candidates, start=1)
            ),
            default_value=external_interface(state) or external_candidates[0],
            input_func=input_func,
            i18n=i18n,
        )
    else:
        external_value = prompt_text(
            step_title("external_ifs", i18n),
            _t(i18n, "wizard.external_interface.manual", "Enter the external interface name."),
            default_value=external_interface(state) or None,
            placeholder=_t(i18n, "wizard.placeholder.interface", "interface"),
            input_func=input_func,
            i18n=i18n,
            validator=validate_iface,
        )
    state["EXTERNAL_IFS"] = external_value

    dynamic = prompt_menu_single(
        _t(i18n, "wizard.listen_mode.title", "External Address Handling"),
        _t(
            i18n,
            "wizard.listen_mode.description",
            "Choose fixed external addresses, or let the mappings follow the addresses on {interface}.",
            interface=external_value,
        ),
        (
            MenuOption(
                "1",
                _t(i18n, "wizard.listen_mode.options.fixed", "Fixed: list the external addresses (when they do not change)"),
                "fixed",
            ),
            MenuOption(
                "2",
                _t(
                    i18n,
                    "wizard.listen_mode.options.dynamic",
                    "Dynamic: follow the addresses on {interface} (for DHCP, PPPoE and other changing addresses)",
                    interface=external_value,
                ),
                "dynamic",
            ),
        ),
        default_value="dynamic" if state.get("LISTEN_IPS", "").lower() == LISTEN_DYNAMIC else "fixed",
        input_func=input_func,
        i18n=i18n,
    ) == "dynamic"
    if dynamic:
        # Normalizing clears DEFAULT_SNAT_IP: egress uses masquerade in this mode.
        state["LISTEN_IPS"] = LISTEN_DYNAMIC
    else:
        _prompt_listen_addresses(state, external_value, previous_external, probes, adapter=adapter, input_func=input_func, i18n=i18n)
    _run_lan_steps(state, external_value, previous_lan_ifs, probes, adapter=adapter, input_func=input_func, i18n=i18n)
    if dynamic:
        _prompt_hairpin_exclude_nets(state, external_value, adapter=adapter, input_func=input_func, i18n=i18n)


def _prompt_listen_addresses(
    state: Dict[str, str],
    external_value: str,
    previous_external: str,
    probes: Dict[str, Sequence[str]],
    *,
    adapter: SystemAdapter,
    input_func: Callable[[str], str],
    i18n: Optional[RuntimeI18N],
) -> None:
    listen_candidates = tuple(adapter.global_ipv4s(external_value)) if external_value else ()
    existing_listen_values = [item for item in _csv_items(state.get("LISTEN_IPS", "")) if item.lower() != LISTEN_DYNAMIC]
    if external_value != previous_external and listen_candidates:
        listen_defaults = list(listen_candidates)
    else:
        listen_defaults = existing_listen_values or list(listen_candidates)
    if listen_candidates:
        state["LISTEN_IPS"] = prompt_candidates_or_text_multi(
            step_title("listen_ips", i18n),
            step_description("listen_ips", i18n),
            listen_candidates,
            default_values=listen_defaults,
            placeholder=_t(i18n, "wizard.placeholder.ipv4_csv", "ipv4,ipv4"),
            input_func=input_func,
            i18n=i18n,
            text_validator=_validate_ipv4_csv,
        )
    else:
        listen_default = ",".join(existing_listen_values) or ",".join(probes["listen_candidates"])
        state["LISTEN_IPS"] = prompt_text(
            step_title("listen_ips", i18n),
            step_description("listen_ips", i18n),
            default_value=listen_default or None,
            placeholder=_t(i18n, "wizard.placeholder.ipv4_csv", "ipv4,ipv4"),
            input_func=input_func,
            i18n=i18n,
            validator=_validate_ipv4_csv,
        )
    listen_values = list(_csv_items(state["LISTEN_IPS"]))
    if len(listen_values) > 1:
        state["DEFAULT_SNAT_IP"] = prompt_menu_single(
            step_title("default_snat_ip", i18n),
            step_description("default_snat_ip", i18n),
            tuple(
                MenuOption(str(index), value, value, recommended=index == 1)
                for index, value in enumerate(listen_values, start=1)
            ),
            default_value=state.get("DEFAULT_SNAT_IP") or listen_values[0],
            input_func=input_func,
            i18n=i18n,
        )
    else:
        state["DEFAULT_SNAT_IP"] = listen_values[0]


def _run_lan_steps(
    state: Dict[str, str],
    external_value: str,
    previous_lan_ifs: str,
    probes: Dict[str, Sequence[str]],
    *,
    adapter: SystemAdapter,
    input_func: Callable[[str], str],
    i18n: Optional[RuntimeI18N],
) -> None:
    lan_candidates = tuple(item for item in adapter.list_interfaces() if item and item not in {"lo", external_value})
    existing_lans = [iface for iface in _csv_items(state.get("LAN_IFS", "")) if iface in lan_candidates]
    if lan_candidates:
        preferred_lans = [candidate for candidate in lan_candidates if adapter.ipv4_networks(candidate)]
        fallback_lans = preferred_lans[:1] or [lan_candidates[0]]
    else:
        fallback_lans = []
    default_lans = existing_lans or fallback_lans
    if lan_candidates:
        state["LAN_IFS"] = prompt_menu_multi(
            step_title("lan_ifs", i18n),
            step_description("lan_ifs", i18n),
            lan_candidates,
            default_values=default_lans,
            input_func=input_func,
            i18n=i18n,
        )
    else:
        state["LAN_IFS"] = prompt_text(
            step_title("lan_ifs", i18n),
            _t(i18n, "wizard.internal_interfaces.manual", "Enter one or more internal interfaces, separated by commas."),
            default_value=state.get("LAN_IFS") or None,
            placeholder=_t(i18n, "wizard.placeholder.iface_csv", "iface,iface"),
            input_func=input_func,
            i18n=i18n,
            validator=_validate_iface_csv,
        )

    lan_net_candidates = _detected_lan_nets(adapter, state["LAN_IFS"])
    existing_lan_nets = list(_csv_items(state.get("LAN_NETS", "")))
    if state["LAN_IFS"] != previous_lan_ifs and lan_net_candidates:
        lan_net_defaults = list(lan_net_candidates)
    else:
        lan_net_defaults = existing_lan_nets or list(lan_net_candidates)
    if lan_net_candidates:
        state["LAN_NETS"] = prompt_candidates_or_text_multi(
            step_title("lan_nets", i18n),
            step_description("lan_nets", i18n),
            lan_net_candidates,
            default_values=lan_net_defaults,
            placeholder=_t(i18n, "wizard.placeholder.cidr_csv", "cidr,cidr"),
            input_func=input_func,
            i18n=i18n,
            text_validator=_validate_cidr_csv,
        )
    else:
        lan_net_default = state.get("LAN_NETS") or ",".join(probes["default_lan_nets"])
        state["LAN_NETS"] = prompt_text(
            step_title("lan_nets", i18n),
            step_description("lan_nets", i18n),
            default_value=lan_net_default or None,
            placeholder=_t(i18n, "wizard.placeholder.cidr_csv", "cidr,cidr"),
            input_func=input_func,
            i18n=i18n,
            validator=_validate_cidr_csv,
        )


def _prompt_hairpin_exclude_nets(
    state: Dict[str, str],
    external_value: str,
    *,
    adapter: SystemAdapter,
    input_func: Callable[[str], str],
    i18n: Optional[RuntimeI18N],
) -> None:
    """Offer the networks of this host's other addresses for HAIRPIN_EXCLUDE_NETS; written only when confirmed."""
    existing = list(_csv_items(state.get("HAIRPIN_EXCLUDE_NETS", "")))
    try:
        found = hairpin_reachable_addresses(adapter, external_value, (*_csv_items(state["LAN_NETS"]), *existing))
    except ApplyError:
        return  # Doctor names them once the addresses can be read.
    if not found:
        return
    networks = merge_cidrs([network for _interface, _address, network in found])
    choice = prompt_menu_single(
        _t(i18n, "wizard.hairpin_exclude.title", "Addresses of This Host Outside LAN_NETS"),
        _t(
            i18n,
            "wizard.hairpin_exclude.description",
            "Internal clients that connect to these addresses on a mapped port are forwarded to the backend, "
            "unless their networks are in HAIRPIN_EXCLUDE_NETS: {addresses}",
            addresses=", ".join(f"{interface} {address}" for interface, address, _network in found),
        ),
        (
            MenuOption(
                "1",
                _t(i18n, "wizard.hairpin_exclude.options.add", "Add {networks} to HAIRPIN_EXCLUDE_NETS",
                   networks=",".join(networks)),
                "add",
                recommended=True,
            ),
            MenuOption("2", _t(i18n, "wizard.hairpin_exclude.options.keep", "Leave HAIRPIN_EXCLUDE_NETS as it is"), "keep"),
        ),
        default_value="add",
        input_func=input_func,
        i18n=i18n,
    )
    if choice == "add":
        state["HAIRPIN_EXCLUDE_NETS"] = ",".join(merge_cidrs(existing, networks))


def _run_exposure_section(
    state: Dict[str, str],
    *,
    input_func: Callable[[str], str],
    i18n: Optional[RuntimeI18N],
) -> None:
    state["PROTECTION_MODE"] = prompt_menu_single(
        step_title("protection_mode", i18n),
        step_description("protection_mode", i18n),
        step_options("protection_mode", i18n),
        default_value=state["PROTECTION_MODE"],
        input_func=input_func,
        i18n=i18n,
    )
    if state["PROTECTION_MODE"] in {"nets", "both"}:
        state["PROTECTED_NETS"] = prompt_text(
            step_title("protected_nets", i18n),
            step_description("protected_nets", i18n),
            # "auto" keeps PROTECTED_NETS empty: derived from LAN_NETS at load time.
            default_value=state.get("PROTECTED_NETS") or "auto",
            placeholder=_t(i18n, "wizard.placeholder.cidr_csv_or_auto", "auto or cidr,cidr"),
            input_func=input_func,
            i18n=i18n,
            validator=lambda value: _validate_protected_nets(value, state),
        )
    else:
        state["PROTECTED_NETS"] = ""
    state["ENABLE_HAIRPIN"] = prompt_menu_single(
        step_title("enable_hairpin", i18n),
        step_description("enable_hairpin", i18n),
        step_options("enable_hairpin", i18n),
        default_value=state["ENABLE_HAIRPIN"],
        input_func=input_func,
        i18n=i18n,
    )


def _run_forwarding_section(
    state: Dict[str, str],
    *,
    input_func: Callable[[str], str],
    i18n: Optional[RuntimeI18N],
) -> None:
    state["ENABLE_WAN_TO_WAN"] = prompt_menu_single(
        step_title("enable_wan_to_wan", i18n),
        step_description("enable_wan_to_wan", i18n),
        step_options("enable_wan_to_wan", i18n),
        default_value=state["ENABLE_WAN_TO_WAN"],
        input_func=input_func,
        i18n=i18n,
    )
    state["ENABLE_TCPMSS_CLAMP"] = prompt_menu_single(
        step_title("enable_tcpmss_clamp", i18n),
        step_description("enable_tcpmss_clamp", i18n),
        step_options("enable_tcpmss_clamp", i18n),
        default_value=state["ENABLE_TCPMSS_CLAMP"],
        input_func=input_func,
        i18n=i18n,
    )
    state["COUNTER_MODE"] = prompt_menu_single(
        step_title("counter_mode", i18n),
        step_description("counter_mode", i18n),
        step_options("counter_mode", i18n),
        default_value=state["COUNTER_MODE"],
        input_func=input_func,
        i18n=i18n,
    )


def _run_egress_steps(
    state: Dict[str, str],
    *,
    input_func: Callable[[str], str],
    i18n: Optional[RuntimeI18N],
) -> None:
    state["ENABLE_EGRESS_SNAT"] = prompt_menu_single(
        step_title("enable_egress_snat", i18n),
        step_description("enable_egress_snat", i18n),
        step_options("enable_egress_snat", i18n),
        default_value=state["ENABLE_EGRESS_SNAT"],
        input_func=input_func,
        i18n=i18n,
    )
    if state["ENABLE_EGRESS_SNAT"] == "on":
        state["EGRESS_NETS"] = prompt_text(
            step_title("egress_nets", i18n),
            step_description("egress_nets", i18n),
            default_value=state.get("EGRESS_NETS") or state.get("LAN_NETS") or None,
            placeholder=_t(i18n, "wizard.placeholder.cidr_csv", "cidr,cidr"),
            input_func=input_func,
            i18n=i18n,
            validator=_validate_cidr_csv,
        )
    else:
        state["EGRESS_NETS"] = ""


def _run_strict_validation_steps(
    state: Dict[str, str],
    *,
    input_func: Callable[[str], str],
    i18n: Optional[RuntimeI18N],
) -> None:
    state["ENABLE_STRICT_LAN_VALIDATION"] = prompt_menu_single(
        step_title("enable_strict_validation", i18n),
        step_description("enable_strict_validation", i18n),
        step_options("enable_strict_validation", i18n),
        default_value=state["ENABLE_STRICT_LAN_VALIDATION"],
        input_func=input_func,
        i18n=i18n,
    )
    if state["ENABLE_STRICT_LAN_VALIDATION"] == "on":
        lan_candidates = tuple(item for item in _csv_items(state["LAN_IFS"]))
        state["INTERNAL_IFS"] = prompt_menu_multi(
            step_title("internal_ifs", i18n),
            step_description("internal_ifs", i18n),
            lan_candidates,
            default_values=list(_csv_items(state.get("INTERNAL_IFS", ""))) or list(lan_candidates),
            input_func=input_func,
            i18n=i18n,
        )
        state["TRUSTED_INTERNAL_NETS"] = prompt_text(
            step_title("trusted_internal_nets", i18n),
            step_description("trusted_internal_nets", i18n),
            default_value=state.get("TRUSTED_INTERNAL_NETS") or state.get("LAN_NETS") or None,
            placeholder=_t(i18n, "wizard.placeholder.cidr_csv", "cidr,cidr"),
            input_func=input_func,
            i18n=i18n,
            validator=_validate_cidr_csv,
        )
    else:
        state["INTERNAL_IFS"] = ""
        state["TRUSTED_INTERNAL_NETS"] = ""


def _run_system_tuning_steps(
    state: Dict[str, str],
    *,
    input_func: Callable[[str], str],
    i18n: Optional[RuntimeI18N],
) -> None:
    state["RP_FILTER_MODE"] = prompt_menu_single(
        step_title("rp_filter_mode", i18n),
        step_description("rp_filter_mode", i18n),
        step_options("rp_filter_mode", i18n),
        default_value=state["RP_FILTER_MODE"],
        input_func=input_func,
        i18n=i18n,
    )
    state["CONNTRACK_MODE"] = prompt_menu_single(
        step_title("conntrack_mode", i18n),
        step_description("conntrack_mode", i18n),
        step_options("conntrack_mode", i18n),
        default_value=state["CONNTRACK_MODE"],
        input_func=input_func,
        i18n=i18n,
    )
    if state["CONNTRACK_MODE"] == "custom":
        state["CONNTRACK_TARGET_MAX"] = prompt_text(
            step_title("conntrack_target_max", i18n),
            step_description("conntrack_target_max", i18n),
            default_value=state.get("CONNTRACK_TARGET_MAX") or None,
            placeholder=_t(i18n, "wizard.placeholder.integer", "integer"),
            input_func=input_func,
            i18n=i18n,
            validator=_validate_conntrack_target_max,
        )
    else:
        state["CONNTRACK_TARGET_MAX"] = ""


def _prompt_gateway_choice(
    state: Dict[str, str],
    *,
    input_func: Callable[[str], str],
    i18n: Optional[RuntimeI18N],
) -> str:
    """Ask whether to configure the gateway settings now; returns the next stage."""
    active = _gateway_settings_active(state)
    return prompt_menu_single(
        _t(i18n, "wizard.gateway.title", "Advanced Gateway Settings"),
        _t(i18n, "wizard.gateway.description", "Review gateway-facing NAT and system-integration settings."),
        (
            MenuOption(
                "1",
                _t(i18n, "wizard.gateway.options.configure", "Configure now"),
                "gateway",
                recommended=active,
            ),
            MenuOption(
                "2",
                _t(i18n, "wizard.gateway.options.skip", "Skip for now"),
                "summary",
                recommended=not active,
            ),
        ),
        default_value="gateway" if active else "summary",
        input_func=input_func,
        i18n=i18n,
    )


def _run_gateway_stage(
    state: Dict[str, str],
    *,
    input_func: Callable[[str], str],
    i18n: Optional[RuntimeI18N],
) -> None:
    print(_t(i18n, "wizard.gateway.title", "Advanced Gateway Settings"))
    description = _t(
        i18n,
        "wizard.gateway.description",
        "Review gateway-facing NAT and system-integration settings.",
    )
    if description:
        print(description)
    _run_egress_steps(state, input_func=input_func, i18n=i18n)
    _run_strict_validation_steps(state, input_func=input_func, i18n=i18n)
    _run_system_tuning_steps(state, input_func=input_func, i18n=i18n)


def _run_advanced_stage(
    state: Dict[str, str],
    *,
    input_func: Callable[[str], str],
    i18n: Optional[RuntimeI18N],
) -> None:
    choice = prompt_menu_single(
        _t(i18n, "wizard.advanced.title", "Advanced Settings"),
        _t(
            i18n,
            "wizard.advanced.description",
            "Use the recommended advanced settings, or adjust them manually.",
        ),
        (
            MenuOption(
                "1",
                _t(i18n, "wizard.advanced.options.recommended", "Use recommended settings"),
                "recommended",
                recommended=True,
            ),
            MenuOption(
                "2",
                _t(i18n, "wizard.advanced.options.manual", "Adjust manually"),
                "manual",
            ),
        ),
        default_value="recommended",
        input_func=input_func,
        i18n=i18n,
    )
    if choice == "recommended":
        state.update(RECOMMENDED_ADVANCED)
        state["INTERNAL_IFS"] = ""
        state["TRUSTED_INTERNAL_NETS"] = ""
        return
    _run_forwarding_section(state, input_func=input_func, i18n=i18n)
    _run_strict_validation_steps(state, input_func=input_func, i18n=i18n)
    _run_system_tuning_steps(state, input_func=input_func, i18n=i18n)


def _dynamic_capability_ok(adapter: SystemAdapter, config: CanonicalConfig, i18n: Optional[RuntimeI18N]) -> bool:
    """Probe what the dynamic listen mode needs; print what is missing and return False if anything is."""
    try:
        require_dynamic_capability(adapter, config)
    except CapabilityMissing as exc:
        print(_t(
            i18n, "install.precheck.capability_missing", "Capabilities: missing {items} (kernel {kernel}, {nft}): {error}",
            items=", ".join(exc.missing) or "unknown", kernel=exc.kernel, nft=exc.nft or "nftables", error=exc.error,
        ))
        return False
    return True


def run_config_wizard_flow(
    adapter: SystemAdapter,
    *,
    initial: Optional[CanonicalConfig] = None,
    input_func: Callable[[str], str] = read_answer,
    i18n: Optional[RuntimeI18N] = None,
    initial_stage: str = "network",
    show_summary: bool = True,
    surface: str = "installer",
    probe_dynamic: bool = True,
    local_check: Optional[bool],
) -> WizardOutcome:
    """Ask the configuration questions; ``probe_dynamic`` False skips the capability probe of the dynamic listen mode.

    That probe loads a temporary table, which a dry run must not. ``local_check`` words the warning
    about a listen address not on this host, as in sync_runtime_binding_state.
    """
    if surface not in {"installer", "cli"}:
        raise ValueError(f"unsupported wizard surface: {surface}")
    state = (initial or recommended_config()).as_dict()
    state, persist_notices = _materialize_runtime_binding_shortcuts(state, adapter=adapter, local_check=local_check)
    summary_notices: List[LocalizedMessage] = list(persist_notices)
    advanced_checked = False
    stage = initial_stage
    while True:
        if stage == "network":
            _run_network_section(state, adapter=adapter, input_func=input_func, i18n=i18n)
            stage = "exposure"
        elif stage == "exposure":
            _run_exposure_section(state, input_func=input_func, i18n=i18n)
            stage = "forwarding" if surface == "cli" else "egress"
        elif stage == "forwarding":
            _run_forwarding_section(state, input_func=input_func, i18n=i18n)
            stage = _prompt_gateway_choice(state, input_func=input_func, i18n=i18n)
        elif stage == "egress":
            _run_egress_steps(state, input_func=input_func, i18n=i18n)
            stage = "advanced" if surface == "installer" else "summary"
        elif stage == "gateway":
            _run_gateway_stage(state, input_func=input_func, i18n=i18n)
            stage = "summary"
        elif stage == "advanced":
            advanced_checked = True
            _run_advanced_stage(state, input_func=input_func, i18n=i18n)
            stage = "summary"
        elif stage == "summary":
            config = normalize_mapping(state)
            if probe_dynamic and listen_addresses(config) is None and not _dynamic_capability_ok(adapter, config, i18n):
                stage = "network"
                continue
            # The addresses may have been entered or changed after the shortcuts resolved.
            warnings = [
                notice for notice in missing_listen_ips(config.as_dict(), adapter, local_check)[1] if notice not in summary_notices
            ]
            outcome = WizardOutcome(
                config=config,
                advanced_checked=advanced_checked,
                persist_notices=tuple(summary_notices + warnings),
            )
            if not show_summary:
                return outcome
            footer_lines = render_localized_messages(summary_notices, i18n)
            if surface == "cli":
                action = prompt_cli_summary_action(
                    config, advanced_checked=advanced_checked, i18n=i18n, input_func=input_func, footer_lines=footer_lines
                )
            else:
                action = prompt_summary_action(
                    config, advanced_checked=advanced_checked, i18n=i18n, input_func=input_func, footer_lines=footer_lines
                )
            if action == "confirm":
                return outcome
            if action == "cancel":
                raise KeyboardInterrupt("configuration cancelled")
            stage = action
        else:
            # A stage name no branch knows would otherwise spin this loop forever.
            raise ValueError(f"unsupported wizard stage: {stage}")
