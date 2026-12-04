from dataclasses import dataclass
from ipaddress import ip_address, ip_network
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from .config import (
    LISTEN_DYNAMIC, external_interface, join_csv, listen_addresses, normalize_toggle, parse_csv, trim_spaces,
    validate_iface, validate_ipv4,
)
from .constants import DEFAULT_CONFIG_VALUES
from .exceptions import ApplyError, ConfigValidationError, ExternalInterfaceError
from .models import CanonicalConfig, DoctorResult, LocalizedMessage, PortSpec, doctor_result
from .system import LISTEN_ANY, SystemAdapter


@dataclass(frozen=True)
class ExternalBindingResolution:
    interface: str
    origin: str


@dataclass(frozen=True)
class ListenerBindingResolution:
    listen_ips: str
    default_snat_ip: str
    origin: str


@dataclass(frozen=True)
class RuntimeBindingResolution:
    external: ExternalBindingResolution
    listener: ListenerBindingResolution

    @property
    def values(self) -> Dict[str, str]:
        return {
            "EXTERNAL_IFS": self.external.interface,
            "LISTEN_IPS": self.listener.listen_ips,
            "DEFAULT_SNAT_IP": self.listener.default_snat_ip,
        }


@dataclass(frozen=True)
class BindingStatusDescription:
    status: str
    message_key: str
    message_default: str
    note_key: str = ""
    note_default: str = ""


# What resolving a binding raises: a value that fails validation, an
# interface or address that cannot be resolved, and failing to start ip.
_RESOLUTION_ERRORS = (ApplyError, ConfigValidationError, OSError)


TOGGLE_SHORTCUT_DEFAULTS = {
    "ENABLE_HAIRPIN": DEFAULT_CONFIG_VALUES["ENABLE_HAIRPIN"],
    "ENABLE_WAN_TO_WAN": DEFAULT_CONFIG_VALUES["ENABLE_WAN_TO_WAN"],
    "ENABLE_TCPMSS_CLAMP": DEFAULT_CONFIG_VALUES["ENABLE_TCPMSS_CLAMP"],
}


def materialize_toggle_shortcut(raw_value: str, default_value: str) -> str:
    raw = trim_spaces(raw_value)
    if not raw:
        return default_value
    normalized = normalize_toggle(raw, allow_auto=True)
    if normalized == "auto":
        return default_value
    return normalized


def sync_toggle_shortcut_state(state: Mapping[str, str]) -> Dict[str, str]:
    updated = dict(state)
    for key, default_value in TOGGLE_SHORTCUT_DEFAULTS.items():
        updated[key] = materialize_toggle_shortcut(updated.get(key, ""), default_value)
    return updated


def detect_binding_status(binding_kind: str, configured_value: str) -> str:
    normalized = trim_spaces(configured_value).lower()
    if binding_kind not in {"external", "listen"}:
        raise ValueError(f"unsupported binding kind: {binding_kind}")
    if not normalized:
        return "unset"
    if normalized == "auto":
        return "compatible_auto"
    if binding_kind == "listen" and normalized == LISTEN_DYNAMIC:
        return "dynamic"
    try:
        items = parse_csv(normalized, kind="iface" if binding_kind == "external" else "ipv4")
    except ConfigValidationError:
        return "invalid"
    if binding_kind == "external" and len(items) > 1:
        return "out_of_scope_multi"
    if len(items) > 1:
        return "compatible_multiple"
    return "compatible"


def describe_binding_status(binding_kind: str, configured_value: str) -> BindingStatusDescription:
    status = detect_binding_status(binding_kind, configured_value)
    mapping = {
        ("external", "unset"): BindingStatusDescription(
            "unset",
            "runtime_binding.status.unset",
            "not set",
        ),
        ("listen", "unset"): BindingStatusDescription(
            "unset",
            "runtime_binding.status.unset",
            "not set",
        ),
        ("external", "compatible"): BindingStatusDescription(
            "compatible",
            "runtime_binding.status.external_single",
            "compatible now via the configured single-interface binding",
        ),
        ("external", "compatible_auto"): BindingStatusDescription(
            "compatible_auto",
            "runtime_binding.status.external_auto",
            "compatible now when exactly one default IPv4 egress interface can be resolved",
            "runtime_binding.note.external_auto",
            "If the main routing table has multiple default IPv4 routes, set the external interface binding manually instead of using auto.",
        ),
        ("external", "out_of_scope_multi"): BindingStatusDescription(
            "out_of_scope_multi",
            "runtime_binding.status.external_multi_out_of_scope",
            "out of scope: only one external interface is supported",
        ),
        ("listen", "compatible"): BindingStatusDescription(
            "compatible",
            "runtime_binding.status.listen_single",
            "compatible now via the configured external IP list used for exposure",
        ),
        ("listen", "compatible_auto"): BindingStatusDescription(
            "compatible_auto",
            "runtime_binding.status.listen_auto",
            "compatible now via the current external interface addresses",
            "runtime_binding.note.listen_auto",
            "Exposure address binding in auto mode resolves external IPv4 addresses from the external interface at runtime.",
        ),
        ("listen", "dynamic"): BindingStatusDescription(
            "dynamic",
            "runtime_binding.status.listen_dynamic",
            "follows the addresses on the external interface",
        ),
        ("listen", "compatible_multiple"): BindingStatusDescription(
            "compatible_multiple",
            "runtime_binding.status.listen_multiple",
            "compatible now via the configured external IP list used for exposure",
        ),
        ("external", "invalid"): BindingStatusDescription(
            "invalid",
            "runtime_binding.status.invalid_external",
            "External interface binding is invalid",
        ),
        ("listen", "invalid"): BindingStatusDescription(
            "invalid",
            "runtime_binding.status.invalid_listen",
            "Exposure address binding is invalid",
        ),
    }
    return mapping[(binding_kind, status)]


def runtime_binding_summary_lines(
    state: Mapping[str, str],
    *,
    translate: Callable[[str, str], str],
) -> List[str]:
    external = describe_binding_status("external", state.get("EXTERNAL_IFS", ""))
    listen = describe_binding_status("listen", state.get("LISTEN_IPS", ""))
    lines = [
        f"{translate('wizard.summary.fields.external_runtime', 'External interface binding')}: "
        f"{translate(external.message_key, external.message_default)}",
        f"{translate('wizard.summary.fields.listen_runtime', 'Exposure address binding')}: "
        f"{translate(listen.message_key, listen.message_default)}",
    ]
    if external.note_key:
        lines.append(translate(external.note_key, external.note_default))
    if listen.note_key:
        lines.append(translate(listen.note_key, listen.note_default))
    return lines


def resolve_external_binding(state: Mapping[str, str], adapter: SystemAdapter) -> ExternalBindingResolution:
    configured = trim_spaces(state.get("EXTERNAL_IFS", ""))
    if configured.lower() != "auto":
        if not configured:
            raise ApplyError("External interface binding is incomplete. Set EXTERNAL_IFS.")
        interfaces = parse_csv(configured, kind="iface")
        if len(interfaces) > 1:
            raise ApplyError(
                "The current single-external product boundary only supports one external interface. "
                "Multi-external configs remain out of scope."
            )
        return ExternalBindingResolution(interface=interfaces[0], origin="configured")
    probed_ifaces = tuple(item for item in adapter.default_ipv4_ifaces() if item)
    if not probed_ifaces:
        raise ExternalInterfaceError(
            "EXTERNAL_IFS=auto could not find any default IPv4 egress interface in the main routing table. "
            "Set EXTERNAL_IFS explicitly.",
            interfaces=(),
        )
    if len(probed_ifaces) > 1:
        raise ExternalInterfaceError(
            "EXTERNAL_IFS=auto found multiple default IPv4 egress interfaces in the main routing table "
            f"({','.join(probed_ifaces)}). Set EXTERNAL_IFS explicitly.",
            interfaces=probed_ifaces,
        )
    return ExternalBindingResolution(interface=validate_iface(probed_ifaces[0]), origin="auto")


def resolve_listener_binding(
    state: Mapping[str, str],
    adapter: SystemAdapter,
    external: ExternalBindingResolution,
) -> ListenerBindingResolution:
    configured_listen = trim_spaces(state.get("LISTEN_IPS", ""))
    default_snat = trim_spaces(state.get("DEFAULT_SNAT_IP", ""))
    origin = "configured"

    if configured_listen.lower() == LISTEN_DYNAMIC:
        # Nothing to resolve: the rules follow the interface's addresses, and egress masquerades.
        return ListenerBindingResolution(listen_ips=LISTEN_DYNAMIC, default_snat_ip="", origin=origin)
    if configured_listen.lower() == "auto":
        origin = "auto"
        listen_candidates = tuple(item for item in adapter.global_ipv4s(external.interface) if item)
        if not listen_candidates:
            raise ExternalInterfaceError(
                "LISTEN_IPS=auto could not resolve any global IPv4 on external interface: "
                f"{external.interface}",
                interfaces=(external.interface,),
            )
        configured_listen = ",".join(listen_candidates)
        if not default_snat:
            default_snat = listen_candidates[0]
    elif configured_listen:
        configured_listen = join_csv(parse_csv(configured_listen, kind="ipv4"))
    elif default_snat:
        validate_ipv4(default_snat)
        configured_listen = default_snat
    else:
        raise ApplyError("Listener address binding is incomplete. Set DEFAULT_SNAT_IP or LISTEN_IPS.")

    listen_values = parse_csv(configured_listen, kind="ipv4")
    if not default_snat:
        if len(listen_values) != 1:
            raise ApplyError.coded("default_snat_required")
        default_snat = listen_values[0]
    else:
        default_snat = validate_ipv4(default_snat)
    if default_snat not in listen_values:
        raise ApplyError.coded("default_snat_not_listed")

    return ListenerBindingResolution(
        listen_ips=join_csv(listen_values),
        default_snat_ip=default_snat,
        origin=origin,
    )


# How to turn the local-address check on, said with every warning that C9 is
# missing. nft_fib_ipv4 is the module of the nftables fib expression for IPv4
# (kernel option CONFIG_NFT_FIB_IPV4; it pulls in nft_fib). The kernel loads it
# on demand where it can, so a probe that still lacks it usually means the
# module is not there or cannot be loaded from here, as in a container.
C9_REMEDY = (
    "The check is optional; mappings keep working as before. To turn it on, load the kernel's nftables fib "
    "expression (module nft_fib_ipv4, kernel option CONFIG_NFT_FIB_IPV4) with sudo modprobe nft_fib_ipv4, "
    "then run sudo loha reload: the loader tests again on every reload and turns the check on, with no "
    "configuration change. To load the module at boot, put the line nft_fib_ipv4 in "
    "/etc/modules-load.d/nft_fib_ipv4.conf. If modprobe cannot find the module, this kernel was built without it; use a kernel "
    "that has it, for example a distribution's standard kernel, which usually does. In a container, such as "
    "an unprivileged LXC, load the module on the host."
)
# Where the warning about a missing address stands without the one above.
_C9_POINTER = "; loha doctor says how to turn the check on"

# What a listen address that is not on this host does, by whether the loaded
# table checks for local addresses (None: not known, as when saving).
_MISSING_CONSEQUENCE = {
    True: (
        "runtime_binding.warning.listen_ips_missing_checked",
        "WARNING: LISTEN_IPS not on this host yet: {ips}; their mappings are not used until the address "
        "is added to this host, then they forward without a reload",
    ),
    False: (
        "runtime_binding.warning.listen_ips_missing_unchecked",
        "WARNING: LISTEN_IPS not on this host yet: {ips}; this system cannot check for local addresses, "
        "so traffic from internal clients and this host to mapped ports on them is redirected to the backends"
        + _C9_POINTER,
    ),
    None: (
        "runtime_binding.warning.listen_ips_missing_unknown",
        "WARNING: LISTEN_IPS not on this host yet: {ips}; their mappings forward once the address is added "
        "to this host, without a reload. Until then traffic to them is redirected to the backends only "
        "where the kernel lacks C9, the nftables fib match; loha doctor says which applies",
    ),
}


def _is_fixed(state: Mapping[str, str]) -> bool:
    return trim_spaces(state.get("LISTEN_IPS", "")).lower() != LISTEN_DYNAMIC


def missing_listen_ips(
    state: Mapping[str, str], adapter: SystemAdapter, local_check: Optional[bool]
) -> Tuple[Optional[Tuple[str, ...]], Tuple[LocalizedMessage, ...]]:
    """The state's LISTEN_IPS addresses that are not this host's right now, and the warning about them.

    An address is this host's when the local routing table holds it, on any
    interface: that is what the table's local-address check consults. The
    first item is None when that table cannot be read, with a warning, since
    no address can then be taken to be present; otherwise the second holds
    one warning when an address is missing, worded by ``local_check``, the
    loaded table's (ControlPlaneStatus), and is empty when none is. The
    dynamic listen mode lists no address, so none can be missing.
    """
    if not _is_fixed(state):
        return (), ()
    try:
        local = [ip_network(item, strict=False) for item in adapter.local_ipv4_networks()]
    except (ApplyError, ValueError) as exc:
        warning = LocalizedMessage(
            "runtime_binding.warning.listen_ips_unreadable",
            "WARNING: cannot read this host's local addresses to check LISTEN_IPS: {error}",
            values={"error": str(exc)},
        )
        return None, (warning,)
    listed = parse_csv(state.get("LISTEN_IPS", ""), kind="ipv4", allow_empty=True)
    missing = tuple(ip for ip in listed if not any(ip_address(ip) in network for network in local))
    if not missing:
        return missing, ()
    key, default = _MISSING_CONSEQUENCE[local_check]
    return missing, (LocalizedMessage(key, default, values={"ips": ", ".join(missing)}),)


def listen_local_check_warnings(state: Mapping[str, str], local_check: Optional[bool]) -> Tuple[LocalizedMessage, ...]:
    """The warning that the loaded fixed-mode table maps listen addresses that are not local, when it does."""
    if not _is_fixed(state) or local_check is not False:
        return ()
    return (
        LocalizedMessage(
            "runtime_binding.warning.listen_local_check_missing",
            "WARNING: this system lacks C9, the nftables fib match, so LOHA cannot check that LISTEN_IPS "
            "are this host's addresses: traffic from internal clients and this host to mapped ports on a listen "
            "address that is not on this host is redirected to the backends. " + C9_REMEDY,
        ),
    )


def resolve_runtime_binding(state: Mapping[str, str], adapter: SystemAdapter) -> RuntimeBindingResolution:
    external = resolve_external_binding(state, adapter)
    listener = resolve_listener_binding(state, adapter, external)
    return RuntimeBindingResolution(external=external, listener=listener)


def sync_runtime_binding_state(
    state: Mapping[str, str],
    adapter: SystemAdapter,
    *,
    local_check: Optional[bool],
    only_if_shortcuts: bool = False,
) -> Tuple[Dict[str, str], Tuple[LocalizedMessage, ...]]:
    """``local_check`` is the drift record's (recorded_listen_local_check): saving loads nothing, so the
    warning about a missing address says what the table loaded last does with it, or both outcomes."""
    updated = dict(state)
    raw_external = trim_spaces(updated.get("EXTERNAL_IFS", "")).lower()
    raw_listen = trim_spaces(updated.get("LISTEN_IPS", "")).lower()
    if only_if_shortcuts and raw_external != "auto" and raw_listen != "auto":
        return updated, ()
    resolution = resolve_runtime_binding(updated, adapter)
    notices = tuple(runtime_binding_persist_notices(updated, resolution))
    updated.update(resolution.values)
    notices += missing_listen_ips(updated, adapter, local_check)[1]
    return updated, notices


def runtime_binding_persist_notices(
    raw_state: Mapping[str, str],
    resolution: RuntimeBindingResolution,
) -> List[LocalizedMessage]:
    notices: List[LocalizedMessage] = []
    raw_external = trim_spaces(raw_state.get("EXTERNAL_IFS", "")).lower()
    raw_listen = trim_spaces(raw_state.get("LISTEN_IPS", "")).lower()
    if raw_external == "auto":
        notices.append(
            LocalizedMessage(
                "runtime_binding.notice.external_auto_materialized",
                "EXTERNAL_IFS=auto was resolved to {value} before saving; loha.conf will store that resolved value.",
                values={"value": resolution.external.interface},
            )
        )
    if raw_listen == "auto":
        notices.append(
            LocalizedMessage(
                "runtime_binding.notice.listen_auto_materialized",
                "LISTEN_IPS=auto was resolved to {value} before saving; loha.conf will store that resolved value.",
                values={"value": resolution.listener.listen_ips},
            )
        )
    return notices


_EXTERNAL_AUTO_HINT = "Set EXTERNAL_IFS manually."


def runtime_binding_doctor_results(
    state: Mapping[str, str], adapter: SystemAdapter, local_check: Optional[bool]
) -> List[DoctorResult]:
    """``local_check`` is the loaded table's (ControlPlaneStatus): whether it maps a listen address only while local."""
    try:
        external = resolve_external_binding(state, adapter)
    except _RESOLUTION_ERRORS as exc:
        return _external_failure_results(exc, state)
    results = [_external_resolved_result(external)]
    try:
        listener = resolve_listener_binding(state, adapter, external)
    except _RESOLUTION_ERRORS as exc:
        return [*results, _listener_failure_result(exc)]
    results.append(_listener_resolved_result(external, listener))
    return results + _listen_ips_presence_results(listener, adapter, local_check)


def _external_failure_results(exc: Exception, state: Mapping[str, str]) -> List[DoctorResult]:
    auto = trim_spaces(state.get("EXTERNAL_IFS", "")).lower() == "auto"
    if not (auto and isinstance(exc, ExternalInterfaceError)):
        return [doctor_result(
            "fail",
            "doctor.runtime_binding.external_invalid",
            "Runtime binding check: external binding is invalid",
            detail=str(exc),
        )]
    if not exc.interfaces:
        return [doctor_result(
            "fail",
            "doctor.runtime_binding.external_auto_missing",
            "Runtime binding check: EXTERNAL_IFS=auto could not resolve any default IPv4 egress interface",
            hint_key="doctor.runtime_binding.external_auto_hint",
            hint_default=_EXTERNAL_AUTO_HINT,
        )]
    interfaces = ",".join(exc.interfaces)
    results = [doctor_result(
        "fail",
        "doctor.runtime_binding.external_auto_multi",
        "Runtime binding check: EXTERNAL_IFS=auto found multiple default IPv4 egress interfaces ({interfaces})",
        interfaces=interfaces,
        hint_key="doctor.runtime_binding.external_auto_hint",
        hint_default=_EXTERNAL_AUTO_HINT,
    )]
    if trim_spaces(state.get("LISTEN_IPS", "")).lower() == "auto":
        results.append(doctor_result(
            "fail",
            "doctor.runtime_binding.listener_auto_blocked_by_external_auto",
            "Runtime binding check: LISTEN_IPS=auto cannot resolve safely because EXTERNAL_IFS=auto sees multiple default egress interfaces ({interfaces})",
            interfaces=interfaces,
            hint_key="doctor.runtime_binding.listener_auto_blocked_hint",
            hint_default="Set EXTERNAL_IFS and LISTEN_IPS manually.",
        ))
    return results


def _external_resolved_result(external: ExternalBindingResolution) -> DoctorResult:
    if external.origin == "auto":
        return doctor_result(
            "pass",
            "doctor.runtime_binding.external_auto_resolved",
            "Runtime binding check: EXTERNAL_IFS=auto resolves to external interface {interface}",
            detail_key="doctor.runtime_binding.external_auto_detail",
            detail_default="materialized EXTERNAL_IFS={value}",
            hint_key="runtime_binding.note.external_auto",
            hint_default=(
                "If the main routing table has multiple default IPv4 routes, set the external interface binding "
                "manually instead of using auto."
            ),
            interface=external.interface,
            value=external.interface,
        )
    return doctor_result(
        "pass",
        "doctor.runtime_binding.external_explicit",
        "Runtime binding check: external binding uses configured values",
        detail_key="doctor.runtime_binding.external_explicit_detail",
        detail_default="EXTERNAL_IFS={external_ifs}",
        external_ifs=external.interface,
    )


def _listener_failure_result(exc: Exception) -> DoctorResult:
    if isinstance(exc, ExternalInterfaceError) and exc.interfaces:
        return doctor_result(
            "fail",
            "doctor.runtime_binding.listener_auto_missing",
            "Runtime binding check: LISTEN_IPS=auto could not resolve any global IPv4 on external interface {interface}",
            interface=exc.interfaces[0],
            hint_key="doctor.runtime_binding.listener_auto_hint",
            hint_default="Assign a global IPv4 to the external interface, or set LISTEN_IPS manually.",
        )
    return doctor_result(
        "fail",
        "doctor.runtime_binding.listener_invalid",
        "Runtime binding check: listener binding is invalid",
        detail=str(exc),
    )


def _listener_resolved_result(external: ExternalBindingResolution, listener: ListenerBindingResolution) -> DoctorResult:
    if listener.origin == "auto":
        return doctor_result(
            "pass",
            "doctor.runtime_binding.listener_auto_resolved",
            "Runtime binding check: LISTEN_IPS=auto resolves on external interface {interface} ({listen_ips})",
            interface=external.interface,
            listen_ips=listener.listen_ips,
            detail_key="doctor.runtime_binding.listener_auto_detail",
            detail_default="DEFAULT_SNAT_IP={default_snat_ip}",
            hint_key="runtime_binding.note.listen_auto",
            hint_default=(
                "Exposure address binding in auto mode resolves external IPv4 addresses from the external interface "
                "at runtime."
            ),
            default_snat_ip=listener.default_snat_ip,
        )
    return doctor_result(
        "pass",
        "doctor.runtime_binding.listener_explicit",
        "Runtime binding check: listener binding uses configured values",
        detail_key="doctor.runtime_binding.listener_explicit_detail",
        detail_default="LISTEN_IPS={listen_ips} DEFAULT_SNAT_IP={default_snat_ip}",
        listen_ips=listener.listen_ips,
        default_snat_ip=listener.default_snat_ip,
    )


_LOCAL_CHECK_HINT = {
    True: (
        "doctor.runtime_binding.listen_ips_missing_hint_checked",
        "The LOHA table is loaded and protects as usual. Traffic to these addresses is not redirected to the "
        "backends; their mappings forward once the address is added to any interface of this host, without a "
        "reload. If an address is wrong, correct LISTEN_IPS.",
    ),
    False: (
        "doctor.runtime_binding.listen_ips_missing_hint_unchecked",
        "This system cannot check for local addresses, so traffic from internal clients and this host to mapped "
        "ports on these addresses is redirected to the backends. Correct LISTEN_IPS or add the address to "
        "this host; the C9 check above says how to turn the local-address check on.",
    ),
    None: (
        "doctor.runtime_binding.listen_ips_missing_hint_unknown",
        "No completed load is recorded yet. Once loaded, traffic to these addresses is redirected to the "
        "backends only if the kernel lacks C9, the nftables fib match. Correct LISTEN_IPS or add the address "
        "to this host.",
    ),
}


def _listen_ips_presence_results(
    listener: ListenerBindingResolution, adapter: SystemAdapter, local_check: Optional[bool]
) -> List[DoctorResult]:
    state = {"LISTEN_IPS": listener.listen_ips}
    results = []
    if _is_fixed(state) and local_check is not None:
        results.append(
            doctor_result(
                "pass",
                "doctor.runtime_binding.listen_local_check",
                "Runtime binding check: the LOHA table maps a listen address only while it is on this host",
            )
            if local_check
            else doctor_result(
                "warn",
                "doctor.runtime_binding.listen_local_check_missing",
                "Runtime binding check: this system lacks C9, the nftables fib match; a listen address "
                "that is not on this host is still mapped",
                hint_key="doctor.runtime_binding.listen_local_check_missing_hint",
                hint_default=(
                    "Traffic from internal clients and this host to mapped ports on such an address is redirected "
                    "to the backends. " + C9_REMEDY
                ),
            )
        )
    missing, _warning = missing_listen_ips(state, adapter, local_check)
    if missing is None:
        return [*results, doctor_result(
            "warn",
            "doctor.runtime_binding.listen_ips_unreadable",
            "Runtime binding check: cannot read this host's local addresses to check LISTEN_IPS",
        )]
    if not missing:
        return results
    hint_key, hint_default = _LOCAL_CHECK_HINT[local_check]
    return [*results, doctor_result(
        "warn",
        "doctor.runtime_binding.listen_ips_missing",
        "Runtime binding check: LISTEN_IPS not on this host yet: {ips}",
        ips=", ".join(missing),
        hint_key=hint_key,
        hint_default=hint_default,
    )]


def hairpin_reachable_addresses(
    adapter: SystemAdapter, external_if: str, excluded_nets: Sequence[str]
) -> List[Tuple[str, str, str]]:
    """(interface, address, its network) of each address of this host that the dynamic mode's hairpin entry maps.

    That entry takes internal clients' packets to any local address outside
    127.0.0.0/8 and the excluded networks (LAN_NETS and HAIRPIN_EXCLUDE_NETS),
    so besides the external interface's own addresses, which it is for, it
    also maps those of a Docker bridge, a management port or a VPN. The
    network is the one the interface has the address in, the one to exclude
    it by, or the address alone where that network also holds an external
    address: excluding it would turn hairpin off there. Raises ApplyError
    when the addresses cannot be read.
    """
    excluded = [ip_network(item) for item in (*excluded_nets, "127.0.0.0/8")]
    external = [ip_address(address) for address in adapter.global_ipv4s(external_if)]
    found = []
    for interface in adapter.list_interfaces():
        if interface == external_if:
            continue
        networks = [ip_network(item) for item in adapter.ipv4_networks(interface)]
        for address in adapter.global_ipv4s(interface):
            value = ip_address(address)
            if any(value in network for network in excluded):
                continue
            network = next((network for network in networks if value in network), ip_network(f"{address}/32"))
            if any(other in network for other in external):
                network = ip_network(f"{address}/32")
            found.append((interface, address, str(network)))
    return found


def _mapped_address_check(
    config: Union[CanonicalConfig, Mapping[str, str]], adapter: SystemAdapter
) -> Optional[Callable[[str], bool]]:
    """Whether a general rule maps a given local address; None when that cannot be told now, or nothing is listed.

    The fixed mode maps the listen addresses. The dynamic mode maps every
    address of the external interface, and through the hairpin entry, which
    ENABLE_HAIRPIN does not turn off, every local address outside
    127.0.0.0/8, LAN_NETS and HAIRPIN_EXCLUDE_NETS; the local routing table is
    the one that entry's fib match consults. ``ip`` lists no address for an
    external interface that does not exist either, so no address also gives None,
    as does an empty local routing table, which always holds loopback.
    """
    fixed = listen_addresses(config)
    if fixed is not None:
        # Empty before setup has written loha.conf: no address is known, not "none is mapped".
        return set(fixed).__contains__ if fixed else None
    excluded_nets = (
        *parse_csv(config["LAN_NETS"], kind="cidr"),
        *parse_csv(config["HAIRPIN_EXCLUDE_NETS"], kind="cidr", allow_empty=True),
        "127.0.0.0/8",
    )
    excluded = [ip_network(item) for item in excluded_nets]
    try:
        external = set(adapter.global_ipv4s(external_interface(config)))
        local = [ip_network(item, strict=False) for item in adapter.local_ipv4_networks()]
    except (ApplyError, ValueError):
        return None
    if not external or not local:
        return None

    def mapped(address: str) -> bool:
        value = ip_address(address)
        return address in external or (
            any(value in network for network in local) and not any(value in network for network in excluded)
        )

    return mapped


def listener_conflicts(
    config: Union[CanonicalConfig, Mapping[str, str]],
    adapter: SystemAdapter,
    targets: Iterable[Tuple[str, Optional[str], PortSpec]],
) -> Optional[Tuple[Tuple[str, int], ...]]:
    """Each (proto, port) of the rules ``targets`` (proto, listen address or None, listen ports) that a local socket is on.

    A socket conflicts when the rule maps the address it receives on, so
    traffic to that address and port reaches the backend instead of it; one
    that receives on every IPv4 address always conflicts. None when the
    sockets cannot be listed. When the addresses a general rule maps cannot be
    read, its ports are compared alone. That only reports more conflicts,
    which --force still overrides, so it is not announced: a separate notice
    would only repeat what the conflict already says.
    """
    listeners = adapter.scan_listeners()
    if listeners is None:
        return None
    addresses: Dict[Tuple[str, int], List[str]] = {}
    for kind, number, address in listeners:
        addresses.setdefault((kind, number), []).append(address)
    targets = list(targets)
    general: Callable[[str], bool] = lambda _address: True
    if any(listen_ip is None for _proto, listen_ip, _ports in targets):
        general = _mapped_address_check(config, adapter) or general
    conflicts: List[Tuple[str, int]] = []
    for proto, listen_ip, ports in targets:
        maps = general if listen_ip is None else listen_ip.__eq__
        proto = proto.lower()
        conflicts.extend(
            (proto, port)
            for port in range(ports.start, ports.end + 1)
            if any(address == LISTEN_ANY or maps(address) for address in addresses.get((proto, port), ()))
        )
    # Two per-address rules on one port both meet a socket on every address.
    return tuple(dict.fromkeys(conflicts))
