import ipaddress
from typing import Any, Callable, Dict, List, Optional

from .config import (
    external_interface,
    join_csv,
    listen_addresses,
    merge_cidrs,
    parse_csv,
    protection_scope,
    protection_warnings,
)
from .control_tx import parse_desired_texts, read_desired_state, read_desired_texts, recorded_listen_local_check
from .constants import MAPPING_HINT_THRESHOLD
from .doctor_coexistence import coexistence_doctor_results
from .doctor_runtime import (
    capability_doctor_results,
    collect_systemd_state,
    control_plane_doctor_results,
    nft_runtime_doctor_results,
    structure_doctor_results,
    systemd_doctor_results,
)
from .exceptions import (
    ApplyError,
    ConfigSyntaxError,
    ConfigValidationError,
    ControlStateError,
    RulesError,
)
from .loader import LoaderService
from .locks import control_lock
from .models import CanonicalConfig, DoctorResult, Paths, RulesFile, doctor_result
from .rules import exposure_by_listen_ip, mapping_count
from .runtime_binding import hairpin_reachable_addresses, listener_conflicts, runtime_binding_doctor_results
from .system import (
    COMMAND_ERRORS,
    STATUS_OBSERVATION_TIMEOUT_SECONDS,
    SystemAdapter,
    ipv4_addr_info,
    ipv4_interface_text,
    parse_ip_json,
)
from .conntrack_status import collect_conntrack_status, conntrack_doctor_results
from .rp_filter_status import (
    collect_rp_filter_status,
    rp_filter_doctor_results,
    rp_filter_runtime_sysctl_results,
)
from .system_features import files_disabling_ip_forward, ip_forward_override_results


def format_doctor_result_lines(
    result: DoctorResult,
    *,
    translate: Optional[Callable[[str, str], str]] = None,
) -> List[str]:
    def _tr(key: str, default: str) -> str:
        if translate is None:
            return default
        return translate(key, default)

    lines = [f"[{_tr(f'doctor.level.{result.level}', result.level.upper())}] {result.render_summary(translate)}"]
    detail = result.render_detail(translate)
    hint = result.render_hint(translate)
    if detail:
        lines.append(f"  {detail}")
    if hint:
        lines.append(f"  {hint}")
    return lines


def summarize_doctor_results(
    results: List[DoctorResult],
    *,
    translate: Optional[Callable[[str, str], str]] = None,
) -> str:
    def _tr(key: str, default: str) -> str:
        if translate is None:
            return default
        return translate(key, default)

    fail_count = sum(1 for result in results if result.level == "fail")
    warn_count = sum(1 for result in results if result.level == "warn")
    if fail_count:
        return _tr("doctor.summary.fail_warn", "Doctor summary: {fail_count} fail, {warn_count} warn").format(
            fail_count=fail_count,
            warn_count=warn_count,
        )
    if warn_count:
        return _tr("doctor.summary.warn_only", "Doctor summary: 0 fail, {warn_count} warn").format(
            warn_count=warn_count
        )
    return _tr("doctor.summary.all_pass", "Doctor summary: all checks passed")


_ULA = ipaddress.IPv6Network("fc00::/7")
_LINK_LOCAL = ipaddress.IPv6Network("fe80::/10")


def _ip_json(adapter: SystemAdapter, argv: List[str]) -> List[Dict[str, Any]]:
    if not adapter.command_exists("ip"):
        raise ApplyError("Missing 'ip' command; cannot read IPv6 addresses and routes")
    listing = adapter.run(argv, check=False, timeout_seconds=STATUS_OBSERVATION_TIMEOUT_SECONDS)
    if listing.returncode != 0:
        raise ApplyError((listing.stderr or listing.stdout).strip())
    return parse_ip_json(listing.stdout)


def _reachable_internal_ipv6(adapter: SystemAdapter, external: str) -> List[str]:
    """The internal IPv6 addresses and routes that are reachable from outside, as "<interface> <what>" texts.

    Internal means every interface but lo and the external one. Reachable means
    not inside the unique local range fc00::/7, which is not routed on the
    internet, and not link-local. An address counts when it has scope global;
    a unicast route in the main table counts when it is not a default route
    (written default or ::/0), not multicast (ff00::/8), and leads
    out of an internal interface, which covers a prefix routed on to a
    downstream router and a /128 routed to a guest whose address is proxied by
    NDP on the external interface, neither of which puts an address on the
    host. A route to the network of an address already named is not repeated.
    """
    excluded = {"lo", external}
    found: Dict[str, None] = {}
    networks = set()
    for link in _ip_json(adapter, ["ip", "-j", "-6", "addr", "show"]):
        interface = link.get("ifname")
        if not isinstance(interface, str) or interface in excluded:
            continue
        for entry in link.get("addr_info") or ():
            if not isinstance(entry, dict) or entry.get("scope") != "global" or not isinstance(entry.get("local"), str):
                continue
            address = ipaddress.IPv6Interface(f"{entry['local']}/{entry.get('prefixlen', 128)}")
            if address.ip not in _ULA:
                found.setdefault(f"{interface} {address}")
                networks.add((interface, address.network))
    for route in _ip_json(adapter, ["ip", "-j", "-6", "route", "show", "table", "main"]):
        destination = route.get("dst")
        # ip lists a unicast route with type "unicast" or with no type; the
        # others (unreachable, blackhole, prohibit, throw, ...) forward nothing.
        if not isinstance(destination, str) or destination == "default" or (route.get("type") or "unicast") != "unicast":
            continue
        network = ipaddress.IPv6Network(destination, strict=False)
        if network.prefixlen == 0 or network.is_multicast or network.subnet_of(_ULA) or network.subnet_of(_LINK_LOCAL):
            continue
        # A multipath route names its devices on its nexthops instead.
        for hop in (route, *(route.get("nexthops") or ())):
            interface = hop.get("dev") if isinstance(hop, dict) else None
            if isinstance(interface, str) and interface not in excluded and (interface, network) not in networks:
                found.setdefault(f"{interface} route {network}")
    return list(found)


def _ipv6_forwarding_results(config: CanonicalConfig, adapter: SystemAdapter) -> List[DoctorResult]:
    """Whether forwarded IPv6 is exposed, which LOHA neither filters nor forwards: it manages IPv4 only.

    Forwarding alone exposes nothing: Docker turns it on and sets its own
    forward policy to drop, and a host whose internal interfaces have only
    link-local or unique local addresses has nothing reachable to forward to.
    So with forwarding on, this warns only when an internal interface has an
    address or a route reachable from outside (see _reachable_internal_ipv6),
    and when they cannot be read, since no listing is no evidence either way.
    """
    try:
        value = adapter.read_sysctl_value("net.ipv6.conf.all.forwarding", timeout_seconds=STATUS_OBSERVATION_TIMEOUT_SECONDS)
    except COMMAND_ERRORS as exc:
        # The key exists only while the kernel has IPv6 (absent with ipv6.disable=1).
        if any(token in str(exc).lower() for token in ("no such file", "cannot stat", "unknown key")):
            return [doctor_result("pass", "doctor.ipv6.unavailable", "IPv6 check: IPv6 is not available on this host")]
        return [doctor_result("warn", "doctor.ipv6.unreadable", "IPv6 check: unable to read net.ipv6.conf.all.forwarding", detail=str(exc))]
    if value.strip() == "0":
        return [doctor_result("pass", "doctor.ipv6.forwarding_off", "IPv6 check: IPv6 forwarding is off")]
    try:
        reachable = _reachable_internal_ipv6(adapter, external_interface(config))
    except (*COMMAND_ERRORS, ValueError) as exc:
        return [doctor_result(
            "warn", "doctor.ipv6.exposure_unreadable",
            "IPv6 check: IPv6 forwarding is on, and the IPv6 addresses and routes of the internal interfaces "
            "cannot be read, so whether they are reachable from outside is not checked",
            detail=str(exc),
        )]
    if not reachable:
        return [doctor_result(
            "pass", "doctor.ipv6.not_exposed",
            "IPv6 check: IPv6 forwarding is on, but no internal interface has an IPv6 address or route "
            "reachable from outside",
        )]
    return [doctor_result(
        "warn", "doctor.ipv6.exposed",
        "IPv6 check: IPv6 forwarding is on, and LOHA does not filter IPv6: these internal IPv6 addresses and "
        "routes can be reached directly from outside: {targets}",
        hint_key="doctor.hint.ipv6_exposed",
        hint_default=(
            'Protect them with the host firewall as described in "Protecting Forwarded IPv6 With the Host Firewall" '
            "in the manual, or turn IPv6 forwarding off. If the host firewall already filters them, ignore this warning."
        ),
        targets=", ".join(reachable),
    )]


def _dynamic_address_results(config: CanonicalConfig, adapter: SystemAdapter) -> List[DoctorResult]:
    """Whether the external addresses may change: LISTEN_IPS=dynamic follows them, a fixed list does not."""
    interface = external_interface(config)
    if listen_addresses(config) is None:
        return [doctor_result(
            "pass", "doctor.dynamic.followed",
            "Address check: LOHA follows the addresses on external interface {interface} (LISTEN_IPS=dynamic)",
            interface=interface,
        )]
    try:
        listing = adapter.run(
            ["ip", "-j", "-4", "addr", "show", "dev", interface],
            check=False, timeout_seconds=STATUS_OBSERVATION_TIMEOUT_SECONDS,
        )
        if listing.returncode != 0:
            raise ApplyError((listing.stderr or listing.stdout).strip())
        entries = ipv4_addr_info(listing.stdout)
    except COMMAND_ERRORS as exc:
        # No listing is no evidence either way: say so instead of passing.
        return [doctor_result(
            "warn", "doctor.dynamic.unreadable", "Address check: unable to read the external interface addresses",
            detail=str(exc),
        )]
    dynamic = [f"{interface} {ipv4_interface_text(entry)}" for entry in entries if entry.get("dynamic") is True]
    if dynamic:
        return [doctor_result(
            "warn", "doctor.dynamic.address",
            "Address check: external addresses are dynamic (for example from DHCP), and LISTEN_IPS lists fixed "
            "addresses, so the mappings on an address stop working when it changes: {addresses}",
            hint_key="doctor.hint.dynamic_address",
            hint_default=(
                'Set LISTEN_IPS="dynamic" so the mappings follow the addresses on the external interface, '
                "or give the interface a static address or a DHCP reservation."
            ),
            addresses=", ".join(dynamic),
        )]
    return [doctor_result("pass", "doctor.dynamic.none", "Address check: no external address is dynamic")]


def _hairpin_scope_results(config: CanonicalConfig, adapter: SystemAdapter) -> List[DoctorResult]:
    """What the dynamic mode's hairpin entry maps besides the external addresses, and which of those it leaves out.

    Both follow the addresses the host has right now, which DHCP renewals,
    redials and new bridges change, and neither widens what the external side
    reaches; so they warn and never fail.
    """
    if listen_addresses(config) is not None:
        return []
    interface = external_interface(config)
    lan_nets = parse_csv(config["LAN_NETS"], kind="cidr")
    exclude_nets = parse_csv(config["HAIRPIN_EXCLUDE_NETS"], kind="cidr", allow_empty=True)
    try:
        internal = hairpin_reachable_addresses(adapter, interface, (*lan_nets, *exclude_nets))
        external = adapter.global_ipv4s(interface)
    except ApplyError as exc:
        return [doctor_result(
            "warn", "doctor.hairpin_exclude.unreadable",
            "Hairpin check: unable to read this host's addresses, so what the hairpin entry maps is not checked",
            detail=str(exc),
        )]
    results: List[DoctorResult] = []
    if internal:
        # Two addresses of one network name it twice, and one network may hold another.
        suggested = merge_cidrs(exclude_nets, [network for _interface, _address, network in internal])
        results.append(doctor_result(
            "warn", "doctor.hairpin_exclude.uncovered",
            "Hairpin check: internal clients that connect to these addresses of this host on a mapped port are "
            "forwarded to the backend: {addresses}",
            hint_key="doctor.hint.hairpin_exclude_uncovered",
            hint_default=(
                "To keep them this host's own, run `sudo loha config set HAIRPIN_EXCLUDE_NETS {networks}`, "
                "then `sudo loha reload`."
            ),
            addresses=", ".join(f"{name} {address}" for name, address, _network in internal),
            networks=join_csv(suggested),
        ))
    else:
        results.append(doctor_result(
            "pass", "doctor.hairpin_exclude.none",
            "Hairpin check: every address of this host outside external interface {interface} is excluded from hairpin",
            interface=interface,
        ))
    covering = {"LAN_NETS": lan_nets, "HAIRPIN_EXCLUDE_NETS": exclude_nets}
    covered = [
        f"{address} ({key})"
        for address in external
        for key, nets in covering.items()
        if any(ipaddress.IPv4Address(address) in ipaddress.IPv4Network(net) for net in nets)
    ]
    if covered:
        results.append(doctor_result(
            "warn", "doctor.hairpin_exclude.external_covered",
            "Hairpin check: these addresses on external interface {interface} are inside an excluded network, so "
            "internal clients that connect to them reach this host, not the backend: {addresses}",
            hint_key="doctor.hint.hairpin_exclude_external_covered",
            hint_default="For hairpin to work on these addresses, remove the network that covers them from the key in parentheses.",
            interface=interface,
            addresses=", ".join(covered),
        ))
    else:
        results.append(doctor_result(
            "pass", "doctor.hairpin_exclude.external_clear",
            "Hairpin check: no address on external interface {interface} is inside LAN_NETS or HAIRPIN_EXCLUDE_NETS",
            interface=interface,
        ))
    return results


def _exposure_result(config: CanonicalConfig, rules: RulesFile) -> DoctorResult:
    listen = listen_addresses(config)
    exposure = exposure_by_listen_ip(rules, listen)
    if listen is None and not exposure[0][1]:
        return doctor_result(
            "pass",
            "doctor.exposure.dynamic_none",
            "Exposure check: no port is open on external interface {interface}",
            interface=external_interface(config),
        )
    if listen is None:
        return doctor_result(
            "pass",
            "doctor.exposure.dynamic",
            "Exposure check: open ports on every address of external interface {interface}: {ports}",
            interface=external_interface(config),
            ports=", ".join(exposure[0][1]),
        )
    general = len(exposure) > 1 and any(record.listen_ip is None for record in rules.ports)
    return doctor_result(
        "pass",
        "doctor.exposure.summary",
        "Exposure check: open ports by listen address: {exposure}",
        hint_key="doctor.exposure.general_note" if general else "",
        hint_default="General rules apply on all {count} listen addresses" if general else "",
        exposure="; ".join(f"{address}: {', '.join(ports) or '-'}" for address, ports in exposure),
        count=len(exposure),
    )


def _protection_results(config: CanonicalConfig) -> List[DoctorResult]:
    scope = protection_scope(config)
    if scope.mode == "all":
        results = [doctor_result(
            "pass", "doctor.protection.all",
            "Protection check: strict mode; every new connection from the external interface that LOHA did not "
            "authorize is dropped, including forwarding set up by other programs; services on this host are not affected",
        )]
    elif not scope.nets:
        results = [doctor_result("pass", "doctor.protection.backends", "Protection check: exposed backends only")]
    elif scope.derived:
        results = [doctor_result(
            "pass", "doctor.protection.derived",
            "Protection check: {mode}; private parts of LAN_NETS: {nets}",
            mode=scope.mode, nets=", ".join(scope.nets),
        )]
    else:
        results = [doctor_result(
            "pass", "doctor.protection.explicit",
            "Protection check: {mode}; PROTECTED_NETS: {nets}",
            mode=scope.mode, nets=", ".join(scope.nets),
        )]
    for warning in protection_warnings(config, scope):
        # Protection warnings carry only text values; str() keeps them unchanged and
        # matches the text-typed keyword parameters of doctor_result.
        values = {key: str(value) for key, value in warning.values.items()}
        results.append(doctor_result("warn", warning.message_key, warning.default_message, **values))
    return results


def _mapping_scale_results(rules: RulesFile) -> List[DoctorResult]:
    count = mapping_count(rules.ports)
    if count <= MAPPING_HINT_THRESHOLD:
        return []
    return [
        doctor_result(
            "warn",
            "doctor.scale.mapping_hint",
            "Scale check: {count} port mappings, above the recommended {threshold}: reload and status may be slow on low-end hosts",
            count=f"{count:,}",
            threshold=f"{MAPPING_HINT_THRESHOLD:,}",
        )
    ]


def _listener_conflict_results(config: CanonicalConfig, rules: RulesFile, adapter: SystemAdapter) -> List[DoctorResult]:
    found = listener_conflicts(config, adapter, [(record.proto, record.listen_ip, record.listen) for record in rules.ports])
    if found is None:
        return [
            doctor_result(
                "warn",
                "doctor.listener.scan_unavailable",
                "Listener conflict check: listener scan unavailable",
                hint_key="doctor.hint.listener_scan_unavailable",
                hint_default="Install `ss` and run with enough privileges to inspect local listeners.",
            )
        ]

    conflicts = [f"{proto} {port}" for proto, port in found]
    if conflicts:
        return [
            doctor_result(
                "warn",
                "doctor.listener.conflict",
                "Listener conflict check: local listeners overlap with exposed ports",
                detail_key="doctor.listener.conflict_detail",
                detail_default="{conflicts}",
                conflicts=", ".join(conflicts),
            )
        ]
    return [
        doctor_result(
            "pass",
            "doctor.listener.no_conflict",
            "Listener conflict check: no local listener conflicts detected",
        )
    ]


def run_doctor(paths: Paths, adapter: SystemAdapter) -> List[DoctorResult]:
    results: List[DoctorResult] = []

    for binary in ("python3", "nft", "ip"):
        if adapter.command_exists(binary):
            results.append(
                doctor_result(
                    "pass",
                    "doctor.dependency.available",
                    "Dependency check: {binary} is available",
                    binary=binary,
                )
            )
        else:
            results.append(
                doctor_result(
                    "fail",
                    "doctor.dependency.missing",
                    "Dependency check: missing {binary}",
                    binary=binary,
                )
            )

    results.extend(control_plane_doctor_results(paths, adapter=adapter))
    results.extend(capability_doctor_results(paths, adapter))

    rules: Optional[RulesFile] = None
    rules_result = doctor_result("pass", "doctor.rules.valid", "Rules check: rules.conf is valid")
    try:
        try:
            with control_lock(paths) as lock:
                snapshot = read_desired_state(lock)
            config, rules = snapshot.config, snapshot.rules
        except RulesError as exc:
            rules_result = doctor_result("fail", "doctor.rules.invalid", "Rules check: rules.conf is invalid", detail=str(exc))
            # rules.conf is parsed before loha.conf, so read loha.conf on its own:
            # the checks that need only the configuration still run.
            with control_lock(paths) as lock:
                config_text = read_desired_texts(lock)[0]
            config = parse_desired_texts(config_text, "").config
        results.append(doctor_result("pass", "doctor.config.valid", "Config check: loha.conf is valid"))
    except (FileNotFoundError, ConfigSyntaxError, ConfigValidationError, ControlStateError) as exc:
        results.append(doctor_result("fail", "doctor.config.invalid", "Config check: loha.conf is invalid", detail=str(exc)))
        return results

    results.append(rules_result)

    systemd_state = collect_systemd_state(paths, adapter)
    results.extend(systemd_doctor_results(paths, systemd_state))

    rp_filter_report = collect_rp_filter_status(paths, config, adapter)
    conntrack_report = collect_conntrack_status(paths, config, adapter)
    results.extend(rp_filter_runtime_sysctl_results(rp_filter_report))
    results.extend(ip_forward_override_results(files_disabling_ip_forward(adapter)))

    results.extend(nft_runtime_doctor_results(paths, adapter, systemd_state=systemd_state))
    # Without rules the checks of the mappings have nothing to check, and the
    # renderer would only fail on the same error again: they are left out.
    # The coexistence checks leave out only their check of the mappings.
    if adapter.command_exists("nft"):
        results.extend(structure_doctor_results(adapter, systemd_state))
        results.extend(coexistence_doctor_results(config, rules, adapter, strict=config["PROTECTION_MODE"] == "all"))
    if rules is not None:
        results.extend(_listener_conflict_results(config, rules, adapter))
        results.append(_exposure_result(config, rules))
    results.extend(_protection_results(config))
    if rules is not None:
        results.extend(_mapping_scale_results(rules))
    results.extend(runtime_binding_doctor_results(config.as_dict(), adapter, recorded_listen_local_check(paths)))
    results.extend(_dynamic_address_results(config, adapter))
    results.extend(_hairpin_scope_results(config, adapter))
    results.extend(_ipv6_forwarding_results(config, adapter))

    if rules is not None:
        try:
            # Either entry renders alike; probing C9 would load a table, which doctor never does.
            with control_lock(paths) as lock:
                desired = read_desired_state(lock)
            LoaderService(paths=paths, adapter=adapter).render(desired, local_check=True)
            results.append(doctor_result("pass", "doctor.renderer.pass", "Renderer check: rules render successfully"))
        except Exception as exc:
            # Rendering rereads the saved state and runs the whole renderer, which
            # can fail in many ways; each one is reported as a failed check, so
            # doctor still exits non-zero and nothing is hidden.
            results.append(doctor_result("fail", "doctor.renderer.fail", "Renderer check: rules render failed", detail=str(exc)))

    results.extend(rp_filter_doctor_results(rp_filter_report))
    results.extend(conntrack_doctor_results(conntrack_report))

    return results
