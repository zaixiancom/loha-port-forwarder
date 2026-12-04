import ipaddress
import json
from typing import Any, List, Optional

from .capability import PROBE_TABLE_PREFIX
from .config import external_interface, listen_addresses
from .constants import FOREIGN_DNAT_COUNTER, LOHA_NFT_TABLE_NAME, STRICT_DROP_COUNTER
from .exceptions import ApplyError
from .models import CanonicalConfig, DoctorResult, RulesFile, doctor_result
from .system import COMMAND_ERRORS, STATUS_OBSERVATION_TIMEOUT_SECONDS, SystemAdapter, parse_ip_json

BRIDGE_CALL_IPTABLES = "net.bridge.bridge-nf-call-iptables"


def _ruleset_records(adapter: SystemAdapter) -> Optional[List[tuple[str, dict[str, Any]]]]:
    try:
        listing = adapter.run(
            ["nft", "--json", "list", "ruleset"], check=False, timeout_seconds=STATUS_OBSERVATION_TIMEOUT_SECONDS
        )
        items = json.loads(listing.stdout)["nftables"] if listing.returncode == 0 else None
    except (*COMMAND_ERRORS, ValueError, KeyError, TypeError):
        return None
    if not isinstance(items, list):
        return None
    return [
        (kind, payload)
        for item in items
        if isinstance(item, dict)
        for kind, payload in item.items()
        if isinstance(payload, dict)
    ]


def _intervals(operand: Any) -> Optional[List[tuple[int, int]]]:
    """The integer intervals an nft JSON operand matches (IPv4 addresses or ports); None if not literal."""
    if isinstance(operand, bool):
        return None
    if isinstance(operand, int):
        return [(operand, operand)]
    if isinstance(operand, str):
        try:
            address = int(ipaddress.IPv4Address(operand))
        except ValueError:
            return None
        return [(address, address)]
    if not isinstance(operand, dict):
        return None
    if isinstance(operand.get("set"), list):
        members = [_intervals(member) for member in operand["set"]]
        known = [member for member in members if member is not None]
        return None if len(known) != len(members) else [interval for member in known for interval in member]
    if isinstance(operand.get("prefix"), dict):
        try:
            network = ipaddress.IPv4Network(f"{operand['prefix']['addr']}/{operand['prefix']['len']}", strict=False)
        except (KeyError, ValueError):
            return None
        return [(int(network.network_address), int(network.broadcast_address))]
    bounds = operand.get("range")
    if isinstance(bounds, list) and len(bounds) == 2:
        low, high = _intervals(bounds[0]), _intervals(bounds[1])
        return None if low is None or high is None else [(low[0][0], high[0][1])]
    return None


def _overlaps(intervals: Optional[List[tuple[int, int]]], low: int, high: int) -> bool:
    """An operand LOHA cannot read is taken to match: the check only warns."""
    return intervals is None or any(start <= high and low <= end for start, end in intervals)


def _dnats_loha_endpoint(expressions: List[Any], endpoints: List[tuple[int, str, int, int]]) -> bool:
    """Whether a rule of another table DNATs a LOHA listen address and port."""
    statements = [item for item in expressions if isinstance(item, dict)]
    dnat = next((item["dnat"] for item in statements if isinstance(item.get("dnat"), dict)), None)
    if dnat is None:
        return False
    daddr = dport = protos = None
    # "dnat to tcp dport map { 8080 : ... }": the map's keys are the ports it takes.
    # A named map ("data": "@m") or any other shape stays unread, so it matches.
    addr = dnat.get("addr")
    mapped = addr.get("map") if isinstance(addr, dict) else None
    key = mapped.get("key") if isinstance(mapped, dict) else None
    payload = key.get("payload") if isinstance(key, dict) else None
    data = mapped.get("data") if isinstance(mapped, dict) else None
    pairs = data.get("set") if isinstance(data, dict) else None
    if isinstance(payload, dict) and payload.get("field") == "dport" and isinstance(pairs, list):
        if all(isinstance(pair, list) and pair for pair in pairs):
            dport = _intervals({"set": [pair[0] for pair in pairs]})
    for item in statements:
        match = item.get("match")
        if not isinstance(match, dict) or match.get("op") not in (None, "=="):
            continue
        left, right = match.get("left"), match.get("right")
        payload = left.get("payload") if isinstance(left, dict) else None
        payload = payload if isinstance(payload, dict) else {}
        if payload == {"protocol": "ip", "field": "daddr"}:
            daddr = _intervals(right)
        elif payload.get("field") == "dport":
            dport = _intervals(right)
            if payload.get("protocol") in ("tcp", "udp"):
                protos = {payload["protocol"]}
        elif left == {"meta": {"key": "l4proto"}} or payload == {"protocol": "ip", "field": "protocol"}:
            names = right.get("set") if isinstance(right, dict) else [right]
            protos = {name for name in names if isinstance(name, str)} if isinstance(names, list) else None
    return any(
        _overlaps(daddr, address, address) and (protos is None or proto in protos) and _overlaps(dport, start, end)
        for address, proto, start, end in endpoints
    )


def _listen_endpoints(config: CanonicalConfig, rules: RulesFile, adapter: SystemAdapter) -> Optional[List[tuple[int, str, int, int]]]:
    """(address, protocol, first port, last port) of each mapped listen endpoint; None when they cannot be known.

    The dynamic listen mode listens on whatever the external interface has
    now, so its endpoints are read from the interface.
    """
    listen = listen_addresses(config)
    if listen is None:
        try:
            listen = adapter.global_ipv4s(external_interface(config))
        except ApplyError:
            return None
    return [
        (int(ipaddress.IPv4Address(address)), record.proto.lower(), record.listen.start, record.listen.end)
        for record in rules.ports
        for address in ([record.listen_ip] if record.listen_ip else listen)
    ]


def _foreign(payload: dict[str, Any]) -> bool:
    table = str(payload.get("table", ""))
    return not table.startswith(PROBE_TABLE_PREFIX) and (payload.get("family"), table) != ("ip", LOHA_NFT_TABLE_NAME)


def _counter_packets(records: List[tuple[str, dict[str, Any]]], name: str) -> object:
    counter = next(
        (payload for kind, payload in records
         if kind == "counter" and not _foreign(payload) and payload.get("name") == name),
        None,
    )
    return None if counter is None else counter.get("packets")


def _drop_counter_results(records: List[tuple[str, dict[str, Any]]], *, strict: bool) -> List[DoctorResult]:
    """What LOHA's drop counters say it dropped of other programs' traffic since the last reload."""
    results: List[DoctorResult] = []
    foreign_packets = _counter_packets(records, FOREIGN_DNAT_COUNTER)
    if isinstance(foreign_packets, int) and foreign_packets > 0:
        results.append(doctor_result(
            "warn", "doctor.coexistence.foreign_dnat_dropped",
            "Coexistence check: LOHA's protection dropped {packets} packets that another program had port-forwarded into the protected range since the last reload",
            # In strict mode every destination is protected, so moving addresses
            # out of PROTECTED_NETS is no way out.
            hint_key="doctor.hint.strict_foreign_dnat" if strict else "doctor.hint.single_protector",
            hint_default=(
                "Strict mode drops port forwarding set up by other programs, such as Docker published ports: "
                "make each one a LOHA mapping to the container or target address."
                if strict else
                "Only one program can protect a range: move those addresses out of PROTECTED_NETS, or let LOHA do that mapping."
            ),
            packets=foreign_packets,
        ))
    elif foreign_packets is not None:
        results.append(doctor_result(
            "pass", "doctor.coexistence.no_foreign_dnat_drops",
            "Coexistence check: no port forwarding by another program was dropped since the last reload",
        ))
    strict_packets = _counter_packets(records, STRICT_DROP_COUNTER) if strict else None
    if isinstance(strict_packets, int) and strict_packets > 0:
        results.append(doctor_result(
            "warn", "doctor.coexistence.strict_dropped",
            "Coexistence check: strict mode dropped {packets} packets of new connections from the external interface that LOHA did not authorize since the last reload",
            hint_key="doctor.hint.strict_dropped",
            hint_default=(
                "Strict mode also drops forwarding that is routed through this host, such as a public network routed "
                "behind it or VPN traffic: make what must pass a LOHA mapping, or set PROTECTION_MODE back to both."
            ),
            packets=strict_packets,
        ))
    elif strict_packets is not None:
        results.append(doctor_result(
            "pass", "doctor.coexistence.no_strict_drops",
            "Coexistence check: strict mode dropped no new connection from the external interface since the last reload",
        ))
    return results


def _foreign_dnat_rule_result(
    config: CanonicalConfig, rules: RulesFile, adapter: SystemAdapter, records: List[tuple[str, dict[str, Any]]]
) -> DoctorResult:
    """Whether rules of other tables port-forward a LOHA listen address and port."""
    endpoints = _listen_endpoints(config, rules, adapter)
    if endpoints is None:
        return doctor_result(
            "warn", "doctor.coexistence.listen_unreadable",
            "Coexistence check: unable to read the addresses on external interface {interface}, "
            "so port forwarding of them by other nft tables is not checked",
            interface=external_interface(config),
        )
    dnat_tables = sorted({
        f"{payload.get('family')} {payload.get('table')} (chain {payload.get('chain')})"
        for kind, payload in records
        if kind == "rule" and _foreign(payload) and _dnats_loha_endpoint(payload.get("expr") or [], endpoints)
    })
    if dnat_tables:
        return doctor_result(
            "warn", "doctor.coexistence.foreign_dnat_rules",
            "Coexistence check: other nft tables port-forward LOHA listen addresses and ports: {tables}",
            hint_key="doctor.hint.foreign_dnat_rules",
            hint_default="LOHA's nat chains run first, so LOHA's mapping takes effect and the other program's does not.",
            tables="; ".join(dnat_tables),
        )
    return doctor_result(
        "pass", "doctor.coexistence.no_foreign_dnat_rules",
        "Coexistence check: no other nft table port-forwards LOHA listen addresses and ports",
    )


def _forward_drop_result(records: List[tuple[str, dict[str, Any]]]) -> DoctorResult:
    drop_chains = sorted(
        f"{payload.get('family')} {payload.get('table')} (chain {payload.get('name')})"
        for kind, payload in records
        if kind == "chain" and _foreign(payload) and payload.get("hook") == "forward" and payload.get("policy") == "drop"
    )
    if drop_chains:
        return doctor_result(
            "warn", "doctor.coexistence.forward_drop_policy",
            "Coexistence check: other forward chains drop by default and may drop traffic LOHA forwards: {chains}",
            chains="; ".join(drop_chains),
        )
    return doctor_result(
        "pass", "doctor.coexistence.no_forward_drop_policy",
        "Coexistence check: no other forward chain drops by default",
    )


def _external_drop_tables(records: List[tuple[str, dict[str, Any]]], interface: str) -> List[str]:
    """Other tables' forward chains with a rule that drops what comes in on ``interface``.

    That is the last rule of the manual's fallback table (iifname "eth0" drop);
    the rule's other matches are not read, since the check only warns.
    """
    def chain_of(payload: dict[str, Any], name: str) -> Optional[tuple[str, str, str]]:
        """(family, table, chain) when all three are names; nft output of another shape names no chain."""
        family, table, chain = payload.get("family"), payload.get("table"), payload.get(name)
        if isinstance(family, str) and isinstance(table, str) and isinstance(chain, str):
            return family, table, chain
        return None

    forward = {
        chain_of(payload, "name") for kind, payload in records
        if kind == "chain" and _foreign(payload) and payload.get("hook") == "forward" and payload.get("family") in ("ip", "inet")
    } - {None}

    def names(operand: Any) -> List[Any]:
        """The interface names an iifname match takes: one, or the members of an anonymous set."""
        members = operand.get("set") if isinstance(operand, dict) else [operand]
        return members if isinstance(members, list) else []

    def drops(statements: Any) -> bool:
        statements = [item for item in statements if isinstance(item, dict)] if isinstance(statements, list) else []
        return any("drop" in item for item in statements) and any(
            isinstance(match, dict) and match.get("op") in (None, "==")
            and match.get("left") == {"meta": {"key": "iifname"}} and interface in names(match.get("right"))
            for match in (item.get("match") for item in statements)
        )

    found = set()
    for kind, payload in records:
        key = chain_of(payload, "chain") if kind == "rule" else None
        if key is not None and key in forward and drops(payload.get("expr")):
            found.add("{} {} (chain {})".format(*key))
    return sorted(found)


def _bridge_call_iptables(adapter: SystemAdapter, interface: str) -> Optional[bool]:
    """Whether bridged IPv4 on ``interface`` reaches the IP hooks; None when it is not a bridge.

    Raises what reading the link or the sysctl key raises, except that a
    missing key means br_netfilter is not loaded.
    """
    listing = adapter.run(
        ["ip", "-j", "-d", "link", "show", "dev", interface], check=False, timeout_seconds=STATUS_OBSERVATION_TIMEOUT_SECONDS
    )
    links = parse_ip_json(listing.stdout) if listing.returncode == 0 else []
    if not links:
        raise ApplyError((listing.stderr or listing.stdout).strip() or f"ip lists no link {interface}")
    linkinfo = links[0].get("linkinfo")
    if not isinstance(linkinfo, dict) or linkinfo.get("info_kind") != "bridge":
        return None
    try:
        value = adapter.read_sysctl_value(BRIDGE_CALL_IPTABLES, timeout_seconds=STATUS_OBSERVATION_TIMEOUT_SECONDS).strip()
    except COMMAND_ERRORS as exc:
        if any(token in str(exc).lower() for token in ("no such file", "cannot stat", "unknown key")):
            return False
        raise
    if value not in ("0", "1"):
        raise ApplyError(f"unexpected value of {BRIDGE_CALL_IPTABLES}: {value}")
    return value == "1"


def _bridge_netfilter_results(
    config: CanonicalConfig, adapter: SystemAdapter, records: Optional[List[tuple[str, dict[str, Any]]]], *, strict: bool
) -> List[DoctorResult]:
    """Whether virtual machines bridged on the external bridge are cut off.

    With br_netfilter loaded and bridge-nf-call-iptables at 1, bridged IPv4
    passes through the forward hook with the bridge itself as the input
    interface, so strict mode, and any rule dropping what comes in on the
    external interface, drops every new connection to or from those guests.
    What cannot be read warns: no reading is no evidence either way.
    """
    interface = external_interface(config)
    unreadable = ("warn", "doctor.bridge.unreadable",
                  "Bridge check: unable to read whether virtual machines bridged on external interface {interface} are cut off")
    try:
        passed = _bridge_call_iptables(adapter, interface)
    except COMMAND_ERRORS as exc:
        return [doctor_result(*unreadable, detail=str(exc), interface=interface)]
    if passed is None:
        return [doctor_result("pass", "doctor.bridge.not_bridge", "Bridge check: external interface {interface} is not a bridge",
                              interface=interface)]
    if not passed:
        return [doctor_result(
            "pass", "doctor.bridge.not_passed",
            "Bridge check: bridged IPv4 on external interface {interface} does not reach the IP hooks "
            "(br_netfilter is not loaded, or net.bridge.bridge-nf-call-iptables is 0)",
            interface=interface,
        )]
    turn_off = (
        "If nothing on this host needs bridged IPv4 to pass through the IP hooks, set "
        "net.bridge.bridge-nf-call-iptables to 0; the Proxmox VE firewall with its iptables backend sets it back to 1. "
    )
    results = [doctor_result(
        "warn", "doctor.bridge.strict",
        "Bridge check: external interface {interface} is a bridge and net.bridge.bridge-nf-call-iptables is 1, "
        "so strict mode drops every new IPv4 connection to or from the virtual machines bridged on it, in both directions",
        interface=interface, hint_key="doctor.hint.bridge_strict",
        hint_default=turn_off + 'Otherwise set PROTECTION_MODE back to both. See "Strict Mode" in the manual.',
    )] if strict else []
    # Strict mode cuts them off whatever other tables do; otherwise the ruleset decides.
    if records is None:
        return results or [doctor_result(*unreadable, detail="unable to read the nft ruleset", interface=interface)]
    tables = _external_drop_tables(records, interface)
    if tables:
        results.append(doctor_result(
            "warn", "doctor.bridge.fallback",
            "Bridge check: external interface {interface} is a bridge and net.bridge.bridge-nf-call-iptables is 1, "
            "so the drop rules for it in these tables drop every new IPv4 connection to or from the virtual machines "
            "bridged on it, in both directions: {tables}",
            interface=interface, tables="; ".join(tables), hint_key="doctor.hint.bridge_fallback",
            hint_default=turn_off + (
                'Otherwise adapt the drop rule to the bridge layout. See "Host Firewall Fallback When LOHA Is Stopped" '
                "in the manual."
            ),
        ))
    return results or [doctor_result(
        "pass", "doctor.bridge.not_cut",
        "Bridge check: net.bridge.bridge-nf-call-iptables is 1 on bridge {interface}, but neither strict mode nor a "
        "drop rule for it in another table cuts off the virtual machines bridged on it; the other modes drop only "
        "new connections to protected destinations",
        interface=interface,
    )]


def coexistence_doctor_results(
    config: CanonicalConfig, rules: Optional[RulesFile], adapter: SystemAdapter, *, strict: bool
) -> List[DoctorResult]:
    """What other programs' nftables rules on this host do to LOHA's traffic, and whether strict mode or those
    rules cut off virtual machines bridged on the external bridge. Warnings only.

    Without ``rules``, as when rules.conf cannot be parsed, the LOHA listen
    endpoints are unknown and only the check of other tables' port forwarding
    of them is left out.
    """
    records = _ruleset_records(adapter)
    bridge = _bridge_netfilter_results(config, adapter, records, strict=strict)
    if records is None:
        return [doctor_result("warn", "doctor.coexistence.unavailable", "Coexistence check: unable to read the nft ruleset"), *bridge]
    return [
        *_drop_counter_results(records, strict=strict),
        *([] if rules is None else [_foreign_dnat_rule_result(config, rules, adapter, records)]),
        _forward_drop_result(records),
        *bridge,
    ]
