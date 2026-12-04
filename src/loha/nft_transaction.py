"""Structured nft table plan with native output and the expected table structure.

The native ruleset (applied, and kept as the debug copy) and the expected
list-table document are serialized from one policy plan. The expected
document holds the table, chains, sets, maps and their elements, and one
record per rule without its expressions: rules are compared by count only.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
import ipaddress
import json
from typing import Any, Mapping, Optional, Sequence

from .config import external_interface, listen_addresses
from .constants import FOREIGN_DNAT_COUNTER, LOHA_NFT_TABLE_NAME, STRICT_DROP_COUNTER
from .exceptions import ConfigValidationError, RulesValidationError
from .models import RenderContext
from .rules import check_listen_addresses


NFT_FAMILY = "ip"
NFT_TABLE = LOHA_NFT_TABLE_NAME
# Fixed just ahead of the usual -100/100 nat chains, so a contested entry
# resolves the same way whichever table loads last.
NFT_DSTNAT_PRIORITY = -128
NFT_SRCNAT_PRIORITY = 99
NFT_FORWARD_PRIORITY = -5

# The table objects other modules read from a live listing.
LISTEN_IPS_SET = "listen_ips"
DNAT_MAP = "dnat_rules"
DNAT_MAP_BY_IP = "dnat_rules_by_ip"
BINDINGS_SET = "dnat_bindings"
BINDINGS_SET_BY_IP = "dnat_bindings_by_ip"
# Declared only in the dynamic listen mode.
HAIRPIN_EXCLUDE_SET = "hairpin_exclude_nets"

# The local-address matches of the entries: in the dynamic listen mode a local
# address of the interface the packet came in on, and any local address; in
# the fixed mode any local address (C9).
_FIB_LOCAL_ON_IIF = "fib daddr . iif type local"
_FIB_LOCAL = "fib daddr type local"


@dataclass(frozen=True)
class _Dnat:
    proto: str
    listen_port: int
    destination_ip: str
    destination_port: int
    # None for a general rule.
    listen_ip: Optional[str] = None


@dataclass(frozen=True)
class _Rule:
    native: str
    comment: str = ""


@dataclass(frozen=True)
class _Object:
    kind: str
    name: str
    definition: Mapping[str, Any]
    native_type: tuple[str, ...] = ()
    native_attributes: tuple[str, ...] = ()
    elements: tuple[str, ...] = ()
    json_elements: tuple[Any, ...] = ()
    rules: tuple[_Rule, ...] = ()


@dataclass(frozen=True)
class NftTransactionOutput:
    full_ruleset: str
    expected_nft_structure: str


@dataclass(frozen=True)
class _TablePlan:
    config: Mapping[str, str]
    defines: tuple[str, ...]
    objects: tuple[_Object, ...]


def _csv(value: str) -> tuple[str, ...]:
    return tuple(part for part in value.split(",") if part)


def _iface_set(value: str) -> str:
    return "{ " + ", ".join(f'"{item}"' for item in _csv(value)) + " }"


def _address_set(name: str, value: str) -> _Object:
    """A named interval set of configured networks.

    Without auto-merge nft lists exactly what was loaded, but refuses
    overlapping members, so they are refused here whatever produced them:
    the config parser for configured lists, this check
    for anything derived from them, such as the private parts of LAN_NETS.
    """
    networks = sorted(ipaddress.IPv4Network(item) for item in _csv(value))
    # CIDRs are nested or disjoint, so an overlap shows between sorted neighbours.
    for left, right in zip(networks, networks[1:]):
        if left.overlaps(right):
            raise ConfigValidationError(
                f"{name} would hold overlapping networks: {left} and {right}"
            )
    native: list[str] = []
    members: list[Any] = []
    for network in networks:
        if network.prefixlen == network.max_prefixlen:
            native.append(str(network.network_address))
            members.append(str(network.network_address))
        else:
            native.append(str(network))
            members.append(
                {"prefix": {"addr": str(network.network_address), "len": network.prefixlen}}
            )
    return _Object(
        kind="set",
        name=name,
        definition={
            "family": NFT_FAMILY,
            "table": NFT_TABLE,
            "name": name,
            "type": "ipv4_addr",
            "flags": ["interval"],
        },
        native_type=("ipv4_addr",),
        native_attributes=("flags interval",),
        elements=tuple(native),
        json_elements=tuple(members),
    )


def _normalize_dnat(context: RenderContext) -> tuple[tuple[_Dnat, ...], tuple[str, ...]]:
    """The one batch of mappings both maps, both binding sets and the backend set come from.

    The rules parser has already refused general and per-address rules sharing a
    port; the listen addresses are checked against this config here too.
    """
    check_listen_addresses(context.rules, listen_addresses(context.config))
    backend_map = context.rules.backend_map()
    records: list[_Dnat] = []
    seen: dict[tuple[Optional[str], str, int], tuple[str, int]] = {}
    for record in context.rules.ports:
        destination_ip = backend_map.get(record.destination, record.destination)
        for offset in range(record.listen.length):
            listen_port = record.listen.start + offset
            destination_port = record.destination_port.start + offset
            key = (record.listen_ip, record.proto, listen_port)
            target = (destination_ip, destination_port)
            previous = seen.get(key)
            if previous is not None:
                if previous == target:
                    continue
                map_name, address = (DNAT_MAP, "") if record.listen_ip is None else (DNAT_MAP_BY_IP, f"{record.listen_ip} . ")
                raise RulesValidationError(
                    "duplicate_dnat_key",
                    map_name=map_name,
                    dnat_key=f"{address}{record.proto} . {listen_port}",
                    previous=f"{previous[0]} . {previous[1]}",
                    target=f"{destination_ip} . {destination_port}",
                )
            seen[key] = target
            records.append(_Dnat(record.proto, listen_port, destination_ip, destination_port, record.listen_ip))

    backends: list[str] = []
    observed: set[str] = set()
    for dnat in records:
        if dnat.destination_ip not in observed:
            backends.append(dnat.destination_ip)
            observed.add(dnat.destination_ip)
    return tuple(records), tuple(backends)


def _defines(config: Mapping[str, str], dynamic: bool) -> tuple[str, ...]:
    lines = [
        f'define EXTERNAL_IF = "{external_interface(config)}"',
        f"define EXTERNAL_IFS = {_iface_set(config['EXTERNAL_IFS'])}",
    ]
    if not dynamic:
        lines.append(f"define DEFAULT_SNAT_IP = {config['DEFAULT_SNAT_IP']}")
    lines.append(f"define LAN_IFS = {_iface_set(config['LAN_IFS'])}")
    if config["INTERNAL_IFS"]:
        lines.append(f"define INTERNAL_IFS = {_iface_set(config['INTERNAL_IFS'])}")
    return tuple(lines)


def _key(record: _Dnat) -> list[Any]:
    """A map key: the listen address first for a per-address rule."""
    key: list[Any] = [record.proto, record.listen_port]
    if record.listen_ip is not None:
        key.insert(0, record.listen_ip)
    return key


def _dnat_elements(records: Sequence[_Dnat]) -> tuple[str, ...]:
    return tuple(
        " . ".join(map(str, _key(record))) + f" : {record.destination_ip} . {record.destination_port}"
        for record in records
    )


def _binding_elements(records: Sequence[_Dnat]) -> tuple[str, ...]:
    return tuple(
        " . ".join(map(str, (*_key(record), record.destination_ip, record.destination_port)))
        for record in records
    )


def _dnat_map_json(records: Sequence[_Dnat]) -> tuple[Any, ...]:
    return tuple(
        [
            {"concat": _key(record)},
            {"concat": [record.destination_ip, record.destination_port]},
        ]
        for record in records
    )


def _binding_json(records: Sequence[_Dnat]) -> tuple[Any, ...]:
    return tuple(
        {"concat": [*_key(record), record.destination_ip, record.destination_port]}
        for record in records
    )


def _dnat_rule(proto: str, *, by_ip: bool) -> _Rule:
    map_name = DNAT_MAP_BY_IP if by_ip else DNAT_MAP
    native_key = "meta l4proto . th dport"
    if by_ip:
        native_key = "ip daddr . " + native_key
    # The native 0.9.4 spelling needs the protocol guard ahead of the lookup.
    return _Rule(
        f"meta l4proto {proto} dnat ip addr . port to {native_key} map @{map_name}",
        comment=(
            f"DNAT {proto.upper()} traffic for one listen address using the address/protocol/service map"
            if by_ip
            else f"DNAT only {proto.upper()} traffic using the protocol/service map"
        ),
    )


# What conntrack recorded of a DNATed flow, in the order of a binding:
# original destination address, protocol and port, and reply source address and port.
_AUTHORIZED_CT_KEYS = (
    "ct original ip daddr",
    "ct original protocol",
    "ct original proto-dst",
    "ct reply ip saddr",
    "ct reply proto-src",
)
_MASQUERADE = "masquerade"
_MSS_CLAMP = "tcp flags syn tcp option maxseg size set rt mtu"


def _snat(address: str) -> str:
    return f"snat to {address}"


def _egress_nat(dynamic: bool) -> str:
    """The dynamic listen mode has no fixed source address: the interface's address is taken at the time."""
    return _MASQUERADE if dynamic else _snat("$DEFAULT_SNAT_IP")


def _authorized_rules(
    dnat: Sequence[_Dnat],
    conditions_native: str,
    action_native: str,
    *,
    comment: str,
    dynamic: bool,
) -> tuple[_Rule, ...]:
    """The one definition of a LOHA-authorized new flow.

    conntrack must have recorded a DNAT whose original destination, protocol and
    port and reply source match one mapping: a general one on any listen address,
    or one for that very address.  nft cannot OR two lookups, so each kind is its
    own rule, general first; a kind with no mappings gets no rule.  Every use
    point gets its rules from here, with its own conditions between the cheap
    leading checks and the lookups.  The protocol guard lets nft 1.0.6 type the
    ct concatenation.

    The dynamic listen mode has no listen addresses to check the original
    destination against, so a general mapping matches on the other four
    keys alone; that mode has no per-address mappings.
    """
    address, *tail = _AUTHORIZED_CT_KEYS
    tail_native = " . ".join(tail)
    branches: list[str] = []
    if any(record.listen_ip is None for record in dnat):
        listen_match = "" if dynamic else f"{address} @{LISTEN_IPS_SET} "
        branches.append(f"{listen_match}{tail_native} @{BINDINGS_SET}")
    if any(record.listen_ip is not None for record in dnat):
        branches.append(f"{address} . {tail_native} @{BINDINGS_SET_BY_IP}")
    return tuple(
        _Rule(
            " ".join(
                part
                for part in ("ct status dnat meta l4proto { tcp, udp }", conditions_native, lookup_native, action_native)
                if part
            ),
            comment=comment,
        )
        for lookup_native in branches
    )


def _counter(config: Mapping[str, str], *, drop: bool) -> str:
    enabled = config["COUNTER_MODE"] in {"minimal", "all"} if drop else config["COUNTER_MODE"] == "all"
    return "counter " if enabled else ""


# Each base chain is named after its hook: (type, priority).
_BASE_CHAINS = {
    "prerouting": ("nat", NFT_DSTNAT_PRIORITY),
    "output": ("nat", NFT_DSTNAT_PRIORITY),
    "postrouting": ("nat", NFT_SRCNAT_PRIORITY),
    "forward": ("filter", NFT_FORWARD_PRIORITY),
}


def _base_chain(name: str, rules: Sequence[_Rule]) -> _Object:
    chain_type, priority = _BASE_CHAINS[name]
    return _Object(
        kind="chain",
        name=name,
        definition={
            "family": NFT_FAMILY,
            "table": NFT_TABLE,
            "name": name,
            "type": chain_type,
            "hook": name,
            "prio": priority,
            "policy": "accept",
        },
        native_attributes=(f"type {chain_type} hook {name} priority {priority}; policy accept;",),
        rules=tuple(rules),
    )


def _host_set(name: str, elements: tuple[str, ...]) -> _Object:
    return _Object(
        kind="set",
        name=name,
        definition={"family": NFT_FAMILY, "table": NFT_TABLE, "name": name, "type": "ipv4_addr"},
        native_type=("ipv4_addr",),
        elements=elements,
        json_elements=elements,
    )


def _dnat_objects(general: Sequence[_Dnat], by_ip: Sequence[_Dnat]) -> list[_Object]:
    """Each kind's DNAT map and binding set.

    All four are always declared; an empty kind only loses the rules that use it.
    """
    value_type = ("ipv4_addr", "inet_service")
    objects: list[_Object] = []
    for map_name, set_name, key_type, records in (
        (DNAT_MAP, BINDINGS_SET, ("inet_proto", "inet_service"), general),
        (DNAT_MAP_BY_IP, BINDINGS_SET_BY_IP, ("ipv4_addr", "inet_proto", "inet_service"), by_ip),
    ):
        objects.append(
            _Object(
                kind="map",
                name=map_name,
                definition={
                    "family": NFT_FAMILY,
                    "table": NFT_TABLE,
                    "name": map_name,
                    "type": list(key_type),
                    "map": " . ".join(value_type),
                },
                native_type=(" . ".join(key_type) + " : " + " . ".join(value_type),),
                elements=_dnat_elements(records),
                json_elements=_dnat_map_json(records),
            )
        )
        objects.append(
            _Object(
                kind="set",
                name=set_name,
                definition={
                    "family": NFT_FAMILY,
                    "table": NFT_TABLE,
                    "name": set_name,
                    "type": [*key_type, *value_type],
                },
                native_type=(" . ".join((*key_type, *value_type)),),
                elements=_binding_elements(records),
                json_elements=_binding_json(records),
            )
        )
    return objects


def _egress_separate(config: Mapping[str, str]) -> bool:
    """Whether egress SNAT matches its own network set rather than LAN_NETS."""
    return config["ENABLE_EGRESS_SNAT"] == "on" and config["EGRESS_NETS"] != config["LAN_NETS"]


def _network_sets(config: Mapping[str, str], dynamic: bool) -> list[_Object]:
    """Each network list a rule matches is a named set, declared only when used."""
    return [
        _address_set(name, config[key])
        for name, key, used in (
            ("lan_nets", "LAN_NETS", True),
            # Declared even when empty: the dynamic hairpin entry always matches it.
            (HAIRPIN_EXCLUDE_SET, "HAIRPIN_EXCLUDE_NETS", dynamic),
            ("egress_nets", "EGRESS_NETS", _egress_separate(config)),
            ("trusted_internal_nets", "TRUSTED_INTERNAL_NETS", config["ENABLE_STRICT_LAN_VALIDATION"] == "on"),
            ("protected_nets", "PROTECTED_NETS", config["PROTECTION_MODE"] in {"nets", "both"}),
        )
        if used
    ]


def _counters(strict: bool) -> list[_Object]:
    return [
        _Object(
            kind="counter",
            name=name,
            definition={"family": NFT_FAMILY, "table": NFT_TABLE, "name": name},
            native_attributes=("packets 0 bytes 0",),
        )
        for name in (FOREIGN_DNAT_COUNTER, *((STRICT_DROP_COUNTER,) if strict else ()))
    ]


def _port_forwarding_chain(general: Sequence[_Dnat], by_ip: Sequence[_Dnat]) -> _Object:
    return _Object(
        kind="chain",
        name="port_forwarding",
        definition={"family": NFT_FAMILY, "table": NFT_TABLE, "name": "port_forwarding"},
        rules=tuple(
            _dnat_rule(proto, by_ip=kind_by_ip)
            for kind_by_ip, records in ((False, general), (True, by_ip))
            if records
            for proto in ("tcp", "udp")
        ),
    )


def _dnat_hook_chains(dynamic: bool, local_check: bool) -> list[_Object]:
    """Where traffic enters the DNAT maps.

    The fixed listen mode enters on the listen addresses, from outside and from
    this host, and with ``local_check`` only while the address is one of this
    host's: a listed address that is not, say one the provider has given to
    someone else, is then routed to its real owner instead of to a backend.
    The set is matched first, so only packets to a listen address pay for the
    lookup. Without ``local_check`` (no fib match in this kernel) every
    listed address is mapped, local or not. The dynamic one enters on a local address of the external
    interface for traffic from it, and for hairpin traffic from LAN_IFS on any
    local address but loopback, LAN_NETS and HAIRPIN_EXCLUDE_NETS. It has no
    entry for this host's own traffic: the output hook sees no interface a
    local destination belongs to, so it would also take addresses of other
    uplinks or VPNs and capture this host's own services on them.
    """
    if not dynamic:
        local = f" {_FIB_LOCAL}" if local_check else ""
        return [
            _base_chain(hook, (_Rule(f"ip daddr @{LISTEN_IPS_SET}{local} jump port_forwarding"),))
            for hook in ("prerouting", "output")
        ]
    return [
        _base_chain(
            "prerouting",
            (
                _Rule(
                    f"iifname $EXTERNAL_IFS {_FIB_LOCAL_ON_IIF} jump port_forwarding",
                    comment="Mapped ports on every current address of the external interface",
                ),
                _Rule(
                    f"iifname $LAN_IFS {_FIB_LOCAL} ip daddr != 127.0.0.0/8 ip daddr != @lan_nets "
                    f"ip daddr != @{HAIRPIN_EXCLUDE_SET} jump port_forwarding",
                    comment="Internal clients reaching mapped ports on this host's external addresses",
                ),
            ),
        )
    ]


def _postrouting_chain(config: Mapping[str, str], dnat: Sequence[_Dnat], dynamic: bool) -> _Object:
    rules: list[_Rule] = []
    if config["ENABLE_EGRESS_SNAT"] == "on":
        egress = "@egress_nets" if _egress_separate(config) else "@lan_nets"
        rules.append(
            _Rule(
                f"ip saddr {egress} oifname $EXTERNAL_IF {_egress_nat(dynamic)}",
                comment="Regular LAN Internet access to primary WAN egress NAT",
            )
        )
    if config["ENABLE_HAIRPIN"] == "on":
        rules.extend(
            _authorized_rules(
                dnat,
                "ip saddr @lan_nets ip daddr @lan_nets oifname != $EXTERNAL_IF",
                _MASQUERADE,
                comment="Hairpin NAT for internal clients reaching LAN services via a WAN address",
                dynamic=dynamic,
            )
        )
    if config["ENABLE_WAN_TO_WAN"] == "on":
        rules.extend(
            _authorized_rules(
                dnat,
                "iifname $EXTERNAL_IFS oifname $EXTERNAL_IF",
                _egress_nat(dynamic),
                comment="WAN-to-WAN triangle-routing support",
                dynamic=dynamic,
            )
        )
    return _base_chain("postrouting", rules)


def _forward_chain(config: Mapping[str, str], dnat: Sequence[_Dnat], dynamic: bool) -> _Object:
    # Invalid packets are dropped only on LOHA's own interfaces, so forwarding
    # between interfaces LOHA does not manage keeps its own handling.
    drop_prefix = _counter(config, drop=True)
    rules: list[_Rule] = [
        _Rule(
            f"iifname $EXTERNAL_IFS ct state invalid {drop_prefix}drop",
            comment="Drop invalid packets arriving from an external interface",
        ),
        _Rule(
            f"oifname $EXTERNAL_IF ct state invalid {drop_prefix}drop",
            comment="Drop invalid packets leaving to the WAN: they skip NAT and would leak LAN addresses",
        ),
        _Rule(
            f"oifname $EXTERNAL_IF ct state new tcp flags & (fin|syn|rst|ack) != syn {drop_prefix}drop",
            comment="Drop TCP packets leaving to the WAN that start a new conntrack entry without a SYN: "
            "loose tracking picks up the middle of a connection it lost, and egress NAT could join it "
            "to a client again after its mapping was revoked",
        ),
    ]
    if config["ENABLE_TCPMSS_CLAMP"] == "on":
        rules.append(
            _Rule(
                f"meta l4proto tcp ip saddr @lan_nets oifname $EXTERNAL_IF {_MSS_CLAMP}",
                comment="Optional TCP MSS clamping for WAN egress",
            )
        )
    rules.extend(
        [
            _Rule("ct state established,related accept"),
            _Rule(
                "iifname $LAN_IFS ip saddr 0.0.0.0 ip daddr 255.255.255.255 "
                "udp sport 68 udp dport 67 accept"
            ),
            _Rule(
                f"iifname $EXTERNAL_IFS ip saddr @lan_nets {drop_prefix}drop".strip(),
                comment="Drop spoofed LAN source addresses arriving from an external interface",
            ),
        ]
    )
    if config["ENABLE_STRICT_LAN_VALIDATION"] == "on":
        rules.append(
            _Rule(
                f"iifname $INTERNAL_IFS ip saddr != @trusted_internal_nets {drop_prefix}drop".strip(),
                comment="Drop unexpected source subnets on configured internal interfaces",
            )
        )
    rules.extend(
        _authorized_rules(
            dnat,
            "",
            f"{_counter(config, drop=False)}accept",
            comment="Allow new flows whose DNAT matches a LOHA mapping",
            dynamic=dynamic,
        )
    )
    rules.append(_Rule("iifname $LAN_IFS ip saddr @lan_nets oifname $EXTERNAL_IF accept"))
    rules.extend(_protection_rules(config, drop_prefix))
    return _base_chain("forward", rules)


def _protection_rules(config: Mapping[str, str], drop_prefix: str) -> list[_Rule]:
    """The drops that keep unauthorized new flows from the external interface off protected destinations."""
    strict = config["PROTECTION_MODE"] == "all"
    rules: list[_Rule] = []
    # The destination match of each counted foreign-DNAT drop. Strict mode
    # protects every destination, so it has one drop without a destination.
    foreign_scopes = [""] if strict else [
        f"ip daddr @{name} "
        for name, mode in (("protected_backend_hosts", "backends"), ("protected_nets", "nets"))
        if config["PROTECTION_MODE"] in {mode, "both"}
    ]
    # Ahead of the protection drops, counted on its own: a flow someone else
    # DNATed into the protected range. It drops nothing
    # the drops below would not.
    rules.extend(
        _Rule(
            f"iifname $EXTERNAL_IFS ct status dnat {scope}counter name {FOREIGN_DNAT_COUNTER} drop",
            comment="Count and drop flows another program DNATed into the protected range",
        )
        for scope in foreign_scopes
    )
    if strict:
        rules.append(
            _Rule(
                f"iifname $EXTERNAL_IFS counter name {STRICT_DROP_COUNTER} drop",
                # Replaces both protection drops below: it is their superset.
                comment="Strict mode: drop every other new flow from an external interface",
            )
        )
    if config["PROTECTION_MODE"] in {"backends", "both"}:
        rules.append(
            _Rule(
                f"iifname $EXTERNAL_IFS ip daddr @protected_backend_hosts {drop_prefix}drop",
                comment="Block unauthorized access to configured DNAT backends",
            )
        )
    if config["PROTECTION_MODE"] in {"nets", "both"}:
        rules.append(
            _Rule(
                f"iifname $EXTERNAL_IFS ip daddr @protected_nets {drop_prefix}drop",
                comment="Block unauthorized access to protected networks",
            )
        )
    return rules


def _build_plan(context: RenderContext) -> _TablePlan:
    config = context.config.as_dict()
    listen = listen_addresses(config)
    dynamic = listen is None
    dnat, backends = _normalize_dnat(context)
    general = tuple(record for record in dnat if record.listen_ip is None)
    by_ip = tuple(record for record in dnat if record.listen_ip is not None)
    objects = [
        *_dnat_objects(general, by_ip),
        # Declared in the dynamic listen mode too, without members.
        _host_set(LISTEN_IPS_SET, listen or ()),
        _host_set("protected_backend_hosts", backends),
        *_network_sets(config, dynamic),
        *_counters(config["PROTECTION_MODE"] == "all"),
        _port_forwarding_chain(general, by_ip),
        *_dnat_hook_chains(dynamic, context.listen_local_check),
        _postrouting_chain(config, dnat, dynamic),
        _forward_chain(config, dnat, dynamic),
    ]
    return _TablePlan(config=config, defines=_defines(config, dynamic), objects=tuple(objects))


def _native_object(obj: _Object) -> list[str]:
    lines = [f"    {obj.kind} {obj.name} {{"]
    lines.extend(f"        type {item}" for item in obj.native_type)
    lines.extend(f"        {item}" for item in obj.native_attributes)
    if obj.elements:
        lines.append("        elements = {")
        lines.extend(f"            {item}," for item in obj.elements)
        lines.append("        }")
    for rule in obj.rules:
        if rule.comment:
            lines.append(f"        # {rule.comment}")
        lines.append(f"        {rule.native}")
    lines.append("    }")
    return lines


def _native_full(plan: _TablePlan, reset_commands: Sequence[str]) -> str:
    lines = ["#!/usr/sbin/nft -f", *reset_commands, *plan.defines, "", f"table {NFT_FAMILY} {NFT_TABLE} {{"]
    for obj in plan.objects:
        lines.extend(_native_object(obj))
        lines.append("")
    if lines[-1] == "":
        lines.pop()
    lines.append("}")
    return "\n".join(lines) + "\n"


def _expected_structure(plan: _TablePlan) -> str:
    records: list[dict[str, Any]] = [
        {"metainfo": {"json_schema_version": 1}},
        {"table": {"family": NFT_FAMILY, "name": NFT_TABLE}},
    ]
    for obj in plan.objects:
        records.append({obj.kind: dict(obj.definition)})
        if obj.elements:
            records.append(
                {
                    "element": {
                        "family": NFT_FAMILY,
                        "table": NFT_TABLE,
                        "name": obj.name,
                        "elem": list(obj.json_elements),
                    }
                }
            )
        records.extend(
            {"rule": {"family": NFT_FAMILY, "table": NFT_TABLE, "chain": obj.name}}
            for _ in obj.rules
        )
    return json.dumps({"nftables": records}, sort_keys=True, separators=(",", ":"))


def build_nft_transaction(
    context: RenderContext,
    *,
    table_reset_commands: Sequence[str] = (),
) -> NftTransactionOutput:
    """Compile one policy context into native output and the expected table structure."""

    plan = _build_plan(context)
    return NftTransactionOutput(
        full_ruleset=_native_full(plan, table_reset_commands),
        expected_nft_structure=_expected_structure(plan),
    )


# Never true in the ip family: the probe's hooks reach no rule.
_PROBE_GUARD = "ip version 5"


def _probe_object(obj: _Object) -> list[str]:
    """A base chain as a regular chain of the same name, entered only from a
    base chain with the same hook through a jump no packet takes; the kernel
    still checks every rule against the hook it is reachable from. Any other
    object as it is."""
    if obj.kind != "chain" or not obj.native_attributes:
        return _native_object(obj)
    return [
        *_native_object(replace(obj, native_attributes=())),
        f"    chain {obj.name}_hook {{",
        *(f"        {item}" for item in obj.native_attributes),
        f"        {_PROBE_GUARD} jump {obj.name}",
        "    }",
    ]


def build_probe_ruleset(context: RenderContext, table: str) -> str:
    """The table LOHA would load, under another name and out of the traffic's way.

    Every set, map and rule comes from the same plan as the live table, each
    base chain hooked as ``_probe_object`` describes.
    """

    plan = _build_plan(context)
    lines = [*plan.defines, "", f"table {NFT_FAMILY} {table} {{"]
    for obj in plan.objects:
        lines.extend(_probe_object(obj))
        lines.append("")
    lines[-1] = "}"
    return "\n".join(lines) + "\n"


def build_probe_items() -> dict[str, str]:
    """The body of one minimal table per capability item, C1 to C7 and C9.

    Each is built from the renderer's own objects and rule builders, so an
    item checks what the live table uses: C1 the base chains and their hooks,
    C2 the conntrack keys of the authorization on literal values, C3 the
    authorization lookups in the binding sets, C4 the DNAT map lookups, C5
    an interval set of networks, C6 SNAT and masquerade, C7 TCP MSS clamping,
    C9 the local-address matches of the entries, on both hooks they are used on. Base
    chains are hooked as in the full probe. C8, that nft's listing of the
    loaded table can be read back, is checked by the full probe alone.
    """

    general = _Dnat("tcp", 8080, "192.0.2.10", 80)
    by_ip = _Dnat("udp", 5000, "192.0.2.10", 5000, "198.51.100.2")
    maps = [obj for obj in _dnat_objects((), ()) if obj.kind == "map"]
    bindings = [obj for obj in _dnat_objects((), ()) if obj.kind == "set"]
    literal_ct = " ".join(
        f"{key} {value}"
        for key, value in zip(_AUTHORIZED_CT_KEYS, ("198.51.100.1", general.proto, general.listen_port,
                                                    general.destination_ip, general.destination_port))
    )
    items: dict[str, list[_Object]] = {
        "C1": [_base_chain(name, ()) for name in _BASE_CHAINS],
        "C2": [_base_chain("forward", (_Rule(f"ct status dnat ct state new {literal_ct} accept"),))],
        "C3": [
            _host_set(LISTEN_IPS_SET, ()),
            *bindings,
            _base_chain("forward", _authorized_rules((general, by_ip), "", "accept", comment="", dynamic=False)),
        ],
        "C4": [
            *maps,
            _base_chain("prerouting", (_dnat_rule("tcp", by_ip=False), _dnat_rule("tcp", by_ip=True))),
        ],
        "C5": [
            _address_set("lan_nets", "192.0.2.0/25,192.0.2.128/25"),
            _base_chain("forward", (_Rule("ip saddr @lan_nets accept"),)),
        ],
        "C6": [
            _base_chain("postrouting", (_Rule(f"ip saddr 192.0.2.0/25 {_snat('198.51.100.1')}"), _Rule(_MASQUERADE))),
        ],
        "C7": [_base_chain("forward", (_Rule(_MSS_CLAMP),))],
        # An item has no defines, so the interface is named literally.
        "C9": [
            _base_chain(
                "prerouting",
                (_Rule(f'iifname "lohaprobe0" {_FIB_LOCAL_ON_IIF} accept'), _Rule(f"{_FIB_LOCAL} accept")),
            ),
            _base_chain("output", (_Rule(f"{_FIB_LOCAL} accept"),)),
        ],
    }
    return {
        item: "".join(line + "\n" for obj in objects for line in _probe_object(obj))
        for item, objects in items.items()
    }
