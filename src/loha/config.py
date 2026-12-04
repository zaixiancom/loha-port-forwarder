from __future__ import annotations

import ipaddress
import re
from collections import OrderedDict
from dataclasses import dataclass
from typing import List, Mapping, Optional, Sequence, Tuple, Union

from .constants import (
    CONFIG_KEYS,
    CONNTRACK_MODES,
    COUNTER_MODES,
    DEFAULT_CONFIG_VALUES,
    DEFAULT_LOCALE,
    PRIVATE_NETS,
    PROTECTION_MODES,
    RP_FILTER_MODES,
)
from .exceptions import ConfigSyntaxError, ConfigValidationError
from .input_parsing import is_ascii_digits
from .models import CanonicalConfig, LocalizedMessage


NETS_NOTHING_TO_PROTECT = "PROTECTION_MODE=nets needs PROTECTED_NETS or a private network in LAN_NETS"
KEY_LINE_RE = re.compile(r'^([A-Z][A-Z0-9_]*)="((?:[^"\\]|\\.)*)"$')
# The kernel caps interface names at IFNAMSIZ - 1 = 15 bytes; a longer name
# can never match a real interface.
IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}$")


def trim_spaces(value: str) -> str:
    return value.strip()


def validate_ipv4(value: str) -> str:
    try:
        ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError as exc:
        raise ConfigValidationError(f"invalid IPv4 value: {value}") from exc
    return value


def normalize_cidr(value: str) -> str:
    try:
        network = ipaddress.IPv4Network(value, strict=False)
    except ValueError as exc:
        raise ConfigValidationError(f"invalid IPv4 CIDR: {value}") from exc
    return f"{network.network_address}/{network.prefixlen}"


def validate_iface(value: str) -> str:
    if not IFACE_RE.match(value):
        raise ConfigValidationError(f"invalid interface name: {value}")
    # LOHA writes per-interface sysctl keys; these names address every
    # interface instead of one.
    if value in {"all", "default"}:
        raise ConfigValidationError(
            f"interface name {value} is reserved: net.ipv4.conf.{value} is not a single interface"
        )
    return value


def normalize_toggle(value: str, allow_auto: bool = False) -> str:
    raw = trim_spaces(value).lower()
    if allow_auto and raw == "auto":
        return "auto"
    if raw in {"1", "true", "yes", "on"}:
        return "on"
    if raw in {"0", "false", "no", "off", ""}:
        return "off"
    raise ConfigValidationError(f"invalid toggle value: {value}")


def normalize_counter_mode(value: str) -> str:
    raw = trim_spaces(value).lower() or DEFAULT_CONFIG_VALUES["COUNTER_MODE"]
    if raw not in COUNTER_MODES:
        raise ConfigValidationError("COUNTER_MODE must be one of: off/minimal/all")
    return raw


def normalize_conntrack_mode(value: str) -> str:
    raw = trim_spaces(value).lower() or DEFAULT_CONFIG_VALUES["CONNTRACK_MODE"]
    if raw == "auto":
        raise ConfigValidationError(
            "CONNTRACK_MODE=auto has been removed; select system, conservative, standard, high, or custom"
        )
    if raw not in CONNTRACK_MODES:
        raise ConfigValidationError(
            "CONNTRACK_MODE must be one of: system/conservative/standard/high/custom"
        )
    return raw


def normalize_rp_filter_mode(value: str) -> str:
    raw = trim_spaces(value)
    if raw == "":
        return "system"
    if raw not in RP_FILTER_MODES:
        raise ConfigValidationError("RP_FILTER_MODE must be one of: system/loose_scoped")
    return raw


def parse_csv(
    raw: str,
    *,
    kind: str,
    allow_empty: bool = False,
) -> Tuple[str, ...]:
    text = trim_spaces(raw)
    if not text:
        if allow_empty:
            return ()
        raise ConfigValidationError(f"{kind} list must not be empty")
    items = [trim_spaces(item) for item in text.split(",")]
    if any(not item for item in items):
        raise ConfigValidationError(f"{kind} list contains an empty item")
    seen = set()
    normalized: List[str] = []
    for item in items:
        if kind == "iface":
            item = validate_iface(item)
        elif kind == "ipv4":
            item = validate_ipv4(item)
        elif kind == "cidr":
            item = normalize_cidr(item)
        else:
            raise AssertionError(f"unknown csv kind: {kind}")
        if item in seen:
            raise ConfigValidationError(f"{kind} list contains duplicate item: {item}")
        seen.add(item)
        normalized.append(item)
    if kind == "cidr":
        _reject_overlapping_networks(normalized)
    return tuple(normalized)


def _reject_overlapping_networks(items: Sequence[str]) -> None:
    # nft merges overlapping interval members, so the live table could never
    # show what was configured. Adjacent members stay allowed.
    networks = [ipaddress.ip_network(item, strict=False) for item in items]
    for index, network in enumerate(networks):
        for other in networks[index + 1:]:
            if network.overlaps(other):
                raise ConfigValidationError(
                    f"cidr list contains overlapping networks: {network} and {other}"
                )


def merge_cidrs(*groups: Sequence[str]) -> Tuple[str, ...]:
    """The IPv4 networks of ``groups`` in order, without one that another contains.

    A CIDR list may not hold overlapping networks, and two networks overlap
    only when one contains the other; so a network inside one already kept is
    left out, and one kept earlier is dropped for a later network that
    contains it. The result can be saved where the inputs could each be.
    """
    kept: List[ipaddress.IPv4Network] = []
    for group in groups:
        for item in group:
            network = ipaddress.IPv4Network(item, strict=False)
            if any(network.subnet_of(other) for other in kept):
                continue
            kept = [other for other in kept if not other.subnet_of(network)]
            kept.append(network)
    return tuple(str(network) for network in kept)


def join_csv(values: Sequence[str]) -> str:
    return ",".join(values)


# The LISTEN_IPS value of the dynamic listen mode: mapped ports open on every
# address the external interface has at the time, with no list of addresses.
LISTEN_DYNAMIC = "dynamic"


def listen_addresses(config: Union[CanonicalConfig, Mapping[str, str]]) -> Optional[Tuple[str, ...]]:
    """The fixed listen addresses of a normalized config; None in the dynamic listen mode.

    Code that reads a saved config gets the addresses only from here, so no
    caller can mistake ``dynamic`` for an address list.
    """
    value = config.get("LISTEN_IPS", "")
    if value == LISTEN_DYNAMIC:
        return None
    return tuple(item for item in value.split(",") if item)


def external_interface(config: Union[CanonicalConfig, Mapping[str, str]]) -> str:
    """The one external interface of a normalized config, which allows exactly one in EXTERNAL_IFS."""
    return config["EXTERNAL_IFS"]


def _decode_quoted_value(raw: str) -> str:
    decoded: List[str] = []
    index = 0
    while index < len(raw):
        char = raw[index]
        if char != "\\":
            decoded.append(char)
            index += 1
            continue
        index += 1
        if index >= len(raw):
            raise ConfigSyntaxError("dangling escape in quoted value")
        next_char = raw[index]
        if next_char not in {'"', "\\"}:
            raise ConfigSyntaxError("only \\\" and \\\\ escapes are allowed")
        decoded.append(next_char)
        index += 1
    return "".join(decoded)


def _escape_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def parse_canonical_text(text: str) -> OrderedDict[str, str]:
    parsed: "OrderedDict[str, str]" = OrderedDict()
    for lineno, line in enumerate(text.splitlines(), start=1):
        line = line.rstrip("\r")
        trimmed = line.strip()
        if not trimmed or trimmed.startswith("#"):
            continue
        if line != trimmed:
            raise ConfigSyntaxError(
                f"line {lineno}: leading or trailing spaces are not allowed in canonical config lines"
            )
        if trimmed.startswith("export "):
            raise ConfigSyntaxError(
                f'line {lineno}: export KEY=... is not allowed; expected KEY="VALUE"'
            )
        match = KEY_LINE_RE.match(trimmed)
        if not match:
            raise ConfigSyntaxError(
                f'line {lineno}: invalid canonical syntax; expected KEY="VALUE"'
            )
        key, raw_value = match.groups()
        if key not in CONFIG_KEYS:
            raise ConfigSyntaxError(
                f"line {lineno}: unsupported config key: {key}; remove this line or correct the key name"
            )
        if key in parsed:
            raise ConfigSyntaxError(f"line {lineno}: duplicate config key: {key}")
        decoded_value = _decode_quoted_value(raw_value)
        if key == "CONNTRACK_MODE" and decoded_value.strip().lower() == "auto":
            raise ConfigSyntaxError(
                f"line {lineno}: CONNTRACK_MODE=auto has been removed; "
                "select system, conservative, standard, high, or custom"
            )
        parsed[key] = decoded_value
    return parsed


def normalize_integer_value(value: str, key: str, minimum: int = 1, maximum: Optional[int] = None) -> str:
    raw = trim_spaces(value)
    if not raw:
        return ""
    if not is_ascii_digits(raw):
        raise ConfigValidationError(f"{key} must be a positive integer")
    number = int(raw, 10)
    if number < minimum:
        raise ConfigValidationError(f"{key} must be >= {minimum}")
    if maximum is not None and number > maximum:
        raise ConfigValidationError(f"{key} must be <= {maximum}")
    return str(number)


def recommended_config() -> CanonicalConfig:
    values = {key: "" for key in CONFIG_KEYS}
    values.update(DEFAULT_CONFIG_VALUES)
    return CanonicalConfig(values)


def normalize_mapping(mapping: Mapping[str, str], *, materialize_defaults: bool = True) -> CanonicalConfig:
    values = {key: trim_spaces(mapping.get(key, DEFAULT_CONFIG_VALUES.get(key, ""))) for key in CONFIG_KEYS}

    if values["EXTERNAL_IFS"].lower() == "auto":
        raise ConfigValidationError("EXTERNAL_IFS=auto is an input shortcut and must not be persisted")
    if values["LISTEN_IPS"].lower() == "auto":
        raise ConfigValidationError("LISTEN_IPS=auto is an input shortcut and must not be persisted")

    external_ifs = parse_csv(values["EXTERNAL_IFS"], kind="iface")
    if len(external_ifs) > 1:
        raise ConfigValidationError(
            "The current single-external product boundary only supports one external interface. "
            "Multi-external configs remain out of scope."
        )

    if values["LISTEN_IPS"].lower() == LISTEN_DYNAMIC:
        # Egress uses masquerade, which takes the address the interface has
        # at the time, so a fixed source address has no meaning here.
        listen_value, default_snat_ip = LISTEN_DYNAMIC, ""
    else:
        if LISTEN_DYNAMIC in (item.strip().lower() for item in values["LISTEN_IPS"].split(",")):
            raise ConfigValidationError("LISTEN_IPS=dynamic cannot be combined with addresses")
        listen_ips = parse_csv(values["LISTEN_IPS"], kind="ipv4")
        if values["DEFAULT_SNAT_IP"]:
            default_snat_ip = validate_ipv4(values["DEFAULT_SNAT_IP"])
        elif len(listen_ips) == 1:
            default_snat_ip = listen_ips[0]
        else:
            raise ConfigValidationError.coded("default_snat_required")
        if default_snat_ip not in listen_ips:
            raise ConfigValidationError.coded("default_snat_not_listed")
        listen_value = join_csv(listen_ips)

    lan_ifs = parse_csv(values["LAN_IFS"], kind="iface")
    lan_nets = parse_csv(values["LAN_NETS"], kind="cidr")
    # Kept in the fixed mode too, where nothing uses it, so switching modes back
    # and forth does not lose it.
    hairpin_exclude_nets = parse_csv(values["HAIRPIN_EXCLUDE_NETS"], kind="cidr", allow_empty=True)

    protection_mode = (values["PROTECTION_MODE"] or DEFAULT_CONFIG_VALUES["PROTECTION_MODE"]).lower()
    if protection_mode not in PROTECTION_MODES:
        raise ConfigValidationError("PROTECTION_MODE must be one of: backends/nets/both/all")
    protected_nets = parse_csv(values["PROTECTED_NETS"], kind="cidr", allow_empty=True)
    if protection_mode == "nets" and not protected_nets and not derived_protected_nets(join_csv(lan_nets)):
        # Falling back to backends would protect nothing in this mode.
        raise ConfigValidationError(NETS_NOTHING_TO_PROTECT)
    if protection_mode in {"backends", "all"}:
        protected_nets = ()

    enable_hairpin = normalize_toggle(values["ENABLE_HAIRPIN"], allow_auto=False)
    enable_wan_to_wan = normalize_toggle(values["ENABLE_WAN_TO_WAN"], allow_auto=False)
    enable_egress_snat = normalize_toggle(values["ENABLE_EGRESS_SNAT"], allow_auto=False)
    enable_tcpmss_clamp = normalize_toggle(values["ENABLE_TCPMSS_CLAMP"], allow_auto=False)
    enable_strict = normalize_toggle(values["ENABLE_STRICT_LAN_VALIDATION"], allow_auto=False)
    enable_config_history = normalize_toggle(values["ENABLE_CONFIG_HISTORY"], allow_auto=False)
    enable_update_check = normalize_toggle(values["ENABLE_UPDATE_CHECK"], allow_auto=False)

    egress_nets = parse_csv(values["EGRESS_NETS"], kind="cidr", allow_empty=True)
    if materialize_defaults and enable_egress_snat == "on" and not egress_nets:
        egress_nets = lan_nets
    if enable_egress_snat == "on" and not egress_nets:
        raise ConfigValidationError("EGRESS_NETS must not be empty when ENABLE_EGRESS_SNAT=on")
    if enable_egress_snat == "off":
        egress_nets = ()

    internal_ifs = parse_csv(values["INTERNAL_IFS"], kind="iface", allow_empty=True)
    trusted_internal_nets = parse_csv(values["TRUSTED_INTERNAL_NETS"], kind="cidr", allow_empty=True)
    if materialize_defaults and enable_strict == "on" and not internal_ifs:
        internal_ifs = lan_ifs
    if materialize_defaults and enable_strict == "on" and not trusted_internal_nets:
        trusted_internal_nets = lan_nets
    if enable_strict == "on":
        if not internal_ifs:
            raise ConfigValidationError("INTERNAL_IFS must not be empty when ENABLE_STRICT_LAN_VALIDATION=on")
        if not trusted_internal_nets:
            raise ConfigValidationError(
                "TRUSTED_INTERNAL_NETS must not be empty when ENABLE_STRICT_LAN_VALIDATION=on"
            )
    else:
        internal_ifs = ()
        trusted_internal_nets = ()

    counter_mode = normalize_counter_mode(values["COUNTER_MODE"])
    rp_filter_mode = normalize_rp_filter_mode(values["RP_FILTER_MODE"])
    conntrack_mode = normalize_conntrack_mode(values["CONNTRACK_MODE"])
    conntrack_target_max = normalize_integer_value(
        values["CONNTRACK_TARGET_MAX"],
        "CONNTRACK_TARGET_MAX",
        maximum=1048576,
    )
    if conntrack_mode == "custom":
        if not conntrack_target_max:
            raise ConfigValidationError(
                "CONNTRACK_TARGET_MAX must not be empty when CONNTRACK_MODE=custom"
            )
    else:
        conntrack_target_max = ""

    locale_value = values["LOCALE"] or DEFAULT_LOCALE
    update_fallback_url = values["UPDATE_FALLBACK_URL"]
    # urlopen also follows file:// and ftp://, which would let this key read
    # local files or fetch metadata without TLS.
    if update_fallback_url and not update_fallback_url.startswith("https://"):
        raise ConfigValidationError("UPDATE_FALLBACK_URL must be empty or start with https://")

    normalized = {
        "EXTERNAL_IFS": join_csv(external_ifs),
        "LISTEN_IPS": listen_value,
        "DEFAULT_SNAT_IP": default_snat_ip,
        "LAN_IFS": join_csv(lan_ifs),
        "LAN_NETS": join_csv(lan_nets),
        "HAIRPIN_EXCLUDE_NETS": join_csv(hairpin_exclude_nets),
        "PROTECTION_MODE": protection_mode,
        "PROTECTED_NETS": join_csv(protected_nets),
        "ENABLE_HAIRPIN": enable_hairpin,
        "ENABLE_WAN_TO_WAN": enable_wan_to_wan,
        "ENABLE_EGRESS_SNAT": enable_egress_snat,
        "EGRESS_NETS": join_csv(egress_nets),
        "ENABLE_TCPMSS_CLAMP": enable_tcpmss_clamp,
        "ENABLE_STRICT_LAN_VALIDATION": enable_strict,
        "INTERNAL_IFS": join_csv(internal_ifs),
        "TRUSTED_INTERNAL_NETS": join_csv(trusted_internal_nets),
        "COUNTER_MODE": counter_mode,
        "ENABLE_CONFIG_HISTORY": enable_config_history,
        "ENABLE_UPDATE_CHECK": enable_update_check,
        "UPDATE_FALLBACK_URL": update_fallback_url,
        "RP_FILTER_MODE": rp_filter_mode,
        "CONNTRACK_MODE": conntrack_mode,
        "CONNTRACK_TARGET_MAX": conntrack_target_max,
        "LOCALE": locale_value,
    }
    return CanonicalConfig(normalized)


@dataclass(frozen=True)
class ProtectionScope:
    """The protection actually rendered for a config."""

    mode: str
    nets: Tuple[str, ...]
    derived: bool
    straddling: Tuple[str, ...]
    unprotected: Tuple[str, ...]


def _private_parts(network: ipaddress.IPv4Network) -> List[ipaddress.IPv4Network]:
    # Two CIDRs are nested or disjoint, so an overlap is the smaller of the two;
    # subnet_of alone would miss the private part of a LAN like 172.0.0.0/8.
    return [
        max(network, private, key=lambda net: net.prefixlen)
        for private in map(ipaddress.IPv4Network, PRIVATE_NETS)
        if network.overlaps(private)
    ]


def derived_protected_nets(lan_nets: str) -> Tuple[str, ...]:
    """The private parts of LAN_NETS: what an empty PROTECTED_NETS protects."""
    return tuple(
        str(part)
        for raw in lan_nets.split(",") if raw
        for part in _private_parts(ipaddress.IPv4Network(raw))
    )


def protection_scope(config: CanonicalConfig) -> ProtectionScope:
    """Derive an empty PROTECTED_NETS at load time; it is never written back."""
    mode = config["PROTECTION_MODE"]
    # LAN_NETS is empty only before the first configuration (recommended_config).
    lan_nets = [ipaddress.IPv4Network(raw) for raw in config["LAN_NETS"].split(",") if raw]
    straddling = tuple(str(lan) for lan in lan_nets if _private_parts(lan) not in ([], [lan]))
    if mode in {"backends", "all"} or not lan_nets:
        return ProtectionScope(mode, (), mode not in {"backends", "all"}, straddling, ())
    derived = not config["PROTECTED_NETS"]
    raw_nets = derived_protected_nets(config["LAN_NETS"]) if derived else config["PROTECTED_NETS"].split(",")
    nets = [ipaddress.IPv4Network(raw) for raw in raw_nets]
    return ProtectionScope(
        # Only `both` can get here with nothing to protect; normalize_mapping rejects `nets`.
        mode=mode if nets else "backends",
        nets=tuple(map(str, nets)),
        derived=derived,
        straddling=straddling,
        # Public entries are left unprotected and reported. Protected networks never
        # overlap one another, so their summed overlaps cover a LAN entry only when
        # it is fully protected, even by several networks together.
        unprotected=tuple(
            str(lan) for lan in lan_nets
            if _private_parts(lan) != [lan]
            and sum(min(lan.num_addresses, net.num_addresses) for net in nets if lan.overlaps(net)) < lan.num_addresses
        ),
    )


def protection_warnings(config: CanonicalConfig, scope: ProtectionScope) -> Tuple[LocalizedMessage, ...]:
    warnings = []
    if scope.mode != config["PROTECTION_MODE"]:
        warnings.append(LocalizedMessage(
            "protection.warning.fallback",
            "LAN_NETS contains no private network; only exposed backends are protected",
        ))
    if scope.straddling:
        warnings.append(LocalizedMessage(
            "protection.warning.straddling",
            "LAN_NETS entries mixing private and public addresses (check LAN_NETS): {nets}",
            {"nets": ", ".join(scope.straddling)},
        ))
    if scope.unprotected:
        warnings.append(LocalizedMessage(
            "protection.warning.unprotected",
            "LAN_NETS entries reachable directly from the WAN: {nets}",
            {"nets": ", ".join(scope.unprotected)},
        ))
    return tuple(warnings)


def effective_config(config: CanonicalConfig) -> CanonicalConfig:
    scope = protection_scope(config)
    values = config.as_dict()
    values["PROTECTION_MODE"] = scope.mode
    values["PROTECTED_NETS"] = join_csv(scope.nets)
    return CanonicalConfig(values)


def render_canonical_text(config: CanonicalConfig) -> str:
    lines = []
    for key in CONFIG_KEYS:
        lines.append(f'{key}="{_escape_value(config.get(key, ""))}"')
    return "\n".join(lines) + "\n"
