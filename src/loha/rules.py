import ipaddress
import re
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from .constants import MAPPING_HARD_LIMIT
from .exceptions import RulesSyntaxError, RulesValidationError
from .input_parsing import is_ascii_digits
from .models import BackendRecord, PortRecord, PortSpec, RulesFile
from .secure_fs import utf8_text


BACKEND_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
# Anything made of digits and dots is read as an IPv4 address, so "192.168.1.300"
# is reported as a bad address rather than as an unknown backend name.
IPV4_LIKE_RE = re.compile(r"^[0-9.]+$")


def validate_backend_name(value: str) -> str:
    """Backend names are case-insensitive; the canonical form is upper case."""
    if not BACKEND_NAME_RE.match(value):
        raise RulesValidationError("backend_name")
    return value.upper()


def validate_ipv4(value: str) -> str:
    try:
        ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError as exc:
        raise RulesValidationError("invalid_ipv4", value=value) from exc
    return value


def validate_backend_ip(value: str) -> str:
    """A backend address: an IPv4 address outside 127.0.0.0/8.

    DNAT to a loopback address works only with route_localnet, which also
    makes every service bound to localhost reachable from outside.
    """
    validate_ipv4(value)
    if ipaddress.IPv4Address(value).is_loopback:
        raise RulesValidationError("loopback_backend", value=value)
    return value


def validate_proto(value: str) -> str:
    proto = value.lower()
    if proto not in {"tcp", "udp"}:
        raise RulesValidationError("invalid_proto")
    return proto


def normalize_destination(destination: str) -> str:
    """An IPv4 address as written, or a backend name in its canonical form."""
    if IPV4_LIKE_RE.match(destination):
        return validate_backend_ip(destination)
    return validate_backend_name(destination)


def _resolve_destination(destination: str, backends: Dict[str, str]) -> str:
    destination = normalize_destination(destination)
    if not IPV4_LIKE_RE.match(destination) and destination not in backends:
        raise RulesValidationError("backend_missing", name=destination)
    return destination


def parse_listen_spec(text: str, *, allow_plus: bool) -> Tuple[Optional[str], PortSpec]:
    """The listen column of a PORT rule: ports, or "address:ports" for one listen address."""
    raw = text.strip()
    if raw.startswith("["):
        # Reserved for "[address]:port" once IPv6 listen addresses exist.
        raise RulesValidationError("ipv6_listen_unsupported")
    if ":" not in raw:
        return None, parse_port_spec(raw, allow_plus=allow_plus)
    address, ports = raw.split(":", 1)
    return validate_ipv4(address), parse_port_spec(ports, allow_plus=allow_plus)


def parse_port_spec(text: str, *, allow_plus: bool) -> PortSpec:
    raw = text.strip()
    if is_ascii_digits(raw):
        port = int(raw, 10)
        if 1 <= port <= 65535:
            return PortSpec(port, port)
        raise RulesValidationError("port_range")
    if "-" in raw:
        start_text, end_text = raw.split("-", 1)
        if not is_ascii_digits(start_text) or not is_ascii_digits(end_text):
            raise RulesValidationError("invalid_port_range", text=text)
        start = int(start_text, 10)
        end = int(end_text, 10)
        if not (1 <= start < end <= 65535):
            raise RulesValidationError("invalid_port_range", text=text)
        return PortSpec(start, end)
    if allow_plus and "+" in raw:
        start_text, offset_text = raw.split("+", 1)
        if not is_ascii_digits(start_text) or not is_ascii_digits(offset_text):
            raise RulesValidationError("invalid_port_offset", text=text)
        start = int(start_text, 10)
        end = start + int(offset_text, 10)
        if not (1 <= start < end <= 65535):
            raise RulesValidationError("invalid_port_offset", text=text)
        return PortSpec(start, end)
    raise RulesValidationError("invalid_port_syntax", text=text)


def _overlap_error(record: PortRecord, other: PortRecord, other_lineno: Optional[int]) -> Optional[RulesValidationError]:
    """Why two rules cannot both exist, if they claim a port on the same listen address.

    ``other_lineno`` is the rules.conf line of ``other``, or None for a rule
    already in force.

    A general rule claims its ports on every listen address, so it also clashes with
    a rule for one address (judged globally for now).
    """
    if record.proto != other.proto or not record.listen.overlaps(other.listen):
        return None
    if record.listen_ip is not None and other.listen_ip is not None and record.listen_ip != other.listen_ip:
        return None
    general_and_one_address = (record.listen_ip is None) != (other.listen_ip is None)
    if other_lineno is None:
        code = "overlap_with_existing_general" if general_and_one_address else "overlap_with_existing"
    else:
        code = "overlap_with_line_general" if general_and_one_address else "overlap_with_line"
    return RulesValidationError(
        code, listen=record.listen_text, proto=other.proto, seen_listen=other.listen_text, seen_lineno=other_lineno
    )


def mapping_count(ports: Sequence[PortRecord]) -> int:
    """Port mappings after range expansion, not multiplied by the listen addresses."""
    return sum(record.listen.length for record in ports)


def _check_mapping_limit(ports: Sequence[PortRecord]) -> None:
    count = mapping_count(ports)
    if count > MAPPING_HARD_LIMIT:
        raise RulesValidationError("mapping_limit", count=count, limit=MAPPING_HARD_LIMIT)


def _validate_port_shapes(listen: PortSpec, destination: PortSpec) -> None:
    if listen.is_range and not destination.is_range:
        raise RulesValidationError("destination_range_required")
    if not listen.is_range and destination.is_range:
        raise RulesValidationError("destination_single_required")
    if listen.is_range and destination.is_range and listen.length != destination.length:
        raise RulesValidationError("destination_range_length")


def parse_rules_text(text: str) -> RulesFile:
    backends: List[BackendRecord] = []
    ports: List[PortRecord] = []
    backend_map: Dict[str, str] = {}
    seen: List[Tuple[PortRecord, int]] = []

    lines = text.splitlines()
    for lineno, line in enumerate(lines, start=1):
        line = line.rstrip("\r")
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        kind = parts[0]
        if kind == "BACKEND":
            if len(parts) != 3:
                raise RulesSyntaxError("backend_columns", lineno=lineno)
            name = validate_backend_name(parts[1])
            ip = validate_backend_ip(parts[2])
            if name in backend_map:
                raise RulesValidationError("duplicate_backend", lineno=lineno, name=name)
            backend_map[name] = ip
            backends.append(BackendRecord(name, ip))
            continue
        if kind == "PORT":
            if len(parts) != 5:
                raise RulesSyntaxError("port_columns", lineno=lineno)
            proto = validate_proto(parts[1])
            listen_ip, listen = parse_listen_spec(parts[2], allow_plus=False)
            try:
                destination = _resolve_destination(parts[3], backend_map)
            except RulesValidationError as exc:
                raise exc.at_line(lineno) from exc
            destination_port = parse_port_spec(parts[4], allow_plus=False)
            _validate_port_shapes(listen, destination_port)
            record = PortRecord(proto, listen, destination, destination_port, listen_ip)
            for seen_record, seen_lineno in seen:
                error = _overlap_error(record, seen_record, seen_lineno)
                if error:
                    raise error.at_line(lineno)
            seen.append((record, lineno))
            ports.append(record)
            continue
        raise RulesSyntaxError("unknown_type", lineno=lineno, kind=kind)

    _check_mapping_limit(ports)
    return RulesFile(tuple(backends), tuple(ports))


def render_rules_text(rules: RulesFile) -> str:
    lines: List[str] = []
    for backend in rules.backends:
        lines.append(f"BACKEND\t{backend.name}\t{backend.ip}")
    for record in rules.ports:
        lines.append(
            f"PORT\t{record.proto}\t{record.listen_text}\t"
            f"{record.destination}\t{record.destination_port.canonical}"
        )
    return ("\n".join(lines) + "\n") if lines else ""


def load_rules(path: Path) -> RulesFile:
    if not path.exists():
        return RulesFile()
    return parse_rules_text(utf8_text(path, path.read_bytes()))


def add_backend(rules: RulesFile, name: str, ip: str) -> RulesFile:
    name = validate_backend_name(name)
    ip = validate_backend_ip(ip)
    backend_map = rules.backend_map()
    backend_map[name] = ip
    backends = [BackendRecord(backend, backend_ip) for backend, backend_ip in sorted(backend_map.items())]
    return RulesFile(tuple(backends), rules.ports)


def remove_backend(rules: RulesFile, name: str) -> RulesFile:
    name = validate_backend_name(name)
    remaining = tuple(backend for backend in rules.backends if backend.name != name)
    if len(remaining) == len(rules.backends):
        raise RulesValidationError("backend_not_found", name=name)
    for port in rules.ports:
        if port.destination == name:
            raise RulesValidationError("backend_referenced", name=name)
    return RulesFile(remaining, rules.ports)


def add_port_rule(
    rules: RulesFile,
    proto: str,
    listen_spec: str,
    destination: str,
    destination_spec: Optional[str] = None,
) -> RulesFile:
    proto = validate_proto(proto)
    listen_ip, listen = parse_listen_spec(listen_spec, allow_plus=True)
    destination = _resolve_destination(destination, rules.backend_map())
    destination_port = parse_port_spec(destination_spec, allow_plus=True) if destination_spec else listen
    _validate_port_shapes(listen, destination_port)
    new = PortRecord(proto, listen, destination, destination_port, listen_ip)
    for record in rules.ports:
        error = _overlap_error(new, record, None)
        if error:
            raise error
    _check_mapping_limit((*rules.ports, new))
    ports = sorted(
        (*rules.ports, new),
        # General rules first, then each listen address's own.
        key=lambda record: (
            record.listen_ip is not None,
            ipaddress.IPv4Address(record.listen_ip or "0.0.0.0"),
            record.proto,
            record.listen.start,
            record.listen.end,
            record.destination,
        ),
    )
    return RulesFile(rules.backends, tuple(ports))


def remove_port_rule(rules: RulesFile, proto: str, listen_spec: str) -> RulesFile:
    proto = validate_proto(proto)
    listen_ip, listen = parse_listen_spec(listen_spec, allow_plus=True)
    remaining = tuple(
        record
        for record in rules.ports
        if not (record.proto == proto and record.listen == listen and record.listen_ip == listen_ip)
    )
    if len(remaining) == len(rules.ports):
        raise RulesValidationError("port_rule_not_found", proto=proto, listen=listen_spec.strip())
    return RulesFile(rules.backends, remaining)


def prune_port_rules(
    rules: RulesFile,
    *,
    destination: Optional[str] = None,
    proto: Optional[str] = None,
    range_spec: Optional[str] = None,
) -> RulesFile:
    if not any([destination, proto, range_spec]):
        raise RulesValidationError("port_prune_filter")
    if destination is not None:
        destination = normalize_destination(destination)
    range_value = parse_port_spec(range_spec, allow_plus=True) if range_spec else None
    remaining: List[PortRecord] = []
    removed = 0
    for record in rules.ports:
        matches = True
        if destination is not None and record.destination != destination:
            matches = False
        if proto is not None and record.proto != validate_proto(proto):
            matches = False
        if range_value is not None and not range_value.contains(record.listen):
            matches = False
        if matches:
            removed += 1
        else:
            remaining.append(record)
    if removed == 0:
        raise RulesValidationError("port_prune_none")
    return RulesFile(rules.backends, tuple(remaining))


def check_listen_addresses(rules: RulesFile, listen: Optional[Tuple[str, ...]]) -> None:
    """A per-address rule must name one of the fixed listen addresses.

    Those are this host's own external addresses, so such a rule cannot capture
    internal clients' traffic to some other host, say "8.8.8.8:53". The dynamic
    listen mode (``listen`` None) has no address list, so it takes no
    per-address rule at all.
    """
    for record in rules.ports:
        if record.listen_ip is None:
            continue
        if listen is None:
            raise RulesValidationError("listen_ip_dynamic_mode", proto=record.proto, listen=record.listen_text)
        if record.listen_ip not in listen:
            raise RulesValidationError(
                "listen_ip_not_allowed", proto=record.proto, listen=record.listen_text, address=record.listen_ip
            )


def exposure_by_listen_ip(rules: RulesFile, listen: Optional[Tuple[str, ...]]) -> List[Tuple[Optional[str], List[str]]]:
    """The ports each listen address opens: every general rule plus the address's own.

    In the dynamic listen mode one entry, with address None: every address on
    the external interface opens the general rules, the only kind it takes.
    """
    return [
        (address, [f"{record.proto} {record.listen.canonical}" for record in rules.ports if record.listen_ip in (None, address)])
        for address in ((None,) if listen is None else listen)
    ]


def exposure_summary_lines(
    rules: RulesFile,
    listen: Optional[Tuple[str, ...]],
    interface: str,
    *,
    translate: Callable[[str, str], str],
) -> List[str]:
    exposure = exposure_by_listen_ip(rules, listen)
    none = translate("rules.exposure.none", "(none)")
    lines = [
        f"{address or translate('rules.exposure.dynamic', 'every address on {interface}').format(interface=interface)}: "
        f"{', '.join(ports) or none}"
        for address, ports in exposure
    ]
    if len(exposure) > 1 and any(record.listen_ip is None for record in rules.ports):
        lines.append(
            translate("rules.exposure.general_note", "General rules apply on all {count} listen addresses").format(
                count=len(exposure)
            )
        )
    return lines
