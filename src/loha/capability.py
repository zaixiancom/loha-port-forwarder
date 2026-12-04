"""Capability probe: can this kernel and nft run the LOHA table?

The installer probes before writing any file. In its normal path the loader
probes only C9 in the fixed listen mode, to choose the entries it renders; when
nft refuses a commit it probes to tell a missing capability from any other
failure, and records what it found for doctor.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import platform
import re
import secrets
import subprocess
from typing import Optional

from .config import effective_config, normalize_mapping
from .exceptions import CapabilityMissing
from .models import CanonicalConfig, RenderContext
from .nft_semantics import NftSemanticError, parse_nft_table_document
from .nft_transaction import build_probe_items, build_probe_ruleset
from .rules import parse_rules_text
from .secure_fs import read_private_text, remove_path, write_private_text_atomic
from .system import STATUS_OBSERVATION_TIMEOUT_SECONDS, SystemAdapter

PROBE_TABLE_PREFIX = "loha_probe_"
# The lowest versions passed the full real-host checks; below
# them a passing probe still runs, but unverified.
VERIFIED_KERNEL = (6, 1)
VERIFIED_NFT = (1, 0, 6)
VERIFIED_SYSTEMD = (252,)
# [0-9], not \d, which also matches other scripts' digits.
_VERSION = re.compile(r"([0-9]+)(?:\.([0-9]+))?(?:\.([0-9]+))?")

# What every probe table holds: documentation addresses (RFC 5737) and
# interface names no host has; C7 joins when TCP MSS clamping is on, and C9
# in the dynamic listen mode and, where the system has it, in the fixed one.
_PROBE_CONFIG = {
    "EXTERNAL_IFS": "lohaprobe0",
    "LISTEN_IPS": "198.51.100.1,198.51.100.2",
    "DEFAULT_SNAT_IP": "198.51.100.1",
    "LAN_IFS": "lohaprobe1",
    "LAN_NETS": "192.0.2.0/25,192.0.2.128/25",
    "PROTECTION_MODE": "both",
    "ENABLE_EGRESS_SNAT": "on",
    "EGRESS_NETS": "192.0.2.0/25",
    "ENABLE_HAIRPIN": "on",
    "ENABLE_WAN_TO_WAN": "on",
    "ENABLE_STRICT_LAN_VALIDATION": "on",
    "INTERNAL_IFS": "lohaprobe2",
    "TRUSTED_INTERNAL_NETS": "192.0.2.0/25",
    "COUNTER_MODE": "all",
}
_PROBE_RULES = "BACKEND\tPROBE\t192.0.2.10\nPORT\ttcp\t8080\tPROBE\t80\nPORT\tudp\t198.51.100.2:5000\tPROBE\t5000\n"
# The dynamic listen mode takes no rule for one listen address.
_DYNAMIC_PROBE_CONFIG = {"LISTEN_IPS": "dynamic", "HAIRPIN_EXCLUDE_NETS": "192.0.2.128/25"}
_DYNAMIC_PROBE_RULES = "BACKEND\tPROBE\t192.0.2.10\nPORT\ttcp\t8080\tPROBE\t80\nPORT\tudp\t5000\tPROBE\t5000\n"


@dataclass(frozen=True)
class CapabilityResult:
    """``missing`` names the items (C1-C9) found missing; empty with ``ok``
    False when the probe failed but no single item did."""

    ok: bool
    missing: tuple[str, ...] = ()
    error: str = ""
    kernel: str = ""
    nft: str = ""

    def as_json(self) -> str:
        return json.dumps(
            {"ok": self.ok, "missing": list(self.missing), "error": self.error, "kernel": self.kernel, "nft": self.nft},
            sort_keys=True,
        ) + "\n"


# Every probe command is bounded.  One that times out raises
# CommandTimeoutError and fails the probe: a hung nft says nothing about what
# the kernel supports, so it is never read as a missing capability.  Only the
# probe's own temporary table is deleted after it, so none stays loaded.
_TIMEOUT = 30.0


def _run(
    adapter: SystemAdapter, argv: list[str], *, input_text: str = "", timeout: float = _TIMEOUT
) -> subprocess.CompletedProcess[str]:
    return adapter.run(argv, input_text=input_text, check=False, timeout_seconds=timeout)


def _nft(adapter: SystemAdapter, script: str) -> subprocess.CompletedProcess[str]:
    return _run(adapter, ["nft", "-f", "-"], input_text=script)


def _delete(adapter: SystemAdapter, table: str) -> None:
    _run(adapter, ["nft", "delete", "table", "ip", table])


def _remove_leftovers(adapter: SystemAdapter) -> None:
    """Probe tables a killed probe left behind."""
    listing = _run(adapter, ["nft", "list", "tables", "ip"])
    for line in listing.stdout.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[:2] == ["table", "ip"] and parts[2].startswith(PROBE_TABLE_PREFIX):
            _delete(adapter, parts[2])


def _new_table() -> str:
    return PROBE_TABLE_PREFIX + secrets.token_hex(4)


def _version_text(adapter: SystemAdapter, argv: list[str]) -> str:
    result = _run(adapter, argv, timeout=STATUS_OBSERVATION_TIMEOUT_SECONDS)
    if result.returncode != 0:
        return ""
    lines = (result.stdout or result.stderr).strip().splitlines()
    return lines[0] if lines else ""


def _item_loads(adapter: SystemAdapter, body: str) -> bool:
    table = _new_table()
    try:
        return _nft(adapter, f"table ip {table} {{\n{body}}}\n").returncode == 0
    finally:
        _delete(adapter, table)


def _missing_items(adapter: SystemAdapter, tcpmss: bool, fib: bool) -> tuple[str, ...]:
    """Each item on its own, tried only after the full probe failed, to name what is missing."""
    return tuple(
        item
        for item, body in build_probe_items().items()
        if not ((item == "C7" and not tcpmss) or (item == "C9" and not fib)) and not _item_loads(adapter, body)
    )


def local_check_available(adapter: SystemAdapter) -> bool:
    """Whether C9 loads, so the fixed listen mode can map a listen address only while it is local.

    Without it that mode still runs, with entries that map every listed
    address; so nft refusing the item reads as missing and the caller warns,
    rather than refusing to load the table.  An nft that times out raises.
    """
    return _item_loads(adapter, build_probe_items()["C9"])


def probe_capabilities(
    adapter: SystemAdapter, *, tcpmss: bool, dynamic: bool, local_check: bool = True
) -> CapabilityResult:
    """Load the LOHA table under a temporary name, read it back, delete it.

    The table is rendered in the listen mode the caller names; in the fixed
    mode with the local-address check or without it, as ``local_check`` says
    (see local_check_available). The live LOHA table is never touched. On
    failure every item is tried on its own to name what is missing.
    """

    kernel = platform.release()
    nft = _version_text(adapter, ["nft", "--version"])
    _remove_leftovers(adapter)
    values = dict(_PROBE_CONFIG, ENABLE_TCPMSS_CLAMP="on" if tcpmss else "off", **(_DYNAMIC_PROBE_CONFIG if dynamic else {}))
    config = effective_config(normalize_mapping(values))
    rules = parse_rules_text(_DYNAMIC_PROBE_RULES if dynamic else _PROBE_RULES)
    table = _new_table()
    try:
        loaded = _nft(adapter, build_probe_ruleset(RenderContext(config, rules, listen_local_check=local_check), table))
        if loaded.returncode == 0:
            listing = _run(adapter, ["nft", "--json", "list", "table", "ip", table])
            try:
                parse_nft_table_document(listing.stdout, "ip", table)
            except NftSemanticError as exc:
                return CapabilityResult(False, ("C8",), str(exc), kernel, nft)
            return CapabilityResult(True, kernel=kernel, nft=nft)
        error = (loaded.stderr or loaded.stdout).strip()
    finally:
        _delete(adapter, table)
    return CapabilityResult(False, _missing_items(adapter, tcpmss, dynamic or local_check), error, kernel, nft)


def require_dynamic_capability(adapter: SystemAdapter, config: CanonicalConfig) -> None:
    """Refuse LISTEN_IPS=dynamic on a system that cannot load the table of that mode.

    The installer probes the fixed mode, the only one before a configuration
    exists, and the loader probes only after nft refused a commit; so the
    choice of the dynamic mode is probed when it is made, not left to fail at
    the next reload.
    """
    probe = probe_capabilities(adapter, tcpmss=config["ENABLE_TCPMSS_CLAMP"] == "on", dynamic=True)
    if probe.ok:
        return
    why = "; C9 is the nftables fib match the dynamic listen mode needs" if "C9" in probe.missing else ""
    raise CapabilityMissing(
        f"LISTEN_IPS=dynamic cannot be used on this system: missing {', '.join(probe.missing) or 'unknown'} "
        f"(kernel {probe.kernel}, {probe.nft or 'nft version unknown'}){why}. nft said: {probe.error}",
        missing=probe.missing,
        kernel=probe.kernel,
        nft=probe.nft,
        error=probe.error,
    )


def unverified_versions(
    adapter: SystemAdapter, *, kernel_release: Optional[str] = None
) -> tuple[tuple[str, str, str], ...]:
    """(component, version found, lowest verified) for each one below the verified minimum.

    A version that cannot be read is not reported: the probe decides.
    """

    found = (
        ("kernel", kernel_release or platform.release(), VERIFIED_KERNEL),
        ("nftables", _version_text(adapter, ["nft", "--version"]), VERIFIED_NFT),
        ("systemd", _version_text(adapter, ["systemctl", "--version"]), VERIFIED_SYSTEMD),
    )
    below = []
    for component, text, verified in found:
        match = _VERSION.search(text)
        if match is None:
            continue
        version = tuple(int(part) for part in match.groups() if part is not None)
        if version < verified:
            below.append((component, text, ".".join(map(str, verified))))
    return tuple(below)


def record_diagnosis(path: Path, result: Optional[CapabilityResult], *, owner: int) -> None:
    """What the loader found after nft refused a commit; cleared by a commit nft accepts."""
    if result is None:
        remove_path(path, owner=owner)
    else:
        write_private_text_atomic(path, result.as_json(), owner=owner)


def read_diagnosis(path: Path) -> Optional[CapabilityResult]:
    """None when no diagnosis is recorded; an empty or malformed file raises. Existence
    is checked first because reading a missing private file yields empty text."""
    if not path.exists():
        return None
    payload = json.loads(read_private_text(path))
    return CapabilityResult(
        ok=bool(payload["ok"]),
        missing=tuple(payload["missing"]),
        error=str(payload["error"]),
        kernel=str(payload["kernel"]),
        nft=str(payload["nft"]),
    )
