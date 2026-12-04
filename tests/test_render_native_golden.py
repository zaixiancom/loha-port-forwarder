"""The native nft text LOHA renders stays byte-for-byte what the golden files hold.

Each golden file under ``fixtures/native`` is the exact output for one entry of
``CASES``; a change to the native text, intended or not, fails here.
"""

from collections import Counter
import json
from pathlib import Path
import unittest

from loha.config import normalize_mapping
from loha.models import RenderContext
from loha.nft_transaction import build_probe_ruleset
from loha.render import render_ruleset
from loha.rules import parse_rules_text


GOLDEN_DIR = Path(__file__).resolve().parent / "fixtures" / "native"

_BASE = {
    "EXTERNAL_IFS": "eth0",
    "LISTEN_IPS": "203.0.113.10",
    "DEFAULT_SNAT_IP": "203.0.113.10",
    "LAN_IFS": "br0",
    "LAN_NETS": "192.168.10.0/24",
    "PROTECTION_MODE": "both",
    "PROTECTED_NETS": "192.168.10.0/24",
    "ENABLE_EGRESS_SNAT": "on",
    "EGRESS_NETS": "192.168.10.0/24",
    "ENABLE_HAIRPIN": "on",
    "ENABLE_WAN_TO_WAN": "on",
    "ENABLE_TCPMSS_CLAMP": "off",
    "COUNTER_MODE": "minimal",
}
_GENERAL = "BACKEND\tVM_WEB\t192.168.10.20\nPORT\ttcp\t8080\tVM_WEB\t80\n"
_BOTH = _GENERAL + "PORT\tudp\t203.0.113.11:5000-5002\t192.168.10.21\t6000-6002\n"
_BY_IP = "PORT\ttcp\t203.0.113.11:8443\t192.168.10.22\t443\n"

# name -> (config overrides, rules text, table reset commands)
CASES = {
    "default": ({}, _GENERAL, ()),
    "reset_commands": ({}, _GENERAL, ("add table ip loha_port_forwarder", "delete table ip loha_port_forwarder")),
    "no_rules": ({}, "", ()),
    "both_kinds_counters_all_mss": (
        {
            "LISTEN_IPS": "203.0.113.10,203.0.113.11",
            "COUNTER_MODE": "all",
            "ENABLE_TCPMSS_CLAMP": "on",
            "PROTECTION_MODE": "backends",
            "EGRESS_NETS": "192.168.20.0/24,10.9.0.1/32",
        },
        _BOTH,
        (),
    ),
    "by_ip_only_strict_counters_off": (
        {
            "LISTEN_IPS": "203.0.113.10,203.0.113.11",
            "COUNTER_MODE": "off",
            "PROTECTION_MODE": "all",
            "ENABLE_HAIRPIN": "off",
            "ENABLE_WAN_TO_WAN": "off",
        },
        _BY_IP,
        (),
    ),
    "strict_lan_nets_protection": (
        {
            "LISTEN_IPS": "203.0.113.10,203.0.113.12",
            "LAN_IFS": "br0,br1",
            "LAN_NETS": "192.168.10.0/24,10.0.0.0/8",
            "PROTECTION_MODE": "nets",
            "PROTECTED_NETS": "10.0.0.0/8",
            "ENABLE_STRICT_LAN_VALIDATION": "on",
            "INTERNAL_IFS": "br1",
            "TRUSTED_INTERNAL_NETS": "10.0.0.0/8",
            "ENABLE_EGRESS_SNAT": "off",
            "ENABLE_WAN_TO_WAN": "off",
        },
        _BOTH.replace("203.0.113.11:", "203.0.113.10:"),
        (),
    ),
    # The fixed mode on a system without C9: the entries map every listed address.
    "default_without_local_check": ({}, _GENERAL, ()),
    # The dynamic listen mode: no listen addresses and no DEFAULT_SNAT_IP.
    "dynamic": ({"LISTEN_IPS": "dynamic", "DEFAULT_SNAT_IP": ""}, _GENERAL, ()),
    "dynamic_hairpin_off": ({"LISTEN_IPS": "dynamic", "DEFAULT_SNAT_IP": "", "ENABLE_HAIRPIN": "off"}, _GENERAL, ()),
    "dynamic_hairpin_exclude_strict_counters_all_mss": (
        {
            "LISTEN_IPS": "dynamic",
            "DEFAULT_SNAT_IP": "",
            "HAIRPIN_EXCLUDE_NETS": "172.17.0.1/32,10.8.0.0/24",
            "COUNTER_MODE": "all",
            "ENABLE_TCPMSS_CLAMP": "on",
            "PROTECTION_MODE": "all",
        },
        _GENERAL + "PORT\tudp\t5000-5002\t192.168.10.21\t6000-6002\n",
        (),
    ),
}


def render_case(name: str, *, local_check: bool | None = None) -> tuple[str, str]:
    """The full ruleset and the probe ruleset for one case; the local-address check as the case says unless given."""
    overrides, rules_text, reset = CASES[name]
    if local_check is None:
        local_check = not name.endswith("_without_local_check")
    context = RenderContext(
        normalize_mapping(dict(_BASE, **overrides)), parse_rules_text(rules_text), listen_local_check=local_check
    )
    return (
        render_ruleset(context, table_reset_commands=reset).full_ruleset,
        build_probe_ruleset(context, "loha_probe_golden"),
    )


class NativeGoldenTests(unittest.TestCase):
    def test_native_text_matches_the_golden_files(self):
        for name in CASES:
            full, probe = render_case(name)
            for suffix, text in (("full", full), ("probe", probe)):
                with self.subTest(case=name, output=suffix):
                    golden = (GOLDEN_DIR / f"{name}.{suffix}.nft").read_bytes()
                    self.assertEqual(golden, text.encode("utf-8"))

    def test_the_local_address_check_changes_only_the_fixed_mode_s_two_entries(self):
        for name in CASES:
            with_check, without_check = render_case(name, local_check=True), render_case(name, local_check=False)
            with self.subTest(case=name):
                if CASES[name][0].get("LISTEN_IPS") == "dynamic":
                    self.assertEqual(with_check, without_check)
                    continue
                for checked, unchecked in zip(with_check, without_check):
                    changed = [(a, b) for a, b in zip(checked.splitlines(), unchecked.splitlines()) if a != b]
                    self.assertEqual(
                        [("ip daddr @listen_ips fib daddr type local jump port_forwarding",
                          "ip daddr @listen_ips jump port_forwarding")] * 2,
                        [(a.strip(), b.strip()) for a, b in changed],
                    )

    def test_hairpin_off_drops_only_the_masquerade_not_the_lan_entry(self):
        # Internal clients on another network still reach the backend through this host without it.
        for mode in ("default", "dynamic"):
            with self.subTest(mode=mode):
                on, _probe = render_case(mode)
                overrides, rules_text, reset = CASES[mode]
                context = RenderContext(
                    normalize_mapping(dict(_BASE, **overrides, ENABLE_HAIRPIN="off")), parse_rules_text(rules_text)
                )
                off = render_ruleset(context, table_reset_commands=reset).full_ruleset
                lines = on.splitlines()
                # The masquerade rule follows its comment.
                start = next(index for index, line in enumerate(lines) if "# Hairpin NAT" in line)
                self.assertIn("masquerade", lines[start + 1])
                self.assertEqual(lines[:start] + lines[start + 2:], off.splitlines())

    def test_expected_structure_counts_every_native_rule(self):
        """The status query counts rules per chain, so the expected structure must hold one record per native rule."""
        for name in CASES:
            overrides, rules_text, reset = CASES[name]
            context = RenderContext(normalize_mapping(dict(_BASE, **overrides)), parse_rules_text(rules_text))
            with self.subTest(case=name):
                rendered = render_ruleset(context, table_reset_commands=reset)
                records = json.loads(rendered.expected_nft_structure)["nftables"]
                expected = Counter(record["rule"]["chain"] for record in records if "rule" in record)
                self.assertEqual(_native_rule_counts(rendered.full_ruleset), expected)


def _native_rule_counts(native: str) -> Counter:
    """Rule lines per chain in native text: what is neither a comment nor the base-chain declaration."""
    counts: Counter = Counter()
    chain = None
    for line in native.splitlines():
        text = line.strip()
        if text.startswith("chain ") and text.endswith("{"):
            chain = text.split()[1]
        elif chain is not None and text == "}":
            chain = None
        elif chain is not None and text and not text.startswith(("#", "type ")):
            counts[chain] += 1
    return counts


if __name__ == "__main__":
    unittest.main()
