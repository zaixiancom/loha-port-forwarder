import ast
import textwrap
from pathlib import Path
import unittest

from loha.config import (
    ProtectionScope,
    external_interface,
    listen_addresses,
    normalize_mapping,
    parse_canonical_text,
    protection_scope,
    protection_warnings,
    render_canonical_text,
)
from loha.constants import CONFIG_KEYS
from loha.control_tx import parse_desired_texts
from loha.exceptions import ConfigSyntaxError, ConfigValidationError


class ConfigTests(unittest.TestCase):
    def _base_mapping(self):
        return {
            "EXTERNAL_IFS": "eth0",
            "LISTEN_IPS": "203.0.113.10",
            "LAN_IFS": "br0",
            "LAN_NETS": "192.168.10.0/24",
            "PROTECTION_MODE": "backends",
        }

    def test_integer_values_are_written_in_ascii_digits_only(self):
        for value in ("\u00b2", "\u0661\u0662\u0663\u0664\u0665", "1\u00b2"):
            with self.subTest(value=value), self.assertRaisesRegex(
                ConfigValidationError, "^CONNTRACK_TARGET_MAX must be a positive integer$"
            ):
                normalize_mapping({**self._base_mapping(), "CONNTRACK_MODE": "custom", "CONNTRACK_TARGET_MAX": value})
        config = normalize_mapping({**self._base_mapping(), "CONNTRACK_MODE": "custom", "CONNTRACK_TARGET_MAX": "300000"})
        self.assertEqual("300000", config["CONNTRACK_TARGET_MAX"])

    def test_strict_parser_rejects_export_and_spaces(self):
        with self.assertRaises(ConfigSyntaxError):
            parse_canonical_text('export EXTERNAL_IFS="eth0"\n')
        with self.assertRaises(ConfigSyntaxError):
            parse_canonical_text('EXTERNAL_IFS = "eth0"\n')

    def test_normalize_materializes_primary_and_default_snat(self):
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "LAN_IFS": "br0",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
            }
        )
        self.assertEqual("eth0", config["EXTERNAL_IFS"])
        self.assertEqual("203.0.113.10", config["DEFAULT_SNAT_IP"])
        self.assertNotIn("WAN_IF", config.as_dict())
        self.assertNotIn("WAN_IP", config.as_dict())

    def test_input_shortcut_auto_is_rejected(self):
        with self.assertRaises(ConfigValidationError):
            normalize_mapping(
                {
                    "EXTERNAL_IFS": "auto",
                    "LISTEN_IPS": "203.0.113.10",
                    "LAN_IFS": "br0",
                    "LAN_NETS": "192.168.10.0/24",
                }
            )

    def test_removed_conntrack_auto_requires_an_explicit_supported_mode(self):
        mapping = self._base_mapping()
        mapping["CONNTRACK_MODE"] = "auto"

        with self.assertRaises(ConfigValidationError) as raised:
            normalize_mapping(mapping)

        self.assertIn("auto has been removed", str(raised.exception))
        self.assertIn("select", str(raised.exception))

    def test_old_canonical_conntrack_auto_is_rejected_at_the_mode_line(self):
        with self.assertRaises(ConfigSyntaxError) as raised:
            parse_canonical_text(
                'CONNTRACK_MODE="auto"\n'
                'CONNTRACK_PEAK="12000"\n'
                'CONNTRACK_MEMORY_PERCENT="35"\n'
            )

        self.assertIn("CONNTRACK_MODE=auto has been removed", str(raised.exception))
        self.assertIn("select", str(raised.exception))

    def test_custom_conntrack_target_accepts_supported_boundaries(self):
        for target in (1, 1048576):
            with self.subTest(target=target):
                mapping = self._base_mapping()
                mapping.update({"CONNTRACK_MODE": "custom", "CONNTRACK_TARGET_MAX": str(target)})
                config = normalize_mapping(mapping)
                self.assertEqual(str(target), config["CONNTRACK_TARGET_MAX"])

    def test_authorization_keys_are_unknown_keys(self):
        for key in ("AUTH_MODE", "DNAT_MARK", "DNAT_LABEL"):
            with self.subTest(key=key), self.assertRaisesRegex(
                ConfigSyntaxError, f"^line 2: unsupported config key: {key}; remove this line or correct the key name$"
            ):
                parse_canonical_text(f'EXTERNAL_IFS="eth0"\n{key}="x"\n')

    def test_custom_conntrack_target_rejects_empty_non_positive_and_excessive_values(self):
        for target in ("", "0", "-1", "1048577", "not-an-integer"):
            with self.subTest(target=target):
                mapping = self._base_mapping()
                mapping.update({"CONNTRACK_MODE": "custom", "CONNTRACK_TARGET_MAX": target})
                with self.assertRaises(ConfigValidationError):
                    normalize_mapping(mapping)

    def test_rp_filter_mode_accepts_only_canonical_values(self):
        for raw, expected in (("", "system"), ("system", "system"), ("loose_scoped", "loose_scoped")):
            with self.subTest(raw=raw):
                mapping = self._base_mapping()
                mapping["RP_FILTER_MODE"] = raw
                self.assertEqual(expected, normalize_mapping(mapping)["RP_FILTER_MODE"])
        # Removed modes and former aliases are ordinary invalid values.
        for raw in ("strict", "loose_global", "1", "2", "loose", "scoped", "loose-scoped", "LOOSE_SCOPED", "all"):
            with self.subTest(raw=raw):
                mapping = self._base_mapping()
                mapping["RP_FILTER_MODE"] = raw
                with self.assertRaisesRegex(ConfigValidationError, "^RP_FILTER_MODE must be one of: system/loose_scoped$"):
                    normalize_mapping(mapping)

    def test_sysctl_wildcard_names_are_rejected_in_every_interface_field(self):
        for name in ("all", "default"):
            for overrides in (
                {"LAN_IFS": f"br0,{name}"},
                {"EXTERNAL_IFS": name},
                {"INTERNAL_IFS": name, "ENABLE_STRICT_LAN_VALIDATION": "on"},
            ):
                with self.subTest(overrides=overrides):
                    with self.assertRaises(ConfigValidationError) as caught:
                        normalize_mapping({**self._base_mapping(), **overrides})
                    self.assertIn(f"interface name {name} is reserved", str(caught.exception))

    def test_interface_names_are_limited_to_the_kernel_maximum_of_15_characters(self):
        config = normalize_mapping({**self._base_mapping(), "LAN_IFS": "b" * 15})
        self.assertEqual("b" * 15, config["LAN_IFS"])
        with self.assertRaisesRegex(ConfigValidationError, "^invalid interface name: b{16}$"):
            normalize_mapping({**self._base_mapping(), "LAN_IFS": "b" * 16})

    def test_update_fallback_url_accepts_only_empty_or_https(self):
        for url in ("", "https://example.com/latest.json"):
            with self.subTest(url=url):
                config = normalize_mapping({**self._base_mapping(), "UPDATE_FALLBACK_URL": url})
                self.assertEqual(url, config["UPDATE_FALLBACK_URL"])
        for url in ("file:///etc/passwd", "http://example.com/latest.json", "ftp://example.com/latest.json"):
            with self.subTest(url=url):
                with self.assertRaisesRegex(
                    ConfigValidationError, "^UPDATE_FALLBACK_URL must be empty or start with https://$"
                ):
                    normalize_mapping({**self._base_mapping(), "UPDATE_FALLBACK_URL": url})

    def test_canonical_config_does_not_emit_removed_conntrack_fields(self):
        config = normalize_mapping(self._base_mapping())
        rendered = render_canonical_text(config)

        self.assertNotIn("CONNTRACK_PEAK", config.as_dict())
        self.assertNotIn("CONNTRACK_MEMORY_PERCENT", config.as_dict())
        self.assertNotIn("CONNTRACK_PEAK", rendered)
        self.assertNotIn("CONNTRACK_MEMORY_PERCENT", rendered)

    def test_multi_external_config_is_rejected_by_product_boundary(self):
        with self.assertRaises(ConfigValidationError) as ctx:
            normalize_mapping(
                {
                    "EXTERNAL_IFS": "eth0,eth1",
                    "LISTEN_IPS": "203.0.113.10",
                    "DEFAULT_SNAT_IP": "203.0.113.10",
                    "LAN_IFS": "br0",
                    "LAN_NETS": "192.168.10.0/24",
                    "PROTECTION_MODE": "backends",
                }
            )
        self.assertIn("single-external product boundary", str(ctx.exception))

    def test_strict_parser_rejects_removed_runtime_mirror_keys(self):
        with self.assertRaises(ConfigSyntaxError):
            parse_canonical_text('WAN_IF="eth0"\n')

    def test_strict_reader_rejects_missing_condition_field(self):
        text = (
            textwrap.dedent(
                """
                EXTERNAL_IFS="eth0"
                LISTEN_IPS="203.0.113.10"
                DEFAULT_SNAT_IP="203.0.113.10"
                LAN_IFS="br0"
                LAN_NETS="192.168.10.0/24"
                PROTECTION_MODE="backends"
                PROTECTED_NETS=""
                ENABLE_HAIRPIN="on"
                ENABLE_WAN_TO_WAN="on"
                ENABLE_EGRESS_SNAT="on"
                EGRESS_NETS=""
                ENABLE_TCPMSS_CLAMP="off"
                ENABLE_STRICT_LAN_VALIDATION="off"
                INTERNAL_IFS=""
                TRUSTED_INTERNAL_NETS=""
                COUNTER_MODE="minimal"
                ENABLE_CONFIG_HISTORY="on"
                RP_FILTER_MODE="system"
                CONNTRACK_MODE="system"
                CONNTRACK_TARGET_MAX=""
                LOCALE="en_US"
                """
            ).strip()
            + "\n"
        )
        with self.assertRaises(ConfigValidationError):
            parse_desired_texts(text, "")

    def test_canonical_writer_emits_all_keys_in_config_order(self):
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "LAN_IFS": "br0",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
            }
        )
        rendered = render_canonical_text(config)
        lines = rendered.splitlines()
        keys = [line.split("=", 1)[0] for line in lines]

        self.assertEqual(list(CONFIG_KEYS), keys)
        self.assertEqual(len(CONFIG_KEYS), len(lines))
        self.assertTrue(rendered.endswith("\n"))
        self.assertEqual(list(CONFIG_KEYS), list(parse_canonical_text(rendered).keys()))

    def test_canonical_writer_round_trips_materialized_conditional_defaults_without_drift(self):
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "LAN_IFS": "br0",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "both",
                "ENABLE_EGRESS_SNAT": "on",
                "ENABLE_STRICT_LAN_VALIDATION": "on",
            }
        )
        first_render = render_canonical_text(config)

        loaded = parse_desired_texts(first_render, "").config
        second_render = render_canonical_text(loaded)

        self.assertEqual(config, loaded)
        self.assertEqual(first_render, second_render)
        self.assertEqual("", loaded["PROTECTED_NETS"])
        self.assertEqual("192.168.10.0/24", loaded["EGRESS_NETS"])
        self.assertEqual("br0", loaded["INTERNAL_IFS"])
        self.assertEqual("192.168.10.0/24", loaded["TRUSTED_INTERNAL_NETS"])


class ProtectionScopeTests(unittest.TestCase):
    """An empty PROTECTED_NETS protects the private parts of LAN_NETS."""

    BASE = {"EXTERNAL_IFS": "eth0", "LISTEN_IPS": "203.0.113.10", "LAN_IFS": "br0"}

    def _scope(self, lan_nets, **overrides):
        config = normalize_mapping({**self.BASE, "LAN_NETS": lan_nets, **overrides})
        scope = protection_scope(config)
        return config, scope, [warning.message_key for warning in protection_warnings(config, scope)]

    def test_default_derives_private_parts_and_names_straddling_and_public_nets(self):
        config, scope, warnings = self._scope("192.168.10.0/24,160.0.0.0/3,198.51.100.0/24")
        self.assertEqual(("both", ""), (config["PROTECTION_MODE"], config["PROTECTED_NETS"]))
        self.assertEqual(
            ProtectionScope(
                mode="both",
                # 160.0.0.0/3 contains two private ranges; each is protected whole.
                nets=("192.168.10.0/24", "172.16.0.0/12", "169.254.0.0/16"),
                derived=True,
                straddling=("160.0.0.0/3",),
                unprotected=("160.0.0.0/3", "198.51.100.0/24"),
            ),
            scope,
        )
        self.assertEqual(["protection.warning.straddling", "protection.warning.unprotected"], warnings)

    def test_both_without_private_lan_falls_back_to_backends_with_warning(self):
        _config, scope, warnings = self._scope("198.51.100.0/24")
        self.assertEqual(("backends", ()), (scope.mode, scope.nets))
        self.assertEqual(["protection.warning.fallback", "protection.warning.unprotected"], warnings)

    def test_nets_without_private_lan_is_a_config_error(self):
        with self.assertRaisesRegex(ConfigValidationError, "PROTECTION_MODE=nets needs PROTECTED_NETS"):
            self._scope("198.51.100.0/24", PROTECTION_MODE="nets")
        _config, scope, _warnings = self._scope("198.51.100.0/24", PROTECTION_MODE="nets", PROTECTED_NETS="198.51.100.0/25")
        self.assertEqual(("nets", ("198.51.100.0/25",), False), (scope.mode, scope.nets, scope.derived))

    def test_explicit_value_is_used_as_is(self):
        config, scope, warnings = self._scope("192.168.10.0/24,198.51.100.0/24", PROTECTED_NETS="203.0.113.0/24")
        self.assertEqual("203.0.113.0/24", config["PROTECTED_NETS"])
        # Only public entries are listed as unprotected.
        self.assertEqual(ProtectionScope("both", ("203.0.113.0/24",), False, (), ("198.51.100.0/24",)), scope)
        self.assertEqual(["protection.warning.unprotected"], warnings)
        # A public entry covered by several explicit networks together is protected.
        _config, scope, warnings = self._scope("198.51.100.0/24", PROTECTED_NETS="198.51.100.0/25,198.51.100.128/25")
        self.assertEqual(((), []), (scope.unprotected, warnings))

    def test_strict_mode_protects_every_destination_without_a_network_scope(self):
        config, scope, warnings = self._scope("172.0.0.0/8,198.51.100.0/24", PROTECTION_MODE="ALL", PROTECTED_NETS="10.0.0.0/8")
        self.assertEqual(("all", ""), (config["PROTECTION_MODE"], config["PROTECTED_NETS"]))
        # Nothing is reachable from the WAN, so no entry is reported as unprotected.
        self.assertEqual(ProtectionScope("all", (), False, ("172.0.0.0/8",), ()), scope)
        self.assertEqual(["protection.warning.straddling"], warnings)
        with self.assertRaisesRegex(ConfigValidationError, "^PROTECTION_MODE must be one of: backends/nets/both/all$"):
            self._scope("192.168.10.0/24", PROTECTION_MODE="strict")

    def test_backends_mode_has_no_network_scope_but_still_flags_straddling(self):
        _config, scope, warnings = self._scope("172.0.0.0/8", PROTECTION_MODE="backends")
        self.assertEqual(ProtectionScope("backends", (), False, ("172.0.0.0/8",), ()), scope)
        self.assertEqual(["protection.warning.straddling"], warnings)


class AddressListOverlapTests(unittest.TestCase):
    """Overlapping members are rejected; adjacent members are kept."""

    BASE = {
        "EXTERNAL_IFS": "eth0",
        "LISTEN_IPS": "203.0.113.10",
        "DEFAULT_SNAT_IP": "203.0.113.10",
        "LAN_IFS": "br0",
        "LAN_NETS": "192.168.10.0/24",
        "PROTECTION_MODE": "backends",
    }

    def _normalize(self, **overrides):
        from loha.config import normalize_mapping

        return normalize_mapping({**self.BASE, **overrides})

    def test_overlapping_members_are_rejected_in_every_address_list(self):
        for key, extra in (
            ("LAN_NETS", {}),
            ("HAIRPIN_EXCLUDE_NETS", {}),
            ("PROTECTED_NETS", {"PROTECTION_MODE": "nets"}),
            ("EGRESS_NETS", {"ENABLE_EGRESS_SNAT": "on"}),
            ("TRUSTED_INTERNAL_NETS", {"ENABLE_STRICT_LAN_VALIDATION": "on", "INTERNAL_IFS": "eth2"}),
        ):
            with self.subTest(key=key):
                with self.assertRaises(ConfigValidationError) as caught:
                    self._normalize(**{key: "192.168.0.0/24,10.0.0.0/8,192.168.0.128/25"}, **extra)
                self.assertEqual(
                    "cidr list contains overlapping networks: 192.168.0.0/24 and 192.168.0.128/25",
                    str(caught.exception),
                )

    def test_merged_networks_can_be_saved_together(self):
        from loha.config import merge_cidrs

        for groups, merged in (
            # A listed network inside an added one gives way to it.
            ((("172.17.0.1/32", "10.9.0.0/24"), ("172.17.0.0/16",)), ("10.9.0.0/24", "172.17.0.0/16")),
            # An added network inside a listed or an earlier added one is left out, a repeated one too.
            ((("10.0.0.0/16",), ("10.0.5.0/24", "10.0.0.0/16", "192.168.20.0/24")), ("10.0.0.0/16", "192.168.20.0/24")),
            # Adjacent networks do not overlap and are both kept.
            ((("192.168.0.0/25",), ("192.168.0.128/25",)), ("192.168.0.0/25", "192.168.0.128/25")),
        ):
            with self.subTest(groups=groups):
                self.assertEqual(merged, merge_cidrs(*groups))
                self.assertEqual(",".join(merged), self._normalize(HAIRPIN_EXCLUDE_NETS=",".join(merged))["HAIRPIN_EXCLUDE_NETS"])

    def test_adjacent_members_are_accepted_unchanged(self):
        config = self._normalize(LAN_NETS="192.168.0.0/25,192.168.0.128/25,10.0.0.1/32,10.0.0.2/32")
        self.assertEqual("192.168.0.0/25,192.168.0.128/25,10.0.0.1/32,10.0.0.2/32", config["LAN_NETS"])


class DynamicListenTests(unittest.TestCase):
    BASE = {
        "EXTERNAL_IFS": "eth0",
        "LISTEN_IPS": "dynamic",
        "LAN_IFS": "br0",
        "LAN_NETS": "192.168.10.0/24",
    }

    def test_dynamic_is_saved_in_lower_case_and_clears_default_snat_ip(self):
        for written in ("dynamic", "Dynamic", " DYNAMIC "):
            with self.subTest(written=written):
                config = normalize_mapping({**self.BASE, "LISTEN_IPS": written, "DEFAULT_SNAT_IP": "203.0.113.10"})
                self.assertEqual("dynamic", config["LISTEN_IPS"])
                self.assertEqual("", config["DEFAULT_SNAT_IP"])
                self.assertIsNone(listen_addresses(config))
                self.assertEqual("eth0", external_interface(config))

    def test_dynamic_cannot_be_mixed_with_addresses(self):
        for written in ("dynamic,203.0.113.10", "203.0.113.10, Dynamic"):
            with self.subTest(written=written):
                with self.assertRaisesRegex(ConfigValidationError, "^LISTEN_IPS=dynamic cannot be combined with addresses$"):
                    normalize_mapping({**self.BASE, "LISTEN_IPS": written})

    def test_fixed_listen_addresses_are_read_as_a_tuple(self):
        config = normalize_mapping({**self.BASE, "LISTEN_IPS": "203.0.113.10,203.0.113.11", "DEFAULT_SNAT_IP": "203.0.113.11"})
        self.assertEqual(("203.0.113.10", "203.0.113.11"), listen_addresses(config))
        self.assertEqual("203.0.113.11", config["DEFAULT_SNAT_IP"])

    def test_hairpin_exclude_nets_is_an_optional_network_list_kept_in_both_modes(self):
        self.assertEqual("", normalize_mapping(self.BASE)["HAIRPIN_EXCLUDE_NETS"])
        for listen in ("dynamic", "203.0.113.10"):
            with self.subTest(listen=listen):
                config = normalize_mapping(
                    {**self.BASE, "LISTEN_IPS": listen, "HAIRPIN_EXCLUDE_NETS": "172.17.0.1/16, 10.8.0.1"}
                )
                self.assertEqual("172.17.0.0/16,10.8.0.1/32", config["HAIRPIN_EXCLUDE_NETS"])
        with self.assertRaisesRegex(ConfigValidationError, "^invalid IPv4 CIDR: docker0$"):
            normalize_mapping({**self.BASE, "HAIRPIN_EXCLUDE_NETS": "docker0"})


# Modules that read the raw LISTEN_IPS input before it is normalized: the
# normalizer itself, the auto shortcut resolution, and the wizard's prompt for it.
# Their whole files are exempt, because the raw value they parse may still be
# "auto" or a half-typed list, which listen_addresses does not take.
# The check sees only the direct forms, a read of LISTEN_IPS split or parsed in
# the same expression; a value first assigned to a variable and split later
# gets past it.
_RAW_LISTEN_READERS = {"config.py", "runtime_binding.py", "wizard.py"}
_LIST_PARSERS = {"parse_csv", "_csv", "_csv_items"}


def _reads_listen_ips(node: ast.AST) -> bool:
    if isinstance(node, ast.Subscript):
        return isinstance(node.slice, ast.Constant) and node.slice.value == "LISTEN_IPS"
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "get"
        and bool(node.args)
        and isinstance(node.args[0], ast.Constant)
        and node.args[0].value == "LISTEN_IPS"
    )


class ListenReaderTests(unittest.TestCase):
    def test_only_the_reader_parses_the_listen_ips_value(self):
        """Elsewhere the value is read through listen_addresses, which tells the dynamic mode apart."""
        source = Path(__file__).resolve().parents[1] / "src" / "loha"
        offenders = []
        for path in sorted(source.glob("*.py")):
            if path.name in _RAW_LISTEN_READERS:
                continue
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                split = isinstance(func, ast.Attribute) and func.attr == "split" and _reads_listen_ips(func.value)
                name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""
                parsed = name in _LIST_PARSERS and any(_reads_listen_ips(arg) for arg in node.args)
                if split or parsed:
                    offenders.append(f"{path.name}:{node.lineno}")
        self.assertEqual([], offenders)


if __name__ == "__main__":
    unittest.main()
