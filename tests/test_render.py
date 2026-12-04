import unittest
import json

from loha.config import effective_config, normalize_mapping
from loha.exceptions import ConfigValidationError, RulesValidationError
from loha.nft_semantics import parse_nft_table_document
from loha.models import BackendRecord, CanonicalConfig, PortRecord, PortSpec, RenderContext, RulesFile
from loha.render import render_ruleset
from loha.rules import parse_rules_text


def base_config(**overrides):
    values = {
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
    values.update(overrides)
    return normalize_mapping(values)


def _expected_objects(rendered):
    snapshot = parse_nft_table_document(rendered.expected_nft_structure, "ip", "loha_port_forwarder")
    return {item["name"]: item for item in json.loads(snapshot.canonical_json)["objects"]}


class RenderTests(unittest.TestCase):
    def test_full_ruleset_respects_explicit_table_reset_commands(self):
        config = base_config()
        rules = parse_rules_text("BACKEND\tVM_WEB\t192.168.10.20\nPORT\ttcp\t8080\tVM_WEB\t80\n")
        rendered = render_ruleset(
            RenderContext(config, rules),
            table_reset_commands=("delete table ip loha_port_forwarder",),
        ).full_ruleset
        self.assertIn("delete table ip loha_port_forwarder", rendered)
        self.assertLess(
            rendered.index("delete table ip loha_port_forwarder"),
            rendered.index("table ip loha_port_forwarder {"),
        )

    def test_full_ruleset_uses_numeric_priorities_for_older_nft_parsers(self):
        config = base_config()
        rules = parse_rules_text("BACKEND\tVM_WEB\t192.168.10.20\nPORT\ttcp\t8080\tVM_WEB\t80\n")
        rendered = render_ruleset(RenderContext(config, rules)).full_ruleset
        self.assertIn("type nat hook prerouting priority -128; policy accept;", rendered)
        self.assertIn("type nat hook output priority -128; policy accept;", rendered)
        self.assertIn("type nat hook postrouting priority 99; policy accept;", rendered)
        self.assertIn("type filter hook forward priority -5; policy accept;", rendered)
        self.assertNotIn("priority dstnat", rendered)
        self.assertNotIn("priority srcnat", rendered)
        self.assertNotIn("priority filter - 5", rendered)

    def test_wan_to_wan_snat_uses_explicit_default_snat_ip(self):
        config = base_config(
            LISTEN_IPS="203.0.113.10,203.0.113.11",
            DEFAULT_SNAT_IP="203.0.113.10",
        )
        rules = parse_rules_text("BACKEND\tVM_WEB\t192.168.10.20\nPORT\ttcp\t8080\tVM_WEB\t80\n")
        rendered = render_ruleset(RenderContext(config, rules)).full_ruleset

        wan_to_wan = [line.strip() for line in rendered.splitlines() if "iifname $EXTERNAL_IFS oifname" in line]
        self.assertEqual(1, len(wan_to_wan))
        self.assertTrue(wan_to_wan[0].endswith("@dnat_bindings snat to $DEFAULT_SNAT_IP"), wan_to_wan[0])

    def test_native_and_expected_snapshot_encode_protocol_typed_dnat(self):
        config = base_config()
        rules = parse_rules_text(
            "BACKEND\tVM_WEB\t192.168.10.20\n"
            "PORT\ttcp\t8080\tVM_WEB\t80\n"
            "PORT\tudp\t5353\tVM_WEB\t5353\n"
        )
        rendered = render_ruleset(RenderContext(config, rules))
        self.assertIn(
            "meta l4proto tcp dnat ip addr . port to meta l4proto . th dport map @dnat_rules",
            rendered.full_ruleset,
        )
        self.assertIn(
            "meta l4proto udp dnat ip addr . port to meta l4proto . th dport map @dnat_rules",
            rendered.full_ruleset,
        )

        expected = parse_nft_table_document(
            rendered.expected_nft_structure, "ip", "loha_port_forwarder"
        )
        semantics = json.loads(expected.canonical_json)
        objects = {item["name"]: item for item in semantics["objects"]}
        self.assertEqual("ipv4_addr . inet_service", objects["dnat_rules"]["map"])
        self.assertEqual(
            [
                [{"concat": ["tcp", 8080]}, {"concat": ["192.168.10.20", 80]}],
                [{"concat": ["udp", 5353]}, {"concat": ["192.168.10.20", 5353]}],
            ],
            objects["dnat_rules"]["elem"],
        )

    def test_expected_snapshot_binds_every_expanded_mapping_and_keeps_empty_objects(self):
        rules = parse_rules_text(
            "BACKEND\tVM_WEB\t192.168.10.20\n"
            "PORT\ttcp\t9000-9002\tVM_WEB\t8000-8002\n"
            "PORT\tudp\t5353\tVM_WEB\t5353\n"
        )
        rendered = render_ruleset(RenderContext(base_config(), rules))
        objects = _expected_objects(rendered)
        mappings = [("tcp", 9000, 8000), ("tcp", 9001, 8001), ("tcp", 9002, 8002), ("udp", 5353, 5353)]
        self.assertEqual(
            [[{"concat": [proto, port]}, {"concat": ["192.168.10.20", target]}] for proto, port, target in mappings],
            objects["dnat_rules"]["elem"],
        )
        self.assertEqual(
            [{"concat": [proto, port, "192.168.10.20", target]} for proto, port, target in mappings],
            objects["dnat_bindings"]["elem"],
        )

        empty = render_ruleset(RenderContext(base_config(), parse_rules_text("")))
        empty_objects = _expected_objects(empty)
        self.assertEqual([], empty_objects["dnat_rules"]["elem"])
        self.assertEqual([], empty_objects["dnat_bindings"]["elem"])
        # Without mappings nothing can be authorized, so no rule refers to the bindings.
        self.assertNotIn("@dnat_bindings", empty.full_ruleset)

    def test_every_use_point_authorizes_with_the_same_predicate(self):
        config = base_config(ENABLE_HAIRPIN="on", ENABLE_WAN_TO_WAN="on", COUNTER_MODE="all")
        rules = parse_rules_text("BACKEND\tVM_WEB\t192.168.10.20\nPORT\ttcp\t8080\tVM_WEB\t80\n")
        rendered = render_ruleset(RenderContext(config, rules))
        users = [line.strip() for line in rendered.full_ruleset.splitlines() if "@dnat_bindings" in line]
        self.assertEqual(3, len(users))  # forward accept, hairpin, WAN-to-WAN
        lookups = (
            "ct original ip daddr @listen_ips ct original protocol . ct original proto-dst . "
            "ct reply ip saddr . ct reply proto-src @dnat_bindings "
        )
        for line in users:
            self.assertTrue(line.startswith("ct status dnat meta l4proto { tcp, udp } "), line)
            self.assertIn(lookups, line)
        for absent in ("ct mark", "ct label", "ct direction", "dnat_keys", "authorized_dnat", "DNAT_MARK", "DNAT_LABEL"):
            self.assertNotIn(absent, rendered.full_ruleset)
            self.assertNotIn(absent, rendered.expected_nft_structure)

    def _general(self, **overrides):
        rules = parse_rules_text("BACKEND\tVM_WEB\t192.168.10.20\nPORT\ttcp\t8080\tVM_WEB\t80\n")
        return render_ruleset(RenderContext(base_config(**overrides), rules))

    def test_the_dynamic_listen_mode_declares_its_own_objects_and_no_output_entry(self):
        def chains(rendered):
            return {r["chain"]["name"] for r in json.loads(rendered.expected_nft_structure)["nftables"] if "chain" in r}

        for excluded, members in (("", []), ("172.17.0.1/32,10.8.0.0/24", ["10.8.0.0/24", "172.17.0.1"])):
            with self.subTest(excluded=excluded):
                rendered = self._general(LISTEN_IPS="dynamic", HAIRPIN_EXCLUDE_NETS=excluded)
                objects = _expected_objects(rendered)
                exclude = objects["hairpin_exclude_nets"]
                self.assertEqual(["interval"], exclude["flags"])
                self.assertEqual(
                    sorted(members),
                    sorted(m if isinstance(m, str) else f"{m['prefix']['addr']}/{m['prefix']['len']}" for m in exclude.get("elem", [])),
                )
                self.assertEqual([], objects["listen_ips"]["elem"])
                self.assertEqual({"port_forwarding", "prerouting", "postrouting", "forward"}, chains(rendered))
                self.assertNotIn("DEFAULT_SNAT_IP", rendered.full_ruleset)
                self.assertNotIn("snat to", rendered.full_ruleset)
        # The fixed mode keeps HAIRPIN_EXCLUDE_NETS but does not render it.
        fixed = self._general(HAIRPIN_EXCLUDE_NETS="172.17.0.1/32")
        self.assertNotIn("hairpin_exclude_nets", fixed.full_ruleset)
        self.assertIn("output", chains(fixed))

    def test_the_dynamic_listen_mode_authorizes_on_four_keys_at_every_use_point(self):
        rendered = self._general(LISTEN_IPS="dynamic").full_ruleset
        users = [line.strip() for line in rendered.splitlines() if "@dnat_bindings" in line]
        self.assertEqual(3, len(users))  # forward accept, hairpin, WAN-to-WAN
        for line in users:
            self.assertTrue(line.startswith("ct status dnat meta l4proto { tcp, udp } "), line)
            self.assertIn("ct original protocol . ct original proto-dst . ct reply ip saddr . ct reply proto-src @dnat_bindings ", line)
            self.assertNotIn("ct original ip daddr", line)

    def test_optional_mss_and_strict_lan_rules(self):
        config = base_config(
            ENABLE_TCPMSS_CLAMP="on",
            ENABLE_STRICT_LAN_VALIDATION="on",
            INTERNAL_IFS="br0",
            TRUSTED_INTERNAL_NETS="192.168.10.0/24",
            COUNTER_MODE="all",
        )
        rendered = render_ruleset(
            RenderContext(config, parse_rules_text("BACKEND\tVM_WEB\t192.168.10.20\nPORT\ttcp\t8080\tVM_WEB\t80\n"))
        )
        self.assertIn(
            "meta l4proto tcp ip saddr @lan_nets oifname $EXTERNAL_IF "
            "tcp flags syn tcp option maxseg size set rt mtu",
            rendered.full_ruleset,
        )
        self.assertIn(
            "iifname $INTERNAL_IFS ip saddr != @trusted_internal_nets counter drop",
            rendered.full_ruleset,
        )

    def test_invalid_and_mid_stream_drops_lead_the_forward_chain_and_are_counted_like_drops(self):
        """Forwarded traffic between other interfaces keeps its own conntrack handling.

        A TCP packet that would leave to the WAN and open a conntrack entry
        without a SYN is a connection picked up in the middle; egress NAT could
        join it to a client again after its mapping was revoked.
        """
        for counter_mode, counter in (("off", ""), ("minimal", "counter "), ("all", "counter ")):
            with self.subTest(counter_mode=counter_mode):
                rendered = render_ruleset(
                    RenderContext(base_config(COUNTER_MODE=counter_mode, ENABLE_TCPMSS_CLAMP="on"), RulesFile())
                )
                chain = rendered.full_ruleset.split("chain forward {", 1)[1].split("\n    }", 1)[0]
                native = [
                    line.strip() for line in chain.splitlines()[2:] if line.strip() and not line.strip().startswith("#")
                ]
                self.assertEqual(
                    [
                        f"iifname $EXTERNAL_IFS ct state invalid {counter}drop",
                        f"oifname $EXTERNAL_IF ct state invalid {counter}drop",
                        f"oifname $EXTERNAL_IF ct state new tcp flags & (fin|syn|rst|ack) != syn {counter}drop",
                    ],
                    native[:3],
                )
                self.assertEqual(2, sum("ct state invalid" in line for line in native))
                self.assertEqual(1, sum("tcp flags & (fin|syn|rst|ack)" in line for line in native))

    def test_each_kind_of_rule_gets_only_its_own_rules(self):
        config = base_config(LISTEN_IPS="203.0.113.10,203.0.113.11")
        general = "PORT\ttcp\t8080\tVM_WEB\t80\n"
        by_ip = "PORT\tudp\t203.0.113.11:5000-5001\tVM_WEB\t6000-6001\n"
        for name, ports, kinds in (
            ("general only", general, ("",)),
            ("per-address only", by_ip, ("_by_ip",)),
            ("both", general + by_ip, ("", "_by_ip")),
        ):
            with self.subTest(name):
                rendered = render_ruleset(RenderContext(config, parse_rules_text("BACKEND\tVM_WEB\t192.168.10.20\n" + ports)))
                lines = [line.strip() for line in rendered.full_ruleset.splitlines()]
                for suffix in ("", "_by_ip"):
                    # Two DNAT rules (tcp, udp) per map; forward accept, hairpin and WAN-to-WAN per binding set.
                    wanted = suffix in kinds
                    self.assertEqual(2 if wanted else 0, sum(line.endswith(f"map @dnat_rules{suffix}") for line in lines))
                    self.assertEqual(3 if wanted else 0, sum(f"@dnat_bindings{suffix} " in line for line in lines))
                    # The objects themselves are always declared.
                    self.assertIn(f"map dnat_rules{suffix} {{", lines)
                    self.assertIn(f"set dnat_bindings{suffix} {{", lines)
                users = [line for line in lines if "@dnat_bindings" in line]
                for line in users:
                    self.assertTrue(line.startswith("ct status dnat meta l4proto { tcp, udp } "), line)
                if len(kinds) == 2:
                    # General first at every use point.
                    self.assertEqual(["", "_by_ip"] * 3, ["_by_ip" if "@dnat_bindings_by_ip" in line else "" for line in users])

    def test_per_address_mappings_bind_the_address(self):
        rules = parse_rules_text(
            "BACKEND\tVM_WEB\t192.168.10.20\n"
            "PORT\ttcp\t8080\tVM_WEB\t80\n"
            "PORT\ttcp\t203.0.113.11:8443-8444\tVM_WEB\t443-444\n"
        )
        rendered = render_ruleset(RenderContext(base_config(LISTEN_IPS="203.0.113.10,203.0.113.11", COUNTER_MODE="off"), rules))
        objects = _expected_objects(rendered)
        self.assertEqual(
            [[{"concat": ["203.0.113.11", "tcp", port]}, {"concat": ["192.168.10.20", target]}] for port, target in ((8443, 443), (8444, 444))],
            objects["dnat_rules_by_ip"]["elem"],
        )
        self.assertEqual(
            [{"concat": ["203.0.113.11", "tcp", port, "192.168.10.20", target]} for port, target in ((8443, 443), (8444, 444))],
            objects["dnat_bindings_by_ip"]["elem"],
        )
        self.assertEqual([[{"concat": ["tcp", 8080]}, {"concat": ["192.168.10.20", 80]}]], objects["dnat_rules"]["elem"])
        self.assertEqual(["192.168.10.20"], objects["protected_backend_hosts"]["elem"])
    def test_general_mappings_do_not_change_with_the_listen_addresses(self):
        rules = parse_rules_text(
            "BACKEND\tVM_WEB\t192.168.10.20\n"
            "PORT\ttcp\t8080-8081\tVM_WEB\t80-81\n"
            "PORT\tudp\t203.0.113.10:53\tVM_WEB\t53\n"
        )
        mappings = []
        for listen_ips in ("203.0.113.10", "203.0.113.10,203.0.113.11,203.0.113.12"):
            objects = _expected_objects(render_ruleset(RenderContext(base_config(LISTEN_IPS=listen_ips), rules)))
            mappings.append({name: objects[name]["elem"] for name in ("dnat_rules", "dnat_bindings", "dnat_rules_by_ip", "dnat_bindings_by_ip")})
        self.assertEqual(mappings[0], mappings[1])
        self.assertEqual(2, len(mappings[0]["dnat_rules"]))

    def test_a_per_address_rule_must_use_a_listen_address(self):
        # Otherwise "8.8.8.8:53" would capture internal clients' traffic to 8.8.8.8.
        rules = parse_rules_text("BACKEND\tVM_WEB\t192.168.10.20\nPORT\tudp\t8.8.8.8:53\tVM_WEB\t53\n")
        with self.assertRaisesRegex(RulesValidationError, r"rule udp 8\.8\.8\.8:53 uses 8\.8\.8\.8, which is not in LISTEN_IPS"):
            render_ruleset(RenderContext(base_config(), rules))

    def test_renderer_rejects_conflicting_duplicate_dnat_keys(self):
        rules = RulesFile(
            backends=(
                BackendRecord("VM_WEB", "192.168.10.20"),
                BackendRecord("VM_API", "192.168.10.30"),
            ),
            ports=(
                PortRecord("tcp", PortSpec(5001, 5100), "VM_WEB", PortSpec(5001, 5100)),
                PortRecord("tcp", PortSpec(5090, 5120), "VM_API", PortSpec(5090, 5120)),
            ),
        )
        with self.assertRaises(RulesValidationError) as ctx:
            render_ruleset(RenderContext(base_config(), rules))
        self.assertIn("duplicate dnat_rules key", str(ctx.exception))
        self.assertIn("tcp . 5090", str(ctx.exception))
        by_ip = RulesFile(
            backends=rules.backends,
            ports=tuple(
                PortRecord(record.proto, record.listen, record.destination, record.destination_port, "203.0.113.10")
                for record in rules.ports
            ),
        )
        with self.assertRaisesRegex(RulesValidationError, r"duplicate dnat_rules_by_ip key \(203\.0\.113\.10 \. tcp \. 5090\)"):
            render_ruleset(RenderContext(base_config(), by_ip))

    def test_renderer_deduplicates_identical_dnat_keys(self):
        rules = RulesFile(
            backends=(BackendRecord("VM_WEB", "192.168.10.20"),),
            ports=(
                PortRecord("tcp", PortSpec(8080, 8080), "VM_WEB", PortSpec(80, 80)),
                PortRecord("tcp", PortSpec(8080, 8080), "VM_WEB", PortSpec(80, 80)),
            ),
        )
        rendered = render_ruleset(RenderContext(base_config(), rules))
        self.assertEqual(1, rendered.full_ruleset.count("tcp . 8080 : 192.168.10.20 . 80,"))



class NamedAddressSetTests(unittest.TestCase):
    """Network lists are named interval sets without auto-merge."""

    EVERYTHING_ON = dict(
        LAN_NETS="192.168.10.0/24,10.20.0.0/16,10.30.0.7/32",
        EGRESS_NETS="192.168.10.0/24",
        PROTECTED_NETS="192.168.10.0/24,10.20.0.0/16",
        ENABLE_TCPMSS_CLAMP="on",
        ENABLE_STRICT_LAN_VALIDATION="on",
        INTERNAL_IFS="br1",
        TRUSTED_INTERNAL_NETS="10.20.0.0/17,10.20.128.0/17",
    )
    RULES = "BACKEND\tVM_WEB\t192.168.10.20\nPORT\ttcp\t8080\tVM_WEB\t80\nPORT\tudp\t203.0.113.10:5000\tVM_WEB\t5000\n"

    def _render(self, config):
        return render_ruleset(RenderContext(config, parse_rules_text(self.RULES)))

    def test_rules_have_no_anonymous_address_set(self):
        rendered = self._render(base_config(**self.EVERYTHING_ON))
        native_rules = rendered.full_ruleset.split("table ip loha_port_forwarder {", 1)[1]
        # The only anonymous sets are the protocol pair and the interface defines.
        for line in native_rules.splitlines():
            line = line.strip()
            if line.startswith(("#", "type ")) or line.endswith(("{", "}", ",")):
                continue
            self.assertNotIn("{", line.replace("meta l4proto { tcp, udp }", ""), line)
        defines = rendered.full_ruleset.split("table ip loha_port_forwarder {", 1)[0]
        self.assertEqual(
            ["EXTERNAL_IFS", "LAN_IFS", "INTERNAL_IFS"],
            [line.split()[1] for line in defines.splitlines() if line.startswith("define") and "{" in line],
        )
        self.assertNotIn("$LAN_NETS", rendered.full_ruleset)
        self.assertNotIn("define LAN_NETS", rendered.full_ruleset)
        for name in ("lan_nets", "egress_nets", "protected_nets", "trusted_internal_nets"):
            self.assertIn(f"@{name}", native_rules)

    def test_each_network_list_is_a_sorted_interval_set_without_auto_merge(self):
        rendered = self._render(base_config(**self.EVERYTHING_ON))
        objects = _expected_objects(rendered)
        lan = objects["lan_nets"]
        self.assertEqual(["interval"], lan["flags"])
        self.assertEqual("ipv4_addr", lan["type"])
        self.assertIn(
            "    set lan_nets {\n"
            "        type ipv4_addr\n"
            "        flags interval\n"
            "        elements = {\n"
            "            10.20.0.0/16,\n"
            "            10.30.0.7,\n"
            "            192.168.10.0/24,\n"
            "        }\n"
            "    }\n",
            rendered.full_ruleset,
        )
        self.assertNotIn("auto-merge", rendered.full_ruleset)
        # A host is loaded and expected as an address, the way nft lists it.
        self.assertIn("10.30.0.7", lan["elem"])
        # Adjacent members stay two members.
        self.assertEqual(
            [{"prefix": {"addr": "10.20.0.0", "len": 17}}, {"prefix": {"addr": "10.20.128.0", "len": 17}}],
            objects["trusted_internal_nets"]["elem"],
        )

    def test_a_network_set_is_declared_only_where_a_rule_uses_it(self):
        objects = _expected_objects(self._render(base_config()))
        self.assertIn("lan_nets", objects)
        self.assertIn("protected_nets", objects)
        # EGRESS_NETS equal to LAN_NETS matches the LAN set; strict validation is off.
        self.assertNotIn("egress_nets", objects)
        self.assertNotIn("trusted_internal_nets", objects)
        objects = _expected_objects(self._render(base_config(PROTECTION_MODE="backends", PROTECTED_NETS="")))
        self.assertNotIn("protected_nets", objects)
        objects = _expected_objects(
            self._render(base_config(EGRESS_NETS="192.168.10.0/25", ENABLE_EGRESS_SNAT="off"))
        )
        self.assertNotIn("egress_nets", objects)

    def test_derived_protected_networks_do_not_overlap(self):
        # The private parts of LAN entries are disjoint, even several from one entry.
        config = effective_config(base_config(LAN_NETS="172.0.0.0/8,10.0.0.0/8", PROTECTED_NETS="", EGRESS_NETS="10.0.0.0/8"))
        objects = _expected_objects(self._render(config))
        self.assertEqual(
            [{"prefix": {"addr": "10.0.0.0", "len": 8}}, {"prefix": {"addr": "172.16.0.0", "len": 12}}],
            objects["protected_nets"]["elem"],
        )

    def test_overlapping_members_are_refused_before_nft_sees_them(self):
        values = base_config().as_dict()
        values["PROTECTED_NETS"] = "192.168.10.0/24,192.168.10.128/25"
        with self.assertRaisesRegex(ConfigValidationError, "protected_nets would hold overlapping networks"):
            self._render(CanonicalConfig(values))
        values = base_config().as_dict()
        values["LAN_NETS"] = "10.0.0.0/8,10.1.0.0/16,10.0.0.0/24"
        with self.assertRaisesRegex(ConfigValidationError, "lan_nets would hold overlapping networks"):
            self._render(CanonicalConfig(values))
        # Adjacent members are not an overlap.
        values["LAN_NETS"] = "10.0.0.0/25,10.0.0.128/25"
        self._render(CanonicalConfig(values))


def _forward_rules(rendered):
    """The native rules of the forward chain, without comments."""
    chain = rendered.full_ruleset.split("chain forward {", 1)[1].split("\n    }", 1)[0]
    return [line.strip() for line in chain.splitlines()[2:] if line.strip() and not line.strip().startswith("#")]


class UnauthorizedDnatCounterTests(unittest.TestCase):
    """Flows another program DNATed into a protected range are counted on their own, ahead of the
    protection drops and whatever COUNTER_MODE, so doctor can report them apart from other drops."""

    RULES = "BACKEND\tVM_WEB\t192.168.10.20\nPORT\ttcp\t8080\tVM_WEB\t80\n"

    def test_the_counted_drop_precedes_each_protection_drop_in_every_counter_mode(self):
        for counter_mode in ("off", "minimal", "all"):
            for protection_mode, protected in (
                ("backends", ["protected_backend_hosts"]),
                ("nets", ["protected_nets"]),
                ("both", ["protected_backend_hosts", "protected_nets"]),
            ):
                with self.subTest(counter_mode=counter_mode, protection_mode=protection_mode):
                    rendered = render_ruleset(RenderContext(
                        base_config(COUNTER_MODE=counter_mode, PROTECTION_MODE=protection_mode),
                        parse_rules_text(self.RULES),
                    ))
                    objects = _expected_objects(rendered)
                    forward = _forward_rules(rendered)
                    self.assertEqual({"family": "ip", "table": "loha_port_forwarder", "name": "foreign_dnat"},
                                     {key: objects["foreign_dnat"][key] for key in ("family", "table", "name")})
                    counted = [i for i, line in enumerate(forward) if line.endswith("counter name foreign_dnat drop")]
                    drops = [
                        i for i, line in enumerate(forward)
                        if line.endswith("drop") and i not in counted
                        and any(f"ip daddr @{name} " in line for name in protected)
                    ]
                    self.assertEqual(
                        [f"iifname $EXTERNAL_IFS ct status dnat ip daddr @{name} counter name foreign_dnat drop" for name in protected],
                        [forward[i] for i in counted],
                    )
                    self.assertEqual(len(protected), len(drops))
                    self.assertLess(max(counted), min(drops))
                    self.assertIn("    counter foreign_dnat {\n        packets 0 bytes 0\n    }", rendered.full_ruleset)


class StrictModeTests(unittest.TestCase):
    """PROTECTION_MODE=all changes only the drops at the end of the forward chain."""

    RULES = UnauthorizedDnatCounterTests.RULES

    def _render(self, **overrides):
        return render_ruleset(RenderContext(
            base_config(ENABLE_STRICT_LAN_VALIDATION="on", INTERNAL_IFS="br1",
                        TRUSTED_INTERNAL_NETS="10.20.0.0/16", **overrides),
            parse_rules_text(self.RULES),
        ))

    def test_one_counted_drop_replaces_the_protection_drops_in_every_counter_mode(self):
        for counter_mode in ("off", "minimal", "all"):
            with self.subTest(counter_mode=counter_mode):
                default = _forward_rules(self._render(COUNTER_MODE=counter_mode))
                rendered = self._render(COUNTER_MODE=counter_mode, PROTECTION_MODE="all")
                strict = _forward_rules(rendered)
                # Default mode ends with two counted foreign-DNAT drops and two protection drops.
                self.assertEqual(default[:-4], strict[:-2])
                self.assertEqual(
                    [
                        "iifname $EXTERNAL_IFS ct status dnat counter name foreign_dnat drop",
                        "iifname $EXTERNAL_IFS counter name strict_drop drop",
                    ],
                    strict[-2:],
                )
                self.assertIn("    counter strict_drop {\n        packets 0 bytes 0\n    }", rendered.full_ruleset)

    def test_the_strict_counter_exists_only_in_strict_mode_and_protected_nets_never_does(self):
        strict = _expected_objects(self._render(PROTECTION_MODE="all"))
        self.assertIn("strict_drop", strict)
        self.assertNotIn("protected_nets", strict)
        for mode in ("backends", "nets", "both"):
            with self.subTest(mode=mode):
                self.assertNotIn("strict_drop", _expected_objects(self._render(PROTECTION_MODE=mode)))


class TableObjectNameTests(unittest.TestCase):
    # Modules that read a live LOHA table, and the capability probe's items.
    READERS = {"capability.py", "conntrack_revoke.py", "control_tx.py", "doctor.py", "loader.py"}

    def test_only_the_renderer_spells_the_table_set_and_map_names(self):
        """Readers of a live table use the names nft_transaction exports.

        Several set names are also wizard step ids and JSON keys, so the
        readers are checked for every set and map name, and the rest of the
        source only for the names nothing else uses.
        """
        import ast
        from pathlib import Path
        import re

        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "LAN_IFS": "br0",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "both",
                "PROTECTED_NETS": "192.168.20.0/24",
                "ENABLE_EGRESS_SNAT": "on",
                "EGRESS_NETS": "192.168.30.0/24",
                "ENABLE_STRICT_LAN_VALIDATION": "on",
                "INTERNAL_IFS": "br0",
                "TRUSTED_INTERNAL_NETS": "192.168.10.0/24",
            }
        )
        rendered = render_ruleset(RenderContext(config, parse_rules_text("")))
        records = json.loads(rendered.expected_nft_structure)["nftables"]
        names = {record[kind]["name"] for record in records for kind in ("set", "map") if kind in record}
        self.assertEqual(10, len(names), names)
        dynamic = render_ruleset(RenderContext(base_config(LISTEN_IPS="dynamic"), parse_rules_text("")))
        names |= {
            record["set"]["name"] for record in json.loads(dynamic.expected_nft_structure)["nftables"] if "set" in record
        }
        self.assertIn("hairpin_exclude_nets", names)
        unique = {name for name in names if name.startswith("dnat_") or name == "protected_backend_hosts"}

        source = Path(__file__).resolve().parents[1] / "src" / "loha"
        spelled = []
        for path in sorted(source.glob("*.py")):
            if path.name == "nft_transaction.py":
                continue
            checked = names if path.name in self.READERS else unique
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    spelled.extend(
                        f"{path.name}:{node.lineno}: {name}"
                        for name in checked
                        if node.value == name
                        or f"@{name}" in node.value
                        or re.search(rf"\b(?:map|set) {name}\b", node.value)
                    )
        self.assertEqual([], spelled)


if __name__ == "__main__":
    unittest.main()
