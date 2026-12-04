import json
import subprocess
import unittest

from gateway import (
    BACKEND_IP,
    CLIENT_IP,
    LAN_GATEWAY,
    LAN_GATEWAY_ALIAS,
    LAN_HOST_IP,
    LAN_NETS,
    LISTEN_IP,
    OTHER_WAN_HOST_IP,
    SECOND_LAN_HOST_IP,
    WAN_HOST_IP,
    Gateway,
    dnat_chain,
    rules,
)
from harness import collect
from loha.constants import FOREIGN_DNAT_COUNTER, LOHA_NFT_TABLE_NAME, STRICT_DROP_COUNTER
from loha.doctor_coexistence import coexistence_doctor_results
from loha.rules import parse_rules_text
from loha.system import SubprocessSystemAdapter

MAPPED, BACKEND_PORT, OTHER_PORT = 8080, 80, 81
# A port another program publishes, and a service on the gateway itself.
PUBLISHED, HOST_PORT = 9000, 2222
MAPPING = rules(f"tcp\t{MAPPED}\tVM_BACKEND\t{BACKEND_PORT}")


def earlier_dnat(target: str, port: int = MAPPED) -> str:
    """Another table that rewrites a listen port before LOHA's chain (-128) sees it."""
    return dnat_chain("prerouting", -140, f"ip daddr {LISTEN_IP} tcp dport {port} dnat to {target}")


class AuthorizationTests(unittest.TestCase):
    """A new flow is forwarded only when its recorded DNAT matches a LOHA mapping.

    Coexistence cases; the other tables stand in for third-party
    software on the same host.
    """

    def setUp(self):
        self.gateway = Gateway(self)
        self.topology = self.gateway.topology
        self.client, self.backend = self.gateway.client, self.gateway.backend

    def counter_packets(self, counter=FOREIGN_DNAT_COUNTER):
        listing = subprocess.run(
            ["ip", "netns", "exec", self.gateway.loha, "nft", "--json", "list", "counter", "ip",
             LOHA_NFT_TABLE_NAME, counter],
            check=True, capture_output=True, text=True, timeout=30,
        ).stdout
        return next(item["counter"]["packets"] for item in json.loads(listing)["nftables"] if "counter" in item)

    def doctor_coexistence(self, *, strict=False):
        """Doctor's coexistence check on the real ruleset of the LOHA namespace."""
        netns = self.gateway.loha

        class InNamespace(SubprocessSystemAdapter):
            def run(self, argv, **kwargs):
                return super().run(["ip", "netns", "exec", netns, *argv], **kwargs)

        # Validated configurations always name the one external interface.
        config = {"EXTERNAL_IFS": self.gateway.wan_if, "LISTEN_IPS": LISTEN_IP}
        results = coexistence_doctor_results(config, parse_rules_text(MAPPING), InNamespace(), strict=strict)
        return {r.summary_key: r for r in results}

    def assert_blocked(self, server, port=MAPPED, address=LISTEN_IP):
        result = self.topology.connect(self.client, address, port)
        self.assertTrue(result.startswith("failed: "), result)
        self.assertEqual(collect(server), "none")

    def test_third_party_dnat_to_another_protected_host_is_dropped(self):
        lan_host = self.gateway.lan_host()
        self.gateway.load(MAPPING, PROTECTION_MODE="nets", PROTECTED_NETS=LAN_NETS)
        self.gateway.third_party("other", earlier_dnat(f"{LAN_HOST_IP}:{BACKEND_PORT}"))
        self.assertEqual(0, self.counter_packets())
        self.assert_blocked(self.topology.serve(lan_host, BACKEND_PORT))
        # The drop is counted on its own, and doctor names both facts.
        self.assertGreater(self.counter_packets(), 0)
        found = self.doctor_coexistence()
        self.assertEqual("warn", found["doctor.coexistence.foreign_dnat_dropped"].level)
        self.assertEqual("ip other (chain c)", found["doctor.coexistence.foreign_dnat_rules"].values["tables"])
        self.assertIn("doctor.coexistence.no_forward_drop_policy", found)

    def test_third_party_dnat_to_another_port_on_the_backend_is_dropped(self):
        # The address is a LOHA backend, so it is protected; only the port differs.
        self.gateway.load(MAPPING)
        self.gateway.third_party("other", earlier_dnat(f"{BACKEND_IP}:{OTHER_PORT}"))
        self.assert_blocked(self.topology.serve(self.backend, OTHER_PORT))
        self.assertGreater(self.counter_packets(), 0)

    def test_third_party_dnat_outside_the_protected_range_is_not_loha_s_to_block(self):
        lan_host = self.gateway.lan_host()
        self.gateway.load(MAPPING, PROTECTION_MODE="backends")
        self.gateway.third_party("other", earlier_dnat(f"{LAN_HOST_IP}:{BACKEND_PORT}"))
        server = self.topology.serve(lan_host, BACKEND_PORT)
        self.assertEqual(self.topology.connect(self.client, LISTEN_IP, MAPPED), "echo:ping")
        self.assertEqual(collect(server), CLIENT_IP)
        self.assertEqual(0, self.counter_packets())

    def test_third_party_dnat_to_the_same_target_is_forwarded(self):
        self.gateway.load(MAPPING)
        self.gateway.third_party("other", earlier_dnat(f"{BACKEND_IP}:{BACKEND_PORT}"))
        server = self.topology.serve(self.backend, BACKEND_PORT)
        self.assertEqual(self.topology.connect(self.client, LISTEN_IP, MAPPED), "echo:ping")
        self.assertEqual(collect(server), CLIENT_IP)

    def test_strict_mode_drops_what_the_default_mode_forwards(self):
        # 192.0.2.0/24 is no private range, so the default mode protects only the backend here.
        lan_host = self.gateway.lan_host()
        # A Docker-style bridge outside LAN_IFS and LAN_NETS, with a published port.
        bridge, container = self.gateway.second_lan_host("container")
        published = dnat_chain(
            "prerouting", -100,
            f'iifname != "{bridge}" ip daddr {LISTEN_IP} tcp dport {PUBLISHED} dnat to {SECOND_LAN_HOST_IP}:{BACKEND_PORT}',
        )
        for mode, forwarded in (("both", True), ("all", False)):
            with self.subTest(mode=mode):
                self.gateway.load(MAPPING, PROTECTION_MODE=mode)
                self.gateway.third_party("docker", published)
                for netns, address, port in ((lan_host, LAN_HOST_IP, BACKEND_PORT), (container, LISTEN_IP, PUBLISHED)):
                    server = self.topology.serve(netns, BACKEND_PORT)
                    if forwarded:
                        self.assertEqual(self.topology.connect(self.client, address, port), "echo:ping")
                        self.assertEqual(collect(server), CLIENT_IP)
                    else:
                        self.assert_blocked(server, port=port, address=address)
        # The published port is counted as another program's forwarding, the direct access by strict mode.
        self.assertGreater(self.counter_packets(), 0)
        self.assertGreater(self.counter_packets(STRICT_DROP_COUNTER), 0)
        found = self.doctor_coexistence(strict=True)
        self.assertEqual("doctor.hint.strict_foreign_dnat", found["doctor.coexistence.foreign_dnat_dropped"].hint_key)
        self.assertEqual("warn", found["doctor.coexistence.strict_dropped"].level)

    def test_strict_mode_keeps_mappings_replies_lan_egress_hairpin_and_the_host_itself(self):
        lan_host, wan_host = self.gateway.lan_host(), self.gateway.wan_host()
        for mode in ("both", "all"):
            with self.subTest(mode=mode):
                self.gateway.load(MAPPING, PROTECTION_MODE=mode)
                # An authorized mapping, and its replies over several exchanges.
                server = self.topology.serve(self.backend, BACKEND_PORT)
                session = self.topology.session(self.client, LISTEN_IP, MAPPED)
                self.assertEqual(session.send("ping"), "echo:ping")
                self.assertEqual(session.send("again"), "echo:again")
                session.close()
                self.assertEqual(collect(server), CLIENT_IP)
                # Hairpin: an internal client through the listen address.
                server = self.topology.serve(self.backend, BACKEND_PORT)
                self.assertEqual(self.topology.connect(lan_host, LISTEN_IP, MAPPED), "echo:ping")
                self.assertEqual(collect(server), LAN_GATEWAY)
                # LAN egress, whose replies come back in through the external interface.
                server = self.topology.serve(wan_host, BACKEND_PORT)
                self.assertEqual(self.topology.connect(lan_host, WAN_HOST_IP, BACKEND_PORT), "echo:ping")
                self.assertEqual(collect(server), LAN_HOST_IP)
                # A service on the gateway itself takes the input path, which LOHA does not filter.
                server = self.topology.serve(self.gateway.loha, HOST_PORT)
                self.assertEqual(self.topology.connect(self.client, LISTEN_IP, HOST_PORT), "echo:ping")
                self.assertEqual(collect(server), CLIENT_IP)
        self.assertEqual(0, self.counter_packets(STRICT_DROP_COUNTER))
        self.assertEqual("pass", self.doctor_coexistence(strict=True)["doctor.coexistence.no_strict_drops"].level)

    def test_conntrack_mark_and_label_written_by_others_change_nothing(self):
        self.gateway.load(MAPPING)
        self.gateway.third_party(
            "other",
            "    chain m {\n        type filter hook prerouting priority -150; policy accept;\n"
            "        ct mark set 0xffffffff ct label set 127\n    }\n"
            + earlier_dnat(f"{BACKEND_IP}:{OTHER_PORT}", port=MAPPED + 1),
        )
        # Neither a flow with no DNAT nor one with someone else's DNAT gets through.
        self.assert_blocked(self.topology.serve(self.backend, BACKEND_PORT), port=BACKEND_PORT, address=BACKEND_IP)
        self.assert_blocked(self.topology.serve(self.backend, OTHER_PORT), port=MAPPED + 1)
        server = self.topology.serve(self.backend, BACKEND_PORT)
        self.assertEqual(self.topology.connect(self.client, LISTEN_IP, MAPPED), "echo:ping")
        self.assertEqual(collect(server), CLIENT_IP)

    def test_the_gateway_itself_reaches_a_mapped_port(self):
        self.gateway.load(MAPPING)
        loha = self.gateway.loha
        # Default source: the listen address, no SNAT; the backend answers via its gateway.
        server = self.topology.serve(self.backend, BACKEND_PORT)
        self.assertEqual(self.topology.connect(loha, LISTEN_IP, MAPPED), "echo:ping")
        self.assertEqual(collect(server), LISTEN_IP)
        # Bound to a LAN address, the connection takes the authorized hairpin rule, which
        # masquerades it to the primary LAN address; without hairpin the source stays.
        self.gateway.add_lan_alias()
        for hairpin, peer in (("on", LAN_GATEWAY), ("off", LAN_GATEWAY_ALIAS)):
            with self.subTest(hairpin=hairpin):
                self.gateway.load(MAPPING, ENABLE_HAIRPIN=hairpin)
                server = self.topology.serve(self.backend, BACKEND_PORT)
                self.assertEqual(self.topology.connect(loha, LISTEN_IP, MAPPED, source=LAN_GATEWAY_ALIAS), "echo:ping")
                self.assertEqual(collect(server), peer)

    def test_wan_to_wan_rewrites_the_source_only_for_loha_mappings(self):
        wan_host = self.gateway.wan_host()
        mapping = rules(f"tcp\t{MAPPED}\t{WAN_HOST_IP}\t{BACKEND_PORT}")
        for wan_to_wan, reply, peer in (("on", "echo:ping", LISTEN_IP), ("off", None, "none")):
            with self.subTest(wan_to_wan=wan_to_wan):
                self.gateway.load(mapping, ENABLE_WAN_TO_WAN=wan_to_wan)
                server = self.topology.serve(wan_host, BACKEND_PORT)
                result = self.topology.connect(self.client, LISTEN_IP, MAPPED)
                if reply is None:
                    # Without the SNAT the WAN host answers the client directly, from an
                    # address the client never connected to, so no connection completes.
                    self.assertTrue(result.startswith("failed: "), result)
                else:
                    self.assertEqual(result, reply)
                self.assertEqual(collect(server), peer)
        # Another table's DNAT to an unprotected WAN host is forwarded, but gets no SNAT
        # from LOHA, so the host answers the client directly and no connection completes.
        other_host = self.gateway.wan_host("otherwan", OTHER_WAN_HOST_IP)
        self.gateway.load(mapping, ENABLE_WAN_TO_WAN="on")
        self.gateway.third_party("other", earlier_dnat(f"{OTHER_WAN_HOST_IP}:{BACKEND_PORT}", port=MAPPED + 1))
        self.assert_blocked(self.topology.serve(other_host, BACKEND_PORT), port=MAPPED + 1)

    def test_one_way_udp_is_checked_and_forwarded_packet_by_packet(self):
        # Never answered, every datagram is a new flow that meets the predicate again.
        self.gateway.load(rules("udp\t5353\tVM_BACKEND\t5353"))
        sink = self.topology.udp_sink(self.backend, 5353)
        self.topology.udp_send(self.client, LISTEN_IP, 5353, 20)
        self.assertEqual(collect(sink), "20")

    def test_loha_keeps_a_contested_entry_whichever_table_loads_last(self):
        lan_host = self.gateway.lan_host()
        rival_dnat = dnat_chain("prerouting", -100, f"ip daddr {LISTEN_IP} tcp dport {MAPPED} dnat to {LAN_HOST_IP}:{BACKEND_PORT}")
        rival_snat = dnat_chain("postrouting", 100, f"ip saddr {LAN_NETS} ip daddr {LAN_NETS} snat to 192.0.2.250")
        for order in ("loha first", "rival first"):
            with self.subTest(order=order):
                if order == "loha first":
                    self.gateway.load(MAPPING)
                    self.gateway.third_party("rival", rival_dnat + "\n" + rival_snat.replace("chain c", "chain s"))
                else:
                    self.gateway.third_party("rival", rival_dnat + "\n" + rival_snat.replace("chain c", "chain s"))
                    self.gateway.load(MAPPING, reload=True)
                # dstnat: LOHA's mapping wins over the -100 rival.
                server = self.topology.serve(self.backend, BACKEND_PORT)
                self.assertEqual(self.topology.connect(self.client, LISTEN_IP, MAPPED), "echo:ping")
                self.assertEqual(collect(server), CLIENT_IP)
                # srcnat: LOHA's hairpin masquerade (99) wins over the rival's SNAT (100).
                server = self.topology.serve(self.backend, BACKEND_PORT)
                self.assertEqual(self.topology.connect(lan_host, LISTEN_IP, MAPPED), "echo:ping")
                self.assertEqual(collect(server), LAN_GATEWAY)


if __name__ == "__main__":
    unittest.main()
