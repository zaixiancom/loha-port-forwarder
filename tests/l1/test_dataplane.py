import json
import subprocess
import unittest

from gateway import (
    BACKEND_IP,
    CLIENT_IP,
    LAN_GATEWAY,
    LAN_HOST_IP,
    LAN_NETS,
    LISTEN_IP,
    SECOND_LAN_HOST_IP,
    SECOND_LAN_NET,
    TABLE_RESET,
    WAN_HOST_IP,
    Gateway,
    manual_example,
    rules,
)
from harness import CommandFailed, collect
from loha.constants import LOHA_NFT_TABLE_NAME

MAPPED, BACKEND_PORT, UNMAPPED, OTHER_PORT = 8080, 80, 8081, 81
# The port invalid packets are sent to; only a counter on the receiving side watches it.
PROBE = 7777
# A LAN_NETS address no LAN host has, which a WAN host puts on its packets.
SPOOFED_LAN_SOURCE = "192.0.2.99"
# The MTU of LOHA's route to the WAN host, below the LAN side's, and the IPv4 and TCP
# headers an MSS leaves out of it.
WAN_PATH_MTU, IP_TCP_HEADERS = 1400, 40
MAPPING = rules(f"tcp\t{MAPPED}\tVM_BACKEND\t{BACKEND_PORT}")
REWRITTEN = rules(f"tcp\t{MAPPED}\tVM_BACKEND\t{OTHER_PORT}")
NO_MAPPING = rules()


class DataplaneTests(unittest.TestCase):
    """The rendered ruleset loaded into a LOHA namespace, checked by real connections.

    Each test rules out that the topology alone explains what it sees. Most
    also run the case without the rule they rely on, or with its setting off;
    test_unmapped_port_is_not_forwarded instead shows a mapped port working
    on the same path, and the anti-spoofing test reads the counter of the drop
    that matched.
    """

    def setUp(self):
        self.gateway = Gateway(self)
        self.topology = self.gateway.topology
        self.client, self.backend = self.gateway.client, self.gateway.backend

    def test_mapped_port_reaches_the_backend(self):
        # No ruleset yet: the connection ends at LOHA itself and never reaches the backend,
        # which is already listening, so only the ruleset can make the second attempt work.
        server = self.topology.serve(self.backend, BACKEND_PORT)
        result = self.topology.connect(self.client, LISTEN_IP, MAPPED)
        self.assertTrue(result.startswith("failed: "), result)
        self.assertEqual(collect(server), "none")
        self.gateway.load(MAPPING)
        server = self.topology.serve(self.backend, BACKEND_PORT)
        self.assertEqual(self.topology.connect(self.client, LISTEN_IP, MAPPED), "echo:ping")
        self.assertEqual(collect(server), CLIENT_IP)

    def test_unmapped_port_is_not_forwarded(self):
        self.gateway.load(MAPPING)
        mapped = self.topology.serve(self.backend, BACKEND_PORT)
        unmapped = self.topology.serve(self.backend, UNMAPPED)
        # The mapped port proves the topology and ruleset work, so a miss below is the rule's.
        self.assertEqual(self.topology.connect(self.client, LISTEN_IP, MAPPED), "echo:ping")
        result = self.topology.connect(self.client, LISTEN_IP, UNMAPPED)
        self.assertTrue(result.startswith("failed: "), result)
        self.assertEqual(collect(mapped), CLIENT_IP)
        self.assertEqual(collect(unmapped), "none")

    def test_hairpin_lets_a_lan_client_use_the_listen_address(self):
        lan_client = self.gateway.lan_host("lanclient")
        for hairpin, reply, peer in (("on", "echo:ping", LAN_GATEWAY), ("off", None, "none")):
            with self.subTest(hairpin=hairpin):
                self.gateway.load(MAPPING, ENABLE_HAIRPIN=hairpin)
                server = self.topology.serve(self.backend, BACKEND_PORT)
                result = self.topology.connect(lan_client, LISTEN_IP, MAPPED)
                if reply is None:
                    # Without the masquerade the backend answers the internal client directly,
                    # from an address the client never connected to.
                    self.assertTrue(result.startswith("failed: "), result)
                else:
                    self.assertEqual(result, reply)
                self.assertEqual(collect(server), peer)

    def test_hairpin_between_lan_segments(self):
        # Case 11 across LAN_NETS entries: the client is in a second LAN segment. Its reply
        # path runs back through LOHA either way, so the connection works without hairpin;
        # only the masquerade, matched on both LAN_NETS members, changes the peer.
        bridge, lan_client = self.gateway.second_lan_host("lanclient2")
        segments = dict(LAN_IFS=f"{self.gateway.lan_if},{bridge}", LAN_NETS=f"{LAN_NETS},{SECOND_LAN_NET}")
        for hairpin, peer in (("on", LAN_GATEWAY), ("off", SECOND_LAN_HOST_IP)):
            with self.subTest(hairpin=hairpin):
                self.gateway.load(MAPPING, ENABLE_HAIRPIN=hairpin, **segments)
                server = self.topology.serve(self.backend, BACKEND_PORT)
                self.assertEqual(self.topology.connect(lan_client, LISTEN_IP, MAPPED), "echo:ping")
                self.assertEqual(collect(server), peer)

    def test_reload_routes_new_connections_by_the_new_rules(self):
        self.gateway.load(MAPPING)
        old = self.topology.serve(self.backend, BACKEND_PORT)
        self.assertEqual(self.topology.connect(self.client, LISTEN_IP, MAPPED), "echo:ping")
        self.assertEqual(collect(old), CLIENT_IP)

        self.gateway.load(REWRITTEN, reload=True)
        old = self.topology.serve(self.backend, BACKEND_PORT)
        new = self.topology.serve(self.backend, OTHER_PORT)
        self.assertEqual(self.topology.connect(self.client, LISTEN_IP, MAPPED), "echo:ping")
        self.assertEqual(collect(new), CLIENT_IP)
        self.assertEqual(collect(old), "none")

        self.gateway.load(NO_MAPPING, reload=True)
        new = self.topology.serve(self.backend, OTHER_PORT)
        result = self.topology.connect(self.client, LISTEN_IP, MAPPED)
        self.assertTrue(result.startswith("failed: "), result)
        self.assertEqual(collect(new), "none")

    def test_reload_keeps_an_established_connection_by_default(self):
        self.gateway.load(MAPPING)
        server = self.topology.serve(self.backend, BACKEND_PORT)
        session = self.topology.session(self.client, LISTEN_IP, MAPPED)
        self.assertEqual(session.send("ping"), "echo:ping")
        # The mapping goes away; the connection made under it is not cut.
        self.gateway.load(NO_MAPPING, reload=True)
        self.assertEqual(session.send("again"), "echo:again")
        session.close()
        self.assertEqual(collect(server), CLIENT_IP)
        # The reload did take effect: a new connection is no longer forwarded.
        result = self.topology.connect(self.client, LISTEN_IP, MAPPED)
        self.assertTrue(result.startswith("failed: "), result)

    def test_failed_reload_leaves_the_old_table_working(self):
        self.gateway.load(MAPPING)
        with self.assertRaises(CommandFailed):
            # One bad statement at the end rejects the whole transaction, table reset included.
            self.gateway.load(REWRITTEN, reload=True, inject=f"add rule ip {LOHA_NFT_TABLE_NAME} no_such_chain drop\n")
        old = self.topology.serve(self.backend, BACKEND_PORT)
        self.assertEqual(self.topology.connect(self.client, LISTEN_IP, MAPPED), "echo:ping")
        self.assertEqual(collect(old), CLIENT_IP)

    def test_direct_access_to_a_backend_is_dropped(self):
        # Routed straight to the backend, no DNAT: allowed before LOHA's table exists.
        server = self.topology.serve(self.backend, BACKEND_PORT)
        self.assertEqual(self.topology.connect(self.client, BACKEND_IP, BACKEND_PORT), "echo:ping")
        self.assertEqual(collect(server), CLIENT_IP)
        self.gateway.load(MAPPING)
        server = self.topology.serve(self.backend, BACKEND_PORT)
        result = self.topology.connect(self.client, BACKEND_IP, BACKEND_PORT)
        self.assertTrue(result.startswith("failed: "), result)
        self.assertEqual(collect(server), "none")

    def test_a_host_firewall_drops_what_a_stopped_loha_no_longer_protects(self):
        # The fallback exactly as the manual shows it.
        firewall = manual_example("Host Firewall Fallback When LOHA Is Stopped").replace('"eth0"', f'"{self.gateway.wan_if}"')
        self.gateway.load(MAPPING)
        self.topology.apply_ruleset(self.gateway.loha, firewall)
        wan_host = self.gateway.wan_host()

        def assert_connects(source, address, port, host, host_port, seen):
            # host_port differs from port where LOHA's mapping rewrites it.
            server = self.topology.serve(host, host_port)
            self.assertEqual(self.topology.connect(source, address, port), "echo:ping")
            self.assertEqual(collect(server), seen)

        # While LOHA runs, the fallback lets its mappings and LAN egress through.
        assert_connects(self.client, LISTEN_IP, MAPPED, self.backend, BACKEND_PORT, CLIENT_IP)
        assert_connects(self.backend, WAN_HOST_IP, OTHER_PORT, wan_host, OTHER_PORT, BACKEND_IP)

        # LOHA's table removed, as `loha stop` does; forwarding stays on.
        self.topology.apply_ruleset(self.gateway.loha, TABLE_RESET[0] + "\n")
        server = self.topology.serve(self.backend, BACKEND_PORT)
        result = self.topology.connect(self.client, BACKEND_IP, BACKEND_PORT)
        self.assertTrue(result.startswith("failed: "), result)
        self.assertEqual(collect(server), "none")
        assert_connects(self.backend, WAN_HOST_IP, OTHER_PORT, wan_host, OTHER_PORT, BACKEND_IP)

        # Without the fallback the same connection gets through, so the drop above was its.
        self.topology.apply_ruleset(self.gateway.loha, "delete table inet host_firewall\n")
        assert_connects(self.client, BACKEND_IP, BACKEND_PORT, self.backend, BACKEND_PORT, CLIENT_IP)

    def test_invalid_packets_are_dropped_only_on_loha_interfaces(self):
        seen = self.watch(self.backend)
        self.topology.send_invalid_tcp(self.client, CLIENT_IP, BACKEND_IP, PROBE)
        self.assertEqual(seen(), 1)
        self.gateway.load(MAPPING, COUNTER_MODE="minimal")
        self.topology.send_invalid_tcp(self.client, CLIENT_IP, BACKEND_IP, PROBE)
        self.assertEqual(seen(), 1)
        # Counted by the drop of invalid packets that arrive from the external interface.
        self.assertEqual(self.invalid_drops(), [1, 0])

        # Forwarding between two segments that no LOHA setting names is not LOHA's to police.
        first = self.gateway.unmanaged_host("othera", "10.1.0.1", "10.1.0.2")
        second = self.gateway.unmanaged_host("otherb", "10.2.0.1", "10.2.0.2")
        seen = self.watch(second)
        self.topology.send_invalid_tcp(first, "10.1.0.2", "10.2.0.2", PROBE)
        self.assertEqual(seen(), 1)
        self.assertEqual(self.invalid_drops(), [1, 0])

    def test_a_lan_source_arriving_from_the_wan_is_dropped(self):
        # A namespace starts with the host's rp_filter; in strict mode the kernel drops the
        # spoofed packet before the forward hook, so it is turned off to leave LOHA's rule
        # as the only thing that can drop it.
        self.topology.sysctl(self.gateway.loha, {"conf/all/rp_filter": "0", f"conf/{self.gateway.wan_if}/rp_filter": "0"})
        self.topology.ip(self.client, "addr", "add", SPOOFED_LAN_SOURCE + "/32", "dev", "lo")
        self.gateway.load(MAPPING, COUNTER_MODE="minimal")
        server = self.topology.serve(self.backend, BACKEND_PORT)
        self.assertEqual(self.topology.connect(self.client, LISTEN_IP, MAPPED), "echo:ping")
        self.assertEqual(collect(server), CLIENT_IP)
        self.assertEqual(self.drops("@lan_nets"), [0])
        # Same client and port, a LAN source: the anti-spoofing drop counts what the backend misses.
        server = self.topology.serve(self.backend, BACKEND_PORT)
        result = self.topology.connect(self.client, LISTEN_IP, MAPPED, source=SPOOFED_LAN_SOURCE)
        self.assertTrue(result.startswith("failed: "), result)
        self.assertEqual(collect(server), "none")
        self.assertGreater(self.drops("@lan_nets")[0], 0)

    def test_strict_lan_validation_drops_untrusted_internal_sources(self):
        wan_host, lan_host = self.gateway.wan_host(), self.gateway.lan_host()
        strict = dict(INTERNAL_IFS=self.gateway.lan_if, TRUSTED_INTERNAL_NETS=BACKEND_IP + "/32", COUNTER_MODE="minimal")

        def connect_out(source, seen):
            server = self.topology.serve(wan_host, OTHER_PORT)
            result = self.topology.connect(source, WAN_HOST_IP, OTHER_PORT)
            if seen == "none":
                self.assertTrue(result.startswith("failed: "), result)
            else:
                self.assertEqual(result, "echo:ping")
            self.assertEqual(collect(server), seen)

        self.gateway.load(MAPPING, ENABLE_STRICT_LAN_VALIDATION="on", **strict)
        # A trusted source gets out, so the drop below is not the topology's.
        connect_out(self.backend, BACKEND_IP)
        self.assertEqual(self.drops("@trusted_internal_nets"), [0])
        # In LAN_NETS but not trusted.
        connect_out(lan_host, "none")
        self.assertGreater(self.drops("@trusted_internal_nets")[0], 0)
        # The same settings with the switch off: the same host gets out.
        self.gateway.load(MAPPING, ENABLE_STRICT_LAN_VALIDATION="off", **strict)
        connect_out(lan_host, LAN_HOST_IP)

    def test_tcpmss_clamp_lowers_the_mss_of_lan_syns_leaving_the_wan(self):
        wan_host = self.gateway.wan_host()
        # Every link keeps its MTU; only LOHA's route to the WAN host is narrower.
        self.topology.ip(self.gateway.loha, "route", "add", WAN_HOST_IP + "/32", "dev", self.gateway.wan_if,
                         "mtu", str(WAN_PATH_MTU))
        lan_mtu = link_mtu(self.backend)
        self.assertLess(WAN_PATH_MTU, lan_mtu)
        # The backend offers the MSS of its own link; the clamp only ever lowers it.
        for clamp, mtu in (("on", WAN_PATH_MTU), ("off", lan_mtu)):
            with self.subTest(clamp=clamp):
                self.gateway.load(MAPPING, ENABLE_TCPMSS_CLAMP=clamp)
                server = self.topology.serve(wan_host, OTHER_PORT)
                syn = self.topology.syn_mss(wan_host, OTHER_PORT)
                self.assertEqual(self.topology.connect(self.backend, WAN_HOST_IP, OTHER_PORT), "echo:ping")
                self.assertEqual(collect(server), BACKEND_IP)
                seen = collect(syn)
                self.assertEqual(seen, str(mtu - IP_TCP_HEADERS), f"MSS of the SYN the WAN host received: {seen}")

    def drops(self, address_set):
        """Packets counted by each of LOHA's drops that match a source against address_set."""
        listing = self.topology.list_table(self.gateway.loha, LOHA_NFT_TABLE_NAME)
        return rule_packets(
            listing,
            lambda expr: any("drop" in e for e in expr) and any(e.get("match", {}).get("right") == address_set for e in expr),
        )

    def watch(self, netns):
        """Count the packets that reach netns on PROBE; returns the reader."""
        self.topology.apply_ruleset(
            netns, f"table ip seen {{\n chain c {{\n type filter hook prerouting priority -300;\n tcp dport {PROBE} counter\n }}\n}}\n"
        )
        return lambda: rule_packets(self.topology.list_table(netns, "seen"))[0]

    def invalid_drops(self):
        """Packets counted by each of LOHA's drops of invalid packets, in chain order."""
        listing = self.topology.list_table(self.gateway.loha, LOHA_NFT_TABLE_NAME)
        return rule_packets(listing, lambda expr: any(e.get("match", {}).get("right") in ("invalid", ["invalid"]) for e in expr))


def link_mtu(netns):
    """The MTU of the one link a host namespace has besides lo."""
    links = json.loads(subprocess.run(["ip", "-n", netns, "-j", "link", "show"], check=True, capture_output=True,
                                      text=True, timeout=30).stdout)
    return next(link["mtu"] for link in links if link["ifname"] != "lo")


def rule_packets(listing, select=lambda expr: True):
    """The packet count of each counted rule select() accepts, in listing order."""
    return [
        next(e["counter"]["packets"] for e in rule["expr"] if "counter" in e)
        for rule in (item["rule"] for item in json.loads(listing)["nftables"] if "rule" in item)
        if select(rule["expr"]) and any("counter" in e for e in rule["expr"])
    ]


if __name__ == "__main__":
    unittest.main()
