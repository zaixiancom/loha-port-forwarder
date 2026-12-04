import json
import subprocess
import unittest

from gateway import (
    BACKEND_IP,
    NamespaceAdapter,
    CLIENT_IP,
    LAN_GATEWAY,
    LAN_GATEWAY_ALIAS,
    LAN_HOST_IP,
    LISTEN_IP,
    WAN_HOST_IP,
    Gateway,
    Runtime,
    dnat_chain,
    rules,
)
from harness import collect
from loha.config import normalize_mapping
from loha.doctor import _hairpin_scope_results

MAPPED, BACKEND_PORT, OTHER_PORT, EGRESS_PORT = 8080, 80, 81, 9100
MAPPING = rules(f"tcp\t{MAPPED}\tVM_BACKEND\t{BACKEND_PORT}")
DYNAMIC = {"LISTEN_IPS": "dynamic"}
# The external address after the "provider" hands out another one, in the same subnet.
NEW_LISTEN_IP = "198.51.100.9"
# Bridges on the gateway that no LOHA setting names: (gateway address, host address).
THIRD_BRIDGE = ("10.99.0.1", "10.99.0.2")
SECOND_UPLINK = ("100.64.0.1", "100.64.0.2")
OUTSIDE_LAN_IFS = ("10.98.0.1", "10.98.0.2")


def _links(netns: str, *selector: str) -> list[str]:
    listing = subprocess.run(
        ["ip", "-j", "-n", netns, "link", "show", *selector], check=True, capture_output=True, text=True, timeout=30,
    ).stdout
    # An empty listing is read as no links.
    return [link["ifname"] for link in json.loads(listing or "[]")]


class DynamicListenTests(unittest.TestCase):
    """LISTEN_IPS=dynamic on a real kernel: the table follows the external interface's addresses.

    Each case that expects no forwarding also shows where the connection went
    instead, so a miss is the rule's and not the topology's.
    """

    def setUp(self):
        self.gateway = Gateway(self)
        self.topology = self.gateway.topology
        self.client, self.backend, self.loha = self.gateway.client, self.gateway.backend, self.gateway.loha

    def assert_reaches(self, netns, address, server, peer, port=MAPPED):
        self.assertEqual(self.topology.connect(netns, address, port), "echo:ping")
        self.assertEqual(collect(server), peer)

    def assert_reaches_the_host(self, netns, address, peer):
        """The connection ends at the gateway itself; the backend sees nothing."""
        backend = self.topology.serve(self.backend, BACKEND_PORT)
        self.assert_reaches(netns, address, self.topology.serve(self.loha, MAPPED), peer)
        self.assertEqual(collect(backend), "none")

    def assert_not_forwarded(self, netns, address):
        backend = self.topology.serve(self.backend, BACKEND_PORT)
        result = self.topology.connect(netns, address, MAPPED)
        self.assertTrue(result.startswith("failed: "), result)
        self.assertEqual(collect(backend), "none")

    def readdress(self, old, new):
        self.topology.ip(self.loha, "addr", "del", old + "/24", "dev", self.gateway.wan_if)
        self.topology.ip(self.loha, "addr", "add", new + "/24", "dev", self.gateway.wan_if)

    def test_the_dynamic_table_loads_synced_with_and_without_excluded_networks(self):
        for excluded in ("", f"{THIRD_BRIDGE[0]}/32,10.8.0.0/24"):
            with self.subTest(excluded=excluded):
                runtime = Runtime(self.gateway, MAPPING, HAIRPIN_EXCLUDE_NETS=excluded, **DYNAMIC)
                runtime.reconcile()
                self.assertEqual("synced", runtime.sync_status())
                self.assertEqual((), runtime.missing_listen_ips())
                doctor = runtime.table_doctor(service_active=True)
                self.assertEqual([], [key for key, result in doctor.items() if result.level == "fail"])
                server = self.topology.serve(self.backend, BACKEND_PORT)
                self.assert_reaches(self.client, LISTEN_IP, server, CLIENT_IP)

    def test_a_new_external_address_is_followed_without_a_reload(self):
        lan_client, wan_host = self.gateway.lan_host("lanclient"), self.gateway.wan_host()
        self.gateway.load(MAPPING, ENABLE_EGRESS_SNAT="on", **DYNAMIC)
        for address in (LISTEN_IP, NEW_LISTEN_IP):
            with self.subTest(address=address):
                if address == NEW_LISTEN_IP:
                    self.readdress(LISTEN_IP, NEW_LISTEN_IP)
                    result = self.topology.connect(self.client, LISTEN_IP, MAPPED)
                    self.assertTrue(result.startswith("failed: "), result)
                self.assert_reaches(self.client, address, self.topology.serve(self.backend, BACKEND_PORT), CLIENT_IP)
                # Hairpin on the current address, masqueraded to the LAN side.
                self.assert_reaches(lan_client, address, self.topology.serve(self.backend, BACKEND_PORT), LAN_GATEWAY)
                # LAN egress takes the current address as its source.
                server = self.topology.serve(wan_host, EGRESS_PORT)
                self.assert_reaches(lan_client, WAN_HOST_IP, server, address, port=EGRESS_PORT)

    def test_a_recreated_external_interface_works_without_a_reload(self):
        # A PPPoE redial: the interface goes away and comes back under the same name.
        self.gateway.load(MAPPING, **DYNAMIC)
        self.assert_reaches(self.client, LISTEN_IP, self.topology.serve(self.backend, BACKEND_PORT), CLIENT_IP)
        wan_if = self.gateway.wan_if
        ports = _links(self.loha, "master", wan_if)
        self.topology.ip(self.loha, "link", "del", wan_if)
        self.topology.ip(self.loha, "link", "add", wan_if, "type", "bridge")
        for port in ports:
            self.topology.ip(self.loha, "link", "set", port, "master", wan_if)
        self.topology.ip(self.loha, "addr", "add", LISTEN_IP + "/24", "dev", wan_if)
        self.topology.ip(self.loha, "link", "set", wan_if, "up")
        self.assert_reaches(self.client, LISTEN_IP, self.topology.serve(self.backend, BACKEND_PORT), CLIENT_IP)

    def test_lan_clients_reach_the_backend_on_the_external_address_and_the_host_on_its_lan_address(self):
        lan_client = self.gateway.lan_host("lanclient")
        self.gateway.load(MAPPING, **DYNAMIC)
        self.assert_reaches(lan_client, LISTEN_IP, self.topology.serve(self.backend, BACKEND_PORT), LAN_GATEWAY)
        self.assert_reaches_the_host(lan_client, LAN_GATEWAY, LAN_HOST_IP)
        # From outside, the LAN address is no listen address either.
        self.assert_reaches_the_host(self.client, LAN_GATEWAY, CLIENT_IP)

    def test_an_address_on_another_bridge_is_mapped_until_it_is_excluded(self):
        lan_client = self.gateway.lan_host("lanclient")
        self.gateway.unmanaged_host("third", *THIRD_BRIDGE)

        def doctor(**config):
            config = normalize_mapping(self.gateway.settings(**DYNAMIC, **config))
            return {r.summary_key: r for r in _hairpin_scope_results(config, NamespaceAdapter(self.loha, None))}

        self.gateway.load(MAPPING, **DYNAMIC)
        # Not in LAN_NETS, not excluded: an internal client's connection to it goes to the backend.
        self.assert_reaches(lan_client, THIRD_BRIDGE[0], self.topology.serve(self.backend, BACKEND_PORT), LAN_GATEWAY)
        # Doctor names it, from the real interface listing, with the network to exclude.
        uncovered = doctor()["doctor.hairpin_exclude.uncovered"]
        self.assertIn(f" {THIRD_BRIDGE[0]}", uncovered.values["addresses"])
        self.assertEqual("10.99.0.0/24", uncovered.values["networks"])
        self.gateway.load(MAPPING, reload=True, HAIRPIN_EXCLUDE_NETS=f"{THIRD_BRIDGE[0]}/32", **DYNAMIC)
        self.assert_reaches_the_host(lan_client, THIRD_BRIDGE[0], LAN_HOST_IP)
        self.assertEqual("pass", doctor(HAIRPIN_EXCLUDE_NETS=f"{THIRD_BRIDGE[0]}/32")["doctor.hairpin_exclude.none"].level)

    def test_a_second_uplink_is_not_exposed_and_its_services_stay_the_hosts(self):
        uplink_host = self.gateway.unmanaged_host("uplink", *SECOND_UPLINK)
        self.gateway.load(MAPPING, **DYNAMIC)
        for address in (SECOND_UPLINK[0], LISTEN_IP):
            with self.subTest(address=address):
                self.assert_reaches_the_host(uplink_host, address, SECOND_UPLINK[1])

    def test_a_client_on_a_bridge_outside_lan_ifs_is_forwarded_only_in_the_fixed_mode(self):
        outside = self.gateway.unmanaged_host("outside", *OUTSIDE_LAN_IFS)
        self.gateway.load(MAPPING)
        self.assert_reaches(outside, LISTEN_IP, self.topology.serve(self.backend, BACKEND_PORT), OUTSIDE_LAN_IFS[1])
        self.gateway.load(MAPPING, reload=True, **DYNAMIC)
        self.assert_reaches_the_host(outside, LISTEN_IP, OUTSIDE_LAN_IFS[1])

    def test_loopback_and_the_hosts_own_connections_are_not_mapped(self):
        lan_client = self.gateway.lan_host("lanclient")
        self.gateway.load(MAPPING, **DYNAMIC)
        # A LAN interface accepting 127.0.0.0/8 from the wire, and an internal client sending it there.
        self.topology.ip(lan_client, "addr", "del", "127.0.0.1/8", "dev", "lo")
        (client_if,) = (name for name in _links(lan_client) if name != "lo")
        for netns, interface in ((lan_client, client_if), (self.loha, self.gateway.lan_if)):
            subprocess.run(
                ["ip", "netns", "exec", netns, "sysctl", "-qw", f"net.ipv4.conf.{interface}.route_localnet=1",
                 "net.ipv4.conf.all.route_localnet=1"],
                check=True, capture_output=True, timeout=30,
            )
        self.topology.ip(lan_client, "route", "add", "127.0.0.1/32", "via", LAN_GATEWAY)
        # A filter chain: nat chains must have a priority above conntrack's -200, and
        # this one only counts what arrives, ahead of every nat chain.
        self.gateway.third_party(
            "watch",
            "    chain c {\n        type filter hook prerouting priority -300; policy accept;\n"
            f"        ip daddr 127.0.0.1 tcp dport {MAPPED} counter\n    }}",
        )
        backend = self.topology.serve(self.backend, BACKEND_PORT)
        self.topology.connect(lan_client, "127.0.0.1", MAPPED)
        self.assertEqual(collect(backend), "none")
        counted = subprocess.run(
            ["ip", "netns", "exec", self.loha, "nft", "list", "chain", "ip", "watch", "c"],
            check=True, capture_output=True, text=True, timeout=30,
        ).stdout
        self.assertNotIn("packets 0 ", counted, "the packet to 127.0.0.1 never reached the gateway")
        # The host itself: loopback, and in the dynamic mode its own external address too.
        self.assert_reaches_the_host(self.loha, "127.0.0.1", "127.0.0.1")
        self.assert_reaches_the_host(self.loha, LISTEN_IP, LISTEN_IP)
        # The fixed mode maps the host's own connections to its listen addresses.
        self.gateway.load(MAPPING, reload=True)
        backend = self.topology.serve(self.backend, BACKEND_PORT)
        self.assertEqual(self.topology.connect(self.loha, LISTEN_IP, MAPPED), "echo:ping")
        self.assertNotEqual(collect(backend), "none")

    def test_another_programs_dnat_is_authorized_only_onto_a_mapped_target(self):
        # Another local address, not on the external interface, so LOHA's entry does not take it.
        self.gateway.add_lan_alias()
        lan_host = self.gateway.lan_host()
        # The whole LAN is protected, so a flow that is not authorized is dropped wherever it goes.
        self.gateway.load(MAPPING, PROTECTION_MODE="nets", PROTECTED_NETS="192.0.2.0/24", **DYNAMIC)
        cases = (
            (MAPPED, f"{BACKEND_IP}:{BACKEND_PORT}", self.backend, BACKEND_PORT, True),
            (MAPPED, f"{BACKEND_IP}:{OTHER_PORT}", self.backend, OTHER_PORT, False),
            (OTHER_PORT, f"{BACKEND_IP}:{BACKEND_PORT}", self.backend, BACKEND_PORT, False),
            (MAPPED, f"{LAN_HOST_IP}:{BACKEND_PORT}", lan_host, BACKEND_PORT, False),
        )
        for port, target, host, serve_port, forwarded in cases:
            with self.subTest(port=port, target=target):
                self.gateway.third_party("other", dnat_chain(
                    "prerouting", -140, f"ip daddr {LAN_GATEWAY_ALIAS} tcp dport {port} dnat to {target}"
                ))
                server = self.topology.serve(host, serve_port)
                result = self.topology.connect(self.client, LAN_GATEWAY_ALIAS, port)
                if forwarded:
                    self.assertEqual(result, "echo:ping")
                    self.assertEqual(collect(server), CLIENT_IP)
                else:
                    self.assertTrue(result.startswith("failed: "), result)
                    self.assertEqual(collect(server), "none")

    def test_switching_modes_with_one_reload_each(self):
        runtime = Runtime(self.gateway, MAPPING)
        runtime.reconcile()
        for mode, config, host_reaches_backend in (
            ("dynamic", DYNAMIC, False),
            ("fixed", {"LISTEN_IPS": LISTEN_IP, "DEFAULT_SNAT_IP": ""}, True),
        ):
            with self.subTest(mode=mode):
                runtime.save(MAPPING, **config)
                runtime.reconcile()
                self.assertEqual("synced", runtime.sync_status())
                self.assert_reaches(self.client, LISTEN_IP, self.topology.serve(self.backend, BACKEND_PORT), CLIENT_IP)
                if host_reaches_backend:
                    backend = self.topology.serve(self.backend, BACKEND_PORT)
                    self.assertEqual(self.topology.connect(self.loha, LISTEN_IP, MAPPED), "echo:ping")
                    self.assertNotEqual(collect(backend), "none")
                else:
                    self.assert_reaches_the_host(self.loha, LISTEN_IP, LISTEN_IP)


if __name__ == "__main__":
    unittest.main()
