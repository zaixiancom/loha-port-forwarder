import subprocess
import unittest

from gateway import (
    BACKEND_IP,
    CLIENT_IP,
    LAN_HOST_IP,
    LAN_NETS,
    LISTEN_IP,
    SECOND_LISTEN_IP,
    TABLE_RESET,
    Gateway,
    NamespaceAdapter,
    Runtime,
    dnat_chain,
    rules,
)
from harness import collect
from loha.runtime_binding import listener_conflicts
from loha.rules import parse_rules_text

PORT, OTHER_PORT, BACKEND_PORT = 8080, 9090, 80
BOTH = f"{LISTEN_IP},{SECOND_LISTEN_IP}"


class ListenAddressTests(unittest.TestCase):
    """General rules on every listen address, per-address rules on their own one.

    Three listen-address cases. Two backends: the declared one and,
    by address, the LAN host.
    """

    def setUp(self):
        self.gateway = Gateway(self)
        self.topology = self.gateway.topology
        self.client, self.backend = self.gateway.client, self.gateway.backend
        self.lan_host = self.gateway.lan_host()
        self.gateway.add_listen_ip()

    def assert_reaches(self, address, port, host, idle=None):
        server = self.topology.serve(host, BACKEND_PORT)
        idle_server = self.topology.serve(idle, BACKEND_PORT) if idle else None
        self.assertEqual(self.topology.connect(self.client, address, port), "echo:ping")
        self.assertEqual(collect(server), CLIENT_IP)
        if idle_server:
            self.assertEqual(collect(idle_server), "none")

    def assert_blocked(self, address, port, host):
        server = self.topology.serve(host, BACKEND_PORT)
        result = self.topology.connect(self.client, address, port)
        self.assertTrue(result.startswith("failed: "), result)
        self.assertEqual(collect(server), "none")

    def third_party_dnat(self, address, target):
        # Rewrites the listen port before LOHA's chain (-128) sees it.
        rule = f"ip daddr {address} tcp dport {PORT} dnat to {target}:{BACKEND_PORT}"
        self.gateway.third_party("other", dnat_chain("prerouting", -140, rule))

    def test_one_port_on_two_listen_addresses_reaches_each_address_s_backend(self):
        self.gateway.load(
            rules(
                f"tcp\t{LISTEN_IP}:{PORT}\tVM_BACKEND\t{BACKEND_PORT}",
                f"tcp\t{SECOND_LISTEN_IP}:{PORT}\t{LAN_HOST_IP}\t{BACKEND_PORT}",
            ),
            LISTEN_IPS=BOTH,
        )
        self.assert_reaches(LISTEN_IP, PORT, self.backend, idle=self.lan_host)
        self.assert_reaches(SECOND_LISTEN_IP, PORT, self.lan_host, idle=self.backend)
        # Neither address's binding lets the other address's target through.
        self.third_party_dnat(LISTEN_IP, LAN_HOST_IP)
        self.assert_blocked(LISTEN_IP, PORT, self.lan_host)
        self.assert_reaches(SECOND_LISTEN_IP, PORT, self.lan_host)

    def test_a_general_rule_holds_on_every_address_but_binds_only_its_own_target(self):
        self.gateway.load(
            rules(f"tcp\t{PORT}\tVM_BACKEND\t{BACKEND_PORT}"),
            LISTEN_IPS=BOTH,
            PROTECTION_MODE="nets",
            PROTECTED_NETS=LAN_NETS,
        )
        self.assert_reaches(LISTEN_IP, PORT, self.backend)
        self.assert_reaches(SECOND_LISTEN_IP, PORT, self.backend)
        self.third_party_dnat(SECOND_LISTEN_IP, LAN_HOST_IP)
        self.assert_blocked(SECOND_LISTEN_IP, PORT, self.lan_host)
        self.assert_reaches(LISTEN_IP, PORT, self.backend)

    def test_general_only_per_address_only_and_mixed_rules_each_forward(self):
        general = f"tcp\t{PORT}\tVM_BACKEND\t{BACKEND_PORT}"
        per_address = f"tcp\t{SECOND_LISTEN_IP}:{OTHER_PORT}\t{LAN_HOST_IP}\t{BACKEND_PORT}"
        with self.subTest("general only"):
            self.gateway.load(rules(general), LISTEN_IPS=BOTH)
            self.assert_reaches(SECOND_LISTEN_IP, PORT, self.backend)
            self.assert_blocked(SECOND_LISTEN_IP, OTHER_PORT, self.lan_host)
        with self.subTest("per-address only"):
            self.gateway.load(rules(per_address), LISTEN_IPS=BOTH)
            self.assert_reaches(SECOND_LISTEN_IP, OTHER_PORT, self.lan_host)
            self.assert_blocked(LISTEN_IP, OTHER_PORT, self.lan_host)
            self.assert_blocked(SECOND_LISTEN_IP, PORT, self.backend)
        with self.subTest("mixed"):
            # The per-address DNAT is reached after the general map misses.
            self.gateway.load(rules(general, per_address), LISTEN_IPS=BOTH)
            self.assert_reaches(SECOND_LISTEN_IP, OTHER_PORT, self.lan_host)
            self.assert_reaches(SECOND_LISTEN_IP, PORT, self.backend)
            self.assert_reaches(LISTEN_IP, PORT, self.backend)
            self.assert_blocked(LISTEN_IP, OTHER_PORT, self.lan_host)

    def test_a_service_on_loopback_is_no_listener_conflict_and_keeps_its_port(self):
        mapping = rules(f"tcp\t{PORT}\tVM_BACKEND\t{BACKEND_PORT}", f"tcp\t{OTHER_PORT}\tVM_BACKEND\t{BACKEND_PORT}")
        loopback = self.topology.serve(self.gateway.loha, PORT, "127.0.0.1")
        self.topology.serve(self.gateway.loha, OTHER_PORT, SECOND_LISTEN_IP)
        targets = [(record.proto, record.listen_ip, record.listen) for record in parse_rules_text(mapping).ports]
        adapter = NamespaceAdapter(self.gateway.loha, None)
        found = listener_conflicts(self.gateway.settings(LISTEN_IPS=BOTH), adapter, targets)
        self.assertEqual((("tcp", OTHER_PORT),), found)
        # With the mapping loaded, this host still reaches its own loopback service on that port.
        self.gateway.load(mapping, LISTEN_IPS=BOTH)
        self.assertEqual(self.topology.connect(self.gateway.loha, "127.0.0.1", PORT), "echo:ping")
        self.assertEqual(collect(loopback), "127.0.0.1")


class LateListenAddressTests(unittest.TestCase):
    """LOHA's own loader with a listen address that is not on the WAN interface yet, as at boot."""

    def test_the_table_protects_before_its_address_is_up_and_forwards_once_it_is(self):
        gateway = Gateway(self)
        topology, client, backend = gateway.topology, gateway.client, gateway.backend
        runtime = Runtime(
            gateway, rules(f"tcp\t{PORT}\tVM_BACKEND\t{BACKEND_PORT}"),
            LISTEN_IPS=SECOND_LISTEN_IP, DEFAULT_SNAT_IP=SECOND_LISTEN_IP,
        )

        def forwarding():
            return runtime.adapter.run(["sysctl", "-n", "net.ipv4.ip_forward"]).stdout.strip()

        runtime.adapter.run(["sysctl", "-w", "net.ipv4.ip_forward=0"])
        runtime.reconcile()
        # The missing address does not hold forwarding back once the table is in place.
        self.assertEqual("1", forwarding())
        self.assertEqual("synced", runtime.sync_status())
        self.assertEqual((SECOND_LISTEN_IP,), runtime.missing_listen_ips())

        # The protection rules are in effect: routed straight to the backend, no DNAT.
        server = topology.serve(backend, BACKEND_PORT)
        result = topology.connect(client, BACKEND_IP, BACKEND_PORT)
        self.assertTrue(result.startswith("failed: "), result)
        self.assertEqual(collect(server), "none")
        # Nothing answers for the listen address yet.
        server = topology.serve(backend, BACKEND_PORT)
        result = topology.connect(client, SECOND_LISTEN_IP, PORT)
        self.assertTrue(result.startswith("failed: "), result)
        self.assertEqual(collect(server), "none")

        # The address arrives; nothing is reloaded.
        gateway.add_listen_ip()
        server = topology.serve(backend, BACKEND_PORT)
        self.assertEqual(topology.connect(client, SECOND_LISTEN_IP, PORT), "echo:ping")
        self.assertEqual(collect(server), CLIENT_IP)
        self.assertEqual((), runtime.missing_listen_ips())
        self.assertEqual("synced", runtime.sync_status())

        # Without LOHA's table the direct connection gets through, so the drop above was LOHA's.
        topology.apply_ruleset(gateway.loha, TABLE_RESET[0] + "\n")
        server = topology.serve(backend, BACKEND_PORT)
        self.assertEqual(topology.connect(client, BACKEND_IP, BACKEND_PORT), "echo:ping")
        self.assertEqual(collect(server), CLIENT_IP)


class NoFibAdapter(NamespaceAdapter):
    """A system whose kernel lacks the nftables fib match: nft refuses any probe table that uses it."""

    def run(self, argv, *, input_text="", check=True, timeout_seconds=None):
        if list(argv) == ["nft", "-f", "-"] and "loha_probe_" in input_text and "fib daddr" in input_text:
            return subprocess.CompletedProcess(argv, 1, "", "Error: Could not process rule: No such file or directory")
        return super().run(argv, input_text=input_text, check=check, timeout_seconds=timeout_seconds)


class NonLocalListenAddressTests(unittest.TestCase):
    """LOHA's own loader with a listen address that belongs to another host, as when the provider has given it away.

    The other host sits on the WAN segment and serves the mapped port itself.
    """

    def setUp(self):
        self.gateway = Gateway(self)
        self.topology = self.gateway.topology
        self.lan_host = self.gateway.lan_host()
        self.owner = self.gateway.wan_host("owner", SECOND_LISTEN_IP)

    def runtime(self, **kwargs):
        return Runtime(
            self.gateway, rules(f"tcp\t{PORT}\tVM_BACKEND\t{BACKEND_PORT}"),
            LISTEN_IPS=BOTH, DEFAULT_SNAT_IP=LISTEN_IP, **kwargs,
        )

    def reached(self, source):
        """Who got source's connection to the non-local listen address: "owner", "backend" or "none"."""
        owner = self.topology.serve(self.owner, PORT)
        backend = self.topology.serve(self.gateway.backend, BACKEND_PORT)
        result = self.topology.connect(source, SECOND_LISTEN_IP, PORT)
        got = {"owner": collect(owner), "backend": collect(backend)}
        hit = [name for name, peer in got.items() if peer != "none"]
        self.assertLessEqual(len(hit), 1, got)
        if hit:
            self.assertEqual("echo:ping", result)
        return hit[0] if hit else "none"

    def test_an_address_not_on_this_host_reaches_its_owner_until_it_is_added_to_this_host(self):
        runtime = self.runtime()
        runtime.reconcile()
        self.assertEqual(("synced", True), (runtime.sync_status(), runtime.listen_local_check()))
        self.assertEqual((SECOND_LISTEN_IP,), runtime.missing_listen_ips())
        # Neither internal clients nor this host's own processes are redirected to the backend.
        self.assertEqual("owner", self.reached(self.lan_host))
        self.assertEqual("owner", self.reached(self.gateway.loha))

        # The address moves to this host, onto lo as the manual describes; nothing is reloaded.
        self.topology.ip(self.owner, "addr", "del", SECOND_LISTEN_IP + "/24", "dev", self.gateway.links[self.owner])
        self.topology.ip(self.gateway.loha, "addr", "add", SECOND_LISTEN_IP + "/32", "dev", "lo")
        self.assertEqual((), runtime.missing_listen_ips())
        self.assertEqual("backend", self.reached(self.lan_host))
        server = self.topology.serve(self.gateway.backend, BACKEND_PORT)
        self.assertEqual("echo:ping", self.topology.connect(self.gateway.client, SECOND_LISTEN_IP, PORT))
        self.assertEqual(CLIENT_IP, collect(server))
        self.assertEqual("synced", runtime.sync_status())

    def test_without_c9_the_fixed_mode_still_loads_and_maps_the_address_that_is_not_local(self):
        runtime = self.runtime(adapter_type=NoFibAdapter)
        runtime.reconcile()
        self.assertEqual(("synced", False), (runtime.sync_status(), runtime.listen_local_check()))
        # The known cost of the fallback, which reload, start and doctor warn of.
        self.assertEqual("backend", self.reached(self.lan_host))


if __name__ == "__main__":
    unittest.main()
