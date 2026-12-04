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
    Gateway,
    NamespaceAdapter,
    dnat_chain,
    rules,
)
from harness import collect
from loha.config import normalize_mapping
from loha.constants import FOREIGN_DNAT_COUNTER, LOHA_NFT_TABLE_NAME, STRICT_DROP_COUNTER
from loha.doctor import _hairpin_scope_results

MAPPED, BACKEND_PORT = 8080, 80
MAPPING = rules(f"tcp\t{MAPPED}\tVM_BACKEND\t{BACKEND_PORT}")
DYNAMIC = {"LISTEN_IPS": "dynamic"}
MODES = (("fixed", {}), ("dynamic", DYNAMIC))
# A Docker-style bridge: the host's address on it, the container that is the backend, and
# another container in the same network that is no backend. No LOHA setting names the bridge.
CONTAINER_GATEWAY, CONTAINER_IP, OTHER_CONTAINER_IP = "172.17.0.1", "172.17.0.2", "172.17.0.3"
CONTAINER_NET = "172.17.0.0/24"
CONTAINER_MAPPING = f"BACKEND\tCONTAINER\t{CONTAINER_IP}\nPORT\ttcp\t{MAPPED}\tCONTAINER\t{BACKEND_PORT}\n"
# A private LAN network, so the protected range derived from LAN_NETS is not empty.
PRIVATE_LAN_NETS = f"{LAN_NETS},10.20.0.0/24"
# An address no interface carries; the client's default route takes it to the gateway.
NON_LOCAL_IP = "198.18.0.80"


class DynamicBackendTests(unittest.TestCase):
    """Backends outside LAN_NETS and another program's DNAT, in the fixed and the dynamic mode.

    Each case that expects no forwarding also shows the mapping working in the same
    table, so a miss is the rule's and not the topology's.
    """

    def setUp(self):
        self.gateway = Gateway(self)
        self.topology = self.gateway.topology
        self.client, self.loha = self.gateway.client, self.gateway.loha

    def add_container(self):
        return self.gateway.unmanaged_host("container", CONTAINER_GATEWAY, CONTAINER_IP)

    def assert_forwarded(self, what, source, address, port, target, peer):
        server = self.topology.serve(target, BACKEND_PORT)
        self.assertEqual(self.topology.connect(source, address, port), "echo:ping", what)
        self.assertEqual(collect(server), peer, what)

    def assert_dropped(self, what, source, address, port, target):
        server = self.topology.serve(target, BACKEND_PORT)
        result = self.topology.connect(source, address, port)
        self.assertTrue(result.startswith("failed: "), f"{what}: {result}")
        self.assertEqual(collect(server), "none", what)

    def assert_reaches_the_host(self, what, source, address, target, peer):
        """The connection ends at the gateway itself; the backend sees nothing."""
        backend = self.topology.serve(target, BACKEND_PORT)
        host = self.topology.serve(self.loha, MAPPED)
        self.assertEqual(self.topology.connect(source, address, MAPPED), "echo:ping", what)
        self.assertEqual(collect(host), peer, what)
        self.assertEqual(collect(backend), "none", what)

    def counter_packets(self, counter):
        listing = subprocess.run(
            ["ip", "netns", "exec", self.loha, "nft", "--json", "list", "counter", "ip", LOHA_NFT_TABLE_NAME, counter],
            check=True, capture_output=True, text=True, timeout=30,
        ).stdout
        return next(item["counter"]["packets"] for item in json.loads(listing)["nftables"] if "counter" in item)

    def test_a_backend_on_a_bridge_outside_lan_nets_is_reached(self):
        container, lan_client = self.add_container(), self.gateway.lan_host("lanclient")
        for mode, listen in MODES:
            with self.subTest(mode=mode):
                self.gateway.load(CONTAINER_MAPPING, **listen)
                self.assert_forwarded(f"{mode}: external entry", self.client, LISTEN_IP, MAPPED, container, CLIENT_IP)
                # The hairpin masquerade needs both addresses in LAN_NETS, so the source stays the
                # internal client's; the container answers through the gateway, which undoes the DNAT.
                self.assert_forwarded(f"{mode}: hairpin", lan_client, LISTEN_IP, MAPPED, container, LAN_HOST_IP)
                if mode == "fixed":
                    self.assert_forwarded(f"{mode}: the host itself", self.loha, LISTEN_IP, MAPPED, container, LISTEN_IP)
                else:
                    self.assert_reaches_the_host(f"{mode}: the host itself", self.loha, LISTEN_IP, container, LISTEN_IP)
        # Excluding the whole container network only stops the mapping on the host's address in
        # it; the exclusion looks at the original destination, so the backend stays reachable.
        self.gateway.load(CONTAINER_MAPPING, HAIRPIN_EXCLUDE_NETS=CONTAINER_NET, **DYNAMIC)
        what = "dynamic, container network excluded"
        self.assert_forwarded(f"{what}: external entry", self.client, LISTEN_IP, MAPPED, container, CLIENT_IP)
        self.assert_forwarded(f"{what}: hairpin", lan_client, LISTEN_IP, MAPPED, container, LAN_HOST_IP)
        self.assert_reaches_the_host(f"{what}: host's bridge address", lan_client, CONTAINER_GATEWAY, container, LAN_HOST_IP)

    def test_protection_of_a_backend_outside_lan_nets(self):
        container = self.add_container()
        listing = subprocess.run(
            ["ip", "-n", container, "-o", "link", "show", "type", "veth"], check=True, capture_output=True, text=True,
            timeout=30,
        ).stdout
        (container_if,) = (line.split(":")[1].strip().split("@")[0] for line in listing.splitlines())
        self.topology.ip(container, "addr", "add", OTHER_CONTAINER_IP + "/24", "dev", container_if)
        for mode, listen in MODES:
            for protection, other_forwarded in (("both", True), ("all", False)):
                with self.subTest(mode=mode, protection=protection):
                    what = f"{mode}, PROTECTION_MODE={protection}"
                    self.gateway.load(CONTAINER_MAPPING, LAN_NETS=PRIVATE_LAN_NETS, PROTECTION_MODE=protection, **listen)
                    self.assert_forwarded(f"{what}: mapping", self.client, LISTEN_IP, MAPPED, container, CLIENT_IP)
                    self.assert_dropped(f"{what}: direct to the backend", self.client, CONTAINER_IP, BACKEND_PORT, container)
                    # Routed straight to another container: its network is no part of LAN_NETS,
                    # so only strict mode protects it.
                    direct = f"{what}: direct to another container"
                    if other_forwarded:
                        self.assert_forwarded(direct, self.client, OTHER_CONTAINER_IP, BACKEND_PORT, container, CLIENT_IP)
                    else:
                        self.assert_dropped(direct, self.client, OTHER_CONTAINER_IP, BACKEND_PORT, container)
                        self.assertGreater(self.counter_packets(STRICT_DROP_COUNTER), 0, what)

    def test_another_programs_dnat_from_a_non_local_address(self):
        backend = self.gateway.backend
        for mode, listen in MODES:
            with self.subTest(mode=mode):
                self.gateway.load(MAPPING, **listen)
                self.gateway.third_party("other", dnat_chain(
                    "prerouting", -140, f"ip daddr {NON_LOCAL_IP} tcp dport {MAPPED} dnat to {BACKEND_IP}:{BACKEND_PORT}"
                ))
                self.assert_forwarded(f"{mode}: mapping", self.client, LISTEN_IP, MAPPED, backend, CLIENT_IP)
                what = f"{mode}: another program's DNAT of {NON_LOCAL_IP} onto the mapped target"
                if mode == "dynamic":
                    # The dynamic authorization does not look at the original destination.
                    self.assert_forwarded(what, self.client, NON_LOCAL_IP, MAPPED, backend, CLIENT_IP)
                    self.assertEqual(0, self.counter_packets(FOREIGN_DNAT_COUNTER), what)
                else:
                    self.assert_dropped(what, self.client, NON_LOCAL_IP, MAPPED, backend)
                    self.assertGreater(self.counter_packets(FOREIGN_DNAT_COUNTER), 0, what)

    def test_lan_nets_covering_the_external_address_disables_hairpin(self):
        backend, lan_client = self.gateway.backend, self.gateway.lan_host("lanclient")
        # Only the external address itself: covering its whole subnet would drop the external
        # client as a spoofed LAN source and hide what this case is about.
        covered = f"{LISTEN_IP}/32"

        def doctor(**config):
            config = normalize_mapping(self.gateway.settings(**config))
            return {r.summary_key: r for r in _hairpin_scope_results(config, NamespaceAdapter(self.loha, None))}

        self.assertEqual("pass", doctor(**DYNAMIC)["doctor.hairpin_exclude.external_clear"].level)
        for what, config, named in (
            ("dynamic, LAN_NETS covers it", dict(DYNAMIC, LAN_NETS=f"{LAN_NETS},{covered}"), "LAN_NETS"),
            ("dynamic, HAIRPIN_EXCLUDE_NETS covers it", dict(DYNAMIC, HAIRPIN_EXCLUDE_NETS=covered), "HAIRPIN_EXCLUDE_NETS"),
            ("fixed, LAN_NETS covers it", {"LAN_NETS": f"{LAN_NETS},{covered}"}, None),
        ):
            with self.subTest(what):
                found = doctor(**config)
                if named:
                    # Doctor warns about it, from the address the interface really has.
                    self.assertEqual(f"{LISTEN_IP} ({named})",
                                     found["doctor.hairpin_exclude.external_covered"].values["addresses"])
                else:
                    self.assertEqual({}, found)
                self.gateway.load(MAPPING, **config)
                self.assert_forwarded(f"{what}: external entry", self.client, LISTEN_IP, MAPPED, backend, CLIENT_IP)
                if config.get("LISTEN_IPS") == "dynamic":
                    self.assert_reaches_the_host(f"{what}: hairpin", lan_client, LISTEN_IP, backend, LAN_HOST_IP)
                else:
                    self.assert_forwarded(f"{what}: hairpin", lan_client, LISTEN_IP, MAPPED, backend, LAN_GATEWAY)


if __name__ == "__main__":
    unittest.main()
