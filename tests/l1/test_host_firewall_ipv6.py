import subprocess
import unittest

from gateway import (
    BACKEND_IP6,
    CLIENT_IP6,
    LAN_GATEWAY6,
    LAN_HOST_IP6,
    WAN_GATEWAY6,
    WAN_HOST_IP6,
    Gateway,
    manual_example,
)
from harness import collect

# The ports the manual's IPv6 example accepts for BACKEND_IP6, and others it does not.
PUBLISHED_TCP, PUBLISHED_UDP, UNPUBLISHED_TCP, OUTBOUND = 443, 51820, 8443, 81
DATAGRAMS = 3
# The smallest MTU an IPv6 link may have.
PATH_MTU = 1280
# A source port no connection of the backend uses.
UNUSED_PORT = 9
# A guest bridged to the external bridge, with an address of the external segment.
BRIDGED_GUEST_IP6 = "2001:db8:ffff::20"
IPV6_EXAMPLE = "Protecting Forwarded IPv6 With the Host Firewall"


class HostFirewallIPv6Tests(unittest.TestCase):
    """The manual's host firewall tables, loaded as written, against forwarded IPv6.

    LOHA's table is not loaded: it is IPv4 only, so for IPv6 the host firewall is
    all there is, whether LOHA runs or not. Each test ends by removing the table
    and showing that what it dropped then gets through.
    """

    def setUp(self):
        self.gateway = Gateway(self)
        self.gateway.enable_ipv6()
        self.topology = self.gateway.topology
        self.client, self.backend = self.gateway.client, self.gateway.backend

    def load(self, heading):
        self.topology.apply_ruleset(self.gateway.loha, manual_example(heading).replace('"eth0"', f'"{self.gateway.wan_if}"'))

    def remove(self):
        self.topology.apply_ruleset(self.gateway.loha, "delete table inet host_firewall\n")

    def assert_connects(self, source, address, port, host, seen):
        server = self.topology.serve(host, port, "::")
        self.assertEqual(self.topology.connect(source, address, port), "echo:ping")
        self.assertEqual(collect(server), seen)

    def assert_dropped(self, source, address, port, host):
        server = self.topology.serve(host, port, "::")
        result = self.topology.connect(source, address, port)
        self.assertTrue(result.startswith("failed: "), result)
        self.assertEqual(collect(server), "none")

    def test_the_fallback_drops_new_ipv6_connections_from_the_external_side(self):
        self.load("Host Firewall Fallback When LOHA Is Stopped")
        # An internal host's own connection out, and the replies to it, pass.
        self.assert_connects(self.backend, CLIENT_IP6, OUTBOUND, self.client, BACKEND_IP6)
        self.assert_dropped(self.client, BACKEND_IP6, PUBLISHED_TCP, self.backend)
        self.remove()
        self.assert_connects(self.client, BACKEND_IP6, PUBLISHED_TCP, self.backend, CLIENT_IP6)

    def test_the_ipv6_example_accepts_only_the_listed_address_protocol_and_port(self):
        lan_host = self.gateway.lan_host()
        self.gateway.add_ipv6(lan_host, LAN_HOST_IP6, LAN_GATEWAY6)
        self.load(IPV6_EXAMPLE)
        self.assert_connects(self.client, BACKEND_IP6, PUBLISHED_TCP, self.backend, CLIENT_IP6)
        sink = self.topology.udp_sink(self.backend, PUBLISHED_UDP, "::")
        self.topology.udp_send(self.client, BACKEND_IP6, PUBLISHED_UDP, DATAGRAMS)
        self.assertEqual(collect(sink), str(DATAGRAMS))
        # Another port of the listed address, and the listed port of another address.
        self.assert_dropped(self.client, BACKEND_IP6, UNPUBLISHED_TCP, self.backend)
        self.assert_dropped(self.client, LAN_HOST_IP6, PUBLISHED_TCP, lan_host)
        self.assert_connects(self.backend, CLIENT_IP6, OUTBOUND, self.client, BACKEND_IP6)
        self.remove()
        self.assert_connects(self.client, BACKEND_IP6, UNPUBLISHED_TCP, self.backend, CLIENT_IP6)
        self.assert_connects(self.client, LAN_HOST_IP6, PUBLISHED_TCP, lan_host, CLIENT_IP6)

    def test_packet_too_big_about_an_established_connection_reaches_the_internal_host(self):
        # A router on the external side reports that a segment the backend sent did not fit.
        router = self.gateway.wan_host("router")
        self.gateway.add_ipv6(router, WAN_HOST_IP6, WAN_GATEWAY6)
        self.load(IPV6_EXAMPLE)
        server = self.topology.serve(self.client, OUTBOUND, "::")
        session = self.topology.session(self.backend, CLIENT_IP6, OUTBOUND)
        self.assertEqual(session.send("ping"), "echo:ping")

        def packet_too_big(sport):
            watch = self.topology.watch_packet_too_big(self.backend)
            self.topology.send_packet_too_big(router, BACKEND_IP6, sport, CLIENT_IP6, OUTBOUND, PATH_MTU)
            return collect(watch)

        self.assertEqual(packet_too_big(local_port(self.backend, OUTBOUND)), str(PATH_MTU))
        # Closed before the wait below: the server gives up on a connection idle for WAIT seconds.
        session.close()
        self.assertEqual(collect(server), BACKEND_IP6)
        # About no connection conntrack knows: not related, so the last rule drops it.
        self.assertEqual(packet_too_big(UNUSED_PORT), "none")
        self.remove()
        self.assertEqual(packet_too_big(UNUSED_PORT), str(PATH_MTU))

    def test_a_bridged_guest_meets_the_table_only_when_bridged_ipv6_is_passed_to_the_ip_hooks(self):
        """A guest on the external bridge, with the example's accept rule naming its address.

        With br_netfilter loaded, bridge-nf-call-ip6tables (per namespace) passes bridged IPv6 to
        the IPv6 hooks, the forward hook included, with the bridge as the input interface. The
        expectation is that the table then sees bridged traffic as coming in on the external
        interface: neighbor discovery (untracked) and new connections either way are dropped,
        and only the accept rule's port gets through once neighbor discovery is out of the way.
        With it off, bridged traffic never reaches the table."""
        self.topology.load_module("br_netfilter")
        guest = self.gateway.wan_host("guest")
        self.gateway.add_ipv6(guest, BRIDGED_GUEST_IP6, WAN_GATEWAY6)
        self.topology.apply_ruleset(self.gateway.loha, manual_example(IPV6_EXAMPLE).replace(BACKEND_IP6, BRIDGED_GUEST_IP6)
                                    .replace('"eth0"', f'"{self.gateway.wan_if}"'))
        ends = ((self.client, CLIENT_IP6, guest), (guest, BRIDGED_GUEST_IP6, self.client))
        observed = {}
        for call in ("0", "1"):
            self.topology.sysctl(self.gateway.loha, {"bridge-nf-call-ip6tables": call}, family="bridge")
            for host, _, _ in ends:
                self.topology.ip(host, "-6", "neigh", "flush", "all")
            observed[call, "published port, neighbor discovery on"] = self.topology.outcome(self.client, BRIDGED_GUEST_IP6, PUBLISHED_TCP, guest)
            # Fixed neighbor entries take neighbor discovery out, leaving the table's verdict on the connection.
            for host, address, peer in ends:
                self.topology.neighbor(peer, self.gateway.links[peer], address, self.topology.lladdr(host, self.gateway.links[host]))
            observed[call, "published port"] = self.topology.outcome(self.client, BRIDGED_GUEST_IP6, PUBLISHED_TCP, guest)
            observed[call, "unpublished port"] = self.topology.outcome(self.client, BRIDGED_GUEST_IP6, UNPUBLISHED_TCP, guest)
            observed[call, "the guest's own connection out"] = self.topology.outcome(guest, CLIENT_IP6, OUTBOUND, self.client)
            for _, address, peer in ends:
                self.topology.neighbor(peer, self.gateway.links[peer], address, None)
        self.assertEqual({
            ("0", "published port, neighbor discovery on"): "connects",
            ("0", "published port"): "connects",
            ("0", "unpublished port"): "connects",
            ("0", "the guest's own connection out"): "connects",
            ("1", "published port, neighbor discovery on"): "dropped",
            ("1", "published port"): "connects",
            ("1", "unpublished port"): "dropped",
            ("1", "the guest's own connection out"): "dropped",
        }, observed)


def local_port(netns, peer_port):
    """The local port of the namespace's one established IPv6 TCP connection to peer_port."""
    listing = subprocess.run(["ip", "netns", "exec", netns, "ss", "-Htn6", "state", "established"],
                             check=True, capture_output=True, text=True, timeout=30).stdout
    ports = [int(fields[2].rpartition(":")[2]) for fields in map(str.split, listing.splitlines())
             if fields[3].rpartition(":")[2] == str(peer_port)]
    if len(ports) != 1:
        raise AssertionError(f"expected one connection to port {peer_port}:\n{listing}")
    return ports[0]


if __name__ == "__main__":
    unittest.main()
