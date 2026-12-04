import unittest

from gateway import (
    CLIENT_IP,
    LAN_HOST_IP,
    LISTEN_IP,
    SECOND_LISTEN_IP,
    WAN_HOST_IP,
    Gateway,
    dnat_chain,
    rules,
)
from harness import collect

REMOVED = "tcp\t8080-8081\tVM_BACKEND\t80-81"
KEPT = "tcp\t9090\tVM_BACKEND\t90"
# The backend port is the external one, so egress NAT that keeps the source
# port gives the backend's packets the address and port the client talks to.
SAME_PORT = "tcp\t8090\tVM_BACKEND\t8090"
BOTH = f"{LISTEN_IP},{SECOND_LISTEN_IP}"
DYNAMIC = "dynamic"
# The wanhost's connections in conntrack zone 1.
ZONES = (
    "    chain z {\n        type filter hook prerouting priority -300; policy accept;\n"
    f"        ip saddr {WAN_HOST_IP} ct zone set 1\n        ip daddr {WAN_HOST_IP} ct zone set 1\n    }}\n"
)
# Another software's DNAT on the same listen address and port, to another target.
THIRD = dnat_chain("prerouting", -140, f"ip saddr {WAN_HOST_IP} ip daddr {LISTEN_IP} tcp dport 8080 dnat to {LAN_HOST_IP}:80")


class DropConnectionsTests(unittest.TestCase):
    """`--drop-connections`: only LOHA's revoked entries go.

    The wanhost's connections sit in conntrack zone 1, so a delete that dropped
    the zone would miss them.
    """

    def setUp(self):
        self.gateway = Gateway(self)
        self.topology = self.gateway.topology
        self.client, self.backend = self.gateway.client, self.gateway.backend
        self.wan_host = self.gateway.wan_host()
        self.lan_host = self.gateway.lan_host()
        self.gateway.add_listen_ip()

    def session(self, host, address, port, server_host, server_port):
        self.topology.serve(server_host, server_port)
        session = self.topology.session(host, address, port)
        self.assertEqual(session.send("ping"), "echo:ping")
        return session

    def test_only_connections_of_removed_mappings_are_dropped(self):
        self.gateway.load(rules(REMOVED, KEPT), LISTEN_IPS=BOTH)
        self.gateway.third_party("other", ZONES + THIRD)
        removed = self.session(self.client, LISTEN_IP, 8080, self.backend, 80)
        removed_in_zone = self.session(self.wan_host, SECOND_LISTEN_IP, 8081, self.backend, 81)
        kept = self.session(self.client, LISTEN_IP, 9090, self.backend, 90)
        others = self.session(self.wan_host, LISTEN_IP, 8080, self.lan_host, 80)

        result = self.gateway.drop_reload(rules(KEPT), LISTEN_IPS=BOTH)
        self.assertEqual(
            {"ok": True, "committed": True, "revoked_mappings": 4, "matched": 2, "deleted": 2}, result
        )
        self.assertEqual(removed.send("again"), "")
        self.assertEqual(removed_in_zone.send("again"), "")
        self.assertEqual(kept.send("again"), "echo:again")
        self.assertEqual(others.send("again"), "echo:again")

    def test_connections_on_an_address_taken_out_of_listen_ips_are_dropped(self):
        self.gateway.load(rules(REMOVED), LISTEN_IPS=BOTH)
        stays = self.session(self.client, LISTEN_IP, 8080, self.backend, 80)
        goes = self.session(self.client, SECOND_LISTEN_IP, 8081, self.backend, 81)
        # The rules are unchanged; only the listen addresses shrink.
        result = self.gateway.drop_reload(rules(REMOVED), LISTEN_IPS=LISTEN_IP)
        self.assertEqual(
            {"ok": True, "committed": True, "revoked_mappings": 2, "matched": 1, "deleted": 1}, result
        )
        self.assertEqual(goes.send("again"), "")
        self.assertEqual(stays.send("again"), "echo:again")

    def test_dynamic_to_dynamic_drops_the_removed_mappings_on_every_address(self):
        self.gateway.load(rules(REMOVED, KEPT), LISTEN_IPS=DYNAMIC)
        self.gateway.third_party("other", ZONES + THIRD)
        removed = self.session(self.client, LISTEN_IP, 8080, self.backend, 80)
        removed_in_zone = self.session(self.wan_host, SECOND_LISTEN_IP, 8081, self.backend, 81)
        kept = self.session(self.client, LISTEN_IP, 9090, self.backend, 90)
        others = self.session(self.wan_host, LISTEN_IP, 8080, self.lan_host, 80)

        result = self.gateway.drop_reload(rules(KEPT), LISTEN_IPS=DYNAMIC)
        self.assertEqual(
            {"ok": True, "committed": True, "revoked_mappings": 2, "matched": 2, "deleted": 2}, result
        )
        self.assertEqual(removed.send("again"), "")
        self.assertEqual(removed_in_zone.send("again"), "")
        self.assertEqual(kept.send("again"), "echo:again")
        self.assertEqual(others.send("again"), "echo:again")

    def test_fixed_to_dynamic_with_the_same_mappings_drops_nothing(self):
        self.gateway.load(rules(REMOVED), LISTEN_IPS=BOTH)
        first = self.session(self.client, LISTEN_IP, 8080, self.backend, 80)
        second = self.session(self.client, SECOND_LISTEN_IP, 8081, self.backend, 81)

        result = self.gateway.drop_reload(rules(REMOVED), LISTEN_IPS=DYNAMIC)
        self.assertEqual(
            {"ok": True, "committed": True, "revoked_mappings": 0, "matched": 0, "deleted": 0}, result
        )
        self.assertEqual(first.send("again"), "echo:again")
        self.assertEqual(second.send("again"), "echo:again")

    def test_dynamic_to_fixed_drops_the_connections_to_addresses_left_out(self):
        self.gateway.load(rules(REMOVED), LISTEN_IPS=DYNAMIC)
        stays = self.session(self.client, LISTEN_IP, 8080, self.backend, 80)
        goes = self.session(self.client, SECOND_LISTEN_IP, 8081, self.backend, 81)

        # Both mappings lose an address, but only the connection to that address goes.
        result = self.gateway.drop_reload(rules(REMOVED), LISTEN_IPS=LISTEN_IP)
        self.assertEqual(
            {"ok": True, "committed": True, "revoked_mappings": 2, "matched": 1, "deleted": 1}, result
        )
        self.assertEqual(goes.send("again"), "")
        self.assertEqual(stays.send("again"), "echo:again")

    def test_a_server_that_talks_first_is_not_joined_to_the_client_again_by_egress_nat(self):
        # After the delete the backend's next segment is the first to arrive.
        # Loose tracking would open a new entry for it mid-stream, and egress
        # SNAT to the listen address with the source port kept would make it
        # the client's connection again.
        self.gateway.load(rules(SAME_PORT, KEPT), ENABLE_EGRESS_SNAT="on")
        pushed = self.topology.push_session(self.backend, 8090, self.client, LISTEN_IP, 8090)
        self.assertEqual(pushed.send("next"), "data")

        result = self.gateway.drop_reload(rules(KEPT), ENABLE_EGRESS_SNAT="on")
        self.assertEqual(
            {"ok": True, "committed": True, "revoked_mappings": 1, "matched": 1, "deleted": 1}, result
        )
        self.assertIn(pushed.send("next"), ("silent", "closed"))
        # Connections the backend opens still leave with the listen address.
        server = self.topology.serve(self.client, 7000)
        self.assertEqual(self.topology.connect(self.backend, CLIENT_IP, 7000), "echo:ping")
        self.assertEqual(collect(server), LISTEN_IP)

    def test_a_failed_probe_refuses_before_anything_is_committed(self):
        self.gateway.load(rules(REMOVED), LISTEN_IPS=BOTH)
        before = self.topology.list_table(self.gateway.loha, "loha_port_forwarder")
        result = self.gateway.drop_reload(rules(KEPT), without_net_admin=True, LISTEN_IPS=BOTH)
        self.assertEqual(
            {"ok": False, "code": "conntrack_unavailable", "committed": False,
             "details": {"committed": False, "errors": {"EPERM": 1}}},
            result,
        )
        self.assertEqual(before, self.topology.list_table(self.gateway.loha, "loha_port_forwarder"))


if __name__ == "__main__":
    unittest.main()
