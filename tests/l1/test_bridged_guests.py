import json
import subprocess
import unittest

from gateway import CLIENT_IP, LISTEN_IP, Gateway, manual_example, rules
from loha.doctor_coexistence import coexistence_doctor_results
from loha.rules import parse_rules_text
from loha.system import SubprocessSystemAdapter

# A guest bridged to the external bridge, with an address of the external segment that is in
# no private range, so the default protection mode does not protect it.
BRIDGED_GUEST_IP = "198.51.100.20"
GUEST_PORT, OUTBOUND = 8443, 81
MAPPING = rules("tcp\t8080\tVM_BACKEND\t80")


class BridgedGuestTests(unittest.TestCase):
    """A guest and an external host on the gateway's external bridge, over IPv4.

    With br_netfilter loaded, bridge-nf-call-iptables (per namespace) passes bridged IPv4 to
    the IPv4 hooks, the forward hook included, with the bridge itself as the input and output
    interface. The expectation is that a rule dropping what comes in on the external interface
    then drops new connections between the guest and the external side, in both directions.
    ARP is not IP and never meets these hooks, so the guest's address still resolves. With the
    setting off, bridged traffic never reaches any IP table.
    """

    def setUp(self):
        self.gateway = Gateway(self)
        self.topology = self.gateway.topology
        self.client = self.gateway.client
        self.topology.load_module("br_netfilter")
        self.guest = self.gateway.wan_host("guest", BRIDGED_GUEST_IP)

    def observe(self):
        """What happens between the external host and the guest, with the setting off and on."""
        observed = {}
        for call in ("0", "1"):
            self.topology.sysctl(self.gateway.loha, {"bridge-nf-call-iptables": call}, family="bridge")
            for host in (self.client, self.guest):
                self.topology.ip(host, "-4", "neigh", "flush", "all")
            observed[call, "external host to the guest"] = self.topology.outcome(
                self.client, BRIDGED_GUEST_IP, GUEST_PORT, self.guest)
            observed[call, "ARP for the guest"] = self.resolved(self.client, BRIDGED_GUEST_IP)
            observed[call, "the guest's own connection out"] = self.topology.outcome(
                self.guest, CLIENT_IP, OUTBOUND, self.client)
        return observed

    def resolved(self, netns, address):
        """Whether the host has a link-layer address for address."""
        listing = subprocess.run(["ip", "-n", netns, "-j", "neigh", "show", address],
                                 check=True, capture_output=True, text=True, timeout=30).stdout
        return "resolved" if any("lladdr" in entry for entry in json.loads(listing)) else "unresolved"

    def test_the_fallback_drops_bridged_guests_only_when_bridged_ipv4_is_passed_to_the_ip_hooks(self):
        self.topology.apply_ruleset(self.gateway.loha, manual_example("Host Firewall Fallback When LOHA Is Stopped")
                                    .replace('"eth0"', f'"{self.gateway.wan_if}"'))
        self.assertEqual({
            ("0", "external host to the guest"): "connects",
            ("0", "ARP for the guest"): "resolved",
            ("0", "the guest's own connection out"): "connects",
            ("1", "external host to the guest"): "dropped",
            ("1", "ARP for the guest"): "resolved",
            ("1", "the guest's own connection out"): "dropped",
        }, self.observe())

    def test_strict_mode_drops_bridged_guests_when_bridged_ipv4_is_passed_to_the_ip_hooks(self):
        # The default mode drops only traffic to protected destinations, which the guest is not.
        observed = {}
        for mode in ("both", "all"):
            self.gateway.load(MAPPING, PROTECTION_MODE=mode)
            observed.update({(mode, *key): value for key, value in self.observe().items()})
        unaffected = {"external host to the guest": "connects", "ARP for the guest": "resolved",
                      "the guest's own connection out": "connects"}
        cut_off = {"external host to the guest": "dropped", "ARP for the guest": "resolved",
                   "the guest's own connection out": "dropped"}
        self.assertEqual({
            **{("both", call, what): value for call in ("0", "1") for what, value in unaffected.items()},
            **{("all", "0", what): value for what, value in unaffected.items()},
            **{("all", "1", what): value for what, value in cut_off.items()},
        }, observed)

    def doctor_bridge(self, *, strict):
        """The keys of doctor's bridge check, read from the LOHA namespace, whose external interface is the bridge."""
        netns = self.gateway.loha

        class InNamespace(SubprocessSystemAdapter):
            def run(self, argv, **kwargs):
                return super().run(["ip", "netns", "exec", netns, *argv], **kwargs)

        config = {"EXTERNAL_IFS": self.gateway.wan_if, "LISTEN_IPS": LISTEN_IP}
        results = coexistence_doctor_results(config, parse_rules_text(MAPPING), InNamespace(), strict=strict)
        return [result.summary_key for result in results if result.summary_key.startswith("doctor.bridge.")]

    def test_doctor_warns_exactly_when_bridged_guests_are_cut_off(self):
        observed = {}
        for mode, fallback in (("all", False), ("both", False), ("both", True)):
            self.gateway.load(MAPPING, PROTECTION_MODE=mode)
            if fallback:
                self.topology.apply_ruleset(self.gateway.loha, manual_example("Host Firewall Fallback When LOHA Is Stopped")
                                            .replace('"eth0"', f'"{self.gateway.wan_if}"'))
            for call in ("0", "1"):
                self.topology.sysctl(self.gateway.loha, {"bridge-nf-call-iptables": call}, family="bridge")
                observed[mode, fallback, call] = self.doctor_bridge(strict=mode == "all")
        self.assertEqual({
            **{(mode, fallback, "0"): ["doctor.bridge.not_passed"]
               for mode, fallback in (("all", False), ("both", False), ("both", True))},
            ("all", False, "1"): ["doctor.bridge.strict"],
            ("both", False, "1"): ["doctor.bridge.not_cut"],
            ("both", True, "1"): ["doctor.bridge.fallback"],
        }, observed)


if __name__ == "__main__":
    unittest.main()
