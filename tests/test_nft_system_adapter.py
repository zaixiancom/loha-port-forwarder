import json
import os
import signal
import subprocess
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from loha.exceptions import ApplyError, CommandTimeoutError
from loha.locks import control_lock
from loha.models import Paths
from loha.nft_semantics import parse_nft_table_document
from loha.system import (
    COMMAND_TIMEOUT_SECONDS,
    STATUS_OBSERVATION_TIMEOUT_SECONDS,
    UNBOUNDED,
    SubprocessSystemAdapter,
)
from nft_fixtures import nft_table_document
from runtime_helpers import HANGING_COMMAND, started_processes


FAMILY = "ip"
TABLE = "loha_port_forwarder"


class _Process:
    """Stands in for a started command: ``reply`` is its CompletedProcess, or what communicate raises."""

    def __init__(self, recorder, argv, reply):
        self.recorder, self.reply, self.returncode = recorder, reply, None
        self.stdin = self.stdout = self.stderr = None
        self.killed = False
        recorder.argv = argv

    def communicate(self, input=None, timeout=None):
        if self.killed:
            if self.recorder.unkillable:
                raise subprocess.TimeoutExpired(self.recorder.argv, timeout)
            return "", ""
        self.recorder.input, self.recorder.timeout = input, timeout
        if isinstance(self.reply, BaseException):
            raise self.reply
        self.returncode = self.reply.returncode
        return self.reply.stdout, self.reply.stderr

    def kill(self):
        self.killed = self.recorder.killed = True


class _Recorder:
    argv = input = timeout = None
    killed = False

    def __init__(self, unkillable):
        self.unkillable = unkillable


@contextmanager
def command(reply, *, unkillable=False):
    """Run every command the adapter starts as ``reply``; yield what the last one was started with."""
    recorder = _Recorder(unkillable)
    with patch("loha.system.subprocess.Popen", side_effect=lambda argv, **_kw: _Process(recorder, argv, reply)):
        yield recorder




class NftSystemAdapterTests(unittest.TestCase):
    def test_table_listing_returns_semantic_document_and_bounds_the_command(self):
        output = nft_table_document()
        completed = subprocess.CompletedProcess([], 0, output, "")
        adapter = SubprocessSystemAdapter()
        with patch.object(adapter, "command_exists", return_value=True), command(completed) as run:
            document = adapter.nft_table_listing(FAMILY, TABLE)

        snapshot = parse_nft_table_document(document, FAMILY, TABLE)
        self.assertEqual(FAMILY, snapshot.family)
        self.assertEqual(TABLE, snapshot.table)
        self.assertEqual(10.0, run.timeout)

    def test_listener_scan_reads_the_ipv4_address_each_socket_receives_on(self):
        # Lines as iproute2 6.19 prints them, with the IPV6_V6ONLY that ss -e showed for each.
        output = (
            "tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*\n"
            "tcp LISTEN 0 4096 [::]:22 [::]:*\n"  # v6only:1
            "udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*\n"
            "udp UNCONN 0 0 [::1]:323 [::]:*\n"
            "tcp LISTEN 0 1 *:47801 *:*\n"  # v6only:0
            "udp UNCONN 0 0 [::ffff:127.0.0.1]:47803 *:*\n"
            "tcp LISTEN 0 1 0.0.0.0%lo:47804 0.0.0.0:*\n"
            "tcp LISTEN 0 1 *%lo:47805 *:*\n"
            "tcp LISTEN 0 1 203.0.113.10:443 0.0.0.0:*\n"
            # Older ss writes IPv6 without brackets and cannot tell the IPv6-only wildcard apart.
            "tcp LISTEN 0 128 :::2222 :::*\n"
            "udp UNCONN 0 0 ::1:324 :::*\n"
            # What cannot be read counts as every address.
            "tcp LISTEN 0 1 some-host:7000 0.0.0.0:*\n"
            "tcp LISTEN 0 1 [not-v6]:7001 0.0.0.0:*\n"
            # A scope is cut whether it follows the brackets or sits inside them.
            "udp UNCONN 0 0 [::1]%lo:7002 [::]:*\n"
            "udp UNCONN 0 0 [fe80::1%eth0]:7003 [::]:*\n"
            "tcp LISTEN 0 1 [::ffff:192.0.2.9%eth0]:7004 *:*\n"
            "tcp LISTEN 0 4096 0.0.0.0:\u00b2 0.0.0.0:*\n"
            "udp UNCONN 0 0 0.0.0.0:\u0665\u0663 0.0.0.0:*\n"
        )
        adapter = SubprocessSystemAdapter()
        with patch.object(adapter, "command_exists", return_value=True), command(subprocess.CompletedProcess([], 0, output, "")):
            listeners = adapter.scan_listeners()
        self.assertEqual(
            {
                ("tcp", 22, "0.0.0.0"), ("udp", 53, "127.0.0.53"), ("tcp", 47801, "0.0.0.0"),
                ("udp", 47803, "127.0.0.1"), ("tcp", 47804, "0.0.0.0"), ("tcp", 47805, "0.0.0.0"),
                ("tcp", 443, "203.0.113.10"), ("tcp", 2222, "0.0.0.0"), ("tcp", 7000, "0.0.0.0"),
                ("tcp", 7001, "0.0.0.0"), ("tcp", 7004, "192.0.2.9"),
            },
            listeners,
        )

    def test_listener_scan_asks_for_ports_only_and_is_bounded(self):
        adapter = SubprocessSystemAdapter()
        with patch.object(adapter, "command_exists", return_value=True), command(subprocess.CompletedProcess([], 0, "", "")) as run:
            adapter.scan_listeners()
        self.assertEqual(["ss", "-Hlntu"], run.argv)
        self.assertEqual(10.0, run.timeout)
        with patch.object(adapter, "command_exists", return_value=True), command(subprocess.TimeoutExpired(["ss"], 10.0)):
            self.assertIsNone(adapter.scan_listeners())

    def test_sysctl_readback_is_bounded_and_timeout_propagates(self):
        timeout = subprocess.TimeoutExpired(["sysctl", "-n"], STATUS_OBSERVATION_TIMEOUT_SECONDS)
        adapter = SubprocessSystemAdapter()
        with patch.object(adapter, "command_exists", return_value=True), command(timeout) as run:
            with self.assertRaises(CommandTimeoutError):
                adapter.read_sysctl_value(
                    "net.ipv4.ip_forward",
                    timeout_seconds=STATUS_OBSERVATION_TIMEOUT_SECONDS,
                )

        self.assertEqual(STATUS_OBSERVATION_TIMEOUT_SECONDS, run.timeout)

    def test_missing_table_is_distinct_from_unknown_command_failure(self):
        absent = subprocess.CompletedProcess([], 1, "", "Error: No such file or directory")
        adapter = SubprocessSystemAdapter()
        with patch.object(adapter, "command_exists", return_value=True), command(absent):
            self.assertIsNone(adapter.nft_table_listing(FAMILY, TABLE))

        unknown = subprocess.CompletedProcess([], 1, "", "Operation not permitted")
        with patch.object(adapter, "command_exists", return_value=True), command(unknown):
            with self.assertRaisesRegex(ApplyError, "Operation not permitted"):
                adapter.nft_table_listing(FAMILY, TABLE)

    def test_full_apply_evidence_uses_native_echo_and_returns_canonical_text(self):
        output = "add table ip loha_port_forwarder\n"
        input_ruleset = "table ip loha_port_forwarder { }\n"
        completed = subprocess.CompletedProcess([], 0, output, "")
        adapter = SubprocessSystemAdapter()
        with patch.object(adapter, "command_exists", return_value=True), command(completed) as run:
            evidence = adapter.nft_apply_with_evidence(input_ruleset)

        self.assertEqual(output, evidence)
        self.assertEqual(["nft", "--echo", "-f", "-"], run.argv)
        self.assertEqual(input_ruleset, run.input)

    def test_full_apply_requires_nonempty_native_echo(self):
        completed = subprocess.CompletedProcess([], 0, "", "")
        adapter = SubprocessSystemAdapter()
        with patch.object(adapter, "command_exists", return_value=True), command(completed):
            with self.assertRaisesRegex(ApplyError, "no command echo"):
                adapter.nft_apply_with_evidence("table ip loha_port_forwarder { }\n")

    def test_full_apply_evidence_timeout_fails_closed(self):
        timeout = subprocess.TimeoutExpired(["nft", "--echo", "-f", "-"], 30.0)
        adapter = SubprocessSystemAdapter()
        with patch.object(adapter, "command_exists", return_value=True), command(timeout):
            with self.assertRaisesRegex(ApplyError, "timed out"):
                adapter.nft_apply_with_evidence("table ip loha_port_forwarder { }")

    def test_apply_and_check_time_out_like_the_full_apply(self):
        ruleset = "table ip loha_port_forwarder { }\n"
        timeout = subprocess.TimeoutExpired(["nft", "-f", "-"], 30.0)
        adapter = SubprocessSystemAdapter()
        with patch.object(adapter, "command_exists", return_value=True), command(timeout) as run:
            with self.assertRaisesRegex(CommandTimeoutError, "^nft --echo -f timed out after 30 seconds and was killed$"):
                adapter.nft_apply_with_evidence(ruleset)
            self.assertEqual(30.0, run.timeout)
            for check_only, shown in ((False, "nft -f -"), (True, "nft -c -f")):
                with self.subTest(check_only=check_only):
                    with self.assertRaisesRegex(CommandTimeoutError, f"^{shown} timed out after 30 seconds and was killed$"):
                        adapter.nft_apply(ruleset, check_only=check_only)
                    self.assertEqual(30.0, run.timeout)

    def test_observation_timeout_fails_closed(self):
        timeout = subprocess.TimeoutExpired(["nft", "--json", "list", "table"], 10.0)
        adapter = SubprocessSystemAdapter()
        with patch.object(adapter, "command_exists", return_value=True), command(timeout):
            with self.assertRaisesRegex(ApplyError, "timed out"):
                adapter.nft_table_listing(FAMILY, TABLE)

    def test_table_presence_timeout_fails_closed(self):
        timeout = subprocess.TimeoutExpired(["nft", "list", "table"], 10.0)
        adapter = SubprocessSystemAdapter()
        with patch.object(adapter, "command_exists", return_value=True), command(timeout):
            with self.assertRaisesRegex(ApplyError, "timed out"):
                adapter.nft_table_presence(FAMILY, TABLE)

    def test_destroy_capability_timeout_fails_closed(self):
        timeout = subprocess.TimeoutExpired(["nft", "-c", "-f", "-"], 10.0)
        adapter = SubprocessSystemAdapter()
        with patch.object(adapter, "command_exists", return_value=True), command(timeout) as run:
            with self.assertRaisesRegex(ApplyError, "timed out"):
                adapter.nft_supports_destroy(family=FAMILY, table=TABLE)
        self.assertEqual(10.0, run.timeout)


class IpSystemAdapterTests(unittest.TestCase):
    """The adapter reads links, addresses and routes from the JSON output of ip -j."""

    LINKS = [
        {"ifindex": 1, "ifname": "lo"},
        {"ifindex": 2, "ifname": "eth0"},
        {"ifindex": 3, "ifname": "eth0.10", "link": "eth0"},  # shown as eth0.10@eth0
        {"ifindex": 4, "ifname": "veth0", "link_index": 5, "link_netnsid": 0},  # shown as veth0@if5
        {"ifindex": 2, "ifname": "eth0"},
    ]
    ADDRESSES = [{"ifname": "eth1", "addr_info": [
        {"family": "inet", "local": "192.168.10.1", "prefixlen": 24, "scope": "global"},
        {"family": "inet", "local": "192.168.10.7", "prefixlen": 24, "scope": "global", "dynamic": True},
        {"family": "inet", "local": "10.0.0.1", "address": "10.0.0.2", "prefixlen": 32, "scope": "global"},
        # The peer's prefix: "inet 10.0.1.1 peer 192.0.2.1/24".
        {"family": "inet", "local": "10.0.1.1", "address": "192.0.2.1", "prefixlen": 24, "scope": "global"},
    ]}, {}]  # older iproute2 lists {} for a link without a matching address

    def _read(self, method, output, *args, returncode=0):
        adapter = SubprocessSystemAdapter()
        completed = subprocess.CompletedProcess([], returncode, output, "")
        with patch.object(adapter, "command_exists", return_value=True), command(completed) as run:
            value = getattr(adapter, method)(*args)
        self.assertEqual("-j", run.argv[1])
        return value

    def test_links_are_bare_names_in_order_without_repeats(self):
        self.assertEqual(("lo", "eth0", "eth0.10", "veth0"), self._read("list_interfaces", json.dumps(self.LINKS)))

    def test_addresses_are_this_hosts_own_on_a_point_to_point_link_too(self):
        # The text output reads "inet 10.0.0.1 peer 10.0.0.2/32": splitting it gave "10.0.0.1 peer 10.0.0.2".
        self.assertEqual(
            ("192.168.10.1", "192.168.10.7", "10.0.0.1", "10.0.1.1"), self._read("global_ipv4s", json.dumps(self.ADDRESSES), "eth1")
        )

    def test_networks_are_deduplicated_in_order(self):
        self.assertEqual(
            ("192.168.10.0/24", "10.0.0.1/32", "10.0.1.1/32"), self._read("ipv4_networks", json.dumps(self.ADDRESSES), "eth1")
        )

    def test_default_route_devices_include_those_of_a_multipath_route(self):
        routes = [
            {"dst": "default", "gateway": "203.0.113.1", "dev": "eth0"},
            {"dst": "default", "nexthops": [{"gateway": "198.51.100.1", "dev": "eth2"}, {"dev": "eth3"}, {"dev": "eth0"}]},
            {"type": "unreachable", "dst": "default"},
        ]
        self.assertEqual(("eth0", "eth2", "eth3"), self._read("default_ipv4_ifaces", json.dumps(routes)))

    def test_local_networks_are_the_local_routing_table_s_and_a_failed_read_is_no_answer(self):
        routes = [
            {"type": "local", "dst": "127.0.0.0/8", "dev": "lo", "scope": "host"},
            {"type": "local", "dst": "203.0.113.10", "dev": "eth0", "scope": "host"},
            {"type": "local", "dst": "198.51.100.0/24", "dev": "lo", "scope": "host"},
        ]
        self.assertEqual(
            ("127.0.0.0/8", "203.0.113.10", "198.51.100.0/24"), self._read("local_ipv4_networks", json.dumps(routes))
        )
        # The table always holds loopback: nothing listed, or ip failing, is not "no local address".
        for output, returncode in (("[]", 0), ("", 0), ("", 1)):
            with self.subTest(output=output, returncode=returncode):
                with self.assertRaisesRegex(ApplyError, "cannot read the local routing table"):
                    self._read("local_ipv4_networks", output, returncode=returncode)

    def test_a_failed_listing_is_empty_and_unexpected_output_fails(self):
        self.assertEqual((), self._read("ipv4_networks", "", "eth9", returncode=1))
        for output in ("2: eth0: <BROADCAST,UP> mtu 1500", '{"ifname": "eth0"}'):
            with self.assertRaisesRegex(ApplyError, "unexpected output from ip -j"):
                self._read("list_interfaces", output)

    def test_output_that_cannot_be_decoded_is_a_failed_command(self):
        adapter = SubprocessSystemAdapter()
        undecodable = UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")
        with patch.object(adapter, "command_exists", return_value=True), command(undecodable):
            with self.assertRaisesRegex(ApplyError, "^ip printed output that cannot be decoded"):
                adapter.list_interfaces()

    def test_a_missing_ip_command_is_reported(self):
        adapter = SubprocessSystemAdapter()
        with patch.object(adapter, "command_exists", return_value=False):
            with self.assertRaisesRegex(ApplyError, "Missing 'ip' command; cannot list interfaces"):
                adapter.list_interfaces()


class CommandLimitTests(unittest.TestCase):
    """Every command the adapter runs has a time limit; one that runs past it is killed and fails."""

    def setUp(self):
        self.adapter = SubprocessSystemAdapter()

    def test_a_command_without_a_limit_of_its_own_gets_the_default(self):
        with command(subprocess.CompletedProcess([], 0, "1\n", "")) as run:
            self.adapter.run(["sysctl", "-w", "net.ipv4.ip_forward=1"], check=False)
        self.assertEqual(COMMAND_TIMEOUT_SECONDS, run.timeout)
        with patch.object(self.adapter, "command_exists", return_value=True), command(
            subprocess.CompletedProcess([], 0, "[]\n", "")
        ) as run:
            self.adapter.read_sysctl_value("net.ipv4.ip_forward")
            self.assertEqual(COMMAND_TIMEOUT_SECONDS, run.timeout)
            self.adapter.list_interfaces()
            self.assertEqual(COMMAND_TIMEOUT_SECONDS, run.timeout)

    def test_a_command_past_its_limit_is_killed_even_when_it_does_not_exit(self):
        for unkillable in (False, True):
            with self.subTest(unkillable=unkillable), command(_timeout(), unkillable=unkillable) as run:
                with self.assertRaisesRegex(
                    CommandTimeoutError, "^sysctl -p /etc/sysctl.d/x.conf timed out after 30 seconds and was killed$"
                ):
                    self.adapter.run(["sysctl", "-p", "/etc/sysctl.d/x.conf"], check=False)
                self.assertTrue(run.killed)

    def test_a_real_command_past_its_limit_is_killed(self):
        with started_processes() as processes, self.assertRaises(CommandTimeoutError):
            self.adapter.run(HANGING_COMMAND, timeout_seconds=0.5)
        # Killed, and reaped before the command failed.
        self.assertEqual([-signal.SIGKILL], [process.returncode for process in processes])

    def test_a_command_without_a_time_limit_is_refused_under_the_control_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "etc").mkdir(mode=0o755)
            paths = Paths(owner_uid=os.getuid(), etc_dir=root / "etc" / "loha", run_dir=root / "run")
            with command(subprocess.CompletedProcess([], 0, "", "")) as run:
                with control_lock(paths):
                    with self.assertRaisesRegex(RuntimeError, "without a time limit under the control lock"):
                        self.adapter.run(["systemctl", "reload", "loha.service"], timeout_seconds=UNBOUNDED)
                self.assertIsNone(run.argv)
                self.adapter.run(["systemctl", "reload", "loha.service"], timeout_seconds=UNBOUNDED)
        self.assertIsNone(run.timeout)
        self.assertEqual(["systemctl", "reload", "loha.service"], run.argv)


def _timeout():
    return subprocess.TimeoutExpired(["command"], COMMAND_TIMEOUT_SECONDS)


if __name__ == "__main__":
    unittest.main()
