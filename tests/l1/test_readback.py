import io
import json
import subprocess
import sys
import tempfile
import time
import unittest
from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from gateway import BACKEND_IP, CLIENT_IP, COMMIT, LISTEN_IP, Gateway, NamespaceAdapter, OwnPaths, Runtime, commit_saved, read_saved_state, rules
from harness import CommandFailed, Topology, collect
from loha.capability import probe_capabilities, read_diagnosis
from loha.cli_config_commands import cmd_conntrack_system, cmd_rpfilter
from loha.cli_state import system_adapter_for_commands
from loha.config import normalize_mapping, render_canonical_text
from loha.constants import LOHA_NFT_TABLE_NAME
from loha.exceptions import CapabilityMissing, ConfigValidationError
from loha.loader import LoaderService
from loha.models import RenderContext
from loha.nft_semantics import judge_nft_sync, parse_nft_table_document
from loha.render import render_ruleset
from loha.rules import parse_rules_text

# The merged-address-set configurations, named by how their networks relate;
# the overlapping one is refused.
BASE_CONFIG = {
    "DEFAULT_SNAT_IP": "198.18.0.2",
    "EXTERNAL_IFS": "ens19",
    "LAN_IFS": "eth0",
    "LAN_NETS": "192.168.0.0/24",
    "LISTEN_IPS": "198.18.0.2",
    "PROTECTION_MODE": "backends",
}
CASES = (
    ("single", "LAN_NETS", "192.168.0.0/24"),
    ("disjoint", "LAN_NETS", "192.168.0.0/24,192.0.2.0/29"),
    ("adjacent-halves", "LAN_NETS", "192.168.0.0/25,192.168.0.128/25"),
    ("adjacent-hosts", "LAN_NETS", "10.0.0.1/32,10.0.0.2/32"),
    ("overlapping", "LAN_NETS", "192.168.0.0/24,192.168.0.0/25"),
    ("three-into-two", "LAN_NETS", "10.0.0.0/25,10.0.0.128/25,10.1.0.0/24"),
    ("protected-halves", "PROTECTED_NETS", "192.168.0.0/25,192.168.0.128/25"),
)
MAPPINGS = (
    "BACKEND\tVM_WEB\t192.168.0.20\n"
    "PORT\ttcp\t8080\tVM_WEB\t80\n"
    "PORT\tudp\t5000-5002\tVM_WEB\t6000-6002\n"
)


class ReadbackTests(unittest.TestCase):
    """What this nft version lists for the rendered table has the structure LOHA expects.

    The configurations are the merged-address-set cases: one
    network, members out of order, adjacent prefixes and adjacent hosts. Each
    runs without mappings and with general, per-address and both kinds, so
    every branch of the authorization rules is listed too. The network sets
    must list exactly what was loaded, not only cover the same addresses.
    """

    def test_live_listing_has_the_expected_structure(self):
        topology = Topology(self)
        netns = topology.netns("readback")
        for case_id, field, value in CASES:
            config = dict(BASE_CONFIG, **{field: value})
            if field == "PROTECTED_NETS":
                config["PROTECTION_MODE"] = "nets"
            config.update(ENABLE_HAIRPIN="on", ENABLE_WAN_TO_WAN="on", COUNTER_MODE="all")
            per_address = f"PORT\ttcp\t{config['LISTEN_IPS'].split(',')[0]}:8443\tVM_WEB\t443\n"
            for mappings, rules_text in (
                ("none", ""),
                ("general", MAPPINGS),
                ("per-address", MAPPINGS.splitlines(keepends=True)[0] + per_address),
                ("both", MAPPINGS + per_address),
            ):
                with self.subTest(case=case_id, mappings=mappings):
                    if case_id == "overlapping":  # overlapping networks are refused
                        with self.assertRaises(ConfigValidationError):
                            normalize_mapping(config)
                        continue
                    canonical = normalize_mapping(config)
                    rendered = render_ruleset(RenderContext(canonical, parse_rules_text(rules_text)))
                    topology.load_ruleset(netns, rendered.full_ruleset)
                    expected = parse_nft_table_document(rendered.expected_nft_structure, "ip", LOHA_NFT_TABLE_NAME)
                    live = topology.list_table(netns, LOHA_NFT_TABLE_NAME)
                    self.assertEqual("synced", judge_nft_sync(expected, live, applied_nft_hash=None).status, live)
                    listed = _network_sets(parse_nft_table_document(live, "ip", LOHA_NFT_TABLE_NAME))
                    self.assertTrue(listed)
                    self.assertEqual(_network_sets(expected), listed)

    def test_sync_states_on_a_real_listing(self):
        """Sync judgement and drift hash on what this nft version lists."""
        topology = Topology(self)
        netns = topology.netns("states")
        config = dict(BASE_CONFIG, PROTECTION_MODE="both", COUNTER_MODE="all")
        rendered = render_ruleset(RenderContext(normalize_mapping(config), parse_rules_text(MAPPINGS)))
        topology.load_ruleset(netns, rendered.full_ruleset)
        expected = parse_nft_table_document(rendered.expected_nft_structure, "ip", LOHA_NFT_TABLE_NAME)
        live = topology.list_table(netns, LOHA_NFT_TABLE_NAME)
        applied = judge_nft_sync(expected, live, applied_nft_hash=None)
        self.assertEqual("synced", applied.status)
        # Counter values move with traffic; the hash and the state hold.
        topology.apply_ruleset(netns, f"reset counters table ip {LOHA_NFT_TABLE_NAME}\n")
        again = judge_nft_sync(expected, topology.list_table(netns, LOHA_NFT_TABLE_NAME), applied_nft_hash=applied.observed_hash)
        self.assertEqual("synced", again.status)

        # Someone rewrites a LOHA rule in place: the structure holds, the hash does not.
        handle = next(
            record["rule"]["handle"]
            for record in json.loads(live)["nftables"]
            if record.get("rule", {}).get("chain") == "forward"
        )
        topology.apply_ruleset(
            netns, f"replace rule ip {LOHA_NFT_TABLE_NAME} forward handle {handle} ct state {{ invalid, untracked }} drop\n"
        )
        drifted = judge_nft_sync(expected, topology.list_table(netns, LOHA_NFT_TABLE_NAME), applied_nft_hash=applied.observed_hash)
        self.assertEqual(("unsynced", "nft_drift"), (drifted.status, drifted.reason))

        # Someone adds a rule: a structural difference, whatever the hash.
        topology.apply_ruleset(netns, f"add rule ip {LOHA_NFT_TABLE_NAME} forward accept\n")
        listing = topology.list_table(netns, LOHA_NFT_TABLE_NAME)
        extra = judge_nft_sync(expected, listing, applied_nft_hash=judge_nft_sync(expected, listing, applied_nft_hash=None).observed_hash)
        self.assertEqual(("unsynced", "nft_semantic_mismatch"), (extra.status, extra.reason))

    def test_the_capability_probe_passes_and_leaves_nothing(self):
        """The full capability probe on this nft version, timed."""
        topology = Topology(self)
        netns = topology.netns("probe")
        adapter = NamespaceAdapter(netns, None)
        started = time.monotonic()
        result = probe_capabilities(adapter, tcpmss=True, dynamic=False)
        elapsed = time.monotonic() - started
        self.assertTrue(result.ok, result)
        sys.stderr.write(f"capability probe took {elapsed:.3f} s ({result.nft}, kernel {result.kernel})\n")
        self.assertNotIn("loha_probe_", adapter.run(["nft", "list", "tables"]).stdout)

    def test_the_dynamic_mode_capability_probe_passes(self):
        """The probe the wizard, setup and config set run when the dynamic listen mode is chosen."""
        topology = Topology(self)
        adapter = NamespaceAdapter(topology.netns("probe"), None)
        result = probe_capabilities(adapter, tcpmss=False, dynamic=True)
        self.assertTrue(result.ok, result)
        self.assertNotIn("loha_probe_", adapter.run(["nft", "list", "tables"]).stdout)

    def test_a_commit_refused_for_a_missing_capability_is_diagnosed(self):
        """nft here refuses TCP MSS clamping, as a kernel without it would.

        The refusal is injected; everything else is this nft version. The live
        table stays as it was and no probe table is left.
        """
        topology, netns, paths, adapter = _loader_setup(self, "refused", adapter_class=_NoMssAdapter)
        LoaderService(paths, adapter).reconcile()
        before = topology.list_table(netns, LOHA_NFT_TABLE_NAME)
        desired = read_saved_state(paths)
        commit_saved(
            paths,
            config_text=desired.config_text.replace('ENABLE_TCPMSS_CLAMP="off"', 'ENABLE_TCPMSS_CLAMP="on"'),
            rules_text=desired.rules_text,
            source="l1",
            reason="enable mss clamping",
            capture_history=False,
        )

        with self.assertRaises(CapabilityMissing) as caught:
            LoaderService(paths, adapter).reconcile()

        self.assertEqual(("C7",), caught.exception.missing)
        self.assertEqual(_without_handles(before), _without_handles(topology.list_table(netns, LOHA_NFT_TABLE_NAME)))
        self.assertNotIn("loha_probe_", adapter.run(["nft", "list", "tables"]).stdout)
        self.assertEqual(("C7",), read_diagnosis(paths.capability_diagnosis_file).missing)


class ForwardingTests(unittest.TestCase):
    def test_forwarding_stays_off_until_the_table_is_in_place(self):
        """The namespace's own net.ipv4.ip_forward across a failed and a successful reconcile.

        nft refuses the commit (an injected missing capability); only a
        reconcile that loads and verifies the table turns forwarding on.
        """
        _topology, _netns, paths, adapter = _loader_setup(
            self, "fwd", adapter_class=_NoMssAdapter, ENABLE_TCPMSS_CLAMP="on",
        )
        adapter.run(["sysctl", "-w", "net.ipv4.ip_forward=0"])

        def forwarding():
            return adapter.run(["sysctl", "-n", "net.ipv4.ip_forward"]).stdout.strip()

        with self.assertRaises(CapabilityMissing):
            LoaderService(paths, adapter).reconcile()
        self.assertEqual("0", forwarding())

        desired = read_saved_state(paths)
        commit_saved(
            paths,
            config_text=desired.config_text.replace('ENABLE_TCPMSS_CLAMP="on"', 'ENABLE_TCPMSS_CLAMP="off"'),
            rules_text=desired.rules_text,
            source="l1",
            reason="disable mss clamping",
            capture_history=False,
        )
        LoaderService(paths, adapter).reconcile()
        self.assertEqual("1", forwarding())


TABLE = f"ip {LOHA_NFT_TABLE_NAME}"
MAPPED, OTHER_MAPPED, LAST_MAPPED, BACKEND_PORT = 8080, 8081, 8082, 80


class RuntimeStateTests(unittest.TestCase):
    """The live table changed, removed or half-applied behind LOHA's back, and what puts it right.

    The loader and the status query run as Runtime describes; each case checks
    only what the status query and doctor report, what nft lists and whether a
    client gets through to the backend.
    """

    def setUp(self):
        self.gateway = Gateway(self)
        self.topology = self.gateway.topology

    def forwards(self, port=MAPPED):
        """Whether a client connection to the listen address reaches the backend."""
        server = self.topology.serve(self.gateway.backend, BACKEND_PORT)
        reply = self.topology.connect(self.gateway.client, LISTEN_IP, port)
        peer = collect(server)
        return (reply, peer) == ("echo:ping", CLIENT_IP)

    def test_a_changed_table_is_unsynced_until_the_next_reconcile(self):
        runtime = Runtime(self.gateway, rules(f"tcp\t{MAPPED}\tVM_BACKEND\t{BACKEND_PORT}"))
        for change, edit in (
            ("rule added", f"insert rule {TABLE} forward tcp dport {BACKEND_PORT} drop\n"),
            ("set element removed", f"delete element {TABLE} listen_ips {{ {LISTEN_IP} }}\n"),
        ):
            with self.subTest(change=change):
                runtime.reconcile()
                self.assertEqual("synced", runtime.sync_status())
                self.assertTrue(self.forwards())
                self.topology.apply_ruleset(self.gateway.loha, edit)
                # The edit reaches the dataplane, so the reconcile below has something to put right.
                self.assertFalse(self.forwards())
                self.assertNotEqual("synced", runtime.sync_status())
                runtime.reconcile()
                self.assertEqual("synced", runtime.sync_status())
                self.assertTrue(self.forwards())

    def test_a_saved_change_is_unsynced_until_the_next_reconcile(self):
        """Counters off changes rule expressions only: the live table keeps its structure and drift hash.

        Only the record of which ruleset the last reconcile loaded tells the
        saved change apart from what runs.
        """
        mapping = rules(f"tcp\t{MAPPED}\tVM_BACKEND\t{BACKEND_PORT}")
        runtime = Runtime(self.gateway, mapping)
        runtime.reconcile()
        self.assertEqual("synced", runtime.sync_status())
        runtime.save(mapping, COUNTER_MODE="off")
        self.assertEqual("config_not_applied", runtime.sync_reason())
        self.assertTrue(self.forwards())
        runtime.reconcile()
        self.assertEqual("synced", runtime.sync_status())
        self.assertTrue(self.forwards())

    def test_a_deleted_table_is_rebuilt_by_the_next_reconcile(self):
        # The service's start runs the same reconcile once the service manager has started it.
        runtime = Runtime(self.gateway, rules(f"tcp\t{MAPPED}\tVM_BACKEND\t{BACKEND_PORT}"))
        runtime.reconcile()
        self.assertTrue(self.forwards())
        self.topology.apply_ruleset(self.gateway.loha, f"delete table {TABLE}\n")
        with self.assertRaises(CommandFailed):
            self.topology.list_table(self.gateway.loha, LOHA_NFT_TABLE_NAME)
        self.assertNotEqual("synced", runtime.sync_status())
        self.assertFalse(self.forwards())
        # LOHA loaded the table and was not stopped, so doctor fails whatever it learns of the service.
        for service_active in (True, None):
            with self.subTest(service_active=service_active):
                found = runtime.table_doctor(service_active)
                self.assertEqual("fail", found["doctor.nft.table_deleted"].level)
                self.assertEqual("fail", found["doctor.control.runtime_table_changed"].level)
                self.assertEqual("nft_table_missing", found["doctor.control.runtime_table_changed"].values["reason"])
        runtime.reconcile()
        self.assertEqual("synced", runtime.sync_status())
        self.topology.list_table(self.gateway.loha, LOHA_NFT_TABLE_NAME)
        self.assertTrue(self.forwards())
        found = runtime.table_doctor(True)
        self.assertEqual("pass", found["doctor.nft.table_present"].level)
        self.assertEqual("pass", found["doctor.control.runtime_synced"].level)
        self.assertNotIn("fail", {result.level for result in found.values()})

    def reaches_backend_directly(self):
        """Whether a client routed straight to the backend, past any mapping, gets through."""
        server = self.topology.serve(self.gateway.backend, BACKEND_PORT)
        reply = self.topology.connect(self.gateway.client, BACKEND_IP, BACKEND_PORT)
        return (reply, collect(server)) == ("echo:ping", CLIENT_IP)

    def test_a_reload_protects_throughout_and_a_stop_then_start_leaves_a_gap(self):
        """What a reload and a restart of the running service leave between their steps.

        The unit's ExecReload and ExecStart run the reconcile and its ExecStop
        the loader's stop, so a restart is the stop and then the reconcile run
        here directly.  No service manager runs: this shows the state between
        the steps, not which steps systemd runs for a given systemctl action.

        A reconcile in the fixed listen mode runs nft -f twice: first the
        local-address check loads and deletes a scratch probe table, then one
        transaction removes LOHA's table and loads the new one.  Protection is
        probed before each, and only the second names LOHA's table.
        """
        runtime = Runtime(self.gateway, rules(f"tcp\t{MAPPED}\tVM_BACKEND\t{BACKEND_PORT}"))
        runtime.reconcile()
        self.assertFalse(self.reaches_backend_directly())
        # A reload: the old table protects up to the one commit that replaces it.
        probes, loha_commits, run = [], [], runtime.adapter.run

        def probing_run(argv, **kwargs):
            if list(argv) in COMMIT:
                probes.append(self.reaches_backend_directly())
                text = kwargs.get("input_text", "")
                if f"table ip {LOHA_NFT_TABLE_NAME}" in text:
                    loha_commits.append(text)
            return run(argv, **kwargs)

        with patch.object(runtime.adapter, "run", probing_run):
            runtime.reconcile()
        self.assertTrue(probes)
        self.assertNotIn(True, probes)
        self.assertEqual(1, len(loha_commits))
        # The same transaction removes the old table: destroy where nft has it, else delete.
        self.assertRegex(loha_commits[0], rf"(?m)^(destroy|delete) table ip {LOHA_NFT_TABLE_NAME}$")
        self.assertFalse(self.reaches_backend_directly())
        # A restart: the stop deletes the table, and forwarding stays on until the start loads it again.
        LoaderService(runtime.paths, runtime.adapter).stop()
        with self.assertRaises(CommandFailed):
            self.topology.list_table(self.gateway.loha, LOHA_NFT_TABLE_NAME)
        self.assertEqual("1", runtime.adapter.run(["sysctl", "-n", "net.ipv4.ip_forward"]).stdout.strip())
        self.assertTrue(self.reaches_backend_directly())
        runtime.reconcile()
        self.assertFalse(self.reaches_backend_directly())

    def test_a_tuning_mode_returning_to_system_leaves_forwarding_on_while_the_service_runs(self):
        """Another package's sysctl file sets net.ipv4.ip_forward = 0 while the service runs.

        Returning a tuning mode to system removes one of LOHA's sysctl files,
        and the `sysctl -e --system` that hands its keys back applies that
        other file too.  The mapping must still forward once the command is
        done, and the command must not hold the control lock while the
        service reloads.
        """
        runtime = Runtime(
            self.gateway, rules(f"tcp\t{MAPPED}\tVM_BACKEND\t{BACKEND_PORT}"), adapter_type=_ForwardingOffFileAdapter,
            RP_FILTER_MODE="loose_scoped", CONNTRACK_MODE="standard",
        )
        runtime.reconcile()
        self.assertTrue(runtime.paths.forwarding_sysctl.exists())
        self.assertTrue(runtime.paths.conntrack_sysctl.exists())
        self.assertTrue(self.forwards())
        runtime.adapter.foreign_file.parent.mkdir()
        runtime.adapter.foreign_file.write_text("net.ipv4.ip_forward = 0\n", encoding="utf-8")
        for command, args, report in (
            (cmd_rpfilter, Namespace(mode="system"), "rp_filter mode: system"),
            (cmd_conntrack_system, Namespace(), "Conntrack mode: system"),
        ):
            with self.subTest(command=command.__name__):
                out, err = io.StringIO(), io.StringIO()
                with system_adapter_for_commands(runtime.adapter), redirect_stdout(out), redirect_stderr(err):
                    exit_code = command(args, runtime.paths)
                self.assertEqual(0, exit_code, err.getvalue())
                # The command ran the global reload, which applied the other file.
                self.assertIn(["sysctl", "-e", "--system"], runtime.adapter.calls)
                runtime.adapter.calls.clear()
                self.assertEqual("1", runtime.adapter.run(["sysctl", "-n", "net.ipv4.ip_forward"]).stdout.strip())
                self.assertTrue(self.forwards())
                self.assertEqual("synced", runtime.sync_status())
                self.assertIn("Saved.", out.getvalue())
                self.assertIn(report, out.getvalue())
                self.assertIn("Full ruleset initialized successfully.", out.getvalue().splitlines())
                self.assertNotIn("WARNING", out.getvalue() + err.getvalue())

    def test_a_reconcile_killed_before_the_commit_is_finished_by_the_next_one(self):
        self.check_killed_reconcile("before")

    def test_a_reconcile_killed_after_the_commit_is_finished_by_the_next_one(self):
        self.check_killed_reconcile("after")

    def check_killed_reconcile(self, moment):
        """SIGKILL at the nft commit of a changed mapping; a new reconcile applies what is saved.

        After the kill, forwarding is turned off and another mapping is saved, so the
        checks hold only if the new reconcile itself commits a table and turns
        forwarding on, not because the killed one got that far.
        """
        runtime = Runtime(self.gateway, rules(f"tcp\t{MAPPED}\tVM_BACKEND\t{BACKEND_PORT}"))
        runtime.reconcile()
        runtime.save(rules(f"tcp\t{OTHER_MAPPED}\tVM_BACKEND\t{BACKEND_PORT}"))
        runtime.reconcile_killed(moment)
        # The killed run removed the earlier record first and never wrote its own.
        self.assertEqual("apply_unrecorded", runtime.sync_reason())
        subprocess.run(
            ["ip", "netns", "exec", self.gateway.loha, "sysctl", "-qw", "net.ipv4.ip_forward=0"],
            check=True, capture_output=True,
        )
        runtime.save(rules(f"tcp\t{LAST_MAPPED}\tVM_BACKEND\t{BACKEND_PORT}"))
        runtime.reconcile()
        self.assertEqual("synced", runtime.sync_status())
        self.assertTrue(self.forwards(LAST_MAPPED))
        self.assertFalse(self.forwards(OTHER_MAPPED))
        self.assertFalse(self.forwards(MAPPED))

def _loader_setup(test, name, *, adapter_class=None, **config):
    """A namespace with a WAN and a LAN bridge, saved desired state, and an adapter into it."""
    topology = Topology(test)
    netns = topology.netns(name)
    wan = topology.bridge(netns, "198.18.0.2/24")
    lan = topology.bridge(netns, "192.168.0.1/24")
    temporary = tempfile.TemporaryDirectory()
    test.addCleanup(temporary.cleanup)
    base = Path(temporary.name)
    paths = OwnPaths(etc_dir=base / "etc", run_dir=base / "run")
    values = dict(BASE_CONFIG, EXTERNAL_IFS=wan, LAN_IFS=lan, **config)
    commit_saved(
        paths,
        config_text=render_canonical_text(normalize_mapping(values)),
        rules_text=MAPPINGS,
        source="l1",
        reason=name,
        capture_history=False,
    )
    return topology, netns, paths, (adapter_class or NamespaceAdapter)(netns, paths)


def _without_handles(listing):
    payload = json.loads(listing)
    for record in payload["nftables"]:
        next(iter(record.values())).pop("handle", None)
    return payload


class _NoMssAdapter(NamespaceAdapter):
    """nft refuses any script with TCP MSS clamping: the injected missing capability (C7)."""

    def run(self, argv, *, input_text="", check=True, timeout_seconds=None):
        if list(argv) in (["nft", "-f", "-"], ["nft", "--echo", "-f", "-"]) and "tcp option maxseg" in input_text:
            return subprocess.CompletedProcess(list(argv), 1, "", "Error: Could not process rule: Operation not supported")
        return super().run(argv, input_text=input_text, check=check, timeout_seconds=timeout_seconds)


class _ForwardingOffFileAdapter(NamespaceAdapter):
    """The namespace with another package's sysctl file, which `sysctl -e --system` applies for real.

    The file lives in the test's own directory and is loaded with sysctl in
    the namespace, so only the namespace's ip_forward changes.  systemctl
    reload runs the reconcile as the unit's ExecReload does, in this process,
    so a caller that still holds the control lock fails.
    """

    def __init__(self, netns, paths):
        super().__init__(netns, paths)
        self.foreign_file = paths.etc_dir.parent / "sysctl.d" / "90-forwarding-off.conf"
        self.calls = []

    def run(self, argv, *, input_text="", check=True, timeout_seconds=None):
        argv = list(argv)
        self.calls.append(argv)
        if argv == ["sysctl", "-e", "--system"] and self.foreign_file.exists():
            subprocess.run(
                ["ip", "netns", "exec", self.netns, "sysctl", "-q", "-p", str(self.foreign_file)],
                check=True, capture_output=True,
            )
        if argv[:2] == ["systemctl", "reload"]:
            LoaderService(self.paths, self).reconcile()
        return super().run(argv, input_text=input_text, check=check, timeout_seconds=timeout_seconds)


def _network_sets(snapshot):
    """Elements and flags of the address interval sets, as parsed."""
    return {
        item["name"]: (item["flags"], item["elem"])
        for item in json.loads(snapshot.canonical_json)["objects"]
        if item["name"].endswith("_nets")
    }


if __name__ == "__main__":
    unittest.main()
