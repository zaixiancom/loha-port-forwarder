import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from loha.capability import probe_capabilities, require_dynamic_capability
from loha.config import normalize_mapping
from loha.exceptions import CapabilityMissing
from loha.precheck import count_level, has_failures, run_install_prechecks
from loha.system import SystemAdapter
from nft_fixtures import LocalRoutesFromInterfaces, FakeNftProbe


class FakeAdapter(LocalRoutesFromInterfaces, SystemAdapter):
    def __init__(self, *, commands=None, nft_version="nftables v1.0.8 (Old Doc Yak #5)", refuse=None):
        self.commands = set(commands or {"python3", "ip", "nft", "sysctl", "systemctl"})
        self.probe = FakeNftProbe(nft_version=nft_version, refuse=refuse)

    def command_exists(self, name: str) -> bool:
        return name in self.commands

    def run(self, argv, *, input_text: str = "", check: bool = True, timeout_seconds=None):
        command = tuple(argv)
        reply = self.probe.answer(argv, input_text)
        if reply is not None:
            return reply
        if command == ("systemctl", "list-unit-files"):
            return subprocess.CompletedProcess(argv, 0, stdout="loha.service enabled\n", stderr="")
        raise AssertionError(f"unexpected command: {argv!r}")

    def default_ipv4_ifaces(self):
        raise AssertionError("not used")

    def list_interfaces(self):
        raise AssertionError("not used")

    def global_ipv4s(self, interface: str):
        raise AssertionError("not used")

    def ipv4_networks(self, interface: str):
        raise AssertionError("not used")

    def nft_apply(self, ruleset: str, *, check_only: bool = False) -> None:
        raise AssertionError("not used")

    def scan_listeners(self):
        raise AssertionError("not used")


class PrecheckTests(unittest.TestCase):
    def setUp(self):
        self.repo_root = Path(__file__).resolve().parents[1]

    def test_prechecks_pass_and_include_dry_run_notice(self):
        adapter = FakeAdapter()
        results = run_install_prechecks(
            adapter,
            repo_root=self.repo_root,
            is_root=True,
            kernel_release="6.6.12",
            dry_run=True,
        )
        self.assertFalse(has_failures(results))
        self.assertEqual(0, count_level(results, "warn"))
        self.assertIn("install.precheck.dry_run", [result.message_key for result in results])

    def test_an_empty_asset_list_checks_no_files(self):
        def asset_keys(**kwargs):
            results = run_install_prechecks(
                FakeAdapter(), repo_root=self.repo_root, is_root=True, kernel_release="6.6.12", dry_run=True, **kwargs
            )
            return [result.message_key for result in results if result.message_key.startswith("install.precheck.asset")]

        # loha setup passes none: it runs from the installed program, whose files it does not copy.
        self.assertEqual([], asset_keys(asset_paths=()))
        self.assertEqual(7, len(asset_keys()))

    def test_another_install_of_loha_fails_the_prechecks(self):
        def failures(other_install):
            results = run_install_prechecks(
                FakeAdapter(), repo_root=self.repo_root, is_root=True, kernel_release="6.6.12", dry_run=True,
                other_install=other_install,
            )
            return [(result.message_key, result.values) for result in results if result.level == "fail"]

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            unit, package = root / "loha.service", root / "loha-port-forwarder"
            self.assertEqual([], failures((unit, package)))
            unit.symlink_to(root / "missing")
            package.mkdir()
            self.assertEqual(
                [("install.precheck.other_install", {"path": str(path)}) for path in (unit, package)],
                failures((unit, package)),
            )

    def test_prechecks_report_supported_python_baseline(self):
        results = run_install_prechecks(
            FakeAdapter(),
            repo_root=self.repo_root,
            is_root=True,
            kernel_release="6.6.12",
        )
        self.assertIn("install.precheck.python_ok", [result.message_key for result in results])

    def test_prechecks_fail_for_python_below_baseline(self):
        with patch("loha.precheck.sys.version_info", (3, 10, 0)), patch(
            "loha.precheck.platform.python_version", return_value="3.10.0"
        ):
            results = run_install_prechecks(
                FakeAdapter(),
                repo_root=self.repo_root,
                is_root=True,
                kernel_release="6.6.12",
            )
        self.assertTrue(has_failures(results))
        self.assertIn("install.precheck.python_low", [result.message_key for result in results])

    def test_an_old_kernel_that_passes_the_probe_is_unverified_not_refused(self):
        # No version gate; below the verified minimum is a warning.
        results = run_install_prechecks(
            FakeAdapter(nft_version="nftables v1.0.2 (Lester Gooch)"),
            repo_root=self.repo_root,
            is_root=False,
            kernel_release="4.19.0",
        )
        keys = [result.message_key for result in results]
        self.assertEqual(["install.precheck.root_fail"], [r.message_key for r in results if r.level == "fail"])
        self.assertIn("install.precheck.capability_ok", keys)
        unverified = {r.values["component"]: r.values["verified"] for r in results if r.message_key == "install.precheck.version_unverified"}
        self.assertEqual({"kernel": "6.1", "nftables": "1.0.6"}, unverified)
        self.assertFalse(any(key.startswith(("install.precheck.kernel_", "install.precheck.nft_")) for key in keys))

    def test_a_missing_capability_refuses_the_install_and_names_it(self):
        adapter = FakeAdapter(refuse="ct original")
        results = run_install_prechecks(adapter, repo_root=self.repo_root, is_root=True, kernel_release="6.12.0")
        missing = [r for r in results if r.message_key == "install.precheck.capability_missing"]
        self.assertEqual(1, len(missing))
        self.assertEqual("fail", missing[0].level)
        self.assertEqual("C2, C3", missing[0].values["items"])
        self.assertIn("Could not process rule", missing[0].values["error"])
        # No unverified warning without a passing probe, and nothing left behind.
        self.assertNotIn("install.precheck.version_unverified", [r.message_key for r in results])
        self.assertEqual(set(), adapter.probe.tables)

    def test_each_item_names_only_the_capability_it_probes(self):
        # nft refusing what one capability adds fails that item alone, so a
        # missing capability is told apart from any other refusal.
        for refuse, items in (
            # The fixed mode's local-address check is on the output hook too.
            ("hook output", ("C1", "C9")),
            ("@dnat_bindings", ("C3",)),
            ("@dnat_bindings_by_ip", ("C3",)),
            ("dnat ip addr . port to", ("C4",)),
            ("@dnat_rules_by_ip", ("C4",)),
            ("flags interval", ("C5",)),
            ("masquerade", ("C6",)),
            ("snat to", ("C6",)),
            ("maxseg", ("C7",)),
            # In the full table but in no item: another refusal, no capability named.
            ("udp sport 68", ()),
        ):
            with self.subTest(refuse=refuse):
                adapter = FakeAdapter(refuse=refuse)
                result = probe_capabilities(adapter, tcpmss=True, dynamic=False)
                self.assertEqual((False, items), (result.ok, result.missing))
                self.assertEqual(set(), adapter.probe.tables)

    def test_the_fib_item_is_probed_in_the_fixed_mode_only_with_the_local_address_check(self):
        # Without the check the fixed table has no fib match, so refusing it refuses nothing there.
        self.assertTrue(
            probe_capabilities(FakeAdapter(refuse="fib daddr"), tcpmss=False, dynamic=False, local_check=False).ok
        )
        refused = probe_capabilities(FakeAdapter(refuse="fib daddr"), tcpmss=False, dynamic=False, local_check=True)
        self.assertEqual((False, ("C9",)), (refused.ok, refused.missing))
        # A refusal the fib item shares (its base chain) fails the fixed probe, and the
        # items are tried one by one: the fib item is among them only where the table has it.
        for dynamic, local_check, items in (
            (False, False, ("C1", "C4")),
            (False, True, ("C1", "C4", "C9")),
            (True, False, ("C1", "C4", "C9")),
        ):
            with self.subTest(dynamic=dynamic, local_check=local_check):
                result = probe_capabilities(
                    FakeAdapter(refuse="hook prerouting"), tcpmss=False, dynamic=dynamic, local_check=local_check
                )
                self.assertEqual((False, items), (result.ok, result.missing))
        for refuse, items in (
            ("fib daddr", ("C9",)),
            ("fib daddr . iif", ("C9",)),
            ("@hairpin_exclude_nets", ()),
            ("udp sport 68", ()),
        ):
            with self.subTest(refuse=refuse):
                adapter = FakeAdapter(refuse=refuse)
                result = probe_capabilities(adapter, tcpmss=False, dynamic=True)
                self.assertEqual((False, items), (result.ok, result.missing))
                self.assertEqual(set(), adapter.probe.tables)
        # The dynamic probe table is the dynamic one: no per-address rule, no output entry.
        adapter = FakeAdapter()
        self.assertTrue(probe_capabilities(adapter, tcpmss=False, dynamic=True).ok)
        (script,) = adapter.probe.loaded
        self.assertIn("fib daddr . iif type local", script)
        self.assertNotIn("hook output", script)
        self.assertNotIn("snat to", script)

    def test_refusing_the_dynamic_mode_names_the_fib_match_only_when_it_is_missing(self):
        config = normalize_mapping({"EXTERNAL_IFS": "eth0", "LISTEN_IPS": "dynamic", "LAN_IFS": "eth1",
                                    "LAN_NETS": "192.168.10.0/24"})
        require_dynamic_capability(FakeAdapter(), config)
        for refuse, missing, explains in (("fib daddr", ("C9",), True), ("@hairpin_exclude_nets", (), False)):
            with self.subTest(refuse=refuse), self.assertRaises(CapabilityMissing) as caught:
                require_dynamic_capability(FakeAdapter(refuse=refuse), config)
            refused = caught.exception
            self.assertEqual(missing, refused.missing)
            self.assertEqual(explains, "C9 is the nftables fib match" in str(refused))
            self.assertIn("No such file or directory", refused.error)
            self.assertTrue(refused.kernel)

    def test_the_probe_cleans_up_and_stays_out_of_the_traffic_path(self):
        adapter = FakeAdapter()
        adapter.probe.tables.add("loha_probe_deadbeef")
        run_install_prechecks(adapter, repo_root=self.repo_root, is_root=True, kernel_release="6.12.0")
        self.assertIn("loha_probe_deadbeef", adapter.probe.deleted)
        self.assertEqual(set(), adapter.probe.tables)
        # C9 alone first, then the whole table with the local-address check it found.
        item, script = adapter.probe.loaded
        self.assertIn("fib daddr type local accept", item)
        self.assertIn("ip daddr @listen_ips fib daddr type local jump port_forwarding", script)
        self.assertNotIn("loha_port_forwarder", script)
        lines = [line.strip() for line in script.splitlines()]
        hooks = [index for index, line in enumerate(lines) if " hook " in line]
        self.assertEqual(4, len(hooks))
        for index in hooks:
            # A base chain holds one jump no packet takes, then closes.
            self.assertRegex(lines[index + 1], r"^ip version 5 jump \w+$")
            self.assertEqual("}", lines[index + 2])
        # The rules LOHA loads are all there, out of the hooks' way.
        self.assertIn("oifname $EXTERNAL_IF ct state invalid counter drop", lines)
        self.assertNotIn("tcp option maxseg size set rt mtu", script)

    def test_without_c9_the_installer_warns_and_probes_the_table_without_the_check(self):
        adapter = FakeAdapter(refuse="fib daddr")
        results = run_install_prechecks(adapter, repo_root=self.repo_root, is_root=True, kernel_release="6.12.0")
        by_key = {result.message_key: result.level for result in results}
        self.assertEqual("pass", by_key["install.precheck.capability_ok"])
        self.assertEqual("warn", by_key["install.precheck.local_check_missing"])
        (warning,) = [result for result in results if result.message_key == "install.precheck.local_check_missing"]
        self.assertIn("sudo modprobe nft_fib_ipv4", warning.default_message)
        self.assertIn("sudo loha reload", warning.default_message)
        self.assertNotIn("fail", by_key.values())
        self.assertNotIn("fib daddr", adapter.probe.loaded[-1])
        self.assertNotIn("install.precheck.local_check_missing", {
            result.message_key
            for result in run_install_prechecks(FakeAdapter(), repo_root=self.repo_root, is_root=True,
                                                kernel_release="6.12.0")
        })

    def test_a_dry_run_loads_no_probe_table(self):
        adapter = FakeAdapter()
        run_install_prechecks(adapter, repo_root=self.repo_root, is_root=True, kernel_release="6.12.0", dry_run=True)
        self.assertEqual([], adapter.probe.loaded)


if __name__ == "__main__":
    unittest.main()
