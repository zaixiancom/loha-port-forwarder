import io
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from loha import loader
from loha.config import render_canonical_text
from loha.exceptions import ApplyError, PrivilegeError
from loha.i18n import build_runtime_i18n, resolve_locale_directory
from loha.loader import LoaderService, main
from loha.models import Paths
from loha.privilege import ROOT_REQUIRED_MESSAGE
from loha.rules import parse_rules_text, render_rules_text
from loha.system import SystemAdapter
from loha.config import normalize_mapping
from saved_state import commit_saved, read_saved_state
from nft_fixtures import FakeHostFiles, LocalRoutesFromInterfaces, FakeNftProbe, nft_table_document


class FakeAdapter(FakeHostFiles, LocalRoutesFromInterfaces, SystemAdapter):
    def __init__(self, *, destroy_supported=False):
        self.applied = []
        self.ifaces = ("eth0", "eth1", "br0")
        self.iface_ips = {
            "eth0": ("203.0.113.10", "203.0.113.11"),
            "eth1": ("198.51.100.20",),
        }
        self.destroy_supported = destroy_supported
        self.tables = set()
        self.nft_probe = FakeNftProbe()

    def command_exists(self, name: str) -> bool:
        return True

    def run(self, argv, *, input_text: str = "", check: bool = True, timeout_seconds=None):
        # Only the capability probe, after nft refuses a commit.
        reply = self.nft_probe.answer(argv, input_text)
        if reply is None:
            raise AssertionError(f"run should only serve the capability probe here: {argv}")
        return reply

    def default_ipv4_ifaces(self):
        return ("eth0",)

    def list_interfaces(self):
        return self.ifaces

    def global_ipv4s(self, interface: str):
        return self.iface_ips.get(interface, ())

    def ipv4_networks(self, interface: str):
        return {"br0": ("192.168.10.0/24",)}.get(interface, ())

    def nft_apply(self, ruleset: str, *, check_only: bool = False) -> None:
        self.applied.append(("check" if check_only else "apply", ruleset))
        if check_only:
            return
        if "destroy table ip loha_port_forwarder" in ruleset or "delete table ip loha_port_forwarder" in ruleset:
            self.tables.discard(("ip", "loha_port_forwarder"))
        if "table ip loha_port_forwarder {" in ruleset:
            self.tables.add(("ip", "loha_port_forwarder"))
    def nft_supports_destroy(self, *, family: str = "ip", table: str = "__loha_destroy_probe__") -> bool:
        return self.destroy_supported

    def nft_table_presence(self, family: str, table: str):
        # The destroy-capable fake models a stale table so the first full
        # apply exercises the destroy path; production adapters must probe the
        # live table and never infer presence from capability.
        return self.destroy_supported or (family, table) in self.tables

    def nft_table_listing(
        self,
        family: str,
        table: str,
        *,
        timeout_seconds: float = 10.0,
    ):
        if self.nft_table_presence(family, table) is not True:
            return None
        return nft_table_document()

    def scan_listeners(self):
        return set()


def _runtime_adapter(paths, *, destroy_supported=False):
    """A host that answers a whole reconcile; imported here because runtime_helpers imports this module."""
    from runtime_helpers import RuntimeAdapter

    adapter = RuntimeAdapter(paths)
    adapter.destroy_supported = destroy_supported
    return adapter


class LoaderTests(unittest.TestCase):
    def _paths(self):
        from runtime_helpers import isolated_paths

        return isolated_paths(self)

    def _write_fixture(self, paths: Paths, *, listen_port="8080", config_overrides=None):
        config_values = {
            "EXTERNAL_IFS": "eth0",
            "LISTEN_IPS": "203.0.113.10",
            "DEFAULT_SNAT_IP": "203.0.113.10",
            "LAN_IFS": "br0",
            "LAN_NETS": "192.168.10.0/24",
            "PROTECTION_MODE": "backends",
        }
        if config_overrides:
            config_values.update(config_overrides)
        config = normalize_mapping(config_values)
        rules = parse_rules_text(f"BACKEND\tVM_WEB\t192.168.10.20\nPORT\ttcp\t{listen_port}\tVM_WEB\t80\n")
        from runtime_helpers import make_directory

        make_directory(paths.etc_dir)
        paths.loha_conf.write_text(render_canonical_text(config), encoding="utf-8")
        paths.rules_conf.write_text(render_rules_text(rules), encoding="utf-8")

    def test_render_derives_protected_nets_from_current_lan_nets(self):
        # Derived at load time, so a later LAN_NETS edit is protected
        # without PROTECTED_NETS ever being written.
        paths = self._paths()
        service = LoaderService(paths=paths, adapter=FakeAdapter())
        self._write_fixture(paths, config_overrides={"PROTECTION_MODE": "both"})
        self.assertEqual(["192.168.10.0/24"], self._protected_nets(service.render(read_saved_state(paths), local_check=True).full_ruleset))
        self._write_fixture(paths, config_overrides={"PROTECTION_MODE": "both", "LAN_NETS": "192.168.10.0/24,10.20.0.0/16"})
        self.assertIn('PROTECTED_NETS=""', paths.loha_conf.read_text(encoding="utf-8"))
        self.assertEqual(["10.20.0.0/16", "192.168.10.0/24"], self._protected_nets(service.render(read_saved_state(paths), local_check=True).full_ruleset))
        self._write_fixture(paths, config_overrides={"PROTECTION_MODE": "both", "LAN_NETS": "198.51.100.0/24"})
        ruleset = service.render(read_saved_state(paths), local_check=True).full_ruleset
        self.assertNotIn("protected_nets", ruleset)
        self.assertIn("ip daddr @protected_backend_hosts", ruleset)

    @staticmethod
    def _protected_nets(ruleset):
        block = ruleset.split("    set protected_nets {\n", 1)[1].split("    }\n", 1)[0]
        return [line.strip().rstrip(",") for line in block.split("elements = {", 1)[1].splitlines() if line.strip().rstrip(",") and line.strip() != "}"]

    def test_reload_rebuilds_when_live_table_was_removed(self):
        paths = self._paths()
        adapter = _runtime_adapter(paths)
        self._write_fixture(paths)
        service = LoaderService(paths=paths, adapter=adapter)
        service.reconcile()
        adapter.tables.clear()

        self.assertIn("Full ruleset initialized", service.reconcile())
        self.assertIn("table ip loha_port_forwarder {", adapter.applied[-1][1])

    def test_full_apply_uses_destroy_when_supported(self):
        paths = self._paths()
        adapter = _runtime_adapter(paths, destroy_supported=True)
        self._write_fixture(paths)
        service = LoaderService(paths=paths, adapter=adapter)

        service.reconcile()

        self.assertIn("destroy table ip loha_port_forwarder", adapter.applied[0][1])

    def test_second_full_apply_uses_delete_when_destroy_is_unavailable(self):
        paths = self._paths()
        adapter = _runtime_adapter(paths)
        self._write_fixture(paths)
        service = LoaderService(paths=paths, adapter=adapter)

        service.reconcile()
        self._write_fixture(paths, listen_port="8081")
        service.reconcile()

        self.assertIn("delete table ip loha_port_forwarder", adapter.applied[1][1])

    def test_reload_refreshes_debug_ruleset_snapshot(self):
        paths = self._paths()
        adapter = _runtime_adapter(paths)
        self._write_fixture(paths, listen_port="8080")
        service = LoaderService(paths=paths, adapter=adapter)
        service.reconcile()
        self.assertIn("8080", paths.debug_ruleset_file.read_text(encoding="utf-8"))

        self._write_fixture(paths, listen_port="8081")
        service.reconcile()

        self.assertIn("8081", paths.debug_ruleset_file.read_text(encoding="utf-8"))

    def test_every_apply_replaces_the_whole_table(self):
        changes = (
            {"listen_port": "8081"},
            {"config_overrides": {"LISTEN_IPS": "203.0.113.10,203.0.113.11", "DEFAULT_SNAT_IP": "203.0.113.10"}},
        )
        for change in changes:
            with self.subTest(change=change):
                paths = self._paths()
                adapter = _runtime_adapter(paths)
                self._write_fixture(paths)
                service = LoaderService(paths=paths, adapter=adapter)
                service.reconcile()
                self._write_fixture(paths, **change)

                message = service.reconcile()

                self.assertIn("Full ruleset initialized successfully", message)
                self.assertEqual(2, len(adapter.applied))
                self.assertIn("delete table ip loha_port_forwarder", adapter.applied[1][1])
                self.assertIn("table ip loha_port_forwarder {", adapter.applied[1][1])

    def test_check_only_full_apply_does_not_write_runtime_state_files(self):
        paths = self._paths()
        adapter = FakeAdapter()
        self._write_fixture(paths)
        service = LoaderService(paths=paths, adapter=adapter)

        message = service.check()

        self.assertIn("Ruleset check succeeded", message)
        self.assertEqual(1, len(adapter.applied))
        self.assertEqual("check", adapter.applied[0][0])
        self.assertFalse(paths.debug_ruleset_file.exists())

    def test_full_apply_tightens_runtime_state_permissions(self):
        paths = self._paths()
        from runtime_helpers import make_directory

        make_directory(paths.run_dir)
        paths.run_dir.chmod(0o755)
        adapter = _runtime_adapter(paths)
        self._write_fixture(paths)
        service = LoaderService(paths=paths, adapter=adapter)

        service.reconcile()

        self.assertEqual(0o700, stat.S_IMODE(paths.run_dir.stat().st_mode))
        for path in (paths.debug_ruleset_file, paths.nft_drift_file):
            self.assertEqual(0o600, stat.S_IMODE(path.stat().st_mode), path)

    def test_apply_interruption_after_nft_commit_keeps_runtime_unsynchronized(self):
        paths = self._paths()
        adapter = _runtime_adapter(paths, destroy_supported=True)
        self._write_fixture(paths)
        commit_saved(
            paths, config_text=paths.loha_conf.read_text(), rules_text=paths.rules_conf.read_text(),
            source="test", reason="apply-interrupt-fixture", capture_history=False,
        )
        service = LoaderService(paths=paths, adapter=adapter)
        service.reconcile()
        original_apply = adapter.nft_apply

        def interrupted_apply(ruleset, **kwargs):
            original_apply(ruleset, **kwargs)
            raise KeyboardInterrupt("apply interrupted after commit")

        with patch.object(adapter, "nft_apply", side_effect=interrupted_apply):
            with self.assertRaises(KeyboardInterrupt):
                service.reconcile()
        # The record of the earlier apply went before the commit, so the status query cannot report it.
        self.assertFalse(paths.nft_drift_file.exists())

    def test_stop_interruption_after_nft_commit_keeps_runtime_unsynchronized(self):
        paths = self._paths()
        adapter = _runtime_adapter(paths, destroy_supported=True)
        self._write_fixture(paths)
        commit_saved(
            paths, config_text=paths.loha_conf.read_text(), rules_text=paths.rules_conf.read_text(),
            source="test", reason="stop-interrupt-fixture", capture_history=False,
        )
        service = LoaderService(paths=paths, adapter=adapter)
        service.reconcile()
        original_apply = adapter.nft_apply

        def interrupted_apply(ruleset, **kwargs):
            original_apply(ruleset, **kwargs)
            raise KeyboardInterrupt("stop interrupted after commit")

        with patch.object(adapter, "nft_apply", side_effect=interrupted_apply):
            with self.assertRaises(KeyboardInterrupt):
                service.stop()
        self.assertNotIn(("ip", "loha_port_forwarder"), adapter.tables)
        self.assertFalse(paths.nft_drift_file.exists())

    def test_stop_removes_live_table_and_the_drift_record(self):
        paths = self._paths()
        adapter = _runtime_adapter(paths, destroy_supported=True)
        self._write_fixture(paths)
        service = LoaderService(paths=paths, adapter=adapter)

        service.reconcile()
        message = service.stop()

        self.assertIn("LOHA live rules removed successfully", message)
        self.assertNotIn(("ip", "loha_port_forwarder"), adapter.tables)
        self.assertIn("destroy table ip loha_port_forwarder", adapter.applied[1][1])
        self.assertFalse(paths.nft_drift_file.exists())

    def test_loader_main_uses_runtime_locale_from_config(self):
        paths = self._paths()
        adapter = FakeAdapter()
        self._write_fixture(paths, config_overrides={"LOCALE": "zh_CN"})
        out = io.StringIO()

        with patch("loha.loader.require_root"), patch("loha.loader.Paths.for_host", return_value=paths), patch("loha.loader.SubprocessSystemAdapter", return_value=adapter), redirect_stdout(out):
            exit_code = main(["check"])

        self.assertEqual(0, exit_code)
        self.assertIn("规则集检查成功", out.getvalue())

    def test_loader_main_prints_each_mode_result_and_exits_zero(self):
        from loha.environment import RuntimeEnvironment

        for locale, expected in (
            ("en_US", (
                "Ruleset check succeeded; no runtime changes were made.",
                "Full ruleset initialized successfully.",
                "LOHA live rules removed successfully.",
            )),
            ("zh_CN", tuple(
                build_runtime_i18n(resolve_locale_directory(), requested_locale="zh_CN").t(key, "")
                for key in ("loader.apply.check", "loader.apply.full", "loader.apply.stop")
            )),
        ):
            with self.subTest(locale):
                paths = self._paths()
                self._write_fixture(paths, config_overrides={"LOCALE": locale})
                environment = RuntimeEnvironment(paths=paths, adapter=_runtime_adapter(paths), is_root=True)
                for mode, message in zip(("check", "reconcile", "stop"), expected):
                    out, err = io.StringIO(), io.StringIO()
                    with redirect_stdout(out), redirect_stderr(err):
                        exit_code = main([mode], environment=environment)
                    self.assertEqual((0, f"{message}\n", ""), (exit_code, out.getvalue(), err.getvalue()), mode)

    def test_loader_main_reports_a_failed_mode_on_stderr(self):
        from loha.environment import RuntimeEnvironment

        paths = self._paths()
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            exit_code = main(["check"], environment=RuntimeEnvironment(paths=paths, adapter=FakeAdapter(), is_root=True))
        self.assertEqual(
            (1, "", "ERROR: loha.conf is missing; run 'sudo loha setup' first\n"),
            (exit_code, out.getvalue(), err.getvalue()),
        )

    def test_loader_main_reports_non_ascii_digits_as_an_error_not_a_traceback(self):
        from loha.environment import RuntimeEnvironment

        cases = (
            ("rules.conf port", {}, "\u00b2", "invalid port syntax: \u00b2"),
            (
                "loha.conf integer",
                {"CONNTRACK_MODE": "custom", "CONNTRACK_TARGET_MAX": "300000"},
                "8080",
                "CONNTRACK_TARGET_MAX must be a positive integer",
            ),
        )
        for label, overrides, port, message in cases:
            with self.subTest(label):
                paths = self._paths()
                self._write_fixture(paths, config_overrides=overrides)
                rules = paths.rules_conf.read_text(encoding="utf-8")
                paths.rules_conf.write_text(rules.replace("\t8080\t", f"\t{port}\t"), encoding="utf-8")
                config = paths.loha_conf.read_text(encoding="utf-8")
                paths.loha_conf.write_text(config.replace('"300000"', '"\u00b3\u00b2"'), encoding="utf-8")
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    exit_code = main(["check"], environment=RuntimeEnvironment(paths=paths, adapter=FakeAdapter(), is_root=True))
                self.assertEqual((1, ""), (exit_code, out.getvalue()))
                self.assertIn(message, err.getvalue())
                self.assertNotIn("Traceback", err.getvalue())

    def test_loader_main_reports_missing_or_broken_catalogs_as_an_error(self):
        from loha.environment import RuntimeEnvironment
        from runtime_helpers import make_directory

        for name, catalog, expected in (
            ("missing", None, "ERROR: source locale is missing: en_US\n"),
            ("not TOML", b"[messages\n", "ERROR: Expected ']' at the end of a table declaration (at line 1, column 10)\n"),
            ("not UTF-8", b"\xff\n", "ERROR: 'utf-8' codec can't decode byte 0xff in position 0: invalid start byte\n"),
        ):
            with self.subTest(name):
                paths = self._paths()
                self._write_fixture(paths)
                if catalog is not None:
                    make_directory(paths.locale_dir)
                    (paths.locale_dir / "en_US.toml").write_bytes(catalog)
                out, err = io.StringIO(), io.StringIO()
                # Outside the source tree, the catalogs are only where the layout puts them.
                with patch("loha.i18n.REPO_ROOT", paths.prefix), redirect_stdout(out), redirect_stderr(err):
                    exit_code = main(["check"], environment=RuntimeEnvironment(paths=paths, adapter=FakeAdapter(), is_root=True))
                self.assertEqual((1, "", expected), (exit_code, out.getvalue(), err.getvalue()))

    def test_loader_main_rejects_non_root_before_reading_management_state(self):
        paths = self._paths()
        from runtime_helpers import make_directory

        make_directory(paths.etc_dir)
        paths.loha_conf.write_text("not valid config\n", encoding="utf-8")
        original = paths.loha_conf.read_bytes()
        out = io.StringIO()
        err = io.StringIO()

        with patch("os.geteuid", return_value=1000), patch(
            "loha.loader.Paths.for_host", return_value=paths
        ), redirect_stdout(out), redirect_stderr(err):
            exit_code = main(["reconcile"])

        self.assertEqual(7, exit_code)
        self.assertEqual("", out.getvalue())
        self.assertIn("root privileges", err.getvalue())
        self.assertEqual(original, paths.loha_conf.read_bytes())
        self.assertFalse(paths.run_dir.exists())

    def test_a_non_root_refusal_without_usable_catalogs_is_printed_in_english(self):
        for case, content in (("missing", None), ("damaged", b"[messages\n"), ("not utf-8", b"\xff\n"), ("unreadable", None)):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temporary:
                locale_dir = Path(temporary) / "locales"
                if content is not None:
                    locale_dir.mkdir()
                    (locale_dir / "en_US.toml").write_bytes(content)
                elif case == "unreadable":
                    (locale_dir / "en_US.toml").mkdir(parents=True)
                out, err = io.StringIO(), io.StringIO()
                with patch("loha.loader.require_root", side_effect=PrivilegeError(ROOT_REQUIRED_MESSAGE)), patch(
                    "loha.loader.resolve_locale_directory", return_value=locale_dir
                ), redirect_stdout(out), redirect_stderr(err):
                    exit_code = main(["reconcile"])
                self.assertEqual((7, "", ROOT_REQUIRED_MESSAGE + "\n"), (exit_code, out.getvalue(), err.getvalue()))

    def test_help_lists_exactly_the_exit_statuses_main_returns(self):
        runtime = build_runtime_i18n(resolve_locale_directory())
        returned = set()
        for root_check, outcome in (
            ({}, {"return_value": "ok"}),
            ({}, {"side_effect": ApplyError("boom")}),
            ({"side_effect": PrivilegeError("not root")}, {"return_value": "ok"}),
        ):
            with patch("loha.loader.require_root", **root_check), patch(
                "loha.loader.build_runtime_i18n_for_paths", return_value=runtime
            ), patch("loha.loader.LoaderService") as service, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                service.return_value.reconcile.configure_mock(**outcome)
                returned.add(main(["reconcile"]))
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as usage:
            main(["reconcile", "--no-such-option"])
        returned.add(usage.exception.code)
        entries = " ".join(loader.build_parser().epilog.split()).split("Exit status: ", 1)[1].rstrip(".").split("; ")
        self.assertEqual(returned, {int(entry.split(" ", 1)[0]) for entry in entries})

    def test_loader_main_rejects_removed_and_missing_modes(self):
        for argv in (["full"], ["reload"], []):
            with self.subTest(argv=argv), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as raised:
                    main(argv)
                self.assertEqual(2, raised.exception.code)

    def test_loader_help_is_available_to_non_root(self):
        out = io.StringIO()

        with patch("os.geteuid", return_value=1000), redirect_stdout(out):
            with self.assertRaises(SystemExit) as raised:
                main(["--help"])

        self.assertEqual(0, raised.exception.code)
        self.assertIn("usage: loha-loader", out.getvalue())


if __name__ == "__main__":
    unittest.main()
