import hashlib
import io
import os
import stat
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from loha.config import normalize_mapping, recommended_config, render_canonical_text
from loha.rules import parse_rules_text
from loha import setup as setup_module
from loha.environment import RuntimeEnvironment
from loha.exceptions import ApplyError, CapabilityMissing, ConfigSyntaxError, ConfigValidationError, LohaError, PrivilegeError
from loha.i18n import build_runtime_i18n
from loha.install import (
    _deploy_install_files,
    _remove_installation_payload,
    _remove_uninstall_data,
    _resolve_install_sources,
    build_parser,
    cmd_uninstall,
    main,
)
from loha.setup import (
    _write_tuning_files,
    detect_upstream_firewall_target,
)
from loha.setup_prompts import (
    run_prechecks,
    setup_i18n,
    choose_initial_config,
    confirm_summary,
    _probe_initial_state,
    prepare_interactive_stdin,
    resolve_config,
    _reconnect_stdin_to_tty,
    _select_import_path,
    _stdin_supports_interaction,
)
from loha.exceptions import HistoryError
from loha.locks import update_check_lock
from loha.rollback import rollback_snapshot
from loha.models import PACKAGE_ROOT, CanonicalConfig, InstallStepResult, Paths, PrecheckResult, RulesFile
from loha.system import SubprocessSystemAdapter, SystemAdapter
from loha.conntrack_status import collect_conntrack_status
from loha.rp_filter_status import collect_rp_filter_status
from loha.secure_fs import SHARED_FILE_MARKER, with_marker
from saved_state import commit_saved, holding
from nft_fixtures import FakeHostFiles, FakeHostFilesAdapter, LocalRoutesFromInterfaces, FakeNftProbe
from runtime_helpers import (
    isolated_paths,
    other_install_markers,
    paths_outside,
    LOADER_RECONCILE_ENTRY,
    IsolatedPaths,
    make_directory,
    service_action_result,
    staged_install_source,
)




def _environment(paths, adapter):
    """A root caller on ``paths`` and ``adapter`` that installs from the staged copy of this tree."""
    return RuntimeEnvironment(paths=paths, adapter=adapter, is_root=True, install_source_root=staged_install_source())


class UninstallTestPaths(Paths):
    @property
    def forwarding_sysctl(self):
        return self.etc_dir.parent / "sysctl.d/90-loha-forwarding.conf"

    @property
    def conntrack_sysctl(self):
        return self.etc_dir.parent / "sysctl.d/90-loha-conntrack.conf"

    @property
    def conntrack_modprobe(self):
        return self.etc_dir.parent / "modprobe.d/loha-conntrack.conf"


class RecordingAdapter(FakeHostFiles, LocalRoutesFromInterfaces, SystemAdapter):
    def __init__(self):
        self.run_calls = []
        self.systemctl_calls = []
        self.sysctl_values = {
            "net.ipv4.ip_forward": "1",
            "net.ipv4.conf.eth0.rp_filter": "2",
            "net.ipv4.conf.eth1.rp_filter": "2",
            "net.netfilter.nf_conntrack_max": "0",
            "net.netfilter.nf_conntrack_buckets": "0",
            "net.netfilter.nf_conntrack_count": "0",
        }

    def command_exists(self, name: str) -> bool:
        return name in {"sysctl", "systemctl", "nft"}

    def nft_table_presence(self, family: str, table: str):
        return False

    def nft_table_listing(self, family: str, table: str, *, timeout_seconds=10.0):
        return None

    def run(self, argv, *, input_text: str = "", check: bool = True, timeout_seconds=None):
        self.run_calls.append(tuple(argv))
        if tuple(argv) == ("systemctl", "show", "--property=LoadState", "--value", "firewalld.service"):
            return subprocess.CompletedProcess(argv, 0, stdout="loaded\n", stderr="")
        if tuple(argv[:4]) == ("systemctl", "show", "--property=LoadState", "--value"):
            return subprocess.CompletedProcess(argv, 0, stdout="not-found\n", stderr="")
        if tuple(argv) in {
            ("systemctl", "is-active", "--quiet", "firewalld.service"),
            ("systemctl", "is-enabled", "--quiet", "firewalld.service"),
        }:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return service_action_result(self, argv) or subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    def systemctl(self, action: str, unit: str = "") -> None:
        self.systemctl_calls.append((action, unit))

    def read_sysctl_value(self, key: str) -> str:
        return self.sysctl_values.get(key, "0")


class MissingSysctlAdapter(RecordingAdapter):
    def command_exists(self, name: str) -> bool:
        return name == "systemctl"


class ProbeAdapter(RecordingAdapter):
    def default_ipv4_ifaces(self):
        return ("eth0",)

    def list_interfaces(self):
        return ("lo", "eth0", "eth9", "eth1")

    def global_ipv4s(self, interface: str):
        return {"eth0": ("203.0.113.10",)}.get(interface, ())

    def ipv4_networks(self, interface: str):
        return {"eth1": ("192.168.10.0/24",)}.get(interface, ())


_LOAD_STATE = ("systemctl", "show", "--property=LoadState", "--value", "loha.service")
_NFT_TABLE_MISSING = "Error: Could not process rule: No such file or directory"


class UninstallAdapter(RecordingAdapter):
    """The host as an uninstall sees it, with loha.service already stopped.

    systemd's view of the unit follows its file as systemd itself does: a
    unit whose file is on disk is loaded, one whose file is deleted stays
    loaded until daemon-reload, and one that is not loaded cannot be stopped
    or disabled.
    """

    def __init__(self, unit: Path):
        super().__init__()
        self.unit = unit
        self.unit_loaded = False
        self.unit_enabled = True

    def command_exists(self, name: str) -> bool:
        return name in {"sysctl", "systemctl", "nft"}

    def nft_table_reset_commands(self, family: str, table: str):
        return (f"destroy table {family} {table}",)

    def answer(self, argv):
        """systemd's and nft's reply to a command the uninstall runs, or None for plain success."""
        command = tuple(argv)
        self.unit_loaded = self.unit_loaded or self.unit.exists()
        if command == _LOAD_STATE:
            return subprocess.CompletedProcess(argv, 0, stdout="loaded\n" if self.unit_loaded else "not-found\n", stderr="")
        if command == ("systemctl", "daemon-reload"):
            self.unit_loaded = self.unit.exists()
        if command == ("systemctl", "is-active", "--quiet", "loha.service"):
            return subprocess.CompletedProcess(argv, 3, stdout="", stderr="")
        if command == ("systemctl", "is-enabled", "loha.service"):
            enabled = self.unit_loaded and self.unit_enabled
            return subprocess.CompletedProcess(argv, 0 if enabled else 1, stdout="enabled\n" if enabled else "disabled\n", stderr="")
        if command in (("systemctl", "stop", "loha.service"), ("systemctl", "disable", "loha.service")):
            if not self.unit_loaded:
                return subprocess.CompletedProcess(argv, 5, stdout="", stderr="Unit loha.service not loaded.")
            if command[1] == "disable":
                self.unit_enabled = False
        if command == ("nft", "list", "table", "ip", "loha_port_forwarder"):
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr=_NFT_TABLE_MISSING)
        return None

    def run(self, argv, *, input_text: str = "", check: bool = True, timeout_seconds=None):
        self.run_calls.append(tuple(argv))
        return self.answer(argv) or subprocess.CompletedProcess(argv, 0, stdout="", stderr="")


class FailingCleanupAdapter(UninstallAdapter):
    def __init__(self, failures, *, unit: Path):
        super().__init__(unit)
        self.failures = dict(failures)

    def run(self, argv, *, input_text: str = "", check: bool = True, timeout_seconds=None):
        self.run_calls.append(tuple(argv))
        failure = self.failures.get(tuple(argv))
        if isinstance(failure, Exception):
            raise failure
        if failure is not None:
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr=str(failure))
        return self.answer(argv) or subprocess.CompletedProcess(argv, 0, stdout="", stderr="")


class RepeatUninstallAdapter(UninstallAdapter):
    """An uninstall run twice: the second finds the table already gone."""

    def __init__(self, unit: Path):
        super().__init__(unit)
        self.first_run = True

    def nft_table_reset_commands(self, family: str, table: str):
        if self.first_run:
            return (f"destroy table {family} {table}",)
        return ()


class IpForwardNoticeAdapter(UninstallAdapter):
    """Record sysctl reads in order with commands; optionally fail one command or the read."""

    def __init__(self, ip_forward="1", *, failing_command=None):
        # _uninstall_with_ip_forward sets the unit once it has built the tree.
        super().__init__(Path("/nonexistent/loha.service"))
        self.ip_forward = ip_forward
        self.failing_command = failing_command
        self.events = []

    def run(self, argv, *, input_text: str = "", check: bool = True, timeout_seconds=None):
        self.events.append(("run", tuple(argv)))
        if tuple(argv) == self.failing_command:
            self.run_calls.append(tuple(argv))
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="command failed")
        return super().run(argv, input_text=input_text, check=check)

    def read_sysctl_value(self, key: str) -> str:
        self.events.append(("read", key))
        if isinstance(self.ip_forward, Exception):
            raise self.ip_forward
        return self.ip_forward

    @property
    def reads(self):
        return [value for kind, value in self.events if kind == "read"]


def _summary_sections(output: str) -> dict:
    """Split the uninstall summary into its headed bullet lists."""

    sections = {}
    current = None
    for line in output[output.index("LOHA has been removed") :].splitlines()[1:]:
        if line.startswith("  - ") and current is not None:
            sections[current].append(line[4:])
        elif line.endswith(":"):
            current = line
            sections[current] = []
        else:
            current = None
    return sections


class InstallTests(unittest.TestCase):
    def setUp(self):
        self.runtime = build_runtime_i18n(Path(__file__).resolve().parents[1] / "locales")
        self.config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
            }
        )

    def _tuning_paths(self, config) -> Paths:
        """A host whose saved configuration is ``config``, with empty tuning directories."""
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        paths = UninstallTestPaths(owner_uid=os.getuid(), etc_dir=root / "etc", run_dir=root / "run")
        for directory in (paths.forwarding_sysctl.parent, paths.conntrack_modprobe.parent):
            make_directory(directory)
            directory.chmod(0o755)
        commit_saved(paths, config_text=render_canonical_text(config), rules_text="",
                             source="test", reason="fixture", capture_history=False)
        return paths

    def _populate_uninstall_tree(self, root: Path) -> Paths:
        paths = UninstallTestPaths(
            owner_uid=os.getuid(),
            etc_dir=root / "etc/loha",
            prefix=root / "prefix",
            run_dir=root / "run/loha",
            systemd_unit_dir=root / "systemd",
            other_install_markers=other_install_markers(root),
        )
        make_directory(paths.etc_dir, 0o700)
        paths.etc_dir.parent.chmod(0o700)
        make_directory(paths.run_dir, 0o700)
        # What a completed reconcile leaves; uninstall removes it with the run directory.
        paths.nft_drift_file.write_text("{}\n", encoding="utf-8")
        for directory in (
            paths.prefix / "bin",
            paths.prefix / "libexec/loha",
            paths.prefix / "lib/loha-port-forwarder/loha",
            paths.prefix / "share/loha/locales",
            paths.systemd_unit_dir,
        ):
            make_directory(directory)
            directory.chmod(0o755)
        paths.prefix.chmod(0o755)
        for directory in (
            paths.prefix / "libexec",
            paths.prefix / "lib",
            paths.prefix / "share",
        ):
            directory.chmod(0o755)
        paths.cli_wrapper.write_text(with_marker("cli\n"), encoding="utf-8")
        paths.loader_wrapper.write_text(with_marker("loader\n"), encoding="utf-8")
        _installer_wrapper = paths.cli_wrapper.with_name("loha-install")
        _installer_wrapper.write_text(with_marker("installer\n"), encoding="utf-8")
        paths.service_unit.write_text(with_marker("unit\n"), encoding="utf-8")
        for target in (paths.forwarding_sysctl, paths.conntrack_sysctl, paths.conntrack_modprobe):
            target.parent.mkdir(mode=0o755, exist_ok=True)
            target.write_text(with_marker("tuning\n"), encoding="utf-8")
        return paths

    def test_install_confirmation_defaults_to_confirm(self):
        result = confirm_summary(
            self.config,
            self.runtime,
            rules=RulesFile(),
            advanced_checked=False,
            input_func=lambda _prompt: "",
        )
        self.assertEqual("confirm", result)

    def test_install_confirmation_shows_the_ports_each_listen_address_opens(self):
        config = normalize_mapping(dict(self.config.as_dict(), LISTEN_IPS="203.0.113.10,203.0.113.11"))
        rules = parse_rules_text(
            "BACKEND\tWEB\t192.168.10.20\nPORT\ttcp\t443\tWEB\t443\nPORT\ttcp\t203.0.113.11:8443\tWEB\t443\n"
        )
        out = io.StringIO()
        with redirect_stdout(out):
            confirm_summary(config, self.runtime, rules=rules, advanced_checked=False, input_func=lambda _prompt: "")
        self.assertIn(
            "  Open ports by listen address\n"
            "    203.0.113.10: tcp 443\n"
            "    203.0.113.11: tcp 443, tcp 8443\n"
            "    General rules apply on all 2 listen addresses\n",
            out.getvalue(),
        )

    def test_install_confirmation_hints_above_the_mapping_threshold(self):
        for ports, hinted in (("10000-30001", False), ("10000-30002", True)):
            rules = parse_rules_text(f"BACKEND\tWEB\t192.168.10.20\nPORT\ttcp\t{ports}\tWEB\t{ports}\n")
            out = io.StringIO()
            with self.subTest(ports=ports), redirect_stdout(out):
                confirm_summary(self.config, self.runtime, rules=rules, advanced_checked=False, input_func=lambda _prompt: "")
            self.assertEqual(hinted, "20,003 port mappings, above the recommended 20,002" in out.getvalue())

    def test_install_confirmation_can_return_to_network_stage(self):
        result = confirm_summary(
            self.config,
            self.runtime,
            rules=RulesFile(),
            advanced_checked=False,
            input_func=lambda _prompt: "2",
        )
        self.assertEqual("network", result)

    def test_install_confirmation_can_return_to_advanced_stage(self):
        result = confirm_summary(
            self.config,
            self.runtime,
            rules=RulesFile(),
            advanced_checked=False,
            input_func=lambda _prompt: "5",
        )
        self.assertEqual("advanced", result)

    def test_select_install_import_path_offers_the_installed_config_or_defaults(self):
        system_config = Path(self.enterContext(tempfile.TemporaryDirectory())) / "loha.conf"
        system_config.write_text('LOCALE="en_US"\n', encoding="utf-8")
        for answers, expected in ((("",), system_config), (("0",), None), (("9", "1"), system_config)):
            with self.subTest(answers=answers):
                replies = iter(answers)
                out = io.StringIO()
                with redirect_stdout(out):
                    selected = _select_import_path(
                        SimpleNamespace(loha_conf=system_config),
                        non_interactive=False,
                        i18n=self.runtime,
                        input_func=lambda _prompt: next(replies),
                    )
                self.assertEqual(expected, selected)
                self.assertNotIn("Repository", out.getvalue())
                self.assertEqual(len(answers) > 1, "Invalid choice." in out.getvalue())

    def test_build_install_i18n_switches_runtime_to_selected_locale(self):
        runtime = setup_i18n(
            SimpleNamespace(
                loha_conf=Path(tempfile.mkdtemp()) / "loha.conf",
                locale_dir=Path(__file__).resolve().parents[1] / "locales",
            ),
            non_interactive=False,
            input_func=lambda _prompt="": "2",
        )
        self.assertEqual("zh_CN", runtime.locale)
        self.assertEqual("简体中文", runtime.locale_name())
        self.assertEqual("外部接口", runtime.t("wizard.steps.external_ifs.title", "External Interface"))
        self.assertEqual("安装总览", runtime.t("install.summary.title", "Install Summary"))

    def test_stdin_supports_interaction_handles_missing_stream(self):
        with patch("loha.setup_prompts.sys.stdin", None):
            self.assertFalse(_stdin_supports_interaction())

    def test_reconnect_stdin_to_tty_returns_false_when_tty_is_unavailable(self):
        with patch("loha.setup_prompts.open", side_effect=OSError("no tty")):
            self.assertFalse(_reconnect_stdin_to_tty())

    def test_prepare_interactive_stdin_reattaches_to_tty_for_pipe_bootstrap(self):
        with patch("loha.setup_prompts._stdin_supports_interaction", return_value=False), patch(
            "loha.setup_prompts._reconnect_stdin_to_tty", return_value=True
        ) as reconnect_mock:
            prepare_interactive_stdin(non_interactive=False, runtime=self.runtime)
        reconnect_mock.assert_called_once_with()

    def test_prepare_interactive_stdin_raises_localized_error_without_terminal(self):
        runtime = build_runtime_i18n(Path(__file__).resolve().parents[1] / "locales", requested_locale="zh_CN")
        with patch("loha.setup_prompts._stdin_supports_interaction", return_value=False), patch(
            "loha.setup_prompts._reconnect_stdin_to_tty", return_value=False
        ):
            with self.assertRaises(LohaError) as exc:
                prepare_interactive_stdin(non_interactive=False, runtime=runtime)
        self.assertIn("交互提示需要可输入的终端", str(exc.exception))

    def test_prepare_interactive_stdin_skips_reconnect_for_non_interactive_mode(self):
        with patch("loha.setup_prompts._stdin_supports_interaction", return_value=False), patch(
            "loha.setup_prompts._reconnect_stdin_to_tty"
        ) as reconnect_mock:
            prepare_interactive_stdin(non_interactive=True, runtime=self.runtime)
        reconnect_mock.assert_not_called()

    def test_probe_install_initial_state_prefers_lan_iface_with_detected_networks(self):
        probed = _probe_initial_state(recommended_config(), ProbeAdapter())
        self.assertEqual("eth1", probed["LAN_IFS"])
        self.assertEqual("192.168.10.0/24", probed["LAN_NETS"])

    def test_probed_lan_nets_keep_only_the_outer_of_nested_networks(self):
        # An interface with addresses in 10.0.0.0/16 and in 10.0.5.0/24 inside it: both overlapping
        # networks would be refused when the configuration is saved.
        class NestedNetworksAdapter(ProbeAdapter):
            def ipv4_networks(self, interface: str):
                return ("10.0.5.0/24", "10.0.0.0/16") if interface == "eth1" else super().ipv4_networks(interface)

        probed = _probe_initial_state(recommended_config(), NestedNetworksAdapter())
        self.assertEqual("10.0.0.0/16", probed["LAN_NETS"])
        normalize_mapping(probed.as_dict())

    def test_probe_install_initial_state_does_not_select_unaddressed_secondary_iface(self):
        class UnaddressedSecondaryAdapter(ProbeAdapter):
            def list_interfaces(self):
                return ("lo", "eth0", "ens19")

            def ipv4_networks(self, interface: str):
                return ()

        probed = _probe_initial_state(
            recommended_config(), UnaddressedSecondaryAdapter()
        )
        self.assertEqual("", probed["LAN_IFS"])
        self.assertEqual("", probed["LAN_NETS"])

    def test_noninteractive_install_config_fails_actionably_without_addressed_lan(self):
        initial = choose_initial_config(
            SimpleNamespace(loha_conf=Path("/nonexistent/loha.conf")),
            non_interactive=True,
            adapter=type("NoAddressAdapter", (ProbeAdapter,), {
                "list_interfaces": lambda self: ("lo", "eth0", "ens19"),
                "ipv4_networks": lambda self, interface: (),
            })(),
            i18n=self.runtime,
        )
        with self.assertRaisesRegex(
            ConfigValidationError, "Non-interactive configuration requires LAN_IFS and LAN_NETS"
        ):
            resolve_config(
                non_interactive=True,
                adapter=ProbeAdapter(),
                i18n=self.runtime,
                initial=initial,
                initial_stage="network",
                local_check=None,
            )

    def test_noninteractive_install_lan_error_uses_selected_locale(self):
        runtime = build_runtime_i18n(
            Path(__file__).resolve().parents[1] / "locales", requested_locale="zh_CN"
        )
        initial = choose_initial_config(
            SimpleNamespace(loha_conf=Path("/nonexistent/loha.conf")),
            non_interactive=True,
            adapter=type("NoAddressAdapter", (ProbeAdapter,), {
                "list_interfaces": lambda self: ("lo", "eth0", "ens19"),
                "ipv4_networks": lambda self, interface: (),
            })(),
            i18n=runtime,
        )
        with self.assertRaisesRegex(ConfigValidationError, "非交互配置要求提供"):
            resolve_config(
                non_interactive=True,
                adapter=ProbeAdapter(),
                i18n=runtime,
                initial=initial,
                initial_stage="network",
                local_check=None,
            )

    def test_noninteractive_install_config_accepts_detected_and_explicit_lan(self):
        detected = choose_initial_config(
            SimpleNamespace(loha_conf=Path("/nonexistent/loha.conf")),
            non_interactive=True,
            adapter=ProbeAdapter(),
            i18n=self.runtime,
        )
        resolved, advanced, _notices = resolve_config(
            non_interactive=True,
            adapter=ProbeAdapter(),
            i18n=self.runtime,
            initial=detected,
            initial_stage="network",
            local_check=None,
        )
        self.assertEqual("eth1", resolved["LAN_IFS"])
        self.assertEqual("192.168.10.0/24", resolved["LAN_NETS"])
        self.assertFalse(advanced)

        explicit = recommended_config().as_dict()
        explicit.update(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "ens19",
                "LAN_NETS": "198.51.100.0/24",
            }
        )
        resolved_explicit, _advanced, _notices = resolve_config(
            non_interactive=True,
            adapter=type("NoAddressAdapter", (ProbeAdapter,), {
                "list_interfaces": lambda self: ("lo", "eth0", "ens19"),
                "ipv4_networks": lambda self, interface: (),
            })(),
            i18n=self.runtime,
            initial=type("InitialConfig", (), {"as_dict": lambda self: explicit})(),
            initial_stage="network",
            local_check=None,
        )
        self.assertEqual("ens19", resolved_explicit["LAN_IFS"])
        self.assertEqual("198.51.100.0/24", resolved_explicit["LAN_NETS"])

    def test_noninteractive_dynamic_config_is_probed_unless_dry_run(self):
        explicit = recommended_config().as_dict()
        explicit.update({"EXTERNAL_IFS": "eth0", "LISTEN_IPS": "dynamic", "LAN_IFS": "eth1", "LAN_NETS": "192.168.10.0/24"})

        class NoFib(ProbeAdapter):
            def __init__(self):
                super().__init__()
                self.probe = FakeNftProbe(refuse="fib daddr")

            def run(self, argv, *, input_text="", check=True, timeout_seconds=None):
                reply = self.probe.answer(argv, input_text)
                return reply if reply is not None else super().run(argv, input_text=input_text, check=check)

        def resolve(adapter, **kwargs):
            return resolve_config(
                non_interactive=True, adapter=adapter, i18n=self.runtime,
                initial=CanonicalConfig(explicit), initial_stage="network", **kwargs,
                local_check=None,
            )

        with self.assertRaisesRegex(CapabilityMissing, "LISTEN_IPS=dynamic cannot be used on this system: missing C9"):
            resolve(NoFib())
        adapter = NoFib()
        resolved, _advanced, _notices = resolve(adapter, probe_dynamic=False)
        self.assertEqual(("dynamic", ""), (resolved["LISTEN_IPS"], resolved["DEFAULT_SNAT_IP"]))
        self.assertEqual([], adapter.probe.loaded)

        # The setup plan probes unless it is a dry run, which loads nothing.
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        paths = Paths(owner_uid=os.getuid(), etc_dir=root / "etc", run_dir=root / "run")

        def plan(adapter, dry_run):
            with patch("loha.setup.run_prechecks", return_value=True), patch(
                "loha.setup.choose_initial_config", return_value=CanonicalConfig(explicit)
            ), patch("loha.setup.detect_upstream_firewall_target", return_value="network.target"), redirect_stdout(io.StringIO()):
                return setup_module.plan_setup(
                    paths, adapter, self.runtime, non_interactive=True, dry_run=dry_run, is_root=True,
                    config_option=None, assets=(), installing=False,
                )

        with self.assertRaises(CapabilityMissing):
            plan(NoFib(), dry_run=False)
        adapter = NoFib()
        self.assertEqual("dynamic", plan(adapter, dry_run=True).config["LISTEN_IPS"])
        self.assertEqual([], adapter.probe.loaded)

    def test_noninteractive_install_entrypoint_fails_before_mutation_without_addressed_lan(self):
        temp_dir = Path(tempfile.mkdtemp())
        output = io.StringIO()

        class NoAddressAdapter(ProbeAdapter):
            def list_interfaces(self):
                return ("lo", "eth0", "ens19")

            def ipv4_networks(self, interface: str):
                return ()

        paths = self._install_paths(temp_dir)
        with patch("loha.setup.run_prechecks", return_value=True), redirect_stdout(output):
            exit_code = main(["--non-interactive"], environment=_environment(paths, NoAddressAdapter()))

        self.assertEqual(1, exit_code)
        self.assertIn(
            "Non-interactive configuration requires LAN_IFS and LAN_NETS", output.getvalue()
        )
        self.assertIn("Provide explicit LAN_IFS and LAN_NETS", output.getvalue())
        self.assertFalse((temp_dir / "etc").exists())
        self.assertFalse((temp_dir / "prefix").exists())
        self.assertFalse((temp_dir / "run").exists())
        self.assertFalse((temp_dir / "systemd").exists())

    def test_the_standard_layouts_keep_every_path_in_the_test_directory(self):
        # Otherwise a test reads, or writes, the machine running it: with the
        # Debian package installed there, the installer's prechecks would see it.
        from test_behavior import layout

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        fixture = isolated_paths(self)
        for name, paths, base in (
            ("isolated_paths", fixture, fixture.etc_dir.parent),
            ("_install_paths", self._install_paths(root / "install"), root / "install"),
            ("_populate_uninstall_tree", self._populate_uninstall_tree(make_directory(root / "uninstall")), root / "uninstall"),
            ("test_behavior.layout", layout(root / "behavior"), root / "behavior"),
        ):
            with self.subTest(fixture=name):
                self.assertTrue(paths.other_install_markers)
                self.assertEqual([], paths_outside(paths, base))

    def test_install_beside_the_package_is_refused_before_anything_changes(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp_dir = Path(temporary)
            package_unit = temp_dir / "lib-systemd/loha.service"
            make_directory(package_unit.parent)
            package_unit.write_text("[Unit]\n", encoding="utf-8")
            paths = replace(self._install_paths(temp_dir), other_install_markers=(package_unit,))
            output = io.StringIO()
            with redirect_stdout(output), redirect_stderr(output):
                exit_code = main(["--non-interactive"], environment=_environment(paths, ProbeAdapter()))
            self.assertEqual(1, exit_code)
            self.assertIn(f"{package_unit} exists", output.getvalue())
            self.assertEqual({"lib-systemd", "lib-systemd/loha.service"},
                             {path.relative_to(temp_dir).as_posix() for path in temp_dir.rglob("*")})

    def _run_install_until_wizard(self, temp_dir, argv, *, owner_uid=None):
        """Run loha-install up to the config step and cancel there; returns (exit code, output, starting config or None)."""
        starting = []

        def stop_at_wizard(*, initial, **_kwargs):
            starting.append(initial)
            raise KeyboardInterrupt

        output = io.StringIO()
        paths = self._install_paths(temp_dir)
        if owner_uid is not None:
            paths = replace(paths, owner_uid=owner_uid)
        with patch("loha.setup.run_prechecks", return_value=True), patch(
            "loha.setup.resolve_config", side_effect=stop_at_wizard
        ), redirect_stdout(
            output
        ), redirect_stderr(output):
            try:
                exit_code = main(argv, environment=_environment(paths, ProbeAdapter()))
            except SystemExit as exc:
                exit_code = exc.code
        return exit_code, output.getvalue(), (starting[0] if starting else None)

    def test_install_does_not_read_loha_conf_from_the_working_directory(self):
        temp_dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        planted = normalize_mapping({**self.config.as_dict(), "LOCALE": "zh_CN"})
        (temp_dir / "loha.conf").write_text(render_canonical_text(planted), encoding="utf-8")
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(temp_dir)
        for argv in (["--non-interactive", "--dry-run"], ["--non-interactive"]):
            with self.subTest(argv=argv):
                exit_code, output, starting = self._run_install_until_wizard(temp_dir, argv)
                self.assertEqual(130, exit_code, output)
                self.assertEqual("both", starting["PROTECTION_MODE"])
                self.assertNotEqual("zh_CN", starting["LOCALE"])

    def test_install_starts_from_the_config_given_with_config_option(self):
        temp_dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        config_path = temp_dir / "start.conf"
        config_path.write_text(render_canonical_text(self.config), encoding="utf-8")
        config_path.chmod(0o640)
        for argv in (["-y", "--dry-run", "--config", str(config_path)], ["-y", "--config", str(config_path)]):
            with self.subTest(argv=argv):
                exit_code, output, starting = self._run_install_until_wizard(temp_dir, argv)
                self.assertEqual(130, exit_code, output)
                self.assertEqual("backends", starting["PROTECTION_MODE"])

    def test_install_refuses_a_config_other_users_can_change_before_writing_anything(self):
        temp_dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        config_path = temp_dir / "start.conf"
        config_path.write_text(render_canonical_text(self.config), encoding="utf-8")
        owner = config_path.stat().st_uid
        cases = (
            ("group-writable", 0o660, owner, "owned by root and not writable by group or others"),
            ("other-writable", 0o602, owner, "owned by root and not writable by group or others"),
            ("foreign owner", 0o600, owner + 1, "owned by root and not writable by group or others"),
            ("missing", None, owner, "cannot read"),
            # A valid config padded with comments: the size alone is refused.
            ("oversized", 0o600, owner, "larger than"),
        )
        for label, mode, expected_owner, message in cases:
            with self.subTest(label):
                path = config_path if mode is not None else temp_dir / "missing.conf"
                if label == "oversized":
                    config_path.write_text(render_canonical_text(self.config) + "#\n" * (4 << 20), encoding="utf-8")
                if mode is not None:
                    config_path.chmod(mode)
                with ExitStack() as stack:
                    if expected_owner != owner:
                        # The directories are the test user's, so the parent
                        # check would refuse first; this case is about the file.
                        stack.enter_context(patch("loha.setup_prompts.require_trusted_path"))
                    exit_code, output, starting = self._run_install_until_wizard(
                        temp_dir, ["-y", "--config", str(path)], owner_uid=expected_owner
                    )
                self.assertEqual(1, exit_code, output)
                self.assertIn(message, output)
                self.assertIsNone(starting)
                self.assertEqual(["start.conf"], sorted(item.name for item in temp_dir.iterdir()))

    def test_install_refuses_a_config_behind_a_link_or_in_a_directory_others_can_change(self):
        temp_dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        config_text = render_canonical_text(self.config)
        target = temp_dir / "start.conf"
        target.write_text(config_text, encoding="utf-8")
        target.chmod(0o600)
        link = temp_dir / "link.conf"
        link.symlink_to(target)
        open_dir = temp_dir / "open"
        open_dir.mkdir()
        (open_dir / "start.conf").write_text(config_text, encoding="utf-8")
        (open_dir / "start.conf").chmod(0o600)
        open_dir.chmod(0o777)
        self.addCleanup(open_dir.chmod, 0o700)
        cases = (
            ("symbolic link", link, f"refusing --config {link}: it is a symbolic link"),
            ("open directory", open_dir / "start.conf", f"refusing unsafe path {open_dir}"),
        )
        for label, path, message in cases:
            with self.subTest(label):
                exit_code, output, starting = self._run_install_until_wizard(temp_dir, ["-y", "--config", str(path)])
                self.assertEqual(1, exit_code, output)
                self.assertIn(message, output)
                self.assertIsNone(starting)

    def test_choose_install_initial_config_can_skip_import_and_use_defaults(self):
        system_config = Path(self.enterContext(tempfile.TemporaryDirectory())) / "loha.conf"
        system_config.write_text('EXTERNAL_IFS="eth8"\n', encoding="utf-8")
        with patch(
            "loha.setup_prompts._probe_initial_state",
            side_effect=lambda config, _adapter: config,
        ):
            result = choose_initial_config(
                SimpleNamespace(loha_conf=system_config),
                non_interactive=False,
                adapter=RecordingAdapter(),
                i18n=self.runtime,
                input_func=lambda _prompt: "0",
            )
        self.assertNotEqual("eth8", result["EXTERNAL_IFS"])
        self.assertEqual("en_US", result["LOCALE"])

    def test_choose_install_initial_config_rejects_legacy_syntax_import(self):
        system_config = Path(self.enterContext(tempfile.TemporaryDirectory())) / "loha.conf"
        system_config.write_text('EXTERNAL_IFS = "eth9"\n', encoding="utf-8")
        with self.assertRaises(ConfigSyntaxError):
            choose_initial_config(
                SimpleNamespace(loha_conf=system_config),
                non_interactive=False,
                adapter=RecordingAdapter(),
                i18n=self.runtime,
                input_func=lambda _prompt: "1",
            )

    def test_install_prechecks_stop_install_on_failure(self):
        prompts = []

        def fake_input(prompt: str) -> str:
            prompts.append(prompt)
            return ""

        with patch(
            "loha.setup_prompts.run_install_prechecks",
            return_value=[
                PrecheckResult(
                    level="fail",
                    message_key="install.precheck.root_fail",
                    default_message="Installer must run as root",
                )
            ],
        ):
            output = io.StringIO()
            with redirect_stdout(output):
                result = run_prechecks(
                    object(),
                    paths=SimpleNamespace(package_root=Path(__file__).resolve().parents[1], other_install_markers=()),
                    assets=(),
                    installing=True,
                    i18n=self.runtime,
                    non_interactive=False,
                    dry_run=False,
                    input_func=fake_input,
                )
        self.assertFalse(result)
        self.assertTrue(prompts)
        self.assertIn("Prechecks failed: 1", output.getvalue())

    def test_install_prechecks_localize_level_label(self):
        runtime = build_runtime_i18n(Path(__file__).resolve().parents[1] / "locales", requested_locale="zh_CN")
        output = io.StringIO()
        with patch(
            "loha.setup_prompts.run_install_prechecks",
            return_value=[
                PrecheckResult(
                    level="warn",
                    message_key="install.precheck.dry_run",
                    default_message="Dry-run mode: installation changes will not be applied",
                )
            ],
        ):
            with redirect_stdout(output):
                result = run_prechecks(
                    object(),
                    paths=SimpleNamespace(package_root=Path(__file__).resolve().parents[1], other_install_markers=()),
                    assets=(),
                    installing=True,
                    i18n=runtime,
                    non_interactive=True,
                    dry_run=False,
                )
        self.assertTrue(result)
        self.assertIn("[警告]", output.getvalue())

    def test_deploy_install_files_creates_layout_and_wrappers(self):
        temp_dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, temp_dir, ignore_errors=True)
        paths = IsolatedPaths(
            owner_uid=os.getuid(),
            etc_dir=temp_dir / "etc",
            prefix=temp_dir / "prefix",
            run_dir=temp_dir / "run",
            systemd_unit_dir=temp_dir / "systemd",
            other_install_markers=other_install_markers(temp_dir),
        )
        result = _deploy_install_files(
            paths,
            sources=_resolve_install_sources(),
            dry_run=False,
            i18n=self.runtime,
        )
        self.assertTrue(result.ok)
        self.assertTrue((paths.package_root / "loha" / "cli.py").exists())
        self.assertTrue((paths.locale_dir / "en_US.toml").exists())
        self.assertIn(f"exec {shlex.quote(sys.executable)} -I -S ", paths.cli_wrapper.read_text(encoding="utf-8"))
        unit_text = paths.service_unit.read_text(encoding="utf-8")
        self.assertIn(f"ExecStart={paths.loader_wrapper} {LOADER_RECONCILE_ENTRY}", unit_text)
        self.assertNotIn("firewalld", unit_text)
        self.assertIn("RuntimeDirectoryMode=0700", unit_text)
        self.assertIn("RuntimeDirectoryPreserve=yes", unit_text)
        # The configuration, its directory and the drop-in are the setup's to write.
        self.assertFalse(paths.etc_dir.exists())
        self.assertFalse(paths.service_dropin.parent.exists())
        self.assertTrue((paths.cli_wrapper.parent / "loha-install").exists())
        startup = shlex.quote(str(paths.package_root / "loha" / "startup.py"))
        for wrapper, module in (
            (paths.cli_wrapper, "loha.cli"),
            (paths.loader_wrapper, "loha.loader"),
            (paths.cli_wrapper.parent / "loha-install", "loha.install"),
        ):
            self.assertEqual(
                "#!/bin/sh\n"
                f"{SHARED_FILE_MARKER}\n"
                "PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH\n"
                "unset PYTHON PYTHONPATH PYTHONHOME PYTHONUSERBASE PYTHONSTARTUP PYTHONWARNINGS\n"
                f'exec {shlex.quote(sys.executable)} -I -S {startup} {module} "$@"\n',
                wrapper.read_text(encoding="utf-8"),
                wrapper,
            )

    def _private_source_copy(self, root):
        """The repository's install sources, copied as root would unpack them under umask 077."""
        repo = Path(__file__).resolve().parents[1]
        source = root / "source"
        for relative in ("src/loha", "locales", "release/keys"):
            shutil.copytree(repo / relative, source / relative, ignore=shutil.ignore_patterns("__pycache__"))
        # copytree copies what a link points to, so the installed tree holds no link either.
        (source / "release" / "keys" / "revoked.link").symlink_to("revoked")
        for directory, _subdirectories, files in os.walk(source):
            os.chmod(directory, 0o700)
            for name in files:
                if not (Path(directory) / name).is_symlink():
                    os.chmod(Path(directory) / name, 0o600)
        return _resolve_install_sources(source / "src" / "loha")

    def _assert_public_tree(self, top):
        for directory, subdirectories, files in os.walk(top):
            self.assertEqual(0o755, stat.S_IMODE(os.lstat(directory).st_mode), directory)
            for name in (*subdirectories, *files):
                info = os.lstat(Path(directory) / name)
                self.assertTrue(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode), (directory, name))
                if stat.S_ISREG(info.st_mode):
                    self.assertEqual(0o644, stat.S_IMODE(info.st_mode), (directory, name))

    def test_deployment_public_package_permissions_ignore_umask_on_install_and_upgrade(self):
        # An upgrade replaces each tree, and a dangling link in its place is replaced too.
        for existing in (None, "private", "dangling link"):
            with self.subTest(existing=existing), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                prefix = root / "prefix"
                paths = IsolatedPaths(
                    owner_uid=os.getuid(),
                    etc_dir=root / "etc",
                    prefix=prefix,
                    run_dir=root / "run",
                    systemd_unit_dir=root / "systemd",
                    other_install_markers=other_install_markers(root),
                )
                make_directory(paths.prefix)
                paths.prefix.chmod(0o755)
                for public_parent in (paths.package_root.parent, paths.cli_wrapper.parent):
                    make_directory(public_parent)
                    public_parent.chmod(0o755)
                trees = (paths.package_root / "loha", paths.locale_dir, paths.keys_dir)
                if existing == "private":
                    paths.package_root.mkdir(mode=0o700)
                elif existing == "dangling link":
                    make_directory(paths.package_root)
                    make_directory(paths.share_dir)
                    for tree in trees:
                        tree.symlink_to(root / "missing")
                original_umask = os.umask(0o077)
                try:
                    sources = self._private_source_copy(root)
                    result = _deploy_install_files(paths, sources=sources, dry_run=False, i18n=self.runtime)
                finally:
                    os.umask(original_umask)
                self.assertTrue(result.ok, result.error)
                self.assertEqual(0o755, stat.S_IMODE(paths.package_root.stat().st_mode))
                for tree in trees:
                    self._assert_public_tree(tree)
                self.assertTrue((paths.keys_dir / "revoked.link").is_file())
                self.assertTrue((paths.locale_dir / "zh_CN.toml").is_file())
                version = subprocess.run(
                    [str(paths.cli_wrapper), "version"], capture_output=True, text=True, check=False,
                )
                self.assertEqual(0, version.returncode, version.stderr)

    def test_deployment_does_not_use_path_chmod_for_package_root(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = IsolatedPaths(
                owner_uid=os.getuid(),
                etc_dir=root / "etc",
                prefix=root / "prefix",
                run_dir=root / "run",
                systemd_unit_dir=root / "systemd",
                other_install_markers=other_install_markers(root),
            )
            with patch.object(Path, "chmod", side_effect=AssertionError("path chmod forbidden")):
                result = _deploy_install_files(
                    paths,
                    sources=_resolve_install_sources(),
                    dry_run=False,
                    i18n=self.runtime,
                )
            self.assertTrue(result.ok, result.error)
            self.assertEqual(0o755, stat.S_IMODE(paths.package_root.stat().st_mode))

    def test_setup_writes_the_tuning_files_and_loads_only_them(self):
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
                "RP_FILTER_MODE": "loose_scoped",
                "CONNTRACK_MODE": "custom",
                "CONNTRACK_TARGET_MAX": "131072",
            }
        )
        adapter = RecordingAdapter()
        adapter.sysctl_values.update(
            {
                "net.netfilter.nf_conntrack_max": "131072",
                "net.netfilter.nf_conntrack_buckets": "32768",
            }
        )
        paths = self._tuning_paths(config)
        result = holding(paths, lambda lock: _write_tuning_files(paths, config, adapter, lock=lock, i18n=self.runtime))
        self.assertTrue(result.ok, result.error)
        self.assertEqual(
            [("sysctl", "-p", str(paths.forwarding_sysctl)), ("sysctl", "-p", str(paths.conntrack_sysctl))],
            adapter.run_calls,
        )
        self.assertNotIn("ip_forward", paths.forwarding_sysctl.read_text(encoding="utf-8"))
        self.assertIn("rp_filter = 2", paths.forwarding_sysctl.read_text(encoding="utf-8"))
        self.assertTrue(paths.conntrack_sysctl.exists())
        self.assertTrue(paths.conntrack_modprobe.exists())
        for path in (paths.forwarding_sysctl, paths.conntrack_sysctl, paths.conntrack_modprobe):
            self.assertEqual(0o644, stat.S_IMODE(path.stat().st_mode))
            self.assertEqual(os.geteuid(), path.stat().st_uid)

    def test_install_system_feature_apply_preserves_shared_dirs_and_neighbors_under_umask(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sysctl_dir = root / "sysctl.d"
            modprobe_dir = root / "modprobe.d"
            sysctl_dir.mkdir(mode=0o755)
            modprobe_dir.mkdir(mode=0o755)
            sysctl_dir.chmod(0o755)
            modprobe_dir.chmod(0o755)
            neighbor = sysctl_dir / "99-other.conf"
            neighbor.write_text("other\n", encoding="utf-8")
            neighbor.chmod(0o640)
            config = normalize_mapping(
                {
                    "EXTERNAL_IFS": "eth0",
                    "LISTEN_IPS": "203.0.113.10",
                    "DEFAULT_SNAT_IP": "203.0.113.10",
                    "LAN_IFS": "eth1",
                    "LAN_NETS": "192.168.10.0/24",
                    "PROTECTION_MODE": "backends",
                    "RP_FILTER_MODE": "loose_scoped",
                    "CONNTRACK_MODE": "standard",
                }
            )
            paths = UninstallTestPaths(owner_uid=os.getuid(), etc_dir=root / "etc", run_dir=root / "run")
            commit_saved(paths, config_text=render_canonical_text(config), rules_text="",
                                 source="test", reason="fixture", capture_history=False)
            original_umask = os.umask(0o077)
            adapter = RecordingAdapter()
            adapter.sysctl_values.update(
                {
                    "net.netfilter.nf_conntrack_max": "262144",
                    "net.netfilter.nf_conntrack_buckets": "65536",
                }
            )
            try:
                result = holding(paths, lambda lock: _write_tuning_files(paths, config, adapter, lock=lock, i18n=self.runtime))
            finally:
                os.umask(original_umask)

            self.assertTrue(result.ok, result.error)
            self.assertEqual(0o755, stat.S_IMODE(sysctl_dir.stat().st_mode))
            self.assertEqual(0o755, stat.S_IMODE(modprobe_dir.stat().st_mode))
            self.assertEqual(0o640, stat.S_IMODE(neighbor.stat().st_mode))
            self.assertEqual("other\n", neighbor.read_text(encoding="utf-8"))
            for path in (paths.forwarding_sysctl, paths.conntrack_sysctl, paths.conntrack_modprobe):
                self.assertEqual(0o644, stat.S_IMODE(path.stat().st_mode))
                self.assertEqual(os.geteuid(), path.stat().st_uid)

    def test_install_system_feature_apply_dry_run_is_localized(self):
        temp_dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        runtime = build_runtime_i18n(Path(__file__).resolve().parents[1] / "locales", requested_locale="zh_CN")
        paths = SimpleNamespace(
            owner_uid=os.getuid(),
            forwarding_sysctl=temp_dir / "90-loha-forwarding.conf",
            conntrack_sysctl=temp_dir / "90-loha-conntrack.conf",
            conntrack_modprobe=temp_dir / "loha-conntrack.conf",
        )
        adapter = RecordingAdapter()
        output = io.StringIO()
        config = normalize_mapping({**self.config.as_dict(), "RP_FILTER_MODE": "loose_scoped"})
        with redirect_stdout(output):
            result = _write_tuning_files(paths, config, adapter, lock=None, i18n=runtime)
        self.assertTrue(result.ok)
        self.assertIn(f"[dry-run] 执行 sysctl -p {paths.forwarding_sysctl}", output.getvalue())
        self.assertNotIn("--system", output.getvalue())
        self.assertFalse(adapter.run_calls)
        self.assertFalse(paths.forwarding_sysctl.exists())

    def test_setup_dry_run_names_the_host_reload_a_removal_implies(self):
        temp_dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, temp_dir)
        paths = SimpleNamespace(
            owner_uid=os.getuid(),
            forwarding_sysctl=temp_dir / "90-loha-forwarding.conf",
            conntrack_sysctl=temp_dir / "90-loha-conntrack.conf",
            conntrack_modprobe=temp_dir / "loha-conntrack.conf",
        )
        paths.forwarding_sysctl.write_text(with_marker("net.ipv4.conf.eth0.rp_filter = 2\n"), encoding="utf-8")
        output = io.StringIO()
        with redirect_stdout(output):
            result = _write_tuning_files(paths, self.config, RecordingAdapter(), lock=None, i18n=self.runtime)
        self.assertTrue(result.ok)
        self.assertIn("[dry-run] sysctl -e --system", output.getvalue())
        self.assertTrue(paths.forwarding_sysctl.exists())

    def test_install_system_feature_apply_reports_missing_sysctl(self):
        paths = self._tuning_paths(self.config)
        result = holding(paths, lambda lock: _write_tuning_files(paths, self.config, MissingSysctlAdapter(), lock=lock, i18n=self.runtime))
        self.assertFalse(result.ok)
        self.assertIn("Missing 'sysctl' command", result.error.render())

    def test_install_system_feature_apply_leaves_system_modes_coherent_for_status_reports(self):
        temp_dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        runtime_root = temp_dir / "runtime"
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
                "RP_FILTER_MODE": "system",
                "CONNTRACK_MODE": "system",
            }
        )
        paths = self._tuning_paths(config)
        paths.forwarding_sysctl.write_text(with_marker("net.ipv4.ip_forward = 1\n"), encoding="utf-8")
        paths.conntrack_sysctl.write_text(with_marker("stale\n"), encoding="utf-8")
        paths.conntrack_modprobe.write_text(with_marker("stale\n"), encoding="utf-8")
        adapter = RecordingAdapter()
        result = holding(paths, lambda lock: _write_tuning_files(paths, config, adapter, lock=lock, i18n=self.runtime))
        self.assertTrue(result.ok, result.error)
        # Removing LOHA's files hands their keys back to the host's configuration.
        self.assertEqual([("sysctl", "-e", "--system")], adapter.run_calls)
        # Forwarding is never persisted, so system mode removes the old file.
        self.assertFalse(paths.forwarding_sysctl.exists())
        self.assertFalse(paths.conntrack_sysctl.exists())
        self.assertFalse(paths.conntrack_modprobe.exists())

        runtime_paths = {
            "ip_forward": runtime_root / "ipv4" / "ip_forward",
            "conf_base": runtime_root / "ipv4" / "conf",
            "default": runtime_root / "ipv4" / "conf" / "default" / "rp_filter",
            "all": runtime_root / "ipv4" / "conf" / "all" / "rp_filter",
            "max": runtime_root / "netfilter" / "nf_conntrack_max",
            "buckets": runtime_root / "netfilter" / "nf_conntrack_buckets",
        }
        make_directory(runtime_paths["ip_forward"].parent)
        runtime_paths["ip_forward"].write_text("1\n", encoding="utf-8")
        make_directory(runtime_paths["default"].parent)
        runtime_paths["default"].write_text("0\n", encoding="utf-8")
        make_directory(runtime_paths["all"].parent)
        runtime_paths["all"].write_text("0\n", encoding="utf-8")
        adapter = FakeHostFilesAdapter()
        rpfilter_report = collect_rp_filter_status(paths, config, adapter, runtime_paths=runtime_paths)
        conntrack_report = collect_conntrack_status(paths, config, adapter, runtime_paths=runtime_paths)

        self.assertEqual("missing", rpfilter_report.file_mode)
        self.assertEqual("system", rpfilter_report.runtime_state)
        self.assertEqual("system", conntrack_report.runtime_state)

    def test_remove_installation_payload_removes_runtime_files(self):
        temp_dir = Path(tempfile.mkdtemp())
        paths = Paths(
            owner_uid=os.getuid(),
            prefix=temp_dir / "prefix",
            systemd_unit_dir=temp_dir / "systemd",
            other_install_markers=other_install_markers(temp_dir),
            run_dir=temp_dir / "run" / "loha",
        )
        make_directory(paths.cli_wrapper.parent)
        paths.cli_wrapper.parent.parent.chmod(0o755)
        paths.cli_wrapper.parent.chmod(0o755)
        make_directory(paths.loader_wrapper.parent)
        paths.loader_wrapper.parent.parent.chmod(0o755)
        paths.loader_wrapper.parent.chmod(0o755)
        make_directory(paths.package_root)
        make_directory(paths.share_dir)
        make_directory(paths.service_unit.parent)
        paths.service_unit.parent.chmod(0o755)
        make_directory(paths.run_dir)
        paths.cli_wrapper.write_text(with_marker("cli"), encoding="utf-8")
        paths.loader_wrapper.write_text(with_marker("loader"), encoding="utf-8")
        make_directory(paths.package_root / "loha")
        make_directory(paths.share_dir / "locales")
        paths.service_unit.write_text(with_marker("unit"), encoding="utf-8")
        paths.service_dropin.parent.mkdir(mode=0o755)
        paths.service_dropin.write_text(with_marker("[Unit]\n"), encoding="utf-8")
        result = _remove_installation_payload(paths, dry_run=False, i18n=self.runtime)
        self.assertTrue(result.ok)
        self.assertFalse(paths.cli_wrapper.exists())
        self.assertFalse(paths.loader_wrapper.exists())
        self.assertFalse(paths.service_unit.exists())
        self.assertFalse(paths.service_dropin.parent.exists())

    def test_remove_installation_payload_reports_directory_removal_failure(self):
        temp_dir = Path(tempfile.mkdtemp())
        paths = Paths(
            owner_uid=os.getuid(),
            prefix=temp_dir / "prefix",
            systemd_unit_dir=temp_dir / "systemd",
            other_install_markers=other_install_markers(temp_dir),
            run_dir=temp_dir / "run" / "loha",
        )
        make_directory(paths.cli_wrapper.parent)
        paths.cli_wrapper.parent.parent.chmod(0o755)
        paths.cli_wrapper.parent.chmod(0o755)
        make_directory(paths.loader_wrapper.parent)
        paths.loader_wrapper.parent.parent.chmod(0o755)
        paths.loader_wrapper.parent.chmod(0o755)
        make_directory(paths.package_root)
        make_directory(paths.share_dir)
        make_directory(paths.service_unit.parent)
        paths.service_unit.parent.chmod(0o755)
        make_directory(paths.run_dir)
        paths.cli_wrapper.write_text(with_marker("cli"), encoding="utf-8")
        paths.loader_wrapper.write_text(with_marker("loader"), encoding="utf-8")
        paths.service_unit.write_text(with_marker("unit"), encoding="utf-8")
        with patch("loha.install.remove_empty_directory", side_effect=OSError("busy")):
            result = _remove_installation_payload(paths, dry_run=False, i18n=self.runtime)
        self.assertFalse(result.ok)
        self.assertIn("busy", result.error.render())

    def test_remove_installation_payload_rejects_nonregular_shared_service_unit(self):
        for kind in ("directory", "fifo", "symlink"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                temp_dir = Path(temporary)
                service_unit = temp_dir / "systemd/loha.service"
                make_directory(service_unit.parent, 0o755)
                outside = temp_dir / "outside"
                if kind == "directory":
                    service_unit.mkdir()
                    (service_unit / "keep").write_text("keep\n", encoding="utf-8")
                elif kind == "fifo":
                    os.mkfifo(service_unit)
                else:
                    outside.write_text("outside\n", encoding="utf-8")
                    service_unit.symlink_to(outside)
                paths = Paths(
                    owner_uid=os.getuid(),
                    prefix=temp_dir / "prefix",
                    systemd_unit_dir=service_unit.parent,
                    other_install_markers=other_install_markers(temp_dir),
                    run_dir=temp_dir / "run/loha",
                )

                result = _remove_installation_payload(paths, dry_run=False, i18n=self.runtime)

                self.assertFalse(result.ok)
                self.assertTrue(service_unit.exists() or service_unit.is_symlink())
                if kind == "directory":
                    self.assertEqual("keep\n", (service_unit / "keep").read_text(encoding="utf-8"))
                if kind == "symlink":
                    self.assertEqual("outside\n", outside.read_text(encoding="utf-8"))

    def test_remove_uninstall_data_can_remove_config_and_sysctl_files(self):
        temp_dir = Path(tempfile.mkdtemp())
        paths = SimpleNamespace(
            owner_uid=os.getuid(),
            etc_dir=temp_dir / "etc",
            forwarding_sysctl=temp_dir / "90-loha-forwarding.conf",
            conntrack_sysctl=temp_dir / "90-loha-conntrack.conf",
            conntrack_modprobe=temp_dir / "loha-conntrack.conf",
        )
        make_directory(paths.etc_dir)
        (paths.etc_dir / "loha.conf").write_text("conf", encoding="utf-8")
        paths.forwarding_sysctl.write_text(with_marker("nat"), encoding="utf-8")
        paths.conntrack_sysctl.write_text(with_marker("ct"), encoding="utf-8")
        paths.conntrack_modprobe.write_text(with_marker("modprobe"), encoding="utf-8")
        result = _remove_uninstall_data(
            paths,
            remove_config_data=True,
            dry_run=False,
            i18n=self.runtime,
        )
        self.assertTrue(result.ok)
        self.assertFalse(paths.etc_dir.exists())
        self.assertFalse(paths.forwarding_sysctl.exists())
        self.assertFalse(paths.conntrack_sysctl.exists())
        self.assertFalse(paths.conntrack_modprobe.exists())

    def test_remove_uninstall_data_rejects_shared_symlink_targets(self):
        temp_dir = Path(tempfile.mkdtemp())
        paths = SimpleNamespace(
            owner_uid=os.getuid(),
            etc_dir=temp_dir / "etc",
            forwarding_sysctl=temp_dir / "90-loha-forwarding.conf",
            conntrack_sysctl=temp_dir / "90-loha-conntrack.conf",
            conntrack_modprobe=temp_dir / "loha-conntrack.conf",
        )
        make_directory(paths.etc_dir)
        outside = temp_dir / "outside"
        outside.write_text("untouched\n", encoding="utf-8")
        paths.forwarding_sysctl.symlink_to(outside)
        paths.conntrack_sysctl.write_text(with_marker("ct\n"), encoding="utf-8")
        paths.conntrack_modprobe.write_text(with_marker("modprobe\n"), encoding="utf-8")

        result = _remove_uninstall_data(
            paths,
            remove_config_data=False,
            dry_run=False,
            i18n=self.runtime,
        )

        self.assertFalse(result.ok)
        self.assertTrue(paths.forwarding_sysctl.is_symlink())
        self.assertEqual("untouched\n", outside.read_text(encoding="utf-8"))
        # The modprobe file goes first and the sysctl files after it, so the
        # refusal leaves a sysctl file for the retry to remove and reload.
        self.assertFalse(paths.conntrack_modprobe.exists())
        self.assertTrue(paths.conntrack_sysctl.exists())

    def test_remove_uninstall_data_keeps_core_config_and_history_but_removes_tuning(self):
        temp_dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, temp_dir)
        etc_dir = temp_dir / "etc"
        loha_conf = etc_dir / "loha.conf"
        rules_conf = etc_dir / "rules.conf"
        history_dir = etc_dir / "history"
        state_file = etc_dir / "state.json"
        leftover_dir = etc_dir / "leftover"
        scratch_file = etc_dir / "cache.tmp"
        paths = SimpleNamespace(
            owner_uid=os.getuid(),
            etc_dir=etc_dir,
            loha_conf=loha_conf,
            rules_conf=rules_conf,
            history_dir=history_dir,
            forwarding_sysctl=temp_dir / "90-loha-forwarding.conf",
            conntrack_sysctl=temp_dir / "90-loha-conntrack.conf",
            conntrack_modprobe=temp_dir / "loha-conntrack.conf",
        )
        make_directory(history_dir)
        make_directory(leftover_dir)
        loha_conf.write_text("conf", encoding="utf-8")
        rules_conf.write_text("rules", encoding="utf-8")
        make_directory(history_dir / "snapshot-1")
        (history_dir / "snapshot-1" / "loha.conf").write_text("snapshot", encoding="utf-8")
        state_file.write_text("state", encoding="utf-8")
        (leftover_dir / "leftover.json").write_text("{}", encoding="utf-8")
        scratch_file.write_text("cache", encoding="utf-8")
        for target in (paths.forwarding_sysctl, paths.conntrack_sysctl, paths.conntrack_modprobe):
            target.write_text(with_marker("tuning"), encoding="utf-8")
        result = _remove_uninstall_data(
            paths,
            remove_config_data=False,
            dry_run=False,
            i18n=self.runtime,
        )
        self.assertTrue(result.ok)
        self.assertTrue(loha_conf.exists())
        self.assertTrue(rules_conf.exists())
        self.assertTrue(history_dir.exists())
        self.assertFalse(state_file.exists())
        self.assertFalse(leftover_dir.exists())
        self.assertFalse(scratch_file.exists())
        # Tuning files are derived from loha.conf and never retained.
        self.assertFalse(paths.forwarding_sysctl.exists())
        self.assertFalse(paths.conntrack_sysctl.exists())
        self.assertFalse(paths.conntrack_modprobe.exists())

    def test_system_adapter_nft_reset_is_idempotent_only_for_proven_absence(self):
        class FakeNftAdapter(SubprocessSystemAdapter):
            def __init__(self, result):
                self.result = result
                self.calls = []

            def command_exists(self, name):
                return name == "nft"

            def run(self, argv, *, input_text="", check=True, timeout_seconds=None):
                self.calls.append((tuple(argv), input_text))
                return self.result

        absent = FakeNftAdapter(
            subprocess.CompletedProcess(
                ["nft"], 1, stdout="", stderr="Error: Could not process rule: No such file or directory"
            )
        )
        self.assertEqual((), absent.nft_table_reset_commands("ip", "loha_port_forwarder"))

        unknown = FakeNftAdapter(
            subprocess.CompletedProcess(["nft"], 1, stdout="", stderr="Error: Permission denied")
        )
        with self.assertRaises(ApplyError):
            unknown.nft_table_reset_commands("ip", "loha_port_forwarder")

    def test_system_adapter_nft_reset_destroys_an_existing_table_when_supported(self):
        class ExistingNftAdapter(SubprocessSystemAdapter):
            def __init__(self):
                self.calls = []

            def command_exists(self, name):
                return name == "nft"

            def run(self, argv, *, input_text="", check=True, timeout_seconds=None):
                self.calls.append((tuple(argv), input_text))
                if tuple(argv) == ("nft", "list", "table", "ip", "loha_port_forwarder"):
                    return subprocess.CompletedProcess(argv, 0, stdout="table ip loha_port_forwarder {}\n", stderr="")
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        adapter = ExistingNftAdapter()
        self.assertEqual(
            ("destroy table ip loha_port_forwarder",),
            adapter.nft_table_reset_commands("ip", "loha_port_forwarder"),
        )
        self.assertEqual(
            ("nft", "-c", "-f", "-"),
            adapter.calls[-1][0],
        )

    def test_uninstall_stop_failure_keeps_the_installed_recovery_payload(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = self._populate_uninstall_tree(root)
            adapter = FailingCleanupAdapter({("systemctl", "stop", "loha.service"): "ExecStop boom"}, unit=paths.service_unit)
            args = SimpleNamespace(
                non_interactive=True,
                purge=True,
                dry_run=False,
            )

            with patch("loha.install.SubprocessSystemAdapter", return_value=adapter), patch(
                "loha.install.setup_i18n", return_value=self.runtime
            ):
                result = cmd_uninstall(args, paths)

            self.assertEqual(1, result)
            self.assertTrue(paths.loader_wrapper.exists())
            self.assertTrue(paths.service_unit.exists())
            self.assertTrue((paths.prefix / "bin" / "loha-install").exists())
            self.assertTrue(paths.package_root.exists())

            adapter.failures.clear()
            with patch("loha.install.SubprocessSystemAdapter", return_value=adapter), patch(
                "loha.install.setup_i18n", return_value=self.runtime
            ):
                retried = cmd_uninstall(args, paths)
            self.assertEqual(0, retried)
            for target in (paths.loader_wrapper, paths.service_unit, paths.package_root,
                           paths.run_dir, paths.etc_dir, paths.forwarding_sysctl,
                           paths.conntrack_sysctl, paths.conntrack_modprobe):
                self.assertFalse(target.exists(), str(target))

    def test_uninstall_refuses_a_loader_wrapper_without_the_marker(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = self._populate_uninstall_tree(root)
            paths.loader_wrapper.write_text("foreign administrator content\n", encoding="utf-8")
            args = SimpleNamespace(
                non_interactive=True,
                purge=False,
                dry_run=False,
            )
            adapter = UninstallAdapter(unit=paths.service_unit)
            with patch("loha.install.SubprocessSystemAdapter", return_value=adapter), patch(
                "loha.install.setup_i18n", return_value=self.runtime
            ):
                result = cmd_uninstall(args, paths)
            self.assertEqual(1, result)
            self.assertTrue(paths.loader_wrapper.exists())
            self.assertTrue(paths.service_unit.exists())

    def test_purge_reloads_global_sysctl_without_external_handoff(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = self._populate_uninstall_tree(root)
            paths.forwarding_sysctl.write_text(
                with_marker("net.ipv4.ip_forward = 1\n"), encoding="utf-8"
            )
            unrelated_mask = paths.forwarding_sysctl.parent / "40-vendor-mask.conf"
            unrelated_mask.symlink_to("/dev/null")

            class GlobalReloadAdapter(UninstallAdapter):
                def __init__(self, unit):
                    super().__init__(unit)
                    self.reads = []

                def read_sysctl_value(self, key: str) -> str:
                    self.reads.append(key)
                    return super().read_sysctl_value(key)

                def run(self, argv, *, input_text: str = "", check: bool = True, timeout_seconds=None):
                    if tuple(argv) == ("sysctl", "-e", "--system"):
                        self.run_calls.append(tuple(argv))
                        return subprocess.CompletedProcess(
                            argv, 0, stdout="* Applying /etc/sysctl.d settings...\n", stderr=""
                        )
                    return super().run(argv, input_text=input_text, check=check)

            adapter = GlobalReloadAdapter(unit=paths.service_unit)
            output = io.StringIO()
            args = SimpleNamespace(
                non_interactive=True,
                purge=True,
                dry_run=False,
            )
            with patch("loha.install.SubprocessSystemAdapter", return_value=adapter), patch(
                "loha.install.setup_i18n", return_value=self.runtime
            ), redirect_stdout(output):
                result = cmd_uninstall(args, paths)

            self.assertEqual(0, result)
            self.assertEqual(1, adapter.run_calls.count(("sysctl", "-e", "--system")))
            # The only read is the informational ip_forward notice after reload.
            self.assertEqual(["net.ipv4.ip_forward"], adapter.reads)
            self.assertFalse(paths.forwarding_sysctl.exists())
            self.assertTrue(unrelated_mask.is_symlink())
            rendered_output = output.getvalue()
            self.assertIn("Applying /etc/sysctl.d settings", rendered_output)
            self.assertIn("system-wide sysctl", rendered_output.casefold())
            self.assertLess(
                rendered_output.index("LOHA has been removed"),
                rendered_output.index("the global sysctl configuration was reloaded"),
            )

    def test_uninstall_nft_failure_keeps_the_installed_recovery_payload(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = self._populate_uninstall_tree(root)
            adapter = FailingCleanupAdapter({("nft", "destroy", "table", "ip", "loha_port_forwarder"): "nft boom"}, unit=paths.service_unit)
            args = SimpleNamespace(
                non_interactive=True,
                purge=True,
                dry_run=False,
            )

            with patch("loha.install.SubprocessSystemAdapter", return_value=adapter), patch(
                "loha.install.setup_i18n", return_value=self.runtime
            ):
                result = cmd_uninstall(args, paths)

            self.assertEqual(1, result)
            self.assertTrue(paths.loader_wrapper.exists())
            self.assertTrue(paths.service_unit.exists())
            self.assertTrue(paths.package_root.exists())

    def test_uninstall_missing_systemctl_keeps_the_installed_recovery_payload(self):
        class MissingSystemctlAdapter(UninstallAdapter):
            def command_exists(self, name: str) -> bool:
                return name in {"sysctl", "nft"}

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = self._populate_uninstall_tree(root)
            adapter = MissingSystemctlAdapter(unit=paths.service_unit)
            args = SimpleNamespace(
                non_interactive=True,
                purge=True,
                dry_run=False,
            )

            with patch("loha.install.SubprocessSystemAdapter", return_value=adapter), patch(
                "loha.install.setup_i18n", return_value=self.runtime
            ):
                result = cmd_uninstall(args, paths)

            self.assertEqual(1, result)
            self.assertTrue(paths.loader_wrapper.exists())
            self.assertTrue(paths.service_unit.exists())
            self.assertTrue(paths.package_root.exists())

    def test_a_failed_host_sysctl_reload_warns_and_the_uninstall_finishes(self):
        # LOHA's files are already gone, so the failure comes from another
        # package's file; it must not leave LOHA half removed.
        adapter = IpForwardNoticeAdapter("0", failing_command=("sysctl", "-e", "--system"))

        paths, result, output = self._uninstall_with_ip_forward(adapter, purge=True)

        self.assertEqual(0, result, output)
        self.assertIn(
            "WARNING: sysctl -e --system: exit status 1; stderr: command failed. The uninstall continues",
            output,
        )
        self.assertIn("sudo sysctl -e --system", output)
        self.assertNotIn("Uninstall is not complete", output)
        state = _summary_sections(output)["Current state:"]
        self.assertIn(
            "reloading the global sysctl configuration (`sysctl -e --system`) failed, see the warning above", state
        )
        self.assertNotIn("the global sysctl configuration was reloaded", output)
        self.assertFalse(paths.package_root.exists())
        self.assertEqual(1, adapter.run_calls.count(("sysctl", "-e", "--system")))

    def test_an_uninstall_without_loha_sysctl_files_reloads_nothing(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = self._populate_uninstall_tree(Path(temporary))
            for path in (paths.forwarding_sysctl, paths.conntrack_sysctl):
                path.unlink(missing_ok=True)
            adapter = UninstallAdapter(unit=paths.service_unit)
            output = io.StringIO()
            with patch("loha.install.SubprocessSystemAdapter", return_value=adapter), patch(
                "loha.install.setup_i18n", return_value=self.runtime
            ), redirect_stdout(output):
                result = cmd_uninstall(SimpleNamespace(non_interactive=True, purge=True, dry_run=False), paths)

            self.assertEqual(0, result, output.getvalue())
            self.assertEqual([], [call for call in adapter.run_calls if call[0] == "sysctl"])
            self.assertNotIn("sysctl -e --system", output.getvalue())

    def test_uninstall_does_not_query_per_key_sysctl_readback(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = self._populate_uninstall_tree(root)
            paths.forwarding_sysctl.write_text(with_marker("net.ipv4.ip_forward = 1\n"), encoding="utf-8")

            class MismatchingReadbackAdapter(UninstallAdapter):
                def __init__(self, unit):
                    super().__init__(unit)
                    self.reads = []

                def read_sysctl_value(self, key: str) -> str:
                    self.reads.append(key)
                    return "0"

            adapter = MismatchingReadbackAdapter(unit=paths.service_unit)
            args = SimpleNamespace(
                non_interactive=True,
                purge=False,
                dry_run=False,
            )
            with patch("loha.install.SubprocessSystemAdapter", return_value=adapter), patch(
                "loha.install.setup_i18n", return_value=self.runtime
            ), redirect_stdout(io.StringIO()):
                result = cmd_uninstall(args, paths)
            self.assertEqual(0, result)
            # Only the informational ip_forward notice reads a value; it never
            # gates the uninstall, so a mismatching readback still succeeds.
            self.assertEqual(["net.ipv4.ip_forward"], adapter.reads)
            self.assertEqual(1, adapter.run_calls.count(("sysctl", "-e", "--system")))
            self.assertFalse(paths.forwarding_sysctl.exists())
            self.assertFalse(paths.package_root.exists())

    def test_partial_tuning_file_removal_is_finished_by_a_retry(self):
        # Whichever tuning file cannot be removed, a sysctl file is still there
        # for the retry, which therefore reloads the host's configuration.
        for failing in ("conntrack_sysctl", "conntrack_modprobe"):
            with self.subTest(failing=failing), tempfile.TemporaryDirectory() as temporary:
                paths = self._populate_uninstall_tree(Path(temporary))
                paths.forwarding_sysctl.write_text(with_marker("net.ipv4.ip_forward = 1\n"), encoding="utf-8")
                paths.conntrack_sysctl.write_text(
                    with_marker("net.netfilter.nf_conntrack_max = 0\n"), encoding="utf-8"
                )
                args = SimpleNamespace(non_interactive=True, purge=True, dry_run=False)
                adapter = UninstallAdapter(unit=paths.service_unit)
                original_remove_shared = __import__(
                    "loha.install", fromlist=["remove_or_show_shared_file"]
                ).remove_or_show_shared_file
                target = getattr(paths, failing)
                failures = {"pending": True}

                def fail_once(path, **kwargs):
                    if Path(path) == target and failures["pending"]:
                        failures["pending"] = False
                        raise OSError("tuning file busy")
                    return original_remove_shared(path, **kwargs)

                with patch("loha.install.SubprocessSystemAdapter", return_value=adapter), patch(
                    "loha.install.setup_i18n", return_value=self.runtime
                ), patch("loha.install.remove_or_show_shared_file", side_effect=fail_once), redirect_stdout(
                    io.StringIO()
                ):
                    first = cmd_uninstall(args, paths)
                self.assertEqual(1, first)
                self.assertNotIn(("sysctl", "-e", "--system"), adapter.run_calls)
                self.assertTrue(paths.conntrack_sysctl.exists())

                with patch("loha.install.SubprocessSystemAdapter", return_value=adapter), patch(
                    "loha.install.setup_i18n", return_value=self.runtime
                ), redirect_stdout(io.StringIO()):
                    second = cmd_uninstall(args, paths)
                self.assertEqual(0, second)
                self.assertEqual(1, adapter.run_calls.count(("sysctl", "-e", "--system")))
                self.assertFalse(paths.package_root.exists())

    def test_uninstall_reloads_sysctl_after_tuning_removal_then_systemd_after_unit_removal(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = self._populate_uninstall_tree(root)

            class OrderingAdapter(UninstallAdapter):
                def __init__(self, observed_paths, unit):
                    super().__init__(unit)
                    self.observed_paths = observed_paths
                    self.tuning_absent_at_reload = None
                    self.service_absent_at_reload = None

                def run(self, argv, *, input_text: str = "", check: bool = True, timeout_seconds=None):
                    command = tuple(argv)
                    if command == ("sysctl", "-e", "--system"):
                        self.tuning_absent_at_reload = all(
                            not target.exists()
                            for target in (
                                self.observed_paths.forwarding_sysctl,
                                self.observed_paths.conntrack_sysctl,
                                self.observed_paths.conntrack_modprobe,
                            )
                        )
                    if command == ("systemctl", "daemon-reload"):
                        self.service_absent_at_reload = not self.observed_paths.service_unit.exists()
                    return super().run(argv, input_text=input_text, check=check)

            adapter = OrderingAdapter(paths, unit=paths.service_unit)
            args = SimpleNamespace(
                non_interactive=True,
                purge=True,
                dry_run=False,
            )

            with patch("loha.install.SubprocessSystemAdapter", return_value=adapter), patch(
                "loha.install.setup_i18n", return_value=self.runtime
            ):
                result = cmd_uninstall(args, paths)

            self.assertEqual(0, result)
            self.assertTrue(adapter.tuning_absent_at_reload)
            self.assertTrue(adapter.service_absent_at_reload)

    def test_uninstall_partial_payload_failure_reloads_manager_and_keeps_installer(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = self._populate_uninstall_tree(root)
            adapter = UninstallAdapter(unit=paths.service_unit)
            real_remove_empty_directory = __import__(
                "loha.install", fromlist=["remove_empty_directory"]
            ).remove_empty_directory

            def fail_loader_directory(path, *, owner):
                if path == paths.loader_wrapper.parent:
                    raise OSError("loader directory busy")
                return real_remove_empty_directory(path, owner=owner)

            args = SimpleNamespace(
                non_interactive=True,
                purge=True,
                dry_run=False,
            )
            with patch("loha.install.SubprocessSystemAdapter", return_value=adapter), patch(
                "loha.install.remove_empty_directory", side_effect=fail_loader_directory
            ), patch("loha.install.setup_i18n", return_value=self.runtime):
                result = cmd_uninstall(args, paths)
            self.assertEqual(1, result)
            self.assertFalse(paths.cli_wrapper.exists())
            self.assertFalse(paths.loader_wrapper.exists())
            self.assertFalse(paths.service_unit.exists())
            self.assertTrue((paths.prefix / "bin" / "loha-install").exists())
            self.assertTrue(paths.package_root.exists())
            self.assertIn(("systemctl", "daemon-reload"), adapter.run_calls)

    def test_uninstall_reloads_manager_when_unit_file_is_already_missing(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = self._populate_uninstall_tree(root)
            paths.service_unit.unlink()

            class ManagerLoadedAdapter(UninstallAdapter):
                def __init__(self, unit):
                    super().__init__(unit)
                    self.reloaded = False

                def run(self, argv, *, input_text: str = "", check: bool = True, timeout_seconds=None):
                    command = tuple(argv)
                    if command == ("systemctl", "show", "--property=LoadState", "--value", "loha.service"):
                        return subprocess.CompletedProcess(
                            argv,
                            0,
                            stdout=("not-found\n" if self.reloaded else "loaded\n"),
                            stderr="",
                        )
                    if command == ("systemctl", "daemon-reload"):
                        self.reloaded = True
                    return super().run(argv, input_text=input_text, check=check)

            adapter = ManagerLoadedAdapter(unit=paths.service_unit)
            args = SimpleNamespace(
                non_interactive=True,
                purge=True,
                dry_run=False,
            )
            with patch("loha.install.SubprocessSystemAdapter", return_value=adapter), patch(
                "loha.install.setup_i18n", return_value=self.runtime
            ):
                result = cmd_uninstall(args, paths)
            self.assertEqual(0, result)
            self.assertTrue(adapter.reloaded)

    def test_uninstall_retries_daemon_reload_after_payload_partial_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = self._populate_uninstall_tree(root)

            class FlakyDaemonReloadAdapter(UninstallAdapter):
                def __init__(self, unit):
                    super().__init__(unit)
                    self.reload_attempts = 0

                def run(self, argv, *, input_text: str = "", check: bool = True, timeout_seconds=None):
                    if tuple(argv) == ("systemctl", "daemon-reload"):
                        self.reload_attempts += 1
                        if self.reload_attempts == 1:
                            self.run_calls.append(tuple(argv))
                            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="reload boom")
                    return super().run(argv, input_text=input_text, check=check)

            adapter = FlakyDaemonReloadAdapter(unit=paths.service_unit)
            args = SimpleNamespace(
                non_interactive=True,
                purge=True,
                dry_run=False,
            )
            with patch("loha.install.SubprocessSystemAdapter", return_value=adapter), patch(
                "loha.install.setup_i18n", return_value=self.runtime
            ):
                first = cmd_uninstall(args, paths)
                # The unit is gone and nothing records that the reload failed;
                # the rerun reloads anyway.
                self.assertFalse(paths.service_unit.exists())
                second = cmd_uninstall(args, paths)
            self.assertEqual(1, first)
            self.assertEqual(0, second)
            self.assertEqual(2, adapter.reload_attempts)

    def test_a_failed_step_without_a_message_stops_instead_of_printing_nothing(self):
        with self.assertRaisesRegex(LohaError, "install step failed without an error message"):
            InstallStepResult(ok=False).failure_message()

    def test_repeated_uninstall_is_idempotent_after_the_first_success(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = self._populate_uninstall_tree(root)
            adapter = RepeatUninstallAdapter(unit=paths.service_unit)
            args = SimpleNamespace(
                non_interactive=True,
                purge=True,
                dry_run=False,
            )

            with patch("loha.install.SubprocessSystemAdapter", return_value=adapter), patch(
                "loha.install.setup_i18n", return_value=self.runtime
            ):
                first_result = cmd_uninstall(args, paths)
                adapter.first_run = False
                second_result = cmd_uninstall(args, paths)

            self.assertEqual(0, first_result)
            self.assertEqual(0, second_result)
            self.assertFalse(paths.run_dir.exists())

    def _run_prerm_uninstall(self, paths, adapter):
        """Run the uninstall as the package's prerm does; return its exit status and output."""
        make_directory(paths.package_root / "loha")
        (paths.package_root / "loha" / "cli.py").write_text("# program\n", encoding="utf-8")
        (paths.locale_dir / "en_US.toml").write_text("# catalog\n", encoding="utf-8")
        make_directory(paths.service_dropin.parent)
        paths.service_dropin.write_text(with_marker("[Unit]\n"), encoding="utf-8")
        paths.loha_conf.write_text("# user data\n", encoding="utf-8")
        output = io.StringIO()
        with patch("loha.install.setup_i18n", return_value=self.runtime), redirect_stdout(output), redirect_stderr(output):
            status = main(["--uninstall", "--non-interactive"], environment=_environment(paths, adapter))
        return status, output.getvalue()

    def _uninstall_leaves(self, paths, root):
        """Run a confirmed uninstall without --purge; return every path left below root."""
        status, output = self._run_prerm_uninstall(paths, RepeatUninstallAdapter(unit=paths.service_unit))
        self.assertEqual(0, status, output)
        return {path.relative_to(root).as_posix() for path in root.rglob("*")}

    def _package_paths(self, root):
        paths = replace(self._populate_uninstall_tree(root), package_managed=True, systemd_config_dir=root / "etc/systemd")
        make_directory(paths.systemd_config_dir)
        return paths

    def test_uninstall_of_a_source_install_confirms_systemd_forgot_the_unit(self):
        class KeepsUnitLoadedAdapter(RepeatUninstallAdapter):
            def answer(self, argv):
                reply = super().answer(argv)
                if tuple(argv) == ("systemctl", "daemon-reload"):
                    self.unit_loaded = True  # a reload that did not drop the deleted unit
                return reply

        with tempfile.TemporaryDirectory() as temporary:
            paths = self._populate_uninstall_tree(Path(temporary))
            status, output = self._run_prerm_uninstall(paths, KeepsUnitLoadedAdapter(unit=paths.service_unit))
            self.assertEqual(1, status)
            self.assertIn("systemd manager still reports loha.service as loaded after daemon-reload", output)

    def test_uninstall_of_the_package_confirms_its_unit_is_stopped_and_disabled(self):
        # dpkg deletes the unit file after the uninstall, so systemd still loads it here.
        class StaysEnabledAdapter(RepeatUninstallAdapter):
            def answer(self, argv):
                if tuple(argv) == ("systemctl", "disable", "loha.service"):
                    return None
                return super().answer(argv)

        with tempfile.TemporaryDirectory() as temporary:
            paths = self._package_paths(Path(temporary))
            adapter = RepeatUninstallAdapter(unit=paths.service_unit)
            self.assertEqual(0, self._run_prerm_uninstall(paths, adapter)[0])
            reload_at = adapter.run_calls.index(("systemctl", "daemon-reload"))
            self.assertIn(("systemctl", "is-enabled", "loha.service"), adapter.run_calls[reload_at:])
            self.assertTrue(paths.service_unit.exists())
        with tempfile.TemporaryDirectory() as temporary:
            paths = self._package_paths(Path(temporary))
            status, output = self._run_prerm_uninstall(paths, StaysEnabledAdapter(unit=paths.service_unit))
            self.assertEqual(1, status)
            self.assertIn("systemd manager reports loha.service as enabled after daemon-reload", output)

    def test_uninstall_of_a_source_install_removes_every_program_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = self._populate_uninstall_tree(root)
            self.assertEqual(
                {
                    "etc", "etc/loha", "etc/loha/loha.conf", "etc/.loha-locks", "etc/.loha-locks/control.lock",
                    "etc/sysctl.d", "etc/modprobe.d", "run",
                    "prefix", "prefix/bin", "prefix/libexec", "prefix/lib", "prefix/share",
                    "systemd",
                },
                self._uninstall_leaves(paths, root),
            )

    def test_uninstall_of_the_package_leaves_every_file_dpkg_owns(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = self._package_paths(root)
            self.assertEqual(
                {
                    "etc", "etc/loha", "etc/loha/loha.conf", "etc/.loha-locks", "etc/.loha-locks/control.lock",
                    "etc/sysctl.d", "etc/modprobe.d", "etc/systemd", "run",
                    "prefix", "prefix/bin", "prefix/bin/loha", "prefix/bin/loha-install",
                    "prefix/libexec", "prefix/libexec/loha", "prefix/libexec/loha/loader.sh",
                    "prefix/lib", "prefix/lib/loha-port-forwarder", "prefix/lib/loha-port-forwarder/loha",
                    "prefix/lib/loha-port-forwarder/loha/cli.py",
                    "prefix/share", "prefix/share/loha", "prefix/share/loha/locales",
                    "prefix/share/loha/locales/en_US.toml",
                    "systemd", "systemd/loha.service",
                },
                self._uninstall_leaves(paths, root),
            )

    def _rescue_dir_from_a_failed_rollback(self, paths):
        """The rescue directory a rollback leaves when it cannot clean up, made by the rollback itself."""
        for snat_ip in ("203.0.113.10", "203.0.113.20"):
            config = normalize_mapping(
                {
                    "EXTERNAL_IFS": "eth0", "LISTEN_IPS": snat_ip, "DEFAULT_SNAT_IP": snat_ip,
                    "LAN_IFS": "eth1", "LAN_NETS": "192.168.10.0/24",
                }
            )
            commit_saved(paths, config_text=render_canonical_text(config), rules_text="", source="test", reason=snat_ip)
        rollback_remove = __import__("loha.rollback", fromlist=["remove_path"]).remove_path

        def keep_rescue(path, *, owner):
            if path.parent == paths.etc_dir:
                raise OSError("cleanup failed")
            return rollback_remove(path, owner=owner)

        with patch("loha.rollback.remove_path", side_effect=keep_rescue), self.assertRaises(HistoryError) as caught:
            rollback_snapshot(paths, "latest")
        return caught.exception.rescue_dir

    def _uninstall_main(self, paths, *argv):
        out, err = io.StringIO(), io.StringIO()
        adapter = RepeatUninstallAdapter(unit=paths.service_unit)
        with patch("loha.install.setup_i18n", return_value=self.runtime), redirect_stdout(out), redirect_stderr(err):
            status = main(["--uninstall", "--non-interactive", *argv], environment=_environment(paths, adapter))
        return status, out.getvalue(), err.getvalue()

    def test_an_uninstall_that_keeps_user_data_keeps_the_rollback_rescue_directories(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = self._populate_uninstall_tree(root)
            rescue = self._rescue_dir_from_a_failed_rollback(paths)
            # Entries that only look like a rescue directory are LOHA's leftovers and go.
            outside = root / "outside"
            make_directory(outside)
            (paths.etc_dir / "loha-rollback-linked00").symlink_to(outside, target_is_directory=True)
            (paths.etc_dir / "loha-rollback-afile000").write_text("x\n", encoding="utf-8")
            make_directory(paths.etc_dir / "loha-rollback-short")

            status, out, err = self._uninstall_main(paths)

            self.assertEqual(0, status, out + err)
            self.assertEqual([rescue.name], [path.name for path in paths.etc_dir.glob("loha-rollback-*")])
            self.assertTrue((rescue / "loha.conf").is_file())
            self.assertTrue(outside.is_dir())
            self.assertIn(f"Keep the rollback rescue directories {rescue}.", out)
            self.assertIn(f"rollback rescue directories: {rescue}", out)
            self.assertTrue(paths.lock_dir.is_dir())

    def test_a_purge_deletes_the_configuration_and_then_the_lock_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = self._populate_uninstall_tree(Path(temporary))
            self._rescue_dir_from_a_failed_rollback(paths)

            status, out, err = self._uninstall_main(paths, "--purge")

            self.assertEqual((0, ""), (status, err), out)
            self.assertFalse(os.path.lexists(paths.etc_dir))
            self.assertFalse(os.path.lexists(paths.lock_dir))

    def test_a_purge_keeps_the_lock_directory_while_another_process_holds_a_lock_in_it(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = self._populate_uninstall_tree(Path(temporary))
            # An update check still running: a lock on its own open file, as another process holds it.
            with update_check_lock(paths, timeout_seconds=0.0) as acquired:
                self.assertTrue(acquired)
                status, out, err = self._uninstall_main(paths, "--purge")

            self.assertEqual(0, status, out + err)
            self.assertFalse(os.path.lexists(paths.etc_dir))
            self.assertTrue(paths.control_lock_file.exists())
            self.assertEqual(
                f"WARNING: the lock directory {paths.lock_dir} was not deleted: another process holds a lock in it.\n",
                err,
            )
            self.assertIn(
                f"lock directory {paths.lock_dir}, not deleted: another process holds a lock in it; "
                f"delete it with `sudo rm -r {paths.lock_dir}` once no LOHA process is left",
                out,
            )

    def test_a_purge_that_cannot_delete_the_lock_directory_reports_the_error_instead_of_a_held_lock(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = self._populate_uninstall_tree(Path(temporary))
            refused = PermissionError(1, "Operation not permitted", str(paths.lock_dir))
            with patch("loha.install.remove_lock_directory", side_effect=refused):
                status, out, err = self._uninstall_main(paths, "--purge")

            self.assertEqual(0, status, out + err)
            self.assertTrue(paths.lock_dir.is_dir())
            self.assertEqual(
                f"WARNING: the lock directory {paths.lock_dir} could not be deleted: {refused}.\n", err
            )
            self.assertIn(
                f"lock directory {paths.lock_dir}, which could not be deleted: {refused}; "
                f"fix the reported problem, then delete it with `sudo rm -r {paths.lock_dir}`",
                out,
            )
            self.assertNotIn("no LOHA process", out + err)

    def test_a_dry_run_with_a_file_in_place_of_the_configuration_directory_lists_no_rescue_directories(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = self._populate_uninstall_tree(Path(temporary))
            paths.etc_dir.rmdir()
            paths.etc_dir.write_text("not a directory\n", encoding="utf-8")

            status, out, err = self._uninstall_main(paths, "--dry-run")

            self.assertEqual(0, status, out + err)
            self.assertNotIn("rescue", out + err)
            self.assertTrue(paths.etc_dir.is_file())

    def test_uninstall_of_the_package_says_dpkg_removes_the_program_files_next(self):
        removed = "LOHA has been removed from the system."
        program_gone = "the LOHA program files"
        with tempfile.TemporaryDirectory() as temporary:
            paths = self._package_paths(Path(temporary))
            status, output = self._run_prerm_uninstall(paths, RepeatUninstallAdapter(unit=paths.service_unit))
            self.assertEqual(0, status, output)
            for expected in (
                "Remove the drop-in directory loha.service.d; dpkg removes the program files and the loha.service unit afterwards.",
                "The LOHA uninstall has finished.",
                "loha.service.d, and runtime metadata; loha.service is stopped and disabled",
                f"the program files and the loha.service unit, which dpkg removes next; apt purge also deletes "
                f"{paths.etc_dir} and {paths.lock_dir}",
            ):
                self.assertIn(expected, output)
            self.assertNotIn(removed, output)
            self.assertNotIn(program_gone, output)
        with tempfile.TemporaryDirectory() as temporary:
            paths = self._populate_uninstall_tree(Path(temporary))
            status, output = self._run_prerm_uninstall(paths, RepeatUninstallAdapter(unit=paths.service_unit))
            self.assertEqual(0, status, output)
            self.assertIn(removed, output)
            self.assertIn(program_gone, output)
            self.assertNotIn("dpkg", output)

    def test_uninstall_removes_the_empty_loader_directory(self):
        # LOHA-2026-10-09-UNINSTALL-LIBEXEC-RESIDUE: <prefix>/libexec/loha
        # only ever holds loader.sh and must not outlive either uninstall mode.
        for purge in (False, True):
            with self.subTest(purge=purge), tempfile.TemporaryDirectory() as temporary:
                paths = self._populate_uninstall_tree(Path(temporary))
                adapter = RepeatUninstallAdapter(unit=paths.service_unit)
                args = SimpleNamespace(
                    non_interactive=True,
                    purge=purge,
                    dry_run=False,
                )

                with patch("loha.install.SubprocessSystemAdapter", return_value=adapter), patch(
                    "loha.install.setup_i18n", return_value=self.runtime
                ), redirect_stdout(io.StringIO()):
                    first_result = cmd_uninstall(args, paths)
                    adapter.first_run = False
                    second_result = cmd_uninstall(args, paths)

                self.assertEqual(0, first_result)
                self.assertEqual(0, second_result)
                self.assertFalse(paths.loader_wrapper.parent.exists())
                self.assertTrue((paths.prefix / "libexec").is_dir())
                self.assertTrue((paths.prefix / "bin").is_dir())

    def test_uninstall_keeps_a_loader_directory_with_foreign_content(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = self._populate_uninstall_tree(Path(temporary))
            foreign = paths.loader_wrapper.parent / "site-hook.sh"
            foreign.write_text("not installed by LOHA\n", encoding="utf-8")
            args = SimpleNamespace(
                non_interactive=True,
                purge=True,
                dry_run=False,
            )
            output = io.StringIO()

            with patch("loha.install.SubprocessSystemAdapter", return_value=UninstallAdapter(unit=paths.service_unit)), patch(
                "loha.install.setup_i18n", return_value=self.runtime
            ), redirect_stdout(output):
                result = cmd_uninstall(args, paths)

            self.assertEqual(0, result)
            self.assertFalse(paths.loader_wrapper.exists())
            self.assertEqual("not installed by LOHA\n", foreign.read_text(encoding="utf-8"))
            kept = _summary_sections(output.getvalue())["Still on this system:"]
            self.assertIn(
                f"{paths.loader_wrapper.parent}, because it contains files that LOHA did not install",
                kept,
            )

    def _uninstall_with_ip_forward(self, adapter, *, purge, prepare=None):
        paths = self._populate_uninstall_tree(Path(self.enterContext(tempfile.TemporaryDirectory())))
        adapter.unit = paths.service_unit
        if prepare is not None:
            prepare(paths)
        args = SimpleNamespace(
            non_interactive=True,
            purge=purge,
            dry_run=False,
        )
        output = io.StringIO()
        with patch("loha.install.SubprocessSystemAdapter", return_value=adapter), patch(
            "loha.install.setup_i18n", return_value=self.runtime
        ), redirect_stdout(output):
            result = cmd_uninstall(args, paths)
        return paths, result, output.getvalue()

    def test_purge_plans_then_summarizes_state_and_ip_forward_after_the_global_reload(self):
        adapter = IpForwardNoticeAdapter("1")

        paths, result, output = self._uninstall_with_ip_forward(adapter, purge=True)

        self.assertEqual(0, result)
        self.assertEqual(["net.ipv4.ip_forward"], adapter.reads)
        self.assertGreater(
            adapter.events.index(("read", "net.ipv4.ip_forward")),
            adapter.events.index(("run", ("sysctl", "-e", "--system"))),
        )
        self.assertFalse(any(call[:2] == ("sysctl", "-w") for call in adapter.run_calls))
        tuning = ", ".join(
            str(path) for path in (paths.conntrack_modprobe, paths.forwarding_sysctl, paths.conntrack_sysctl)
        )
        plan = output[output.index("Uninstall plan:") : output.index("LOHA has been removed")]
        self.assertIn(f"Remove the LOHA kernel tuning files: {tuning}.", plan)
        self.assertIn(f"Permanently delete the user data in {paths.etc_dir}", plan)
        self.assertIn("stay in effect until reboot", plan)
        self.assertIn(f"Delete the lock directory {paths.lock_dir} once the uninstall has released its lock", plan)
        sections = _summary_sections(output)
        self.assertIn(f"LOHA kernel tuning files: {tuning}", sections["No longer on this system:"])
        self.assertIn(f"user data in {paths.etc_dir}", sections["No longer on this system:"])
        self.assertIn(f"lock directory {paths.lock_dir}", sections["No longer on this system:"])
        self.assertNotIn("Still on this system:", sections)
        state = sections["Current state:"]
        self.assertIn("net.ipv4.ip_forward = 1: IPv4 forwarding is still enabled", state)
        self.assertTrue(any(item.startswith("the global sysctl configuration was reloaded") for item in state))
        self.assertTrue(any(item.startswith("other runtime values that LOHA set stay until reboot") for item in state))
        self.assertIn("0 if nothing else enables it", output)
        self.assertIn("rebooting is the recommended way", output)
        self.assertIn("`sysctl -w net.ipv4.ip_forward=0`", output)
        self.assertIn("Docker", output)
        self.assertIn("forward filtering was removed together with its nftables table", output)
        self.assertNotIn("Uninstall is not complete.", output)

    def test_uninstall_summary_reports_ip_forward_value_or_unreadable_without_notice(self):
        cases = (
            ("0", "net.ipv4.ip_forward = 0"),
            (ApplyError("Missing 'sysctl' command"), "net.ipv4.ip_forward could not be read"),
            (OSError("sysctl timed out"), "net.ipv4.ip_forward could not be read"),
        )
        for value, expected in cases:
            with self.subTest(value=repr(value)):
                adapter = IpForwardNoticeAdapter(value)

                _paths, result, output = self._uninstall_with_ip_forward(adapter, purge=True)

                self.assertEqual(0, result)
                self.assertEqual(["net.ipv4.ip_forward"], adapter.reads)
                state = _summary_sections(output)["Current state:"]
                self.assertTrue(any(item.startswith(expected) for item in state), state)
                self.assertNotIn("0 if nothing else enables it", output)

    def test_failed_uninstall_reports_incomplete_without_summary_or_read(self):
        adapter = IpForwardNoticeAdapter("1", failing_command=("systemctl", "daemon-reload"))

        _paths, result, output = self._uninstall_with_ip_forward(adapter, purge=True)

        self.assertEqual(1, result)
        self.assertEqual([], adapter.reads)
        self.assertIn("Uninstall is not complete.", output)
        self.assertIn("run the same command again to retry", output)
        self.assertNotIn("LOHA has been removed", output)
        self.assertNotIn("Current state:", output)

    def test_loader_wrapper_directory_is_rejected_by_uninstall(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            loader = root / "prefix/libexec/loha/loader.sh"
            make_directory(loader.parent)
            loader.parent.parent.chmod(0o755)
            loader.parent.chmod(0o755)
            loader.mkdir()
            (loader / "keep").write_text("keep\n", encoding="utf-8")
            paths = Paths(
                owner_uid=os.getuid(), prefix=root / "prefix", systemd_unit_dir=root / "systemd", run_dir=root / "run",
                other_install_markers=other_install_markers(root),
            )
            result = _remove_installation_payload(paths, dry_run=False, i18n=self.runtime)
            self.assertFalse(result.ok)
            self.assertEqual("keep\n", (loader / "keep").read_text(encoding="utf-8"))

    def test_detect_upstream_firewall_target_fails_closed_on_ambiguous_load_state(self):
        class AmbiguousLoadStateAdapter(RecordingAdapter):
            def run(self, argv, *, input_text="", check=True):
                command = tuple(argv)
                if command[:4] == ("systemctl", "show", "--property=LoadState", "--value"):
                    return subprocess.CompletedProcess(argv, 0, stdout="loaded\nnot-found\n", stderr="")
                if command[:3] == ("systemctl", "is-active", "--quiet"):
                    return subprocess.CompletedProcess(argv, 3, stdout="", stderr="")
                if command[:3] == ("systemctl", "is-enabled", "--quiet"):
                    return subprocess.CompletedProcess(argv, 1, stdout="", stderr="")
                return super().run(argv, input_text=input_text, check=check)

        with self.assertRaisesRegex(ApplyError, "unable to determine whether .* exists"):
            detect_upstream_firewall_target(
                AmbiguousLoadStateAdapter(),
                pve_nodes_dir=Path("/nonexistent-pve"),
            )

    def test_detect_upstream_firewall_target_fails_closed_on_unknown_probe(self):
        class UnknownFirewallAdapter(RecordingAdapter):
            def run(self, argv, *, input_text="", check=True):
                if tuple(argv[:2]) == ("systemctl", "is-active"):
                    return subprocess.CompletedProcess(argv, 4, stdout="", stderr="permission denied")
                return super().run(argv, input_text=input_text, check=check)

        with self.assertRaisesRegex(ApplyError, "unable to determine"):
            detect_upstream_firewall_target(UnknownFirewallAdapter(), pve_nodes_dir=Path("/nonexistent-pve"))

    def test_detect_upstream_firewall_target_skips_confirmed_absent_units_with_rc4(self):
        class MissingFirewallUnitsAdapter(RecordingAdapter):
            def run(self, argv, *, input_text="", check=True):
                command = tuple(argv)
                if command[:4] == ("systemctl", "show", "--property=LoadState", "--value"):
                    return subprocess.CompletedProcess(argv, 0, stdout="not-found\n", stderr="")
                if command[:3] in {
                    ("systemctl", "is-active", "--quiet"),
                    ("systemctl", "is-enabled", "--quiet"),
                }:
                    return subprocess.CompletedProcess(argv, 4, stdout="", stderr="unit not found")
                return super().run(argv, input_text=input_text, check=check)

        adapter = MissingFirewallUnitsAdapter()
        target = detect_upstream_firewall_target(adapter, pve_nodes_dir=Path("/nonexistent-pve"))
        self.assertEqual("network.target", target)

    def test_detect_upstream_firewall_target_prefers_active_firewall_service(self):
        adapter = RecordingAdapter()
        target = detect_upstream_firewall_target(adapter, pve_nodes_dir=Path("/nonexistent-pve"))
        self.assertEqual("firewalld.service", target)

    def _install_paths(self, temp_dir):
        return UninstallTestPaths(
            owner_uid=os.getuid(),
            etc_dir=temp_dir / "etc",
            prefix=temp_dir / "prefix",
            run_dir=temp_dir / "run",
            systemd_unit_dir=temp_dir / "systemd",
            other_install_markers=other_install_markers(temp_dir),
        )

    @staticmethod
    def _tree_digests(root):
        return {
            path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in root.rglob("*")
            if path.is_file()
        }

    def test_normal_uninstall_removes_tuning_and_ledger_like_purge(self):
        # Tuning files are derived from loha.conf, so no uninstall keeps them.
        temp_dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, temp_dir)
        paths = self._populate_uninstall_tree(temp_dir)
        args = SimpleNamespace(
            non_interactive=True,
            dry_run=False,
            uninstall=True,
            purge=False,
        )
        with patch("loha.install.SubprocessSystemAdapter", return_value=UninstallAdapter(unit=paths.service_unit)), patch(
            "loha.install.setup_i18n", return_value=self.runtime
        ), redirect_stdout(io.StringIO()):
            first = cmd_uninstall(args, paths)
        self.assertEqual(0, first)
        self.assertFalse(paths.forwarding_sysctl.exists())
        self.assertFalse(paths.conntrack_sysctl.exists())
        self.assertFalse(paths.conntrack_modprobe.exists())
        self.assertFalse(paths.run_dir.exists())

        args.purge = True
        with patch("loha.install.SubprocessSystemAdapter", return_value=UninstallAdapter(unit=paths.service_unit)), patch(
            "loha.install.setup_i18n", return_value=self.runtime
        ), redirect_stdout(io.StringIO()):
            second = cmd_uninstall(args, paths)
        self.assertEqual(0, second)
        self.assertFalse(paths.forwarding_sysctl.exists())
        self.assertFalse(paths.conntrack_sysctl.exists())
        self.assertFalse(paths.conntrack_modprobe.exists())
        self.assertFalse(paths.run_dir.exists())

    def test_cmd_uninstall_dry_run_keeps_the_drift_record_and_the_uninstall_removes_it(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = self._populate_uninstall_tree(Path(temporary))
            adapter = UninstallAdapter(unit=paths.service_unit)
            output = io.StringIO()

            def uninstall(dry_run):
                with patch("loha.install.SubprocessSystemAdapter", return_value=adapter), patch(
                    "loha.install.setup_i18n", return_value=self.runtime
                ), redirect_stdout(output):
                    return cmd_uninstall(
                        SimpleNamespace(non_interactive=True, purge=True, dry_run=dry_run), paths
                    )

            self.assertEqual(0, uninstall(True))
            self.assertTrue(paths.nft_drift_file.exists())
            self.assertTrue(paths.cli_wrapper.exists())
            self.assertTrue(paths.loader_wrapper.exists())
            self.assertIn("Uninstall plan (dry run; nothing will be changed):", output.getvalue())
            self.assertNotIn("Uninstall plan:\n", output.getvalue())
            self.assertIn(f"[dry-run] remove {paths.run_dir}", output.getvalue())
            self.assertIn(f"[dry-run] remove {paths.loader_wrapper.parent} if empty", output.getvalue())

            self.assertEqual(0, uninstall(False))
            self.assertFalse(paths.nft_drift_file.exists())
            self.assertFalse(paths.cli_wrapper.exists())

    def test_build_parser_rejects_removed_yes_flag(self):
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                build_parser().parse_args(["--yes"])

    def test_purge_is_rejected_without_uninstall(self):
        for argv in (["--purge"], ["--purge", "--dry-run", "--non-interactive"]):
            stderr = io.StringIO()
            with patch("loha.install.require_root") as root_check, patch("loha.install.cmd_install") as install, patch(
                "loha.install.cmd_uninstall"
            ) as uninstall, redirect_stderr(stderr), self.assertRaises(SystemExit) as usage:
                main(argv)
            self.assertEqual(2, usage.exception.code, argv)
            self.assertIn("--purge requires --uninstall", stderr.getvalue())
            self.assertFalse(root_check.called or install.called or uninstall.called, argv)
        paths = Paths(owner_uid=os.getuid(), etc_dir=Path(self.enterContext(tempfile.TemporaryDirectory())) / "etc")
        with patch("loha.install.require_root"), patch("loha.install.prepare_interactive_stdin"), patch(
            "loha.install.Paths.for_host", return_value=paths
        ), patch("loha.install.cmd_uninstall", return_value=0) as uninstall, patch("loha.install.cmd_install") as install:
            self.assertEqual(0, main(["--uninstall", "--purge", "--non-interactive"]))
        self.assertTrue(uninstall.call_args.args[0].purge)
        self.assertIs(paths, uninstall.call_args.args[1])
        self.assertFalse(install.called)

    def test_help_lists_exactly_the_exit_statuses_main_returns(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            paths = Paths(owner_uid=os.getuid(), etc_dir=root / "etc", run_dir=root / "run")
            returned = set()
            for root_check, install in (
                ({}, {"return_value": 0}),
                ({}, {"side_effect": ApplyError("boom")}),
                ({}, {"side_effect": KeyboardInterrupt}),
                ({"side_effect": PrivilegeError("not root")}, {"return_value": 0}),
            ):
                with patch("loha.install.require_root", **root_check), patch(
                    "loha.install.prepare_interactive_stdin"
                ), patch("loha.install.Paths.for_host", return_value=paths), patch(
                    "loha.install.cmd_install", **install
                ), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    returned.add(main([]))
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as usage:
                main(["--no-such-option"])
            returned.add(usage.exception.code)
        entries = " ".join(build_parser().epilog.split()).split("Exit status: ", 1)[1].split("; ")
        self.assertEqual(returned, {int(entry.split(" ", 1)[0]) for entry in entries})

    def test_install_main_catches_apply_error_using_runtime_locale(self):
        temp_dir = Path(tempfile.mkdtemp())
        etc_dir = temp_dir / "etc"
        make_directory(etc_dir)
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
                "LOCALE": "zh_CN",
            }
        )
        (etc_dir / "loha.conf").write_text(render_canonical_text(config), encoding="utf-8")
        output = io.StringIO()
        with patch("loha.install.require_root"), patch("loha.install.prepare_interactive_stdin"), patch(
            "loha.install.Paths.for_host", return_value=Paths(owner_uid=os.getuid(), etc_dir=etc_dir, run_dir=temp_dir / "run")
        ), patch("loha.install.cmd_install", side_effect=ApplyError("boom")), redirect_stdout(output):
            exit_code = main([])
        self.assertEqual(1, exit_code)
        self.assertIn("错误：boom", output.getvalue())

    def test_install_main_reports_missing_interactive_terminal_using_runtime_locale(self):
        temp_dir = Path(tempfile.mkdtemp())
        etc_dir = temp_dir / "etc"
        make_directory(etc_dir)
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
                "LOCALE": "zh_CN",
            }
        )
        (etc_dir / "loha.conf").write_text(render_canonical_text(config), encoding="utf-8")
        output = io.StringIO()
        with patch("loha.install.require_root"), patch("loha.setup_prompts._stdin_supports_interaction", return_value=False), patch(
            "loha.setup_prompts._reconnect_stdin_to_tty", return_value=False
        ), patch("loha.install.Paths.for_host", return_value=Paths(owner_uid=os.getuid(), etc_dir=etc_dir, run_dir=temp_dir / "run")), redirect_stdout(output):
            exit_code = main([])
        self.assertEqual(1, exit_code)
        self.assertIn("错误：交互提示需要可输入的终端", output.getvalue())

    def test_install_main_rejects_non_root_before_reading_management_state(self):
        temp_dir = Path(tempfile.mkdtemp())
        etc_dir = temp_dir / "etc"
        make_directory(etc_dir)
        config_path = etc_dir / "loha.conf"
        config_path.write_text("not valid config\n", encoding="utf-8")
        original = config_path.read_bytes()
        out = io.StringIO()
        err = io.StringIO()

        with patch("os.geteuid", return_value=1000), patch(
            "loha.install.Paths.for_host", return_value=Paths(owner_uid=os.getuid(), etc_dir=etc_dir, run_dir=temp_dir / "run")
        ), redirect_stdout(out), redirect_stderr(err):
            exit_code = main([])

        self.assertEqual(7, exit_code)
        self.assertEqual("", out.getvalue())
        self.assertIn("root privileges", err.getvalue())
        self.assertEqual(original, config_path.read_bytes())
        self.assertFalse((temp_dir / "run").exists())

    def test_install_help_is_available_to_non_root(self):
        out = io.StringIO()

        with patch("os.geteuid", return_value=1000), redirect_stdout(out):
            with self.assertRaises(SystemExit) as raised:
                main(["--help"])

        self.assertEqual(0, raised.exception.code)
        self.assertIn("usage: loha-install", out.getvalue())


class InstallSourceLayoutTests(unittest.TestCase):
    """Where loha-install takes the program, its catalogs and the release keys from, in each layout it runs from."""

    ASSETS = ("install.py", "cli.py", "loader.py", "startup.py")
    CATALOGS = ("en_US.toml", "zh_CN.toml")
    KEYS = ("loha-release-2026.allowed_signers", "loha-release-2026.fingerprint", "revoked")

    def _lay_out(self, root, layout):
        """Put the assets where ``layout`` installs them, below ``root``; return the package, catalog and key directories."""
        package_dir = root / (layout.package_root / "loha").relative_to("/")
        locale_dir = root / layout.locale_dir.relative_to("/")
        keys_dir = root / layout.keys_dir.relative_to("/")
        for directory, names in ((package_dir, self.ASSETS), (locale_dir, self.CATALOGS), (keys_dir, self.KEYS)):
            make_directory(directory)
            for name in names:
                (directory / name).write_text("# asset\n", encoding="utf-8")
        return package_dir, locale_dir, keys_dir

    def test_source_tree_uses_its_own_package_locales_and_keys(self):
        repo = Path(__file__).resolve().parents[1]
        sources = _resolve_install_sources()
        self.assertEqual(repo / "src" / "loha", sources.package_dir)
        self.assertEqual(repo / "locales", sources.locale_dir)
        self.assertEqual(repo / "release" / "keys", sources.keys_dir)

    def test_source_install_and_package_take_the_catalogs_and_keys_of_their_own_layout(self):
        # The layouts themselves, as Paths gives them and the package build places them.
        for name, layout in (("source install", Paths()), ("package", Paths.for_host(PACKAGE_ROOT / "loha"))):
            with self.subTest(name), tempfile.TemporaryDirectory() as temporary:
                expected = self._lay_out(Path(temporary).resolve(), layout)
                # Catalog and key directories of the other layout must not be picked up.
                other = Paths.for_host(PACKAGE_ROOT / "loha") if name == "source install" else Paths()
                for directory in (other.locale_dir, other.keys_dir):
                    make_directory(Path(temporary).resolve() / directory.relative_to("/"))
                sources = _resolve_install_sources(expected[0], layout)
                self.assertEqual(expected, (sources.package_dir, sources.locale_dir, sources.keys_dir))

    def test_incomplete_installed_source_is_refused_with_the_missing_assets(self):
        with tempfile.TemporaryDirectory() as temporary:
            package_dir, locale_dir, keys_dir = self._lay_out(Path(temporary).resolve(), Paths())
            (package_dir / "loader.py").unlink()
            (locale_dir / "zh_CN.toml").unlink()
            (keys_dir / "revoked").unlink()
            with self.assertRaises(ApplyError) as raised:
                _resolve_install_sources(package_dir)
        self.assertEqual(
            "Install source assets are incomplete: package:loader.py, locale:zh_CN.toml, keys:revoked",
            str(raised.exception),
        )


class UpstreamFirewallTargetTests(unittest.TestCase):
    """The unit loha.service is ordered after, from what systemd reports about each candidate."""

    GENERIC = (
        "firewalld.service", "ufw.service", "nftables.service",
        "netfilter-persistent.service", "iptables.service", "ip6tables.service",
    )

    def _detect(self, *, pve=False, host_fw=None, active=None, loaded=None):
        """Run the detection on answers keyed by unit; a missing unit answers False."""
        active, loaded, calls = active or {}, loaded or {}, []
        adapter = SimpleNamespace(
            command_exists=lambda name: pve and name == "pveversion",
            read_text=lambda path: path.read_text(encoding="utf-8"),
        )

        def answer(table, query):
            def probe(_adapter, unit):
                calls.append((query, unit))
                return table.get(unit, False)
            return probe

        nodes = Path(self.enterContext(tempfile.TemporaryDirectory())) / "nodes"
        if host_fw is not None:
            make_directory(nodes / "node1")
            (nodes / "node1" / "host.fw").write_text(host_fw, encoding="utf-8")
        with patch("loha.setup.socket.gethostname", return_value="node1.example"), patch(
            "loha.setup.service_manager.active_or_enabled", side_effect=answer(active, "active")
        ), patch("loha.setup.service_manager.unit_loaded", side_effect=answer(loaded, "loaded")):
            try:
                return detect_upstream_firewall_target(adapter, pve_nodes_dir=nodes), calls
            except ApplyError as exc:
                return f"ApplyError: {exc}", calls

    NFT_BACKEND = "# options\n[OPTIONS]\nenable: 1\nnftables: 1\n[RULES]\n"

    def test_proxmox_hosts(self):
        cases = (
            (dict(host_fw=self.NFT_BACKEND, loaded={"proxmox-firewall.service": True}), "proxmox-firewall.service"),
            (
                dict(host_fw=self.NFT_BACKEND, loaded={"proxmox-firewall.service": None}),
                "ApplyError: unable to determine whether proxmox-firewall.service exists",
            ),
            # nftables: 1 outside [OPTIONS] does not select the nftables backend.
            (dict(host_fw="[RULES]\nnftables: 1\n", loaded={"pve-firewall.service": True}), "pve-firewall.service"),
            (dict(loaded={"pve-firewall.service": True}), "pve-firewall.service"),
            (dict(loaded={"pve-firewall.service": None}), "ApplyError: unable to determine whether pve-firewall.service exists"),
            # Without the Proxmox firewall unit, the generic candidates decide.
            (dict(active={"ufw.service": True}), "ufw.service"),
        )
        for options, expected in cases:
            with self.subTest(options):
                self.assertEqual(expected, self._detect(pve=True, **options)[0])

    def test_generic_candidates_active_or_enabled_first_then_loaded(self):
        target, calls = self._detect(loaded={"nftables.service": True, "firewalld.service": True})
        self.assertEqual("firewalld.service", target)
        self.assertEqual([("active", unit) for unit in self.GENERIC] + [("loaded", "firewalld.service")], calls)
        target, calls = self._detect(active={"iptables.service": True}, loaded={"firewalld.service": True})
        self.assertEqual("iptables.service", target)
        self.assertEqual([("active", unit) for unit in self.GENERIC[:5]], calls)

    def test_generic_candidates_fail_closed_and_fall_back_to_network_target(self):
        self.assertEqual(
            "ApplyError: unable to determine whether ufw.service is active or enabled",
            self._detect(active={"ufw.service": None})[0],
        )
        self.assertEqual(
            "ApplyError: unable to determine whether nftables.service exists",
            self._detect(loaded={"nftables.service": None})[0],
        )
        target, calls = self._detect()
        self.assertEqual("network.target", target)
        self.assertEqual([("active", u) for u in self.GENERIC] + [("loaded", u) for u in self.GENERIC], calls)


class InitialConfigLocaleTests(unittest.TestCase):
    """The starting configuration carries the language chosen for the session, whichever way it starts."""

    def setUp(self):
        self.runtime = build_runtime_i18n(Path(__file__).resolve().parents[1] / "locales", requested_locale="zh_CN")

    def test_fresh_start_is_probed_and_takes_the_session_language(self):
        initial = choose_initial_config(
            SimpleNamespace(loha_conf=Path("/nonexistent/loha.conf")),
            non_interactive=True,
            adapter=ProbeAdapter(),
            i18n=self.runtime,
        )
        expected = _probe_initial_state(recommended_config(), ProbeAdapter()).as_dict()
        expected["LOCALE"] = "zh_CN"
        self.assertEqual(expected, initial.as_dict())

    def test_imported_config_takes_the_session_language(self):
        config = normalize_mapping({
            "EXTERNAL_IFS": "eth0", "LISTEN_IPS": "203.0.113.10", "DEFAULT_SNAT_IP": "203.0.113.10",
            "LAN_IFS": "eth1", "LAN_NETS": "192.168.10.0/24", "LOCALE": "en_US",
        })
        system_config = Path(self.enterContext(tempfile.TemporaryDirectory())) / "loha.conf"
        system_config.write_text(render_canonical_text(config), encoding="utf-8")
        initial = choose_initial_config(
            SimpleNamespace(loha_conf=system_config), non_interactive=True, adapter=ProbeAdapter(), i18n=self.runtime
        )
        self.assertEqual("zh_CN", initial["LOCALE"])
        self.assertEqual("203.0.113.10", initial["LISTEN_IPS"])
        self.assertEqual("eth1", initial["LAN_IFS"])


if __name__ == "__main__":
    unittest.main()
