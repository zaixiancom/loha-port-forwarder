import argparse
import hashlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from argparse import Namespace
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from loha.cli import build_parser, main
from loha.cli_menu import (
    _confirm_rules_conf_edit,
    _edit_rules_conf,
    _interactive_menu,
    _menu_backend,
    _menu_add_port,
    _menu_del_port,
    _resolve_editor_command,
    _validate_rules_after_edit,
)
from loha.cli_settings_menu import (
    _menu_advanced,
    _menu_counter_mode,
    _menu_conntrack,
    _menu_config_history,
    _menu_rpfilter,
    _menu_strict_validation,
    _menu_tcpmss_clamp,
    _menu_updates,
    _menu_wan_to_wan,
)
from loha.cli_commands import (
    cmd_backend_add,
    cmd_backend_rm,
    cmd_port_prune,
    cmd_port_rm,
    cmd_doctor,
    cmd_list,
    cmd_port_add,
    cmd_rules_render,
    cmd_start,
    cmd_stop,
    cmd_update_status,
    cmd_reload,
)
from loha.cli_config_commands import (
    cmd_config_show,
    cmd_config_get,
    cmd_config_normalize,
    cmd_config_wizard,
    cmd_config_set,
    cmd_conntrack_profile,
    cmd_conntrack_set,
    cmd_conntrack_status,
    cmd_conntrack_system,
    cmd_update_auto,
    cmd_rpfilter,
    cmd_rpfilter_status,
)
from loha.cli_history_commands import cmd_config_history, cmd_config_rollback
from loha.cli_prompts import _prompt_yes_no, _run_menu_action
from loha.cli_protocol import _json_localized_message, _localized_exception_message
from loha.cli_service import _apply_desired_runtime
from loha.control_tx import inspect_control_plane_status
from loha.cli_state import system_adapter_for_commands
from loha.cli_views import _format_local_time
import loha.cli
import loha.cli_protocol
from loha.config import normalize_mapping, render_canonical_text
from loha.constants import CONFIG_KEYS, CONNTRACK_PROFILE_SPECS
from loha.install import build_parser as build_install_parser
from loha.loader import build_parser as build_loader_parser
from loha.exceptions import (
    ApplyError,
    CapabilityMissing,
    ConfigMissingError,
    ControlLockError,
    ControlStateError,
    ConfigSyntaxError,
    ConfigValidationError,
    HistoryError,
    LocaleLintError,
    PrivilegeError,
    RulesSyntaxError,
    RulesValidationError,
)
from loha.history import REGULAR_SNAPSHOT_LIMIT, list_snapshots
from loha.i18n import build_runtime_i18n_for_paths
from loha.loader import LoaderService
from loha.models import (
    UNSYNCED,
    ControlPlaneStatus,
    ConntrackStatusReport,
    DoctorResult,
    LocalizedMessage,
    Paths,
    RPFilterStatusReport,
    WizardOutcome,
)
from loha.nft_semantics import NftDriftRecord, serialize_nft_drift_record
from loha.secure_fs import with_marker, write_private_text_atomic, write_shared_text_atomic
from loha.system_features import render_forwarding_sysctl_content
from loha.rules import render_rules_text
from loha.version import __version__
from saved_state import commit_saved, holding, read_saved_state
from nft_fixtures import FakeHostFiles, LocalRoutesFromInterfaces, FakeNftProbe
from runtime_helpers import (
    SYSCTL_RELOAD,
    RuntimeAdapter,
    guard_system_adapter,
    isolated_paths,
    make_directory,
    service_action_result,
)
from test_rules import rules_error_outputs


@contextmanager
def _host_proc_sys(directory):
    """Make the path methods that probe files see ``directory`` in place of /proc/sys."""

    def redirected(name):
        real = getattr(Path, name)

        def method(path, *args, **kwargs):
            if path.is_relative_to("/proc/sys"):
                path = directory / path.relative_to("/proc/sys")
            return real(path, *args, **kwargs)

        return patch.object(Path, name, method)

    with redirected("iterdir"), redirected("is_dir"), redirected("is_symlink"), redirected("lstat"):
        yield


class RecordingAdapter(FakeHostFiles, LocalRoutesFromInterfaces):
    def __init__(self):
        self.run_calls = []
        self.listeners = None
        self.rp_filter_value = "1"
        self.conntrack_max = "262144"
        self.conntrack_buckets = "65536"

    def command_exists(self, name: str) -> bool:
        return name == "sysctl"

    def run(self, argv, *, input_text: str = "", check: bool = True, timeout_seconds=None):
        self.run_calls.append(tuple(argv))
        return service_action_result(self, argv) or subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    def default_ipv4_ifaces(self):
        return ("eth0",)

    def list_interfaces(self):
        return ("lo", "eth0", "eth1")

    def global_ipv4s(self, interface: str):
        return {"eth0": ("203.0.113.10", "203.0.113.11")}.get(interface, ())

    def ipv4_networks(self, interface: str):
        return {"eth1": ("192.168.10.0/24",)}.get(interface, ())

    def scan_listeners(self):
        return self.listeners

    def read_text(self, _path):
        return ""

    @property
    def proc_sys(self):
        rp_filter = self.rp_filter_value
        return {
            "net.ipv4.ip_forward": "1",
            **{f"net.ipv4.conf.{name}.rp_filter": rp_filter for name in ("all", "default", *self.list_interfaces())},
            "net.netfilter.nf_conntrack_max": self.conntrack_max,
            "net.netfilter.nf_conntrack_buckets": self.conntrack_buckets,
        }

    def nft_table_presence(self, family: str, table: str):
        return None

    def read_sysctl_value(self, key, *, timeout_seconds=None):
        if key.startswith("net.ipv4.conf.") and key.endswith(".rp_filter"):
            return self.rp_filter_value
        return {
            "net.ipv4.ip_forward": "1",
            "net.netfilter.nf_conntrack_max": self.conntrack_max,
            "net.netfilter.nf_conntrack_buckets": self.conntrack_buckets,
            "net.netfilter.nf_conntrack_count": "0",
        }.get(key, "0")



class ProbingAdapter(RecordingAdapter):
    """Also answers the capability probe; ``refuse`` makes nft reject a table containing it."""

    def __init__(self, refuse=None):
        super().__init__()
        self.probe = FakeNftProbe(refuse=refuse)

    def run(self, argv, *, input_text: str = "", check: bool = True, timeout_seconds=None):
        reply = self.probe.answer(argv, input_text)
        if reply is not None:
            self.run_calls.append(tuple(argv))
            return reply
        return super().run(argv, input_text=input_text, check=check, timeout_seconds=timeout_seconds)

class StoppedServiceAdapter(RecordingAdapter):
    """systemd answers that loha.service is not running."""

    def command_exists(self, name: str) -> bool:
        return name in ("sysctl", "systemctl")

    def run(self, argv, *, input_text: str = "", check: bool = True, timeout_seconds=None):
        if tuple(argv[:2]) == ("systemctl", "is-active"):
            self.run_calls.append(tuple(argv))
            return subprocess.CompletedProcess(argv, 3, stdout="", stderr="")
        return super().run(argv, input_text=input_text, check=check, timeout_seconds=timeout_seconds)


class ServiceAdapter(RecordingAdapter):
    def __init__(self):
        super().__init__()
        self.systemctl_calls = []

    def command_exists(self, name: str) -> bool:
        return name == "systemctl"

    def systemctl(self, action: str, unit: str = "") -> None:
        self.systemctl_calls.append((action, unit))


class SystemdStopAdapter(ServiceAdapter):
    def __init__(self, paths, *, active=True, table_present=True, stop_error=""):
        super().__init__()
        self.paths = paths
        self.active = active
        self.table_present = table_present
        self.stop_error = stop_error
        self.nft_apply_calls = []

    def run(self, argv, *, input_text: str = "", check: bool = True, timeout_seconds=None):
        self.run_calls.append(tuple(argv))
        if tuple(argv) == ("systemctl", "is-active", "--quiet", self.paths.service_unit.name):
            return subprocess.CompletedProcess(argv, 0 if self.active else 3, stdout="", stderr="")
        return service_action_result(self, argv) or subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    def nft_table_presence(self, family: str, table: str):
        return self.table_present

    def nft_supports_destroy(self, *, family: str = "ip", table: str = "") -> bool:
        return True

    def nft_table_reset_commands(self, family: str, table: str):
        return (f"destroy table {family} {table}",)

    def nft_apply(self, ruleset: str, *, check_only: bool = False) -> None:
        self.nft_apply_calls.append(ruleset)
        self.table_present = False

    def systemctl(self, action: str, unit: str = "") -> None:
        self.systemctl_calls.append((action, unit))
        if action == "stop" and self.stop_error:
            raise ApplyError(self.stop_error)
        if action == "stop" and self.active:
            LoaderService(paths=self.paths, adapter=self).stop()
            self.active = False


class UnknownStopProbeAdapter(SystemdStopAdapter):
    def __init__(self, paths, *, service_unknown=False, nft_unknown=False):
        super().__init__(paths, active=False, table_present=False)
        self.service_unknown = service_unknown
        self.nft_unknown = nft_unknown

    def run(self, argv, *, input_text: str = "", check: bool = True, timeout_seconds=None):
        self.run_calls.append(tuple(argv))
        if self.service_unknown and tuple(argv) == (
            "systemctl", "is-active", "--quiet", self.paths.service_unit.name
        ):
            return subprocess.CompletedProcess(argv, 4, stdout="", stderr="probe failed")
        return super().run(argv, input_text=input_text, check=check)

    def nft_table_presence(self, family: str, table: str):
        if self.nft_unknown:
            return None
        return super().nft_table_presence(family, table)


class CliTests(unittest.TestCase):
    def setUp(self):
        guard_system_adapter(self)

    def _paths(self):
        return isolated_paths(self)

    def _service_stopped(self):
        return patch("loha.cli_state.SubprocessSystemAdapter", return_value=StoppedServiceAdapter())

    def _cli_paths(self):
        """Isolated paths whose sysctl.d and modprobe.d exist, as they do on a host."""
        paths = self._paths()
        for directory in (paths.forwarding_sysctl.parent, paths.conntrack_modprobe.parent):
            make_directory(directory)
            # Shared files refuse a parent other users could replace, whatever the umask.
            directory.chmod(0o755)
        return paths

    def _write_config(
        self,
        paths: Paths,
        *,
        history_mode: str,
        locale: str = "en_US",
        update_auto: str | None = "off",
        listen_ips: str = "203.0.113.10",
        **extra: str,
    ):
        mapping = {
            "EXTERNAL_IFS": "eth0",
            "LISTEN_IPS": listen_ips,
            "DEFAULT_SNAT_IP": "203.0.113.10",
            "LAN_IFS": "eth1",
            "LAN_NETS": "192.168.10.0/24",
            "PROTECTION_MODE": "backends",
            "ENABLE_CONFIG_HISTORY": history_mode,
            "LOCALE": locale,
        }
        if update_auto is not None:
            mapping["ENABLE_UPDATE_CHECK"] = update_auto
        mapping.update(extra)
        config = normalize_mapping(mapping)
        make_directory(paths.etc_dir)
        paths.loha_conf.write_text(render_canonical_text(config), encoding="utf-8")
        paths.rules_conf.write_text("", encoding="utf-8")

    def test_config_history_status_reports_enabled(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        out = io.StringIO()
        with redirect_stdout(out):
            cmd_config_history(
                Namespace(
                    subcommand="status",
                ),
                paths,
            )
        self.assertEqual("Automatic snapshots: enabled", out.getvalue().strip())

    def test_config_history_status_uses_runtime_locale(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on", locale="zh_CN")
        out = io.StringIO()
        with redirect_stdout(out):
            cmd_config_history(
                Namespace(
                    subcommand="status",
                ),
                paths,
            )
        self.assertEqual("自动快照：已启用", out.getvalue().strip())

    def test_config_history_status_supports_json_output(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        commit_saved(
            paths,
            config_text=paths.loha_conf.read_text(encoding="utf-8"),
            rules_text="BACKEND\tVM_WEB\t192.168.10.20\n",
            source="cli",
            reason="backend-add",
        )
        out = io.StringIO()
        with system_adapter_for_commands(RecordingAdapter()), redirect_stdout(out):
            exit_code = cmd_config_history(
                Namespace(
                    subcommand="status",
                    json=True,
                ),
                paths,
            )
        payload = json.loads(out.getvalue())
        self.assertEqual(0, exit_code)
        self.assertEqual("history_status", payload["result"]["category"])
        self.assertTrue(payload["enabled"])
        self.assertNotIn("current_revision", payload)
        self.assertEqual(1, payload["snapshot_count"])
        self.assertFalse(payload["has_rollback_checkpoint"])

    def test_config_history_show_prints_detailed_snapshot_fields(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        commit_saved(
            paths,
            config_text=paths.loha_conf.read_text(encoding="utf-8"),
            rules_text="BACKEND\tVM_WEB\t192.168.10.20\n",
            source="cli",
            reason="backend-add",
        )
        out = io.StringIO()
        with redirect_stdout(out):
            cmd_config_history(
                Namespace(
                    subcommand="show",
                ),
                paths,
            )
        rendered = out.getvalue()
        (entry,) = holding(paths, list_snapshots)
        created = _format_local_time(entry.created_at_epoch)
        self.assertIn("Configuration History", rendered)
        self.assertIn(f"1. {entry.path.name}\n  Created: {created}\n  Source: cli\n", rendered)
        self.assertIn("Reason: backend-add", rendered)
        self.assertIn("Config hash:", rendered)
        self.assertIn("Rules hash:", rendered)

    def test_config_history_show_supports_json_output(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        commit_saved(
            paths,
            config_text=paths.loha_conf.read_text(encoding="utf-8"),
            rules_text="BACKEND\tVM_WEB\t192.168.10.20\n",
            source="cli",
            reason="backend-add",
        )
        out = io.StringIO()
        with system_adapter_for_commands(RecordingAdapter()), redirect_stdout(out):
            exit_code = cmd_config_history(
                Namespace(
                    subcommand="show",
                    json=True,
                ),
                paths,
            )
        payload = json.loads(out.getvalue())
        self.assertEqual(0, exit_code)
        self.assertEqual("history_show", payload["result"]["category"])
        self.assertNotIn("current_revision", payload)
        self.assertEqual(1, len(payload["snapshots"]))
        snapshot = payload["snapshots"][0]
        (entry,) = holding(paths, list_snapshots)
        self.assertEqual(1, snapshot["index"])
        self.assertEqual(entry.path.name, snapshot["name"])
        self.assertEqual(entry.created_at_epoch, snapshot["created_at_epoch"])
        self.assertEqual("cli", snapshot["source"])
        self.assertEqual("backend-add", snapshot["reason"])
        self.assertIn("config_hash", snapshot)
        self.assertIn("rules_hash", snapshot)
        self.assertIsNone(payload["rollback_checkpoint"])

    def test_config_history_show_prints_rollback_checkpoint_separately(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        commit_saved(
            paths,
            config_text=paths.loha_conf.read_text(encoding="utf-8"),
            rules_text="BACKEND\tVM_WEB\t192.168.10.20\n",
            source="cli",
            reason="backend-add",
        )
        commit_saved(
            paths,
            config_text=render_canonical_text(
                normalize_mapping(
                    {
                        "EXTERNAL_IFS": "eth0",
                        "LISTEN_IPS": "203.0.113.10,198.51.100.20",
                        "DEFAULT_SNAT_IP": "198.51.100.20",
                        "LAN_IFS": "eth1",
                        "LAN_NETS": "192.168.10.0/24",
                        "PROTECTION_MODE": "backends",
                        "ENABLE_CONFIG_HISTORY": "on",
                    }
                )
            ),
            rules_text="BACKEND\tVM_WEB\t192.168.10.20\nBACKEND\tVM_API\t192.0.2.20\n",
            source="cli",
            reason="config-set",
        )
        with self._service_stopped(), redirect_stdout(io.StringIO()):
            cmd_config_rollback(
                Namespace(
                    selector="latest",
                    apply=False,
                ),
                paths,
            )

        out = io.StringIO()
        with redirect_stdout(out):
            cmd_config_history(
                Namespace(
                    subcommand="show",
                ),
                paths,
            )
        rendered = out.getvalue()
        self.assertIn("Rollback checkpoint", rendered)
        self.assertIn("Not counted in regular history limit.", rendered)
        self.assertIn("Reason: checkpoint", rendered)

    def test_config_get_accepts_lowercase_key(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        out = io.StringIO()
        with redirect_stdout(out):
            cmd_config_get(
                Namespace(
                    key="external_ifs",
                ),
                paths,
            )
        self.assertEqual("eth0", out.getvalue().strip())

    def test_config_get_rejects_legacy_syntax_before_normalize(self):
        paths = self._paths()
        make_directory(paths.etc_dir)
        paths.rules_conf.write_text("", encoding="utf-8")
        paths.loha_conf.write_text(
            "\n".join(
                [
                    'EXTERNAL_IFS = "eth0"',
                    'LISTEN_IPS = "203.0.113.10"',
                    'DEFAULT_SNAT_IP = "203.0.113.10"',
                    'LAN_IFS = "eth1"',
                    'LAN_NETS = "192.168.10.0/24"',
                    'PROTECTION_MODE = "backends"',
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        out = io.StringIO()
        with redirect_stdout(out):
            exit_code = cmd_config_get(Namespace(key="external_ifs"), paths)
        self.assertEqual(2, exit_code)
        self.assertIn('expected KEY="VALUE"', out.getvalue())

    def test_config_get_reports_invalid_current_value_clearly(self):
        paths = self._paths()
        make_directory(paths.etc_dir)
        paths.rules_conf.write_text("", encoding="utf-8")
        paths.loha_conf.write_text(
            "\n".join(
                [
                    'EXTERNAL_IFS="eth0"',
                    'LISTEN_IPS="203.0.113.10"',
                    'DEFAULT_SNAT_IP="203.0.113.10"',
                    'LAN_IFS="eth1"',
                    'LAN_NETS="192.168.10.0/24"',
                    'PROTECTION_MODE="backends"',
                    'COUNTER_MODE="bogus"',
                    'LOCALE="en_US"',
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        out = io.StringIO()
        with redirect_stdout(out):
            exit_code = cmd_config_get(Namespace(key="counter_mode"), paths)
        rendered = out.getvalue()
        self.assertEqual(3, exit_code)
        self.assertIn("The current value of counter_mode in loha.conf is invalid.", rendered)
        self.assertIn("COUNTER_MODE must be one of: off/minimal/all", rendered)

    def test_config_show_uses_shared_summary_output(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        rp_report = RPFilterStatusReport(
            configured_mode="system",
            target_ifaces=("eth0", "eth1"),
            expected_file_content="",
            file_present=False,
            file_matches_expected=True,
            file_mode="missing",
            runtime_ip_forward="1",
            runtime_default_value="0",
            runtime_all_value="0",
            runtime_iface_values={"eth0": "0", "eth1": "0"},
            runtime_mode="system",
            runtime_state="system",
        )
        ct_report = ConntrackStatusReport(
            configured_mode="system",
            expected_max=0,
            expected_buckets=0,
            expected_sysctl_content="",
            expected_modprobe_content="",
            sysctl_file_present=False,
            modprobe_file_present=False,
            sysctl_matches_expected=True,
            modprobe_matches_expected=True,
            runtime_max="262144",
            runtime_buckets="2048",
            runtime_state="system",
        )
        out = io.StringIO()
        with patch("loha.config_view.collect_rp_filter_status", return_value=rp_report), patch(
            "loha.config_view.collect_conntrack_status",
            return_value=ct_report,
        ), redirect_stdout(out):
            cmd_config_show(
                Namespace(),
                paths,
            )
        rendered = out.getvalue()
        self.assertIn("Current Core Configuration", rendered)
        self.assertIn("Network Topology", rendered)
        self.assertIn("External interface binding:", rendered)
        self.assertIn("Canonical Values", rendered)
        self.assertIn("EXTERNAL_IFS: eth0", rendered)
        self.assertIn("ENABLE_CONFIG_HISTORY: on", rendered)
        self.assertIn("External interface binding status:", rendered)
        self.assertIn("rp_filter runtime status:", rendered)
        self.assertIn("Conntrack runtime status:", rendered)

    def test_config_show_uses_runtime_locale_for_detailed_sections(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on", locale="zh_CN")
        rp_report = RPFilterStatusReport(
            configured_mode="system",
            target_ifaces=("eth0", "eth1"),
            expected_file_content="",
            file_present=False,
            file_matches_expected=True,
            file_mode="missing",
            runtime_ip_forward="1",
            runtime_default_value="0",
            runtime_all_value="0",
            runtime_iface_values={"eth0": "0", "eth1": "0"},
            runtime_mode="system",
            runtime_state="system",
        )
        ct_report = ConntrackStatusReport(
            configured_mode="system",
            expected_max=0,
            expected_buckets=0,
            expected_sysctl_content="",
            expected_modprobe_content="",
            sysctl_file_present=False,
            modprobe_file_present=False,
            sysctl_matches_expected=True,
            modprobe_matches_expected=True,
            runtime_max="262144",
            runtime_buckets="2048",
            runtime_state="system",
        )
        out = io.StringIO()
        with patch("loha.config_view.collect_rp_filter_status", return_value=rp_report), patch(
            "loha.config_view.collect_conntrack_status",
            return_value=ct_report,
        ), redirect_stdout(out):
            cmd_config_show(
                Namespace(),
                paths,
            )
        rendered = out.getvalue()
        self.assertIn("当前核心配置", rendered)
        self.assertIn("canonical 配置值", rendered)
        self.assertIn("运行时与系统集成", rendered)
        self.assertIn("外部接口绑定:", rendered)
        self.assertIn("rp_filter 运行时状态：", rendered)
        self.assertIn("conntrack 运行时状态：", rendered)

    def test_config_show_supports_json_output(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        rp_report = RPFilterStatusReport(
            configured_mode="system",
            target_ifaces=("eth0", "eth1"),
            expected_file_content="",
            file_present=False,
            file_matches_expected=True,
            file_mode="missing",
            runtime_ip_forward="1",
            runtime_default_value="0",
            runtime_all_value="0",
            runtime_iface_values={"eth0": "0", "eth1": "0"},
            runtime_mode="system",
            runtime_state="system",
        )
        ct_report = ConntrackStatusReport(
            configured_mode="system",
            expected_max=0,
            expected_buckets=0,
            expected_sysctl_content="",
            expected_modprobe_content="",
            sysctl_file_present=False,
            modprobe_file_present=False,
            sysctl_matches_expected=True,
            modprobe_matches_expected=True,
            runtime_max="262144",
            runtime_buckets="2048",
            runtime_state="system",
        )
        out = io.StringIO()
        with patch("loha.cli_config_commands.collect_rp_filter_status", return_value=rp_report), patch(
            "loha.cli_config_commands.collect_conntrack_status",
            return_value=ct_report,
        ), patch("loha.cli_state.SubprocessSystemAdapter", return_value=RecordingAdapter()), redirect_stdout(out):
            exit_code = cmd_config_show(
                Namespace(
                    json=True,
                ),
                paths,
            )
        payload = json.loads(out.getvalue())
        self.assertEqual(0, exit_code)
        self.assertTrue(payload["ok"])
        self.assertEqual(2, payload["schema_version"])
        self.assertEqual("unsynced", payload["control_plane"]["sync_status"])
        self.assertEqual("apply_unrecorded", payload["control_plane"]["sync_reason"])
        self.assertNotIn("runtime_synced", payload["control_plane"])
        self.assertEqual([], payload["control_plane"]["missing_listen_ips"])
        self.assertEqual("eth0", payload["config"]["EXTERNAL_IFS"])
        self.assertEqual("compatible", payload["runtime"]["external_binding"]["status"])
        self.assertEqual("system", payload["runtime"]["rp_filter"]["configured_mode"])
        self.assertEqual("system", payload["runtime"]["conntrack"]["runtime_state"])

    def test_config_show_json_propagates_config_errors_to_main_serializer(self):
        paths = self._paths()
        make_directory(paths.etc_dir)
        paths.loha_conf.write_text("not-a-valid-config-line\n", encoding="utf-8")
        paths.rules_conf.write_text("", encoding="utf-8")

        with self.assertRaises(ConfigSyntaxError):
            cmd_config_show(
                Namespace(
                    json=True,
                ),
                paths,
            )

    def test_list_command_uses_runtime_locale(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on", locale="zh_CN")
        out = io.StringIO()
        with redirect_stdout(out):
            cmd_list(
                Namespace(),
                paths,
            )
        rendered = out.getvalue()
        self.assertIn("LOHA 摘要", rendered)
        self.assertIn("后端", rendered)
        self.assertIn("端口", rendered)

    def test_list_command_supports_json_output(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        paths.rules_conf.write_text(
            "BACKEND\tVM_WEB\t192.168.10.20\nPORT\ttcp\t8080\tVM_WEB\t80\n",
            encoding="utf-8",
        )
        out = io.StringIO()
        with system_adapter_for_commands(RecordingAdapter()), redirect_stdout(out):
            exit_code = cmd_list(
                Namespace(
                    json=True,
                ),
                paths,
            )
        payload = json.loads(out.getvalue())
        self.assertEqual(0, exit_code)
        self.assertTrue(payload["ok"])
        self.assertEqual("summary", payload["result"]["code"])
        self.assertEqual("state_summary", payload["result"]["category"])
        self.assertEqual("eth0", payload["summary"]["external_interface"])
        self.assertEqual(["203.0.113.10"], payload["summary"]["listen_ips"])
        self.assertEqual("VM_WEB", payload["rules"]["backends"][0]["name"])
        self.assertEqual("8080", payload["rules"]["ports"][0]["listen"]["canonical"])
        self.assertIsNone(payload["rules"]["ports"][0]["listen_ip"])

    def test_list_command_shows_the_ports_each_listen_address_opens(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on", listen_ips="203.0.113.10,203.0.113.11")
        paths.rules_conf.write_text(
            "BACKEND\tWEB\t192.168.10.20\n"
            "PORT\ttcp\t8080\tWEB\t80\n"
            "PORT\tudp\t203.0.113.11:5000-5001\tWEB\t5000-5001\n",
            encoding="utf-8",
        )
        out = io.StringIO()
        with system_adapter_for_commands(RecordingAdapter()), redirect_stdout(out):
            cmd_list(Namespace(), paths)
        self.assertIn("  udp 203.0.113.11:5000-5001 -> WEB:5000-5001\n", out.getvalue())
        self.assertTrue(
            out.getvalue().endswith(
                "Open ports by listen address\n"
                "  203.0.113.10: tcp 8080\n"
                "  203.0.113.11: tcp 8080, udp 5000-5001\n"
                "  General rules apply on all 2 listen addresses\n"
            ),
            out.getvalue(),
        )
        out = io.StringIO()
        with system_adapter_for_commands(RecordingAdapter()), redirect_stdout(out):
            cmd_list(Namespace(json=True), paths)
        payload = json.loads(out.getvalue())
        self.assertEqual("203.0.113.11", payload["rules"]["ports"][1]["listen_ip"])
        self.assertEqual(
            {"203.0.113.10": ["tcp 8080"], "203.0.113.11": ["tcp 8080", "udp 5000-5001"]},
            payload["control_plane"]["exposed_ports"],
        )

    def _list_and_show(self, paths):
        """loha list and config show, text and JSON, with the host faked; temporary paths read <root>."""
        outputs = {}
        for name, command, flags in (
            ("list", cmd_list, {}), ("list_json", cmd_list, {"json": True}),
            ("show", cmd_config_show, {}), ("show_json", cmd_config_show, {"json": True}),
        ):
            out = io.StringIO()
            with system_adapter_for_commands(RecordingAdapter()), redirect_stdout(out):
                command(Namespace(**flags), paths)
            outputs[name] = out.getvalue().replace(str(paths.etc_dir.parent), "<root>")
        return outputs

    def test_list_and_config_show_do_not_depend_on_the_hosts_proc(self):
        # A host with more interfaces than the adapter reports, with or without
        # nf_conntrack loaded, must not change what list and config show print:
        # they observe the system only through the injected adapter.
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        expected = self._list_and_show(paths)
        for conntrack_loaded in (False, True):
            with self.subTest(conntrack_loaded=conntrack_loaded), tempfile.TemporaryDirectory() as root:
                proc_sys = Path(root)
                for name in ("all", "default", "lo", "eth0", "docker0", "enP3p1s0"):
                    make_directory(proc_sys / "net" / "ipv4" / "conf" / name)
                    (proc_sys / "net" / "ipv4" / "conf" / name / "rp_filter").write_text("2\n", encoding="utf-8")
                if conntrack_loaded:
                    make_directory(proc_sys / "net" / "netfilter")
                    for name, value in (("nf_conntrack_max", "65536"), ("nf_conntrack_buckets", "16384")):
                        (proc_sys / "net" / "netfilter" / name).write_text(value + "\n", encoding="utf-8")
                with _host_proc_sys(proc_sys):
                    self.assertEqual(expected, self._list_and_show(paths))

    def test_fixed_mode_list_and_config_show_output_does_not_change(self):
        # Pinned before the dynamic listen mode got lines of its own: in the
        # fixed mode the text and JSON stay byte for byte as they were, except
        # the two keys list's JSON summary gained in both modes, and the external
        # interface, which the config gives only as EXTERNAL_IFS and list's JSON
        # summary as external_interface. list's control_plane observes the host
        # as config show's does, so its missing_listen_ips is a list, not null.
        def digest(document):
            return hashlib.sha256(json.dumps(document, sort_keys=True).encode()).hexdigest()

        paths = self._paths()
        self._write_config(paths, history_mode="on")
        paths.rules_conf.write_text("BACKEND\tWEB\t192.168.10.20\nPORT\ttcp\t8080\tWEB\t80\n", encoding="utf-8")
        outputs = self._list_and_show(paths)
        self.assertEqual(
            "LOHA summary\n"
            "  External interface: eth0\n"
            "  External IPv4 addresses used for exposure: 203.0.113.10\n"
            "  Internal networks: 192.168.10.0/24\n"
            "Backends\n"
            "  WEB -> 192.168.10.20\n"
            "Ports\n"
            "  tcp 8080 -> WEB:80\n"
            "Open ports by listen address\n"
            "  203.0.113.10: tcp 8080\n",
            outputs["list"],
        )
        listed = json.loads(outputs["list_json"])
        self.assertEqual(("static", []), (listed["summary"].pop("listen_mode"), listed["summary"].pop("hairpin_exclude_nets")))
        # Added in both modes with the local-address check of the fixed one; nothing is applied here.
        self.assertIsNone(listed["control_plane"].pop("listen_local_check"))
        shown = json.loads(outputs["show_json"])
        self.assertIsNone(shown["control_plane"].pop("listen_local_check"))
        self.assertEqual(shown["control_plane"], listed["control_plane"])
        self.assertEqual("a7b6a5b1a0d93f691cff6bd2569e416eb210ec0e35a89e0364b653bb6c0e21f8", digest(listed), outputs["list_json"])
        self.assertEqual(
            "fd3a8288dd51f84237eb593cd0e52f001fc941fbc68cc12c880881b646958346",
            hashlib.sha256(outputs["show"].encode()).hexdigest(),
            outputs["show"],
        )
        self.assertEqual(
            "c010ea93e5b7cd9f85a13f0b2774a01fda45c5572526c476c3dabed290024c83",
            digest(shown),
            outputs["show_json"],
        )
        # HAIRPIN_EXCLUDE_NETS is kept in the fixed mode, and config show says it has no effect there.
        self._write_config(paths, history_mode="on", HAIRPIN_EXCLUDE_NETS="172.17.0.0/16")
        outputs = self._list_and_show(paths)
        self.assertIn("  HAIRPIN_EXCLUDE_NETS takes effect only with LISTEN_IPS=dynamic\n", outputs["show"])
        self.assertEqual(["172.17.0.0/16"], json.loads(outputs["list_json"])["summary"]["hairpin_exclude_nets"])
        self.assertNotIn("hairpin", outputs["list"])

    def test_list_and_config_show_in_the_dynamic_listen_mode(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on", listen_ips="dynamic", DEFAULT_SNAT_IP="",
                           HAIRPIN_EXCLUDE_NETS="172.17.0.0/16")
        outputs = self._list_and_show(paths)
        self.assertIn(
            "  External IPv4 addresses used for exposure: dynamic (now on eth0: 203.0.113.10, 203.0.113.11)\n"
            "  Internal networks: 192.168.10.0/24\n"
            "  Networks excluded from hairpin: 172.17.0.0/16\n",
            outputs["list"],
        )
        summary = json.loads(outputs["list_json"])["summary"]
        self.assertEqual(
            {"listen_ips": [], "listen_mode": "dynamic", "hairpin_exclude_nets": ["172.17.0.0/16"]},
            {key: summary[key] for key in ("listen_ips", "listen_mode", "hairpin_exclude_nets")},
        )
        self.assertNotIn("takes effect only", outputs["show"])
        self.assertEqual("dynamic", json.loads(outputs["show_json"])["runtime"]["listen_binding"]["status"])

        class NoAddresses(RecordingAdapter):
            def global_ipv4s(self, interface):
                raise ApplyError("Missing 'ip' command; cannot probe interface addresses")

        out = io.StringIO()
        with system_adapter_for_commands(NoAddresses()), redirect_stdout(out):
            cmd_list(Namespace(), paths)
        self.assertIn("  External IPv4 addresses used for exposure: dynamic (follows the addresses on eth0)\n", out.getvalue())

    def test_backend_add_check_reports_preview_without_writing_rules(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on")
        before = paths.rules_conf.read_text(encoding="utf-8")
        out = io.StringIO()
        with redirect_stdout(out):
            exit_code = cmd_backend_add(Namespace(name="VM_WEB", ip="192.168.10.20", check=True), paths)
        self.assertEqual(0, exit_code)
        self.assertEqual(before, paths.rules_conf.read_text(encoding="utf-8"))
        self.assertIn("Check mode: changes would be applied", out.getvalue())

    def test_backend_add_supports_json_changed_and_noop_output(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on")
        out = io.StringIO()
        with self._service_stopped(), redirect_stdout(out):
            exit_code = cmd_backend_add(Namespace(name="VM_WEB", ip="192.168.10.20", json=True), paths)
        payload = json.loads(out.getvalue())
        self.assertEqual(0, exit_code)
        self.assertTrue(payload["ok"])
        self.assertEqual("update", payload["result"]["code"])
        self.assertEqual("rules_update", payload["result"]["category"])
        self.assertTrue(payload["changed"])
        self.assertEqual("192.168.10.20", payload["rules"]["backends"][0]["ip"])

        out = io.StringIO()
        with self._service_stopped(), redirect_stdout(out):
            exit_code = cmd_backend_add(Namespace(name="VM_WEB", ip="192.168.10.20", json=True), paths)
        payload = json.loads(out.getvalue())
        self.assertEqual(0, exit_code)
        self.assertEqual("rules_update", payload["result"]["category"])
        self.assertFalse(payload["changed"])

    def test_port_add_check_supports_json_preview_without_writing_rules(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on")
        before = paths.rules_conf.read_text(encoding="utf-8")
        adapter = RecordingAdapter()
        out = io.StringIO()
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), redirect_stdout(out):
            exit_code = cmd_port_add(
                Namespace(
                    proto="tcp",
                    orig_port_spec="8080",
                    dest_addr="192.168.10.20",
                    dest_port_spec="80",
                    force=True,
                    check=True,
                    json=True,
                ),
                paths,
            )
        payload = json.loads(out.getvalue())
        self.assertEqual(0, exit_code)
        self.assertEqual("rules_check", payload["result"]["category"])
        self.assertTrue(payload["would_change"])
        self.assertEqual(before, paths.rules_conf.read_text(encoding="utf-8"))
        self.assertEqual("tcp", payload["rules"]["ports"][0]["proto"])
        self.assertEqual("8080", payload["rules"]["ports"][0]["listen"]["canonical"])
        self.assertEqual([], adapter.run_calls)

    def test_port_add_listener_errors_keep_their_json_and_text(self):
        paths = self._paths()
        self._write_config(paths, history_mode="off")
        args = Namespace(proto="TCP", orig_port_spec="80-81", dest_addr="192.168.10.20", dest_port_spec=None, force=False, check=True)
        for conflicts, english, zh_cn in (
            (None, "listener scan unavailable; use --force to override", "当前无法扫描本地监听端口；使用 --force 可跳过检查"),
            ((("tcp", 80), ("tcp", 81)), "listener conflict detected on tcp 80,81; use --force to override",
             "检测到 tcp 80,81 上的监听冲突；使用 --force 可跳过检查"),
        ):
            with self.subTest(english=english), patch(
                "loha.cli_commands.listener_conflicts", return_value=conflicts
            ), patch("loha.cli_state.SubprocessSystemAdapter", return_value=RecordingAdapter()):
                error, localized = rules_error_outputs(lambda: cmd_port_add(args, paths))
                self.assertEqual(("validation", "RulesValidationError", english), (error["category"], error["type"], error["message"]))
                self.assertEqual((english, zh_cn), localized)

    def test_config_set_accepts_hyphenated_key_and_rewrites_canonical_config(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        with self._service_stopped(), redirect_stdout(io.StringIO()):
            cmd_config_set(
                Namespace(
                    key="protection-mode",
                    value="nets",
                ),
                paths,
            )
        rendered = paths.loha_conf.read_text(encoding="utf-8")
        self.assertIn('PROTECTION_MODE="nets"', rendered)
        # Derived from LAN_NETS at load time, never written back.
        self.assertIn('PROTECTED_NETS=""', rendered)

    def test_rule_and_config_edits_keep_per_address_rules_on_listen_addresses(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="off", listen_ips="203.0.113.10,203.0.113.11")
        paths.rules_conf.write_text("PORT\ttcp\t203.0.113.11:8443\t192.168.10.20\t443\n", encoding="utf-8")
        before = (paths.loha_conf.read_text(encoding="utf-8"), paths.rules_conf.read_text(encoding="utf-8"))
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=RecordingAdapter()), redirect_stdout(io.StringIO()):
            for check in (True, False):
                with self.subTest(check=check):
                    with self.assertRaisesRegex(RulesValidationError, "uses 8.8.8.8, which is not in LISTEN_IPS"):
                        cmd_port_add(
                            Namespace(proto="udp", orig_port_spec="8.8.8.8:53", dest_addr="192.168.10.20", dest_port_spec=None, force=True, check=check),
                            paths,
                        )
                    with self.assertRaisesRegex(RulesValidationError, "uses 203.0.113.11, which the new LISTEN_IPS does not"):
                        cmd_config_set(Namespace(key="LISTEN_IPS", value="203.0.113.10", check=check), paths)
        self.assertEqual(before, (paths.loha_conf.read_text(encoding="utf-8"), paths.rules_conf.read_text(encoding="utf-8")))

    def test_dynamic_listen_mode_and_per_address_rules_exclude_each_other(self):
        paths = self._cli_paths()
        adapter = patch("loha.cli_state.SubprocessSystemAdapter", return_value=ProbingAdapter())
        # Switching to dynamic while a per-address rule exists.
        self._write_config(paths, history_mode="off")
        paths.rules_conf.write_text("PORT\ttcp\t203.0.113.10:8443\t192.168.10.20\t443\n", encoding="utf-8")
        before = (paths.loha_conf.read_text(encoding="utf-8"), paths.rules_conf.read_text(encoding="utf-8"))
        with adapter, redirect_stdout(io.StringIO()):
            with self.assertRaises(RulesValidationError) as caught:
                cmd_config_set(Namespace(key="LISTEN_IPS", value="dynamic", check=False), paths)
        self.assertEqual("listen_ip_dynamic_mode_change", caught.exception.code)
        self.assertEqual(before, (paths.loha_conf.read_text(encoding="utf-8"), paths.rules_conf.read_text(encoding="utf-8")))
        # Adding a per-address rule in the dynamic mode; a general rule still goes in.
        paths.rules_conf.write_text("", encoding="utf-8")
        with adapter, redirect_stdout(io.StringIO()):
            cmd_config_set(Namespace(key="LISTEN_IPS", value="dynamic", check=False), paths)
            saved = paths.loha_conf.read_text(encoding="utf-8")
            self.assertIn('LISTEN_IPS="dynamic"', saved)
            self.assertIn('DEFAULT_SNAT_IP=""', saved)
            with self.assertRaises(RulesValidationError) as caught:
                cmd_port_add(
                    Namespace(proto="tcp", orig_port_spec="203.0.113.10:8443", dest_addr="192.168.10.20", dest_port_spec="443", force=True, check=False),
                    paths,
                )
            self.assertEqual("listen_ip_dynamic_mode", caught.exception.code)
            self.assertEqual("", paths.rules_conf.read_text(encoding="utf-8"))
            cmd_port_add(
                Namespace(proto="tcp", orig_port_spec="8443", dest_addr="192.168.10.20", dest_port_spec="443", force=True, check=False),
                paths,
            )
        self.assertEqual("PORT\ttcp\t8443\t192.168.10.20\t443\n", paths.rules_conf.read_text(encoding="utf-8"))

    def test_config_set_probes_the_dynamic_listen_mode_before_saving_it(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="off")
        before = paths.loha_conf.read_text(encoding="utf-8")
        refusing = ProbingAdapter(refuse="fib daddr")
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=refusing), redirect_stdout(io.StringIO()):
            with self.assertRaises(CapabilityMissing) as caught:
                cmd_config_set(Namespace(key="LISTEN_IPS", value="dynamic", check=False), paths)
        self.assertEqual(("C9",), caught.exception.missing)
        self.assertIn("LISTEN_IPS=dynamic cannot be used on this system: missing C9", str(caught.exception))
        self.assertEqual(before, paths.loha_conf.read_text(encoding="utf-8"))
        # --check loads nothing, as a dry run does.
        tried = len(refusing.run_calls)
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=refusing), redirect_stdout(io.StringIO()):
            self.assertEqual(0, cmd_config_set(Namespace(key="LISTEN_IPS", value="dynamic", check=True), paths))
        self.assertEqual(tried, len(refusing.run_calls))
        # A system with the fib match takes it; changing another key later probes nothing.
        probing = ProbingAdapter()
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=probing), redirect_stdout(io.StringIO()):
            cmd_config_set(Namespace(key="LISTEN_IPS", value="dynamic", check=False), paths)
            self.assertIn('LISTEN_IPS="dynamic"', paths.loha_conf.read_text(encoding="utf-8"))
            self.assertTrue(any("fib daddr" in table for table in probing.probe.loaded))
            probed = len(probing.probe.loaded)
            cmd_config_set(Namespace(key="PROTECTION_MODE", value="both", check=False), paths)
        self.assertEqual(probed, len(probing.probe.loaded))

    def test_config_set_refuses_what_the_dynamic_mode_would_drop_or_cannot_take(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="off", listen_ips="dynamic")
        before = paths.loha_conf.read_text(encoding="utf-8")
        for key, value, message in (
            # Cleared in that mode, so it is refused instead of silently undone.
            ("DEFAULT_SNAT_IP", "203.0.113.10", "DEFAULT_SNAT_IP cannot be set with LISTEN_IPS=dynamic"),
            # Several addresses need DEFAULT_SNAT_IP too: the error says where to set both.
            ("LISTEN_IPS", "203.0.113.10,203.0.113.11", "so use loha config wizard, or set LISTEN_IPS and DEFAULT_SNAT_IP together"),
        ):
            with self.subTest(key), patch("loha.cli_state.SubprocessSystemAdapter", return_value=RecordingAdapter()):
                out = io.StringIO()
                with redirect_stdout(out):
                    self.assertEqual(3, cmd_config_set(Namespace(key=key, value=value, check=False), paths))
                self.assertIn(message, out.getvalue())
                self.assertEqual(before, paths.loha_conf.read_text(encoding="utf-8"))
        # Clearing it is no change, and the fixed mode still takes it.
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=RecordingAdapter()), redirect_stdout(io.StringIO()):
            self.assertEqual(0, cmd_config_set(Namespace(key="DEFAULT_SNAT_IP", value="", check=False), paths))
            self._write_config(paths, history_mode="off", listen_ips="203.0.113.10,203.0.113.11")
            self.assertEqual(0, cmd_config_set(Namespace(key="DEFAULT_SNAT_IP", value="203.0.113.11", check=False), paths))
        self.assertIn('DEFAULT_SNAT_IP="203.0.113.11"', paths.loha_conf.read_text(encoding="utf-8"))

    def test_config_set_back_from_dynamic_to_one_address_derives_default_snat_ip(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="off", listen_ips="dynamic")
        self.assertIn('DEFAULT_SNAT_IP=""', paths.loha_conf.read_text(encoding="utf-8"))
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=RecordingAdapter()), redirect_stdout(io.StringIO()):
            cmd_config_set(Namespace(key="LISTEN_IPS", value="203.0.113.11", check=False), paths)
        saved = paths.loha_conf.read_text(encoding="utf-8")
        self.assertIn('LISTEN_IPS="203.0.113.11"', saved)
        self.assertIn('DEFAULT_SNAT_IP="203.0.113.11"', saved)

    def test_config_set_check_does_not_write_config(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on")
        before = paths.loha_conf.read_text(encoding="utf-8")
        out = io.StringIO()
        with redirect_stdout(out):
            exit_code = cmd_config_set(Namespace(key="protection-mode", value="nets", check=True), paths)
        self.assertEqual(0, exit_code)
        self.assertEqual(before, paths.loha_conf.read_text(encoding="utf-8"))
        self.assertIn("Check mode: changes would be applied", out.getvalue())

    def test_config_set_json_reports_noop_for_same_value(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on")
        out = io.StringIO()
        with self._service_stopped(), redirect_stdout(out):
            exit_code = cmd_config_set(Namespace(key="protection-mode", value="backends", json=True), paths)
        payload = json.loads(out.getvalue())
        self.assertEqual(0, exit_code)
        self.assertEqual("config_update", payload["result"]["category"])
        self.assertFalse(payload["changed"])
        self.assertEqual("backends", payload["config"]["PROTECTION_MODE"])

    def test_config_set_external_ifs_auto_materializes_explicit_value(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on")
        adapter = RecordingAdapter()
        out = io.StringIO()
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), redirect_stdout(out):
            cmd_config_set(Namespace(key="external_ifs", value="auto"), paths)
        rendered = paths.loha_conf.read_text(encoding="utf-8")
        self.assertIn('EXTERNAL_IFS="eth0"', rendered)
        self.assertNotIn('EXTERNAL_IFS="auto"', rendered)
        self.assertIn("EXTERNAL_IFS=auto was resolved to eth0", out.getvalue())

    def test_config_set_listen_ips_auto_materializes_explicit_value(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on")
        adapter = RecordingAdapter()
        out = io.StringIO()
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), redirect_stdout(out):
            cmd_config_set(Namespace(key="listen_ips", value="auto"), paths)
        rendered = paths.loha_conf.read_text(encoding="utf-8")
        self.assertIn('LISTEN_IPS="203.0.113.10,203.0.113.11"', rendered)
        self.assertIn('DEFAULT_SNAT_IP="203.0.113.10"', rendered)
        self.assertNotIn('LISTEN_IPS="auto"', rendered)
        self.assertIn("LISTEN_IPS=auto was resolved to 203.0.113.10,203.0.113.11", out.getvalue())

    def test_config_set_saves_a_listen_address_not_up_yet_with_the_recorded_outcome(self):
        # Saving loads nothing; the warning says what the table loaded last does with the address.
        outcomes = {
            True: "their mappings are not used until the address is added to this host, then they forward "
                  "without a reload",
            False: "this system cannot check for local addresses, so traffic from internal clients and this host to "
                   "mapped ports on them is redirected to the backends; loha doctor says how to turn the check on",
            None: "their mappings forward once the address is added to this host, without a reload. Until then "
                  "traffic to them is redirected to the backends only where the kernel lacks C9, the nftables "
                  "fib match; loha doctor says which applies",
        }
        for recorded, outcome in outcomes.items():
            with self.subTest(recorded=recorded):
                paths = self._cli_paths()
                self._write_config(paths, history_mode="on")
                if recorded is not None:
                    make_directory(paths.run_dir, 0o700)
                    record = serialize_nft_drift_record(NftDriftRecord("a" * 64, "b" * 64, recorded))
                    write_private_text_atomic(paths.nft_drift_file, record, owner=paths.owner_uid)
                out = io.StringIO()
                with patch("loha.cli_state.SubprocessSystemAdapter", return_value=RecordingAdapter()), \
                        redirect_stdout(out):
                    self.assertEqual(
                        0, cmd_config_set(Namespace(key="listen_ips", value="203.0.113.10,203.0.113.99"), paths)
                    )
                self.assertIn('LISTEN_IPS="203.0.113.10,203.0.113.99"', paths.loha_conf.read_text(encoding="utf-8"))
                self.assertIn(f"WARNING: LISTEN_IPS not on this host yet: 203.0.113.99; {outcome}\n", out.getvalue())

    def test_config_normalize_rejects_noncanonical_syntax(self):
        paths = self._paths()
        make_directory(paths.etc_dir)
        paths.rules_conf.write_text("", encoding="utf-8")
        paths.loha_conf.write_text(
            "\n".join(
                [
                    "EXTERNAL_IFS=eth0",
                    "LISTEN_IPS=203.0.113.10",
                    "DEFAULT_SNAT_IP=203.0.113.10",
                    "LAN_IFS=eth1",
                    "LAN_NETS=192.168.10.0/24",
                    "PROTECTION_MODE=backends",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        out = io.StringIO()
        with redirect_stdout(out):
            exit_code = cmd_config_normalize(Namespace(), paths)
        self.assertEqual(2, exit_code)
        self.assertIn('expected KEY="VALUE"', out.getvalue())

    def test_config_normalize_materializes_runtime_binding_shortcuts_before_save(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on")
        rendered = paths.loha_conf.read_text(encoding="utf-8")
        rendered = rendered.replace('EXTERNAL_IFS="eth0"', 'EXTERNAL_IFS="auto"')
        rendered = rendered.replace('LISTEN_IPS="203.0.113.10"', 'LISTEN_IPS="auto"')
        paths.loha_conf.write_text(rendered, encoding="utf-8")
        adapter = RecordingAdapter()
        out = io.StringIO()
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), redirect_stdout(out):
            cmd_config_normalize(Namespace(), paths)
        normalized = paths.loha_conf.read_text(encoding="utf-8")
        self.assertIn('EXTERNAL_IFS="eth0"', normalized)
        self.assertIn('LISTEN_IPS="203.0.113.10,203.0.113.11"', normalized)
        self.assertNotIn('"auto"', normalized)
        self.assertIn("EXTERNAL_IFS=auto was resolved to eth0", out.getvalue())
        self.assertIn("LISTEN_IPS=auto was resolved to 203.0.113.10,203.0.113.11", out.getvalue())

    def test_config_normalize_materialization_notice_uses_runtime_locale(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on", locale="zh_CN")
        rendered = paths.loha_conf.read_text(encoding="utf-8")
        rendered = rendered.replace('EXTERNAL_IFS="eth0"', 'EXTERNAL_IFS="auto"')
        paths.loha_conf.write_text(rendered, encoding="utf-8")
        adapter = RecordingAdapter()
        out = io.StringIO()
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), redirect_stdout(out):
            cmd_config_normalize(Namespace(), paths)
        self.assertIn("EXTERNAL_IFS=auto 已在保存前解析为 eth0", out.getvalue())

    def test_config_normalize_check_does_not_rewrite_files(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on")
        rendered = paths.loha_conf.read_text(encoding="utf-8")
        rendered = rendered.replace('EXTERNAL_IFS="eth0"', 'EXTERNAL_IFS="auto"')
        paths.loha_conf.write_text(rendered, encoding="utf-8")
        before = paths.loha_conf.read_text(encoding="utf-8")
        adapter = RecordingAdapter()
        out = io.StringIO()
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), redirect_stdout(out):
            exit_code = cmd_config_normalize(Namespace(check=True), paths)
        self.assertEqual(0, exit_code)
        self.assertEqual(before, paths.loha_conf.read_text(encoding="utf-8"))
        self.assertIn("Check mode: changes would be applied", out.getvalue())

    def test_config_normalize_of_a_canonical_file_writes_nothing(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on")
        before = paths.loha_conf.read_bytes()
        for json_enabled in (True, False):
            with self.subTest(json=json_enabled):
                out = io.StringIO()
                with self._service_stopped(), redirect_stdout(out):
                    exit_code = cmd_config_normalize(Namespace(json=json_enabled), paths)
                self.assertEqual(0, exit_code)
                if json_enabled:
                    self.assertFalse(json.loads(out.getvalue())["changed"])
                else:
                    self.assertEqual("Already applied.\n", out.getvalue())
                self.assertEqual(before, paths.loha_conf.read_bytes())
                self.assertEqual([], holding(paths, list_snapshots))

    def test_config_normalize_rejects_removed_runtime_mirror_keys(self):
        paths = self._paths()
        make_directory(paths.etc_dir)
        paths.rules_conf.write_text("", encoding="utf-8")
        paths.loha_conf.write_text(
            "\n".join(
                [
                    'WAN_IF="eth0"',
                    "LAN_IFS=eth1",
                    "LAN_NETS=192.168.10.0/24",
                    "PROTECTION_MODE=backends",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        out = io.StringIO()
        with redirect_stdout(out):
            exit_code = cmd_config_normalize(Namespace(), paths)
        self.assertEqual(2, exit_code)
        self.assertIn("unsupported config key: WAN_IF", out.getvalue())

    def test_config_set_rpfilter_writes_sysctl_file_and_syncs_runtime(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on")
        adapter = RecordingAdapter()
        adapter.rp_filter_value = "2"
        out = io.StringIO()
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), redirect_stdout(out):
            cmd_config_set(
                Namespace(
                    key="rp_filter_mode",
                    value="loose_scoped",
                ),
                paths,
            )
        self.assertEqual([("sysctl", "-p", str(paths.forwarding_sysctl))], adapter.run_calls)
        self.assertIn('RP_FILTER_MODE="loose_scoped"', paths.loha_conf.read_text(encoding="utf-8"))
        forwarding_sysctl = paths.forwarding_sysctl.read_text(encoding="utf-8")
        self.assertIn("net.ipv4.conf.eth0.rp_filter = 2", forwarding_sysctl)
        self.assertIn("net.ipv4.conf.eth1.rp_filter = 2", forwarding_sysctl)
        rendered = out.getvalue()
        self.assertIn("rp_filter mode: loose_scoped", rendered)
        self.assertIn("Runtime:", rendered)

    def test_config_set_external_ifs_moves_the_external_interface_and_its_rp_filter(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on", RP_FILTER_MODE="loose_scoped")
        adapter = RecordingAdapter()
        adapter.rp_filter_value = "2"
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), redirect_stdout(io.StringIO()):
            self.assertEqual(0, cmd_config_set(Namespace(key="external_ifs", value="eth2"), paths))
        self.assertIn('EXTERNAL_IFS="eth2"', paths.loha_conf.read_text(encoding="utf-8"))
        forwarding_sysctl = paths.forwarding_sysctl.read_text(encoding="utf-8")
        self.assertIn("net.ipv4.conf.eth2.rp_filter = 2", forwarding_sysctl)
        self.assertNotIn("net.ipv4.conf.eth0.rp_filter", forwarding_sysctl)

    def test_config_set_rejects_removed_runtime_mirror_keys_in_current_config(self):
        paths = self._cli_paths()
        make_directory(paths.etc_dir)
        paths.rules_conf.write_text("", encoding="utf-8")
        paths.loha_conf.write_text(
            "\n".join(
                [
                    'WAN_IF="eth0"',
                    'LAN_IFS="eth1"',
                    'LAN_NETS="192.168.10.0/24"',
                    'PROTECTION_MODE="backends"',
                    'ENABLE_TCPMSS_CLAMP="off"',
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        out = io.StringIO()
        with redirect_stdout(out):
            exit_code = cmd_config_set(Namespace(key="enable_tcpmss_clamp", value="on"), paths)
        self.assertEqual(2, exit_code)
        self.assertIn("unsupported config key: WAN_IF", out.getvalue())

    def test_the_removed_primary_external_interface_key_is_refused(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on")
        saved = paths.loha_conf.read_text(encoding="utf-8")
        line = len(saved.splitlines()) + 1
        paths.loha_conf.write_text(saved + 'PRIMARY_EXTERNAL_IF="eth0"\n', encoding="utf-8")
        refusal = (
            f"line {line}: unsupported config key: PRIMARY_EXTERNAL_IF; remove this line or correct the key name"
        )
        for name, command, args in (
            ("show", cmd_config_show, Namespace()),
            ("normalize", cmd_config_normalize, Namespace()),
            ("set", cmd_config_set, Namespace(key="enable_hairpin", value="off")),
        ):
            out = io.StringIO()
            with self.subTest(command=name), redirect_stdout(out):
                self.assertEqual(2, command(args, paths))
                self.assertIn(refusal, out.getvalue())

        paths.loha_conf.write_text(saved, encoding="utf-8")
        with self.assertRaisesRegex(ConfigValidationError, "^unsupported config key: primary_external_if$"):
            cmd_config_set(Namespace(key="primary_external_if", value="eth0"), paths)
        self.assertEqual(saved, paths.loha_conf.read_text(encoding="utf-8"))

    def test_config_set_materializes_existing_toggle_auto_shortcuts_before_persisting(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on")
        rendered = paths.loha_conf.read_text(encoding="utf-8")
        rendered = rendered.replace('ENABLE_HAIRPIN="on"', 'ENABLE_HAIRPIN="auto"')
        rendered = rendered.replace('ENABLE_WAN_TO_WAN="off"', 'ENABLE_WAN_TO_WAN="auto"')
        rendered = rendered.replace('ENABLE_TCPMSS_CLAMP="off"', 'ENABLE_TCPMSS_CLAMP="auto"')
        paths.loha_conf.write_text(rendered, encoding="utf-8")
        adapter = RecordingAdapter()
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter):
            exit_code = cmd_config_set(Namespace(key="external_ifs", value="auto"), paths)
        written = paths.loha_conf.read_text(encoding="utf-8")
        self.assertEqual(0, exit_code)
        self.assertIn('EXTERNAL_IFS="eth0"', written)
        self.assertIn('ENABLE_HAIRPIN="on"', written)
        self.assertIn('ENABLE_WAN_TO_WAN="off"', written)
        self.assertIn('ENABLE_TCPMSS_CLAMP="off"', written)
        self.assertNotIn('"auto"', written)

    def test_config_set_accepts_toggle_auto_shortcut(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on")
        with self._service_stopped(), redirect_stdout(io.StringIO()):
            exit_code = cmd_config_set(Namespace(key="enable_hairpin", value="auto"), paths)
        written = paths.loha_conf.read_text(encoding="utf-8")
        self.assertEqual(0, exit_code)
        self.assertIn('ENABLE_HAIRPIN="on"', written)

    def test_explicit_rpfilter_command_reuses_shared_update_path(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on")
        adapter = RecordingAdapter()
        adapter.rp_filter_value = "2"
        out = io.StringIO()
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), redirect_stdout(out):
            cmd_rpfilter(
                Namespace(
                    mode="loose-scoped",
                ),
                paths,
            )
        self.assertEqual([("sysctl", "-p", str(paths.forwarding_sysctl))], adapter.run_calls)
        self.assertIn('RP_FILTER_MODE="loose_scoped"', paths.loha_conf.read_text(encoding="utf-8"))
        self.assertIn("net.ipv4.conf.eth0.rp_filter = 2", paths.forwarding_sysctl.read_text(encoding="utf-8"))
        self.assertIn("rp_filter mode: loose_scoped", out.getvalue())

    def test_a_config_update_command_prints_the_notices_of_the_values_it_saved(self):
        # The same notices the check mode prints, also after a real save.
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on")
        rendered = paths.loha_conf.read_text(encoding="utf-8")
        paths.loha_conf.write_text(rendered.replace('EXTERNAL_IFS="eth0"', 'EXTERNAL_IFS="auto"'), encoding="utf-8")
        out = io.StringIO()
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=RecordingAdapter()), redirect_stdout(out):
            exit_code = cmd_update_auto(Namespace(subcommand="enable"), paths)
        self.assertEqual(0, exit_code)
        self.assertIn('EXTERNAL_IFS="eth0"', paths.loha_conf.read_text(encoding="utf-8"))
        self.assertIn("EXTERNAL_IFS=auto was resolved to eth0", out.getvalue())

    def test_rpfilter_system_removes_the_forwarding_file_only_when_loha_owns_it(self):
        for foreign in (False, True):
            with self.subTest(foreign=foreign):
                paths = self._cli_paths()
                self._write_config(paths, history_mode="on")
                adapter = RecordingAdapter()
                adapter.rp_filter_value = "2"
                with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), redirect_stdout(io.StringIO()):
                    cmd_rpfilter(Namespace(mode="loose-scoped"), paths)
                    self.assertTrue(paths.forwarding_sysctl.exists())
                    if not foreign:
                        self.assertEqual(0, cmd_rpfilter(Namespace(mode="system"), paths))
                        self.assertFalse(paths.forwarding_sysctl.exists())
                        continue
                    paths.forwarding_sysctl.write_text("foreign\n", encoding="utf-8")
                    with self.assertRaisesRegex(ApplyError, "lacks the line that marks"):
                        cmd_rpfilter(Namespace(mode="system"), paths)
                self.assertEqual("foreign\n", paths.forwarding_sysctl.read_text(encoding="utf-8"))

    def test_explicit_rpfilter_command_supports_json_output(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on")
        adapter = RecordingAdapter()
        adapter.rp_filter_value = "2"
        out = io.StringIO()
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), redirect_stdout(out):
            exit_code = cmd_rpfilter(
                Namespace(
                    mode="loose-scoped",
                    json=True,
                ),
                paths,
            )
        payload = json.loads(out.getvalue())
        self.assertEqual(0, exit_code)
        self.assertTrue(payload["ok"])
        self.assertEqual("update", payload["result"]["code"])
        self.assertEqual("rpfilter_update", payload["result"]["category"])
        self.assertTrue(payload["changed"])
        self.assertEqual(["RP_FILTER_MODE"], payload["changed_keys"])
        self.assertEqual("loose_scoped", payload["config"]["RP_FILTER_MODE"])
        self.assertEqual("loose_scoped", payload["rp_filter"]["configured_mode"])

    def test_rpfilter_check_supports_json_preview_without_writing_files(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on")
        adapter = RecordingAdapter()
        out = io.StringIO()
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), redirect_stdout(out):
            exit_code = cmd_rpfilter(
                Namespace(
                    mode="loose-scoped",
                    json=True,
                    check=True,
                ),
                paths,
            )
        payload = json.loads(out.getvalue())
        self.assertEqual(0, exit_code)
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["check"])
        self.assertEqual("rpfilter_check", payload["result"]["category"])
        self.assertTrue(payload["would_change"])
        self.assertEqual(["RP_FILTER_MODE"], payload["changed_keys"])
        self.assertEqual("loose_scoped", payload["config"]["RP_FILTER_MODE"])
        self.assertEqual("write", payload["artifacts"]["forwarding_sysctl"]["action"])
        self.assertFalse(paths.forwarding_sysctl.exists())
        self.assertEqual([], adapter.run_calls)

    def test_rpfilter_status_uses_shared_report_output(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        report = RPFilterStatusReport(
            configured_mode="loose_scoped",
            target_ifaces=("eth0", "eth1"),
            expected_file_content="",
            file_present=True,
            file_matches_expected=True,
            file_mode="loose_scoped",
            runtime_ip_forward="1",
            runtime_default_value="0",
            runtime_all_value="0",
            runtime_iface_values={"eth0": "2", "eth1": "2"},
            runtime_mode="loose_scoped",
            runtime_state="match",
        )
        out = io.StringIO()
        with patch("loha.cli_config_commands.collect_rp_filter_status", return_value=report), redirect_stdout(out):
            cmd_rpfilter_status(
                Namespace(
                    json=False,
                ),
                paths,
            )
        rendered = out.getvalue()
        self.assertIn("rp_filter mode: loose_scoped", rendered)
        self.assertIn("Runtime: matches the configured rp_filter mode", rendered)

    def test_rpfilter_status_supports_json_output(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        report = RPFilterStatusReport(
            configured_mode="loose_scoped",
            target_ifaces=("eth0", "eth1"),
            expected_file_content="",
            file_present=True,
            file_matches_expected=True,
            file_mode="loose_scoped",
            runtime_ip_forward="1",
            runtime_default_value="0",
            runtime_all_value="0",
            runtime_iface_values={"eth0": "2", "eth1": "2"},
            runtime_mode="loose_scoped",
            runtime_state="match",
        )
        out = io.StringIO()
        with system_adapter_for_commands(RecordingAdapter()), patch("loha.cli_config_commands.collect_rp_filter_status", return_value=report), redirect_stdout(out):
            exit_code = cmd_rpfilter_status(
                Namespace(
                    json=True,
                ),
                paths,
            )
        payload = json.loads(out.getvalue())
        self.assertEqual(0, exit_code)
        self.assertTrue(payload["ok"])
        self.assertEqual("loose_scoped", payload["rp_filter"]["configured_mode"])
        self.assertEqual("match", payload["rp_filter"]["runtime_state"])
        self.assertIn("matches the configured rp_filter mode", payload["rp_filter"]["runtime_description"])

    def test_rpfilter_status_uses_runtime_locale(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on", locale="zh_CN")
        report = RPFilterStatusReport(
            configured_mode="loose_scoped",
            target_ifaces=("eth0", "eth1"),
            expected_file_content="",
            file_present=True,
            file_matches_expected=True,
            file_mode="loose_scoped",
            runtime_ip_forward="1",
            runtime_default_value="0",
            runtime_all_value="0",
            runtime_iface_values={"eth0": "2", "eth1": "2"},
            runtime_mode="loose_scoped",
            runtime_state="match",
        )
        out = io.StringIO()
        with patch("loha.cli_config_commands.collect_rp_filter_status", return_value=report), redirect_stdout(out):
            cmd_rpfilter_status(
                Namespace(
                    json=False,
                ),
                paths,
            )
        rendered = out.getvalue()
        self.assertIn("当前作用域：", rendered)
        self.assertIn("运行时：当前运行时状态与配置的 rp_filter 模式一致", rendered)

    def test_rpfilter_json_is_locale_neutral_and_replaces_values(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on", locale="zh_CN")
        report = RPFilterStatusReport(
            configured_mode="loose_scoped",
            target_ifaces=("eth0",),
            expected_file_content="",
            file_present=True,
            file_matches_expected=True,
            file_mode="loose_scoped",
            runtime_ip_forward="1",
            runtime_default_value="0",
            runtime_all_value="0",
            runtime_iface_values={"eth0": "2"},
            runtime_mode="loose_scoped",
            runtime_state="match",
        )
        out = io.StringIO()
        with system_adapter_for_commands(RecordingAdapter()), patch("loha.cli_config_commands.collect_rp_filter_status", return_value=report), redirect_stdout(out):
            exit_code = cmd_rpfilter_status(
                Namespace(
                    json=True,
                ),
                paths,
            )

        payload = json.loads(out.getvalue())
        self.assertEqual(0, exit_code)
        rendered = payload["rp_filter"]["runtime_description"]
        self.assertIn("matches the configured rp_filter mode", rendered)
        self.assertIn("current=loose_scoped", rendered)
        self.assertIn("eth0=2", rendered)
        self.assertNotIn("{current}", rendered)
        self.assertNotIn("与配置的", rendered)

    def test_rpfilter_json_exposes_unmanaged_scope_with_runtime_semantics(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        report = RPFilterStatusReport(
            configured_mode="loose_scoped",
            target_ifaces=("eth0",),
            expected_file_content="",
            file_present=True,
            file_matches_expected=True,
            file_mode="loose_scoped",
            runtime_ip_forward="1",
            runtime_default_value="7",
            runtime_all_value="2",
            runtime_iface_values={"eth0": "2"},
            runtime_target_effective_values={"eth0": "2"},
            runtime_target_state="match",
            runtime_unmanaged_values={"all": "2", "default": "7"},
            runtime_unmanaged_state="custom",
            runtime_mode="loose_scoped",
            runtime_state="match",
        )
        out = io.StringIO()
        with system_adapter_for_commands(RecordingAdapter()), patch("loha.cli_config_commands.collect_rp_filter_status", return_value=report), redirect_stdout(out):
            exit_code = cmd_rpfilter_status(
                Namespace(
                    json=True,
                ),
                paths,
            )

        payload = json.loads(out.getvalue())
        self.assertEqual(0, exit_code)
        self.assertEqual("custom", payload["rp_filter"]["runtime_unmanaged_state"])
        self.assertIn("unmanaged scope contains custom values", payload["rp_filter"]["runtime_description"])

    def _rendered_as_recorded(self, recorded, *, json_output=False, menu=False):
        """rules render, or the menu's rendered rules, with the drift record saying ``recorded`` (None: no record).

        Returns (stdout, stderr, the adapter); the adapter answers the C9 probe, so a probe would show.
        """
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on")
        paths.rules_conf.write_text("BACKEND\tWEB\t192.168.10.20\nPORT\ttcp\t8080\tWEB\t80\n", encoding="utf-8")
        if recorded is not None:
            make_directory(paths.run_dir, 0o700)
            record = serialize_nft_drift_record(NftDriftRecord("a" * 64, "b" * 64, recorded))
            write_private_text_atomic(paths.nft_drift_file, record, owner=paths.owner_uid)
        adapter = RuntimeAdapter(paths)
        out, err = io.StringIO(), io.StringIO()
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), redirect_stdout(out), \
                redirect_stderr(err):
            if menu:
                with patch("builtins.input", side_effect=["7", "0"]):
                    _interactive_menu(paths)
            else:
                self.assertEqual(0, cmd_rules_render(Namespace(json=json_output), paths))
        return out.getvalue(), err.getvalue(), adapter

    def test_rules_render_renders_as_the_last_load_did_without_probing(self):
        checked = "ip daddr @listen_ips fib daddr type local jump port_forwarding"
        unchecked = "ip daddr @listen_ips jump port_forwarding"
        note = "Note: no completed load is recorded, so these rules are rendered as if this system has C9"
        for recorded, entry in ((True, checked), (False, unchecked), (None, checked)):
            with self.subTest(recorded=recorded):
                out, err, adapter = self._rendered_as_recorded(recorded)
                # Showing the rules loads no probe table.
                self.assertEqual([], adapter.nft_probe.loaded)
                self.assertTrue(out.startswith("#!/usr/sbin/nft -f\n"), out)
                self.assertEqual(2, out.count(entry))
                self.assertNotIn(note, out)
                self.assertEqual(recorded is None, note in err, err)

    def test_rules_render_json_gives_the_record_s_check_and_the_ruleset(self):
        for recorded in (True, False, None):
            with self.subTest(recorded=recorded):
                out, err, adapter = self._rendered_as_recorded(recorded, json_output=True)
                payload = json.loads(out)
                self.assertEqual(("render", "rules_render"), (payload["result"]["code"], payload["result"]["category"]))
                self.assertEqual(recorded, payload["control_plane"]["listen_local_check"])
                self.assertEqual(recorded is not False, "fib daddr type local" in payload["ruleset"])
                self.assertEqual("", err)
                self.assertEqual([], adapter.nft_probe.loaded)

    def test_the_menu_s_rendered_rules_render_as_the_last_load_did_without_probing(self):
        for recorded, has_note in ((False, False), (None, True)):
            with self.subTest(recorded=recorded):
                out, _err, adapter = self._rendered_as_recorded(recorded, menu=True)
                self.assertEqual([], adapter.nft_probe.loaded)
                self.assertEqual(recorded is None, "fib daddr type local jump" in out)
                self.assertEqual(has_note, "Note: no completed load is recorded" in out)

    def test_explicit_conntrack_system_command_reuses_shared_update_path(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on")
        make_directory(paths.conntrack_sysctl.parent)
        paths.conntrack_sysctl.parent.chmod(0o755)
        write_shared_text_atomic(paths.conntrack_sysctl, with_marker("stale\n"), owner=paths.owner_uid)
        write_shared_text_atomic(paths.conntrack_modprobe, with_marker("stale\n"), owner=paths.owner_uid)
        adapter = RecordingAdapter()
        out = io.StringIO()
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), redirect_stdout(out):
            cmd_conntrack_system(
                Namespace(),
                paths,
            )
        self.assertEqual([("sysctl", "-e", "--system")], adapter.run_calls)
        self.assertIn('CONNTRACK_MODE="system"', paths.loha_conf.read_text(encoding="utf-8"))
        self.assertFalse(paths.conntrack_sysctl.exists())
        self.assertFalse(paths.conntrack_modprobe.exists())
        rendered = out.getvalue()
        self.assertIn("Conntrack mode: system", rendered)
        self.assertIn("Runtime: system mode", rendered)

    def test_conntrack_profile_check_does_not_write_side_effect_files(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on")
        adapter = RecordingAdapter()
        out = io.StringIO()
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), redirect_stdout(out):
            exit_code = cmd_conntrack_profile(
                Namespace(
                    profile="high",
                    check=True,
                ),
                paths,
            )
        self.assertEqual(0, exit_code)
        self.assertFalse(paths.conntrack_sysctl.exists())
        self.assertFalse(paths.conntrack_modprobe.exists())
        self.assertEqual([], adapter.run_calls)
        self.assertIn("Check mode: changes would be applied", out.getvalue())

    def test_conntrack_profile_supports_json_changed_and_noop_output(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on")
        adapter = RecordingAdapter()
        adapter.conntrack_max = "1048576"
        adapter.conntrack_buckets = "262144"
        out = io.StringIO()
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), redirect_stdout(out):
            exit_code = cmd_conntrack_profile(
                Namespace(
                    profile="high",
                    json=True,
                ),
                paths,
            )
        payload = json.loads(out.getvalue())
        self.assertEqual(0, exit_code)
        self.assertEqual("conntrack_update", payload["result"]["category"])
        self.assertTrue(payload["changed"])
        self.assertEqual("high", payload["config"]["CONNTRACK_MODE"])

        out = io.StringIO()
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), redirect_stdout(out):
            exit_code = cmd_conntrack_profile(
                Namespace(
                    profile="high",
                    json=True,
                ),
                paths,
            )
        payload = json.loads(out.getvalue())
        self.assertEqual(0, exit_code)
        self.assertEqual("conntrack_update", payload["result"]["category"])
        self.assertFalse(payload["changed"])

    def test_conntrack_profile_applies_the_requested_profile(self):
        for profile, spec in CONNTRACK_PROFILE_SPECS.items():
            with self.subTest(profile=profile):
                paths = self._paths()
                self._write_config(paths, history_mode="off")
                for directory in (paths.conntrack_sysctl.parent, paths.conntrack_modprobe.parent):
                    directory.mkdir()
                    directory.chmod(0o755)  # as on a host, whatever the umask
                adapter = RecordingAdapter()
                adapter.conntrack_max, adapter.conntrack_buckets = str(spec["target_max"]), str(spec["buckets"])
                out = io.StringIO()
                with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), redirect_stdout(out):
                    self.assertEqual(0, cmd_conntrack_profile(Namespace(profile=profile, json=True), paths))
                self.assertEqual(profile, json.loads(out.getvalue())["config"]["CONNTRACK_MODE"])
                self.assertIn(f'CONNTRACK_MODE="{profile}"', paths.loha_conf.read_text(encoding="utf-8"))
                self.assertIn(f"net.netfilter.nf_conntrack_max = {spec['target_max']}", paths.conntrack_sysctl.read_text(encoding="utf-8"))

    def test_conntrack_custom_check_supports_json_preview_without_writing_files(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on")
        adapter = RecordingAdapter()
        out = io.StringIO()
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), redirect_stdout(out):
            exit_code = cmd_conntrack_set(
                Namespace(
                    max_value=12000,
                    check=True,
                    json=True,
                ),
                paths,
            )
        payload = json.loads(out.getvalue())
        self.assertEqual(0, exit_code)
        self.assertEqual("conntrack_check", payload["result"]["category"])
        self.assertTrue(payload["would_change"])
        self.assertEqual("custom", payload["config"]["CONNTRACK_MODE"])
        self.assertEqual("12000", payload["config"]["CONNTRACK_TARGET_MAX"])
        self.assertFalse(paths.conntrack_sysctl.exists())
        self.assertFalse(paths.conntrack_modprobe.exists())
        self.assertEqual([], adapter.run_calls)

    def test_build_parser_accepts_json_for_mutating_commands(self):
        parser = build_parser()
        args = parser.parse_args(["backend", "add", "--json", "VM_WEB", "192.168.10.20"])
        self.assertTrue(args.json)
        args = parser.parse_args(["config", "set", "--json", "PROTECTION_MODE", "nets"])
        self.assertTrue(args.json)
        args = parser.parse_args(["conntrack", "profile", "--json", "high"])
        self.assertTrue(args.json)
        args = parser.parse_args(["conntrack", "set", "--json", "1048576"])
        self.assertTrue(args.json)
        self.assertEqual(1048576, args.max_value)
        args = parser.parse_args(["rules", "render", "--json"])
        self.assertTrue(args.json)
        args = parser.parse_args(["start", "--json"])
        self.assertTrue(args.json)
        args = parser.parse_args(["stop", "--json"])
        self.assertTrue(args.json)
        args = parser.parse_args(["reload", "--json"])
        self.assertTrue(args.json)
        args = parser.parse_args(["config", "history", "status", "--json"])
        self.assertTrue(args.json)
        args = parser.parse_args(["config", "rollback", "latest", "--json"])
        self.assertTrue(args.json)
        args = parser.parse_args(["update", "status", "--json"])
        self.assertTrue(args.json)
        args = parser.parse_args(["update", "check", "--json"])
        self.assertTrue(args.json)
        args = parser.parse_args(["update", "auto", "disable", "--json"])
        self.assertTrue(args.json)

    def test_build_parser_rejects_removed_conntrack_auto_and_custom_memory_argument(self):
        parser = build_parser()
        for argv in (["conntrack", "auto", "12000"], ["conntrack", "set", "12000", "35"]):
            with self.subTest(argv=argv), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    parser.parse_args(argv)

    def test_main_global_json_version_uses_schema_v2(self):
        out = io.StringIO()
        err = io.StringIO()

        with redirect_stdout(out), redirect_stderr(err):
            exit_code = main(["--json", "version"])

        self.assertEqual(0, exit_code)
        self.assertEqual("", err.getvalue())
        self.assertEqual(
            {
                "schema_version": 2,
                "ok": True,
                "result": {
                    "category": "version",
                    "code": "result",
                },
                "version": __version__,
            },
            json.loads(out.getvalue()),
        )

    def test_version_is_available_to_non_root_without_reading_management_state(self):
        paths = self._paths()
        make_directory(paths.etc_dir)
        paths.loha_conf.write_text("not valid config\n", encoding="utf-8")
        for argv in (["--json", "version"], ["version", "--json"]):
            with self.subTest(argv=argv):
                out = io.StringIO()
                err = io.StringIO()
                with patch("os.geteuid", return_value=1000), redirect_stdout(out), redirect_stderr(err):
                    exit_code = main(argv)

                self.assertEqual(0, exit_code)
                self.assertEqual("", err.getvalue())
                self.assertEqual(__version__, json.loads(out.getvalue())["version"])

    def test_main_global_json_survives_nested_subcommands(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on", update_auto="off")
        out = io.StringIO()
        err = io.StringIO()

        with system_adapter_for_commands(RecordingAdapter()), patch("loha.cli.require_root"), patch("loha.cli.Paths.for_host", return_value=paths), redirect_stdout(out), redirect_stderr(err):
            exit_code = main(
                [
                    "--json",
                    "update",
                    "status",
                ]
            )

        payload = json.loads(out.getvalue())
        self.assertEqual(0, exit_code)
        self.assertEqual("", err.getvalue())
        self.assertEqual(2, payload["schema_version"])
        self.assertTrue(payload["ok"])
        self.assertEqual("update_status", payload["result"]["category"])

    def test_main_json_config_validation_error_is_one_top_level_object(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        out = io.StringIO()
        err = io.StringIO()

        with system_adapter_for_commands(RecordingAdapter()), patch("loha.cli.require_root"), patch("loha.cli.Paths.for_host", return_value=paths), redirect_stdout(out), redirect_stderr(err):
            exit_code = main(
                [
                    "--json",
                    "config",
                    "set",
                    "COUNTER_MODE",
                    "invalid",
                ]
            )

        payload = json.loads(out.getvalue())
        self.assertEqual(3, exit_code)
        self.assertEqual("", err.getvalue())
        self.assertFalse(payload["ok"])
        self.assertEqual(2, payload["schema_version"])
        self.assertEqual("ConfigValueError", payload["error"]["type"])
        self.assertEqual("validation_failed", payload["error"]["code"])
        self.assertEqual({"keys": ["COUNTER_MODE"]}, payload["error"]["details"])

    def test_main_global_json_formats_argument_parse_errors(self):
        out = io.StringIO()
        err = io.StringIO()

        with redirect_stdout(out), redirect_stderr(err):
            exit_code = main(["--json", "not-a-command"])

        payload = json.loads(out.getvalue())
        self.assertEqual(2, exit_code)
        self.assertEqual("", err.getvalue())
        self.assertEqual(2, payload["schema_version"])
        self.assertFalse(payload["ok"])
        self.assertEqual(
            {
                "category": "syntax",
                "code": "invalid_request",
                "exit_code": 2,
                "type": "ArgumentParseError",
            },
            {
                key: payload["error"][key]
                for key in ("category", "code", "exit_code", "type")
            },
        )
        self.assertIn("invalid choice", payload["error"]["message"])

    def test_conntrack_profile_accepts_only_the_built_in_profiles(self):
        for value in ("huge", "custom", "system"):
            for json_mode in (False, True):
                out, err = io.StringIO(), io.StringIO()
                argv = ["conntrack", "profile", value] + (["--json"] if json_mode else [])
                with patch("loha.cli.cmd_conntrack_profile") as command, redirect_stdout(out), redirect_stderr(err):
                    self.assertEqual(2, main(argv), argv)
                self.assertFalse(command.called, argv)
                message = json.loads(out.getvalue())["error"]["message"] if json_mode else err.getvalue()
                self.assertIn("invalid choice", message, argv)
                for profile in ("conservative", "standard", "high"):
                    self.assertIn(profile, message, argv)
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(0, main(["conntrack", "profile", "--help"]))
        self.assertIn("{conservative,standard,high}", out.getvalue())
        paths = self._paths()
        for profile in ("conservative", "standard", "high"):
            with patch("loha.cli.require_root"), patch("loha.cli.Paths.for_host", return_value=paths), patch(
                "loha.cli.cmd_conntrack_profile", return_value=0
            ) as command:
                self.assertEqual(0, main(["conntrack", "profile", profile]), profile)
            self.assertEqual(profile, command.call_args.args[0].profile)

    def test_main_global_json_requires_a_command(self):
        out = io.StringIO()
        err = io.StringIO()

        with patch("builtins.input", return_value="0"), redirect_stdout(out), redirect_stderr(err):
            exit_code = main(["--json"])

        payload = json.loads(out.getvalue())
        self.assertEqual(2, exit_code)
        self.assertEqual("", err.getvalue())
        self.assertEqual(2, payload["schema_version"])
        self.assertFalse(payload["ok"])
        self.assertEqual("invalid_request", payload["error"]["code"])
        self.assertEqual("syntax", payload["error"]["category"])
        self.assertEqual("ArgumentParseError", payload["error"]["type"])
        self.assertEqual("a command is required in JSON mode", payload["error"]["message"])

    def test_main_json_config_wizard_success_is_one_top_level_object(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        out = io.StringIO()
        err = io.StringIO()
        wizard_config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
            }
        )

        with patch("loha.cli.require_root"), patch("loha.cli.Paths.for_host", return_value=paths), patch(
            "loha.cli_config_commands.run_config_wizard_flow",
            side_effect=lambda *args, **kwargs: (print("wizard menu noise"), WizardOutcome(config=wizard_config))[1],
        ), patch("loha.cli_state.SubprocessSystemAdapter", return_value=RecordingAdapter()), redirect_stdout(out), redirect_stderr(err):
            exit_code = main(
                [
                    "--json",
                    "config",
                    "wizard",
                ]
            )

        payload = json.loads(out.getvalue())
        self.assertEqual(0, exit_code)
        self.assertEqual("", err.getvalue())
        self.assertEqual(2, payload["schema_version"])
        self.assertTrue(payload["ok"])
        self.assertEqual("config_wizard", payload["result"]["category"])
        self.assertNotIn("wizard menu noise", out.getvalue())

    def test_rollback_help_names_as_many_snapshots_as_the_history_keeps(self):
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(0, main(["config", "rollback", "--help"]))
        # argparse wraps the help text, so compare it with the whitespace collapsed.
        self.assertIn(f"a snapshot index from 1 to {REGULAR_SNAPSHOT_LIMIT}", " ".join(out.getvalue().split()))

    def test_main_json_help_is_one_top_level_object(self):
        out = io.StringIO()
        err = io.StringIO()

        with redirect_stdout(out), redirect_stderr(err):
            exit_code = main(["--json", "--help"])

        payload = json.loads(out.getvalue())
        self.assertEqual(0, exit_code)
        self.assertEqual("", err.getvalue())
        self.assertEqual(2, payload["schema_version"])
        self.assertTrue(payload["ok"])
        self.assertEqual("help", payload["result"]["category"])
        self.assertIn("usage: loha", payload["help"])

    def test_main_json_invalid_command_with_help_is_not_success(self):
        out = io.StringIO()
        err = io.StringIO()

        with redirect_stdout(out), redirect_stderr(err):
            exit_code = main(["--json", "not-a-command", "--help"])

        payload = json.loads(out.getvalue())
        self.assertNotEqual(0, exit_code)
        self.assertFalse(payload["ok"])
        self.assertEqual("invalid_request", payload["error"]["code"])

    def test_main_json_subcommand_help_describes_requested_parser(self):
        out = io.StringIO()
        err = io.StringIO()

        with redirect_stdout(out), redirect_stderr(err):
            exit_code = main(["--json", "config", "get", "--help"])

        payload = json.loads(out.getvalue())
        self.assertEqual(0, exit_code)
        self.assertTrue(payload["ok"])
        self.assertIn("usage: loha config get", payload["help"])
        self.assertIn("key", payload["help"])

    def test_main_json_serializes_public_locale_initialization_error(self):
        out = io.StringIO()
        err = io.StringIO()

        with patch("loha.cli.require_root"), patch(
            "loha.cli.build_runtime_i18n_for_paths", side_effect=LocaleLintError("locale catalog is invalid")
        ), redirect_stdout(out), redirect_stderr(err):
            exit_code = main(["--json", "config", "show"])

        payload = json.loads(out.getvalue())
        self.assertNotEqual(0, exit_code)
        self.assertEqual("", err.getvalue())
        self.assertFalse(payload["ok"])
        self.assertEqual("LocaleLintError", payload["error"]["type"])

    def test_main_json_serializes_an_unexpected_error(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        out = io.StringIO()
        err = io.StringIO()

        with patch("loha.cli.require_root"), patch("loha.cli.Paths.for_host", return_value=paths), patch(
            "loha.cli_state.SubprocessSystemAdapter", return_value=RecordingAdapter()
        ), patch(
            "loha.cli_views.inspect_control_plane_status",
            side_effect=json.JSONDecodeError("Expecting property name", "{not-json", 1),
        ), redirect_stdout(out), redirect_stderr(err):
            exit_code = main(
                [
                    "--json",
                    "config",
                    "show",
                ]
            )

        payload = json.loads(out.getvalue())
        self.assertEqual(1, exit_code)
        self.assertEqual("", err.getvalue())
        self.assertFalse(payload["ok"])
        self.assertEqual("JSONDecodeError", payload["error"]["type"])
        self.assertEqual(2, payload["schema_version"])

    def test_main_json_serializes_wizard_cancellation(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        original = paths.loha_conf.read_bytes()
        out = io.StringIO()
        err = io.StringIO()

        with patch("loha.cli.require_root"), patch("loha.cli.Paths.for_host", return_value=paths), patch(
            "loha.cli_config_commands.run_config_wizard_flow", side_effect=KeyboardInterrupt("cancelled")
        ), patch("loha.cli_state.SubprocessSystemAdapter", return_value=RecordingAdapter()), redirect_stdout(out), redirect_stderr(err):
            exit_code = main(
                [
                    "--json",
                    "config",
                    "wizard",
                ]
            )

        payload = json.loads(out.getvalue())
        self.assertEqual(130, exit_code)
        self.assertEqual("", err.getvalue())
        self.assertFalse(payload["ok"])
        self.assertEqual("cancelled", payload["error"]["code"])
        self.assertEqual(2, payload["schema_version"])
        self.assertEqual(original, paths.loha_conf.read_bytes())

    def test_main_plain_error_survives_public_locale_initialization_failure(self):
        out = io.StringIO()
        err = io.StringIO()

        with patch("loha.cli.require_root", side_effect=PrivilegeError("root required")), patch(
            "loha.cli._public_runtime_i18n", side_effect=LocaleLintError("locale catalog is invalid")
        ), redirect_stdout(out), redirect_stderr(err):
            exit_code = main(["config", "show"])

        self.assertEqual(7, exit_code)
        self.assertEqual("", out.getvalue())
        self.assertIn("root required", err.getvalue())

    def test_json_localized_message_replaces_values_in_locale_neutral_output(self):
        message = LocalizedMessage(
            "system_feature.rpfilter.runtime.match_unmanaged",
            "target interface effective values match the configured rp_filter mode (current={current}; {scope})",
            values={"current": "2", "scope": "eth0=2"},
        )

        payload = _json_localized_message(message)

        self.assertIn("target interface effective values", payload["rendered"])
        self.assertIn("current=2", payload["rendered"])
        self.assertIn("eth0=2", payload["rendered"])
        self.assertNotIn("{current}", payload["rendered"])

    def test_main_json_serializes_path_setup_errors(self):
        paths = self._paths()
        make_directory(paths.etc_dir)
        paths.loha_conf.mkdir()
        out = io.StringIO()
        err = io.StringIO()

        with patch("loha.cli.require_root"), patch("loha.cli.Paths.for_host", return_value=paths), redirect_stdout(out), redirect_stderr(err):
            exit_code = main(
                [
                    "--json",
                    "config",
                    "show",
                ]
            )

        payload = json.loads(out.getvalue())
        self.assertEqual(1, exit_code)
        self.assertEqual("", err.getvalue())
        self.assertFalse(payload["ok"])
        self.assertEqual("IsADirectoryError", payload["error"]["type"])

    def test_main_rejects_non_root_before_reading_management_state(self):
        paths = self._paths()
        make_directory(paths.etc_dir)
        paths.loha_conf.write_text("this is not valid config\n", encoding="utf-8")
        original = paths.loha_conf.read_bytes()
        out = io.StringIO()
        err = io.StringIO()

        with patch("os.geteuid", return_value=1000), redirect_stdout(out), redirect_stderr(err):
            exit_code = main(
                [
                    "--json",
                    "config",
                    "show",
                ]
            )

        payload = json.loads(out.getvalue())
        self.assertEqual(7, exit_code)
        self.assertEqual("", err.getvalue())
        self.assertEqual(2, payload["schema_version"])
        self.assertFalse(payload["ok"])
        self.assertEqual("permission_denied", payload["error"]["code"])
        self.assertEqual("permission", payload["error"]["category"])
        self.assertEqual("PrivilegeError", payload["error"]["type"])
        self.assertEqual(original, paths.loha_conf.read_bytes())
        self.assertFalse(paths.run_dir.exists())

    def test_main_localizes_non_root_error_without_reading_management_state(self):
        paths = self._paths()
        make_directory(paths.etc_dir)
        paths.loha_conf.write_text("not valid config\n", encoding="utf-8")
        out = io.StringIO()
        err = io.StringIO()

        with patch("os.geteuid", return_value=1000), patch.dict(
            os.environ, {"LC_ALL": "zh_CN.UTF-8"}, clear=False
        ), redirect_stdout(out), redirect_stderr(err):
            exit_code = main(["config", "show"])

        self.assertEqual(7, exit_code)
        self.assertEqual("", out.getvalue())
        self.assertIn("LOHA 管理命令需要 root 权限", err.getvalue())

    def test_help_is_available_to_non_root(self):
        out = io.StringIO()
        err = io.StringIO()

        with patch("os.geteuid", return_value=1000), redirect_stdout(out), redirect_stderr(err):
            exit_code = main(["--help"])

        self.assertEqual(0, exit_code)
        self.assertIn("usage: loha", out.getvalue())
        self.assertEqual("", err.getvalue())

    def test_every_shown_command_and_option_has_help(self):
        def gaps(parser, path):
            missing = []
            for action in parser._actions:
                if action.help == argparse.SUPPRESS:
                    continue
                if not (action.help or "").strip():
                    missing.append((*path, action.dest))
                if isinstance(action, argparse._SubParsersAction):
                    command_help = {choice.dest: choice.help for choice in action._choices_actions}
                    for name, subparser in action.choices.items():
                        if not (command_help.get(name) or "").strip():
                            missing.append((*path, name))
                        missing.extend(gaps(subparser, (*path, name)))
            return missing

        for parser in (build_parser(), build_install_parser(), build_loader_parser()):
            with self.subTest(prog=parser.prog):
                self.assertEqual([], gaps(parser, (parser.prog,)))

    def test_no_entry_point_takes_a_path_option(self):
        for parser, required in ((build_parser(), ["version"]), (build_install_parser(), []), (build_loader_parser(), ["check"])):
            text = parser.format_help()
            for removed in ("--run-dir", "--shared-state-dir", "--etc-dir", "--prefix", "--systemd-dir"):
                with self.subTest(prog=parser.prog, option=removed):
                    self.assertNotIn(removed, text)
                    with redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as usage:
                        parser.parse_args([f"{removed}=/x", *required])
                    self.assertEqual(2, usage.exception.code)
                    self.assertIn(f"unrecognized arguments: {removed}=/x", err.getvalue())

        # Commands take resolved paths from an in-process "paths" attribute, so
        # no option of loha may store one.
        def dests(parser):
            for action in parser._actions:
                yield action.dest
                if isinstance(action, argparse._SubParsersAction):
                    for subparser in action.choices.values():
                        yield from dests(subparser)

        self.assertNotIn("paths", set(dests(build_parser())))

    def test_config_set_help_lists_every_config_key(self):
        out = io.StringIO()
        with patch("os.geteuid", return_value=1000), redirect_stdout(out):
            exit_code = main(["config", "set", "--help"])
        self.assertEqual(0, exit_code)
        text = " ".join(out.getvalue().split())
        listed = text.split("case-insensitive: ", 1)[1].split(" value ", 1)[0]
        self.assertEqual(list(CONFIG_KEYS), listed.split(", "))

    def test_help_lists_every_exit_status(self):
        out = io.StringIO()
        with redirect_stdout(out):
            main(["--help"])
        entries = " ".join(out.getvalue().split()).split("Exit status: ", 1)[1].split("; ")
        listed = {int(entry.split(" ", 1)[0]) for entry in entries}
        codes = {0} | {value for name, value in vars(loha.cli_protocol).items() if name.startswith("EXIT_CODE_")}
        self.assertEqual(codes, listed)

    def test_build_parser_rejects_removed_legacy_commands(self):
        parser = build_parser()
        for argv in (
            ["apply"],
            ["alias", "del", "VM_WEB"],
            ["alias", "add", "VM_WEB", "192.168.10.20"],
            ["port", "del", "tcp", "8080"],
            ["rpfilter", "strict"],
        ):
            with self.subTest(argv=argv), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    parser.parse_args(argv)

    def test_rpfilter_set_accepts_only_cli_spellings(self):
        parser = build_parser()
        for mode in ("system", "loose-scoped"):
            self.assertEqual(mode, parser.parse_args(["rpfilter", "set", mode]).mode)
        for mode in ("strict", "loose-global", "loose_scoped", "2", ""):
            with self.subTest(mode=mode), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    parser.parse_args(["rpfilter", "set", mode])

    def test_main_json_error_uses_stratified_validation_exit_code(self):
        paths = self._paths()
        parser = SimpleNamespace(
            parse_args=lambda _argv=None: Namespace(
                command="dummy",
                json=True,
                func=lambda _args, _paths: (_ for _ in ()).throw(ConfigValidationError("bad value")),
            )
        )
        out = io.StringIO()
        with patch("loha.cli.build_parser", return_value=parser), patch("loha.cli.require_root"), patch(
            "loha.cli.Paths.for_host", return_value=paths
        ), redirect_stdout(out):
            exit_code = main([])
        payload = json.loads(out.getvalue())
        self.assertEqual(3, exit_code)
        self.assertEqual(2, payload["schema_version"])
        self.assertEqual(3, payload["error"]["exit_code"])
        self.assertEqual("validation_failed", payload["error"]["code"])
        self.assertEqual("validation", payload["error"]["category"])
        self.assertEqual("ConfigValidationError", payload["error"]["type"])

    def test_main_non_json_error_uses_stratified_lock_exit_code(self):
        paths = self._paths()
        parser = SimpleNamespace(
            parse_args=lambda _argv=None: Namespace(
                command="dummy",
                json=False,
                func=lambda _args, _paths: (_ for _ in ()).throw(ControlLockError("busy")),
            )
        )
        out = io.StringIO()
        with patch("loha.cli.build_parser", return_value=parser), patch("loha.cli.require_root"), patch(
            "loha.cli.Paths.for_host", return_value=paths
        ), redirect_stdout(out):
            exit_code = main([])
        self.assertEqual(4, exit_code)
        self.assertEqual("ERROR [lock_conflict]: busy\n", out.getvalue())

    def test_main_non_json_lock_error_uses_runtime_locale_and_error_code(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on", locale="zh_CN")
        parser = SimpleNamespace(
            parse_args=lambda _argv=None: Namespace(
                command="dummy",
                json=False,
                func=lambda _args, _paths: (_ for _ in ()).throw(ControlLockError("busy")),
            )
        )
        out = io.StringIO()
        with patch("loha.cli.build_parser", return_value=parser), patch("loha.cli.require_root"), patch(
            "loha.cli.Paths.for_host", return_value=paths
        ), redirect_stdout(out):
            exit_code = main([])
        self.assertEqual(4, exit_code)
        self.assertEqual("错误 [lock_conflict]：busy\n", out.getvalue())

    def test_config_set_enable_history_prints_status(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on", locale="zh_CN")
        out = io.StringIO()
        with self._service_stopped(), redirect_stdout(out):
            cmd_config_set(Namespace(key="enable_config_history", value="off"), paths)
        self.assertIn('ENABLE_CONFIG_HISTORY="off"', paths.loha_conf.read_text(encoding="utf-8"))
        self.assertIn("自动快照：已关闭", out.getvalue())

    def test_conntrack_status_uses_shared_report_output(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        report = ConntrackStatusReport(
            configured_mode="standard",
            expected_max=262144,
            expected_buckets=2048,
            expected_sysctl_content="",
            expected_modprobe_content="",
            sysctl_file_present=True,
            modprobe_file_present=True,
            sysctl_matches_expected=True,
            modprobe_matches_expected=True,
            runtime_max="262144",
            runtime_buckets="2048",
            runtime_state="match",
        )
        out = io.StringIO()
        with patch("loha.cli_config_commands.collect_conntrack_status", return_value=report), redirect_stdout(out):
            cmd_conntrack_status(
                Namespace(),
                paths,
            )
        rendered = out.getvalue()
        self.assertIn("Conntrack mode: standard", rendered)
        self.assertIn("Configured target: nf_conntrack_max=262144, nf_conntrack_buckets=2048", rendered)

    def test_conntrack_status_supports_json_output(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        report = ConntrackStatusReport(
            configured_mode="standard",
            expected_max=262144,
            expected_buckets=2048,
            expected_sysctl_content="",
            expected_modprobe_content="",
            sysctl_file_present=True,
            modprobe_file_present=True,
            sysctl_matches_expected=True,
            modprobe_matches_expected=True,
            runtime_max="262144",
            runtime_buckets="2048",
            runtime_state="match",
        )
        out = io.StringIO()
        with system_adapter_for_commands(RecordingAdapter()), patch("loha.cli_config_commands.collect_conntrack_status", return_value=report), redirect_stdout(out):
            exit_code = cmd_conntrack_status(
                Namespace(
                    json=True,
                ),
                paths,
            )
        payload = json.loads(out.getvalue())
        self.assertEqual(0, exit_code)
        self.assertTrue(payload["ok"])
        self.assertEqual("standard", payload["conntrack"]["configured_mode"])
        self.assertEqual(262144, payload["conntrack"]["expected_max"])
        self.assertIn("matches runtime nf_conntrack_max=262144", payload["conntrack"]["runtime_description"])

    def test_conntrack_status_uses_runtime_locale(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on", locale="zh_CN")
        report = ConntrackStatusReport(
            configured_mode="standard",
            expected_max=262144,
            expected_buckets=2048,
            expected_sysctl_content="",
            expected_modprobe_content="",
            sysctl_file_present=True,
            modprobe_file_present=True,
            sysctl_matches_expected=True,
            modprobe_matches_expected=True,
            runtime_max="262144",
            runtime_buckets="2048",
            runtime_state="match",
        )
        out = io.StringIO()
        with patch("loha.cli_config_commands.collect_conntrack_status", return_value=report), redirect_stdout(out):
            cmd_conntrack_status(
                Namespace(),
                paths,
            )
        rendered = out.getvalue()
        self.assertIn("配置目标：nf_conntrack_max=262144，nf_conntrack_buckets=2048", rendered)
        self.assertIn("运行时：运行时 nf_conntrack_max=262144 与模式 standard 一致", rendered)

    def test_config_rollback_apply_prints_reload_result(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        commit_saved(
            paths,
            config_text=paths.loha_conf.read_text(encoding="utf-8"),
            rules_text="BACKEND\tVM_WEB\t192.168.10.20\n",
            source="cli",
            reason="backend-add",
        )
        out = io.StringIO()
        with patch(
            "loha.cli_history_commands._apply_desired_runtime", return_value="Rules have been applied to kernel and service state synced."
        ), self._service_stopped():
            with redirect_stdout(out):
                cmd_config_rollback(
                    Namespace(
                        selector="latest",
                        apply=True,
                    ),
                    paths,
                )
        rendered = out.getvalue()
        self.assertIn("The latest configuration snapshot has been restored.", rendered)
        self.assertIn("Rules have been applied to kernel and service state synced.", rendered)

    def test_apply_desired_runtime_runs_system_features_before_loader(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on")
        commit_saved(paths, config_text=paths.loha_conf.read_text(), rules_text="",
                             source="test", reason="fixture", capture_history=False)
        adapter = RuntimeAdapter(paths)
        from loha import cli_service, cli_state
        with patch("loha.cli_state._apply_config_side_effects", wraps=cli_state._apply_config_side_effects) as apply_features, patch(
            "loha.cli_service._service_reload", wraps=cli_service._service_reload
        ) as reload_service:
            result = _apply_desired_runtime(paths, adapter=adapter)
        apply_features.assert_not_called()
        reload_service.assert_called_once()
        self.assertEqual(paths, reload_service.call_args.args[0])
        self.assertIs(adapter, reload_service.call_args.kwargs["adapter"])
        self.assertTrue(result)

    def test_apply_desired_runtime_loads_a_written_tuning_file_the_kernel_does_not_hold(self):
        paths = self._cli_paths()
        # As setup leaves it: the file is written, its values are not in the kernel yet.
        self._write_config(paths, history_mode="on", RP_FILTER_MODE="loose_scoped")
        commit_saved(paths, config_text=paths.loha_conf.read_text(), rules_text="",
                             source="test", reason="fixture", capture_history=False)
        config = read_saved_state(paths).config
        write_shared_text_atomic(paths.forwarding_sysctl, render_forwarding_sysctl_content(config),
                                 owner=paths.owner_uid)
        written = paths.forwarding_sysctl.read_bytes()
        adapter = RuntimeAdapter(paths)
        result = _apply_desired_runtime(paths, adapter=adapter)
        self.assertTrue(result)
        self.assertEqual(written, paths.forwarding_sysctl.read_bytes())
        self.assertEqual(
            [("sysctl", "-p", str(paths.forwarding_sysctl))],
            [call for call in adapter.run_calls if call[:2] == ("sysctl", "-p") or "--system" in call],
        )
        self.assertEqual("2", adapter.values["net.ipv4.conf.eth0.rp_filter"])
        self.assertEqual("1", adapter.values["net.ipv4.ip_forward"])

    def _unsynced_runtime_fixture(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on")
        commit_saved(paths, config_text=paths.loha_conf.read_text(), rules_text="",
                             source="test", reason="fixture", capture_history=False)
        status = ControlPlaneStatus(sync_status=UNSYNCED)
        return paths, RuntimeAdapter(paths), status

    def _assess_unsynced_result(self, paths, adapter, status, failing_call):
        # Only the CLI's assessment of an unsynced result is under test, so
        # the service reload itself is replaced.
        with patch("loha.cli_service._service_reload", return_value="reloaded"), patch(
            "loha.cli_service.inspect_control_plane_status", return_value=status
        ), failing_call:
            return _apply_desired_runtime(paths, adapter=adapter)

    def test_apply_desired_runtime_does_not_turn_an_interrupt_into_an_error(self):
        # The sysctl check behind the failure message may be interrupted; Ctrl-C
        # must not be reported as an ordinary failure.
        for target in ("loha.cli_service.verify_managed_sysctl_values",):
            with self.subTest(target=target):
                paths, adapter, status = self._unsynced_runtime_fixture()
                with self.assertRaises(KeyboardInterrupt):
                    self._assess_unsynced_result(
                        paths, adapter, status, patch(target, side_effect=KeyboardInterrupt)
                    )

    def test_config_rollback_supports_json_output(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        commit_saved(
            paths,
            config_text=paths.loha_conf.read_text(encoding="utf-8"),
            rules_text="BACKEND\tVM_WEB\t192.168.10.20\n",
            source="cli",
            reason="backend-add",
        )
        commit_saved(
            paths,
            config_text=paths.loha_conf.read_text(encoding="utf-8"),
            rules_text="BACKEND\tVM_WEB\t192.168.10.20\nBACKEND\tVM_API\t192.0.2.20\n",
            source="cli",
            reason="backend-add",
        )
        out = io.StringIO()
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=RecordingAdapter()), redirect_stdout(out):
            exit_code = cmd_config_rollback(
                Namespace(
                    selector="latest",
                    apply=False,
                    json=True,
                ),
                paths,
            )
        payload = json.loads(out.getvalue())
        self.assertEqual(0, exit_code)
        self.assertEqual("rollback", payload["result"]["category"])
        self.assertEqual("latest", payload["selector"])
        self.assertEqual("snapshot", payload["restored_from"])
        self.assertEqual("unsynced", payload["sync_status"])
        self.assertEqual(
            {"restored_from", "selector", "sync_status", "sync_reason", "reload_required"},
            set(payload) - {"schema_version", "ok", "result"},
        )

    def test_reload_uses_runtime_locale_and_systemctl_reload_path(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on", locale="zh_CN")
        commit_saved(paths, config_text=paths.loha_conf.read_text(), rules_text="",
                             source="test", reason="fixture", capture_history=False)
        adapter = RuntimeAdapter(paths)
        out = io.StringIO()
        LoaderService(paths=paths, adapter=adapter).reconcile()
        adapter.run_calls.clear()
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), redirect_stdout(out):
            exit_code = cmd_reload(
                Namespace(),
                paths,
            )
        self.assertEqual(0, exit_code)
        self.assertEqual([
            ("systemctl", "is-active", "--quiet", "loha.service"),
            ("systemctl", "reload", "loha.service"),
            ("sysctl", "-w", "net.ipv4.ip_forward=1"),
            ("systemctl", "is-active", "--quiet", "loha.service"),
            ("systemctl", "is-active", "--quiet", "loha.service"),
        ], adapter.run_calls)
        self.assertEqual([("reload", "loha.service")], adapter.systemctl_calls)
        self.assertIn("完整规则集已成功初始化", out.getvalue())

    def test_reload_warns_on_stderr_about_a_listen_address_not_up_yet(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on", locale="zh_CN")
        commit_saved(paths, config_text=paths.loha_conf.read_text(), rules_text="",
                             source="test", reason="fixture", capture_history=False)
        unchecked = (
            "警告：本系统缺少 nftables fib 匹配（C9），LOHA 无法校验 LISTEN_IPS 是否为本机地址：内部客户端和本机发往"
            "不在本机上的监听地址映射端口的流量会被改送到后端。这项检查是可选的，映射照常工作。要启用它，加载内核的 "
            "nftables fib 表达式（模块 nft_fib_ipv4，内核选项 CONFIG_NFT_FIB_IPV4）：运行 sudo modprobe nft_fib_ipv4，"
            "再运行 sudo loha reload；loader 每次 reload 都会重新检测，检测到后自动启用检查，不需要改配置。要在开机时"
            "自动加载，在 /etc/modules-load.d/nft_fib_ipv4.conf 中写一行 nft_fib_ipv4。modprobe 提示找不到模块时，说明这个内核"
            "编译时没有包含它，请换用包含它的内核，例如发行版的标准内核（通常都包含）。在容器中（例如无特权 LXC），要在"
            "宿主机上加载这个模块。"
        )
        for fib, warnings in (
            (True, ["警告：LISTEN_IPS 中的地址尚未出现在本机上：203.0.113.10；地址加到本机之前不使用其映射，加上后即开始转发，无需 reload"]),
            (False, [unchecked, "警告：LISTEN_IPS 中的地址尚未出现在本机上：203.0.113.10；本系统无法校验地址是否属于本机，"
                                "所以内部客户端和本机发往这些地址映射端口的流量会被改送到后端；loha doctor 会说明怎样启用这项检查"]),
        ):
            with self.subTest(fib=fib):
                adapter = RuntimeAdapter(paths)
                adapter.iface_ips = {}
                if not fib:
                    adapter.nft_probe.refuse = "fib daddr"
                # The loader's lines for the journal follow the locale too.
                self.assertEqual((0, "\n".join(warnings)), adapter.loader_exit("reconcile"))
                out, err = io.StringIO(), io.StringIO()
                with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), redirect_stdout(out), \
                        redirect_stderr(err):
                    self.assertEqual(0, cmd_reload(Namespace(), paths))
                self.assertIn("完整规则集已成功初始化", out.getvalue())
                self.assertEqual("".join(line + "\n" for line in warnings), err.getvalue())

    def test_reload_rejects_the_removed_full_flag(self):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            exit_code = main(["--json", "reload", "--full"])

        payload = json.loads(out.getvalue())
        self.assertEqual(2, exit_code)
        self.assertEqual("invalid_request", payload["error"]["code"])
        self.assertIn("unrecognized arguments: --full", payload["error"]["message"])

    def test_reload_supports_json_output(self):
        paths = self._paths()
        out = io.StringIO()
        with patch(
            "loha.cli_commands._apply_desired_runtime", return_value="reloaded",
        ), patch(
            "loha.cli_commands.inspect_control_plane_status",
            return_value=SimpleNamespace(sync_status="synced", sync_reason="", listen_local_check=False),
        ):
            with redirect_stdout(out):
                exit_code = cmd_reload(
                    Namespace(
                        json=True,
                    ),
                    paths,
                )
        payload = json.loads(out.getvalue())
        self.assertEqual(0, exit_code)
        self.assertEqual("reload", payload["result"]["category"])
        self.assertNotIn("requested_mode", payload)
        self.assertNotIn("effective_mode", payload)
        self.assertEqual("synced", payload["sync_status"])
        # No saved configuration here, so the addresses cannot be read.
        self.assertIsNone(payload["missing_listen_ips"])
        self.assertIs(False, payload["listen_local_check"])
        for removed in ("desired_revision", "applied_revision", "pending_actions"):
            self.assertNotIn(removed, payload)

    def test_start_supports_json_output(self):
        paths = self._paths()
        out = io.StringIO()
        with patch(
            "loha.cli_commands._service_start_result",
            return_value={
                "message": "Full ruleset initialized successfully.",
                "changed": True,
                "service_active": True,
                "sync_status": "synced",
                "sync_reason": "",
                "missing_listen_ips": ("203.0.113.10",),
                "listen_local_check": True,
                "warnings": (),
            },
        ):
            with redirect_stdout(out):
                exit_code = cmd_start(
                    Namespace(
                        json=True,
                    ),
                    paths,
                )
        payload = json.loads(out.getvalue())
        self.assertEqual(0, exit_code)
        self.assertEqual("start", payload["result"]["code"])
        self.assertEqual("start", payload["result"]["category"])
        self.assertTrue(payload["changed"])
        self.assertTrue(payload["service_active"])
        self.assertEqual("synced", payload["sync_status"])
        self.assertEqual(["203.0.113.10"], payload["missing_listen_ips"])
        self.assertIs(True, payload["listen_local_check"])

    def test_stop_supports_json_output(self):
        paths = self._paths()
        out = io.StringIO()
        with patch(
            "loha.cli_commands._service_stop_result",
            return_value={
                "message": "LOHA live rules removed successfully.",
                "changed": True,
                "service_active": False,
                "sync_status": "unsynced",
                "sync_reason": "service_inactive",
            },
        ):
            with redirect_stdout(out):
                exit_code = cmd_stop(
                    Namespace(
                        json=True,
                    ),
                    paths,
                )
        payload = json.loads(out.getvalue())
        self.assertEqual(0, exit_code)
        self.assertEqual("stop", payload["result"]["code"])
        self.assertEqual("stop", payload["result"]["category"])
        self.assertTrue(payload["changed"])
        self.assertFalse(payload["service_active"])
        self.assertEqual(("unsynced", "service_inactive"), (payload["sync_status"], payload["sync_reason"]))

    def test_stop_warns_that_protection_is_gone_and_forwarding_is_left_as_it_is(self):
        paths = self._paths()
        for changed, warning in (
            (True, "WARNING: LOHA's forward protection is removed, and net.ipv4.ip_forward is left as it is: "
                   "if it is 1, this host now forwards without LOHA's filtering. "
                   'See "Host Firewall Fallback When LOHA Is Stopped" in the manual.\n'),
            (False, ""),
        ):
            result = {"message": "stopped", "changed": changed, "service_active": False,
                      "sync_status": "unsynced", "sync_reason": "apply_unrecorded"}
            out, err = io.StringIO(), io.StringIO()
            with self.subTest(changed=changed), patch(
                "loha.cli_commands._service_stop_result", return_value=result
            ), redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(0, cmd_stop(Namespace(), paths))
                self.assertEqual(("stopped\n", warning), (out.getvalue(), err.getvalue()))

    def test_cli_stop_delegates_table_cleanup_exactly_once_to_systemd_execstop(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        adapter = SystemdStopAdapter(paths)
        out = io.StringIO()

        with patch(
            "loha.cli_state.SubprocessSystemAdapter", return_value=adapter
        ), redirect_stdout(out):
            exit_code = cmd_stop(Namespace(json=True), paths)

        payload = json.loads(out.getvalue())
        self.assertEqual(0, exit_code)
        self.assertEqual([("stop", paths.service_unit.name)], adapter.systemctl_calls)
        self.assertEqual(1, len(adapter.nft_apply_calls))
        self.assertFalse(adapter.table_present)
        self.assertFalse(payload["service_active"])
        self.assertEqual("unsynced", payload["sync_status"])

    def test_repeated_cli_stop_is_idempotent_after_systemd_execstop(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        adapter = SystemdStopAdapter(paths)

        with patch(
            "loha.cli_state.SubprocessSystemAdapter", return_value=adapter
        ), redirect_stdout(io.StringIO()):
            self.assertEqual(0, cmd_stop(Namespace(json=True), paths))
        out = io.StringIO()
        with patch(
            "loha.cli_state.SubprocessSystemAdapter", return_value=adapter
        ), redirect_stdout(out):
            self.assertEqual(0, cmd_stop(Namespace(json=True), paths))

        payload = json.loads(out.getvalue())
        self.assertEqual(1, len(adapter.nft_apply_calls))
        self.assertFalse(payload["changed"])

    def test_cli_stop_rejects_inactive_service_with_orphaned_table(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        adapter = SystemdStopAdapter(paths, active=False, table_present=True)
        out = io.StringIO()
        err = io.StringIO()

        with patch("loha.cli.require_root"), patch(
            "loha.cli.Paths.for_host", return_value=paths
        ), patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), redirect_stdout(out), redirect_stderr(err):
            exit_code = main(["--json", "stop"])

        payload = json.loads(out.getvalue())
        self.assertEqual(5, exit_code)
        self.assertEqual("", err.getvalue())
        self.assertEqual("apply_failed", payload["error"]["code"])
        self.assertIn("did not remove", payload["error"]["message"])
        self.assertEqual([], adapter.nft_apply_calls)

    def test_cli_stop_fails_closed_when_service_probe_is_unknown(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        adapter = UnknownStopProbeAdapter(paths, service_unknown=True)
        with self.assertRaisesRegex(ApplyError, "unable to determine whether"):
            from loha.cli_service import _service_stop_result

            _service_stop_result(paths, adapter=adapter)

    def test_cli_reload_tells_an_unknown_service_state_from_an_inactive_one(self):
        from loha.cli_service import _service_reload

        paths = self._paths()
        self._write_config(paths, history_mode="on")
        cases = (
            (UnknownStopProbeAdapter(paths, service_unknown=True), "unable to determine whether loha.service is active"),
            (SystemdStopAdapter(paths, active=False), "^loha.service is not active$"),
        )
        for adapter, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(ApplyError, message):
                _service_reload(paths, adapter=adapter)
            self.assertEqual([], adapter.systemctl_calls)

    def test_cli_stop_fails_closed_when_nft_probe_is_unknown(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        adapter = UnknownStopProbeAdapter(paths, nft_unknown=True)
        with self.assertRaisesRegex(ApplyError, "unable to determine whether nft table"):
            from loha.cli_service import _service_stop_result

            _service_stop_result(paths, adapter=adapter)

    def test_cli_stop_reports_execstop_failure_consistently(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        json_adapter = SystemdStopAdapter(paths, stop_error="ExecStop failed")
        out = io.StringIO()

        with patch("loha.cli.require_root"), patch(
            "loha.cli.Paths.for_host", return_value=paths
        ), patch("loha.cli_state.SubprocessSystemAdapter", return_value=json_adapter), redirect_stdout(out):
            exit_code = main(["--json", "stop"])

        payload = json.loads(out.getvalue())
        self.assertEqual(5, exit_code)
        self.assertEqual(2, payload["schema_version"])
        self.assertEqual("apply_failed", payload["error"]["code"])
        self.assertEqual("ExecStop failed", payload["error"]["message"])

        human_adapter = SystemdStopAdapter(paths, stop_error="ExecStop failed")
        human_out = io.StringIO()
        with patch("loha.cli.require_root"), patch(
            "loha.cli.Paths.for_host", return_value=paths
        ), patch("loha.cli_state.SubprocessSystemAdapter", return_value=human_adapter), redirect_stdout(human_out):
            exit_code = main(["stop"])

        self.assertEqual(5, exit_code)
        self.assertIn("ERROR: ExecStop failed", human_out.getvalue())

    def test_config_rollback_prints_rescue_dir_when_recovery_fails(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        out = io.StringIO()
        with patch("loha.cli_history_commands.rollback_snapshot", side_effect=HistoryError("boom", rescue_dir=paths.etc_dir / "rescue")), redirect_stdout(out):
            exit_code = cmd_config_rollback(
                Namespace(
                    selector="latest",
                    apply=True,
                ),
                paths,
            )
        self.assertEqual(6, exit_code)
        self.assertIn("Rollback rescue files were kept in:", out.getvalue())

    def test_config_rollback_apply_restores_previous_files_when_reload_recovery_succeeds(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        base_config_text = paths.loha_conf.read_text(encoding="utf-8")
        base_rules_text = "BACKEND\tVM_WEB\t192.168.10.20\n"
        changed_config_text = render_canonical_text(
            normalize_mapping(
                {
                    "EXTERNAL_IFS": "eth0",
                    "LISTEN_IPS": "203.0.113.10,198.51.100.20",
                    "DEFAULT_SNAT_IP": "198.51.100.20",
                    "LAN_IFS": "eth1",
                    "LAN_NETS": "192.168.10.0/24",
                    "PROTECTION_MODE": "backends",
                    "ENABLE_CONFIG_HISTORY": "on",
                }
            )
        )
        changed_rules_text = "BACKEND\tVM_WEB\t192.168.10.20\nBACKEND\tVM_API\t192.0.2.20\n"
        commit_saved(paths, config_text=base_config_text, rules_text=base_rules_text, source="cli", reason="backend-add")
        commit_saved(paths, config_text=changed_config_text, rules_text=changed_rules_text, source="cli", reason="config-set")

        out = io.StringIO()
        with patch(
            "loha.cli_history_commands._apply_desired_runtime", side_effect=[RuntimeError("boom"), "recovered current state"]
        ), redirect_stdout(out):
            exit_code = cmd_config_rollback(
                Namespace(
                    selector="latest",
                    apply=True,
                ),
                paths,
            )

        rendered = out.getvalue()
        self.assertEqual(6, exit_code)
        self.assertIn("rollback apply failed; previous files were restored", rendered)
        self.assertNotIn("Rollback rescue files were kept in:", rendered)
        self.assertIn('DEFAULT_SNAT_IP="198.51.100.20"', paths.loha_conf.read_text(encoding="utf-8"))
        self.assertIn("BACKEND\tVM_API\t192.0.2.20", paths.rules_conf.read_text(encoding="utf-8"))

    def test_config_rollback_latest_uses_checkpoint_message_after_first_rollback(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        commit_saved(
            paths,
            config_text=paths.loha_conf.read_text(encoding="utf-8"),
            rules_text="BACKEND\tVM_WEB\t192.168.10.20\n",
            source="cli",
            reason="backend-add",
        )
        changed_config_text = render_canonical_text(
            normalize_mapping(
                {
                    "EXTERNAL_IFS": "eth0",
                    "LISTEN_IPS": "203.0.113.10,198.51.100.20",
                    "DEFAULT_SNAT_IP": "198.51.100.20",
                    "LAN_IFS": "eth1",
                    "LAN_NETS": "192.168.10.0/24",
                    "PROTECTION_MODE": "backends",
                    "ENABLE_CONFIG_HISTORY": "on",
                }
            )
        )
        commit_saved(
            paths,
            config_text=changed_config_text,
            rules_text="BACKEND\tVM_WEB\t192.168.10.20\nBACKEND\tVM_API\t192.0.2.20\n",
            source="cli",
            reason="config-set",
        )
        with self._service_stopped(), redirect_stdout(io.StringIO()):
            cmd_config_rollback(
                Namespace(
                    selector="latest",
                    apply=False,
                ),
                paths,
            )

        out = io.StringIO()
        with self._service_stopped(), redirect_stdout(out):
            exit_code = cmd_config_rollback(
                Namespace(
                    selector="latest",
                    apply=False,
                ),
                paths,
            )
        self.assertEqual(0, exit_code)
        rendered = out.getvalue()
        self.assertIn("The rollback checkpoint has been restored.", rendered)
        self.assertIn('DEFAULT_SNAT_IP="198.51.100.20"', paths.loha_conf.read_text(encoding="utf-8"))

    def test_doctor_prints_summary_line(self):
        paths = self._paths()
        out = io.StringIO()
        with patch("loha.cli_commands.run_doctor", return_value=[]), redirect_stdout(out):
            exit_code = cmd_doctor(Namespace(), paths)
        self.assertEqual(0, exit_code)
        self.assertIn("Doctor summary: all checks passed", out.getvalue())

    def test_doctor_supports_json_output(self):
        paths = self._paths()
        out = io.StringIO()
        results = [
            DoctorResult(
                "fail",
                "Dependency check: missing nft",
                detail="detail",
                hint="hint",
                summary_key="doctor.dependency.missing",
                detail_key="doctor.detail.current_value",
                hint_key="doctor.hint.run_as_root",
                values={"binary": "nft"},
            )
        ]
        with patch("loha.cli_commands.run_doctor", return_value=results), redirect_stdout(out):
            exit_code = cmd_doctor(
                Namespace(
                    json=True,
                ),
                paths,
            )
        payload = json.loads(out.getvalue())
        self.assertEqual(1, exit_code)

        self.assertFalse(payload["ok"])
        self.assertEqual("report", payload["result"]["code"])
        self.assertEqual("doctor_report", payload["result"]["category"])
        self.assertEqual(1, payload["summary"]["fail"])
        self.assertEqual("fail", payload["results"][0]["level"])
        self.assertEqual("doctor.dependency.missing", payload["results"][0]["summary_key"])

    def test_doctor_summary_uses_runtime_locale(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on", locale="zh_CN")
        out = io.StringIO()
        with patch("loha.cli_commands.run_doctor", return_value=[]), redirect_stdout(out):
            exit_code = cmd_doctor(
                Namespace(),
                paths,
            )
        self.assertEqual(0, exit_code)
        self.assertIn("诊断总结：所有检查均已通过", out.getvalue())

    def test_doctor_result_lines_use_runtime_locale(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on", locale="zh_CN")
        out = io.StringIO()
        results = [
            DoctorResult(
                "warn",
                "Dependency check: missing nft",
                detail="current=0",
                summary_key="doctor.dependency.missing",
                summary_default="Dependency check: missing {binary}",
                detail_key="doctor.detail.current_value",
                detail_default="current={current}",
                values={"binary": "nft", "current": "0"},
            )
        ]
        with patch("loha.cli_commands.run_doctor", return_value=results), redirect_stdout(out):
            exit_code = cmd_doctor(
                Namespace(),
                paths,
            )
        rendered = out.getvalue()
        self.assertEqual(0, exit_code)
        self.assertIn("[警告] 依赖检查：缺少 nft", rendered)
        self.assertIn("当前值=0", rendered)

    def test_doctor_control_plane_lines_use_runtime_locale(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on", locale="zh_CN")
        out = io.StringIO()
        results = [
            DoctorResult(
                "warn",
                "No completed apply is recorded since the service last started, reloaded or stopped; run 'loha reload'",
                summary_key="doctor.control.runtime_reason_apply_unrecorded",
                summary_default=(
                    "No completed apply is recorded since the service last started, reloaded or stopped; "
                    "run 'loha reload'"
                ),
            ),
            DoctorResult(
                "pass",
                "Control-plane runtime check: desired state and runtime state are synchronized",
                summary_key="doctor.control.runtime_synced",
                summary_default="Control-plane runtime check: desired state and runtime state are synchronized",
            ),
        ]
        with patch("loha.cli_commands.run_doctor", return_value=results), redirect_stdout(out):
            exit_code = cmd_doctor(
                Namespace(),
                paths,
            )
        rendered = out.getvalue()
        self.assertEqual(0, exit_code)
        self.assertIn("[警告] 服务上次启动、reload 或停止之后，没有完成过的应用记录；请运行 'loha reload'", rendered)
        self.assertIn("[通过] 控制面运行状态检查：desired state 与 runtime state 已同步", rendered)

    def test_resolve_editor_command_rejects_whitespace_and_what_is_not_an_executable_file(self):
        temp_dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        fifo = temp_dir / "fifo-editor"
        os.mkfifo(fifo)
        fifo.chmod(0o700)
        plain = temp_dir / "plain-editor"
        plain.write_text("", encoding="utf-8")
        plain.chmod(0o600)
        editor = temp_dir / "editor"
        editor.write_text("#!/bin/sh\n", encoding="utf-8")
        editor.chmod(0o700)
        whitespace = "^EDITOR must be one executable path or name, without spaces or other whitespace.$"
        for value in ("vim -f", "vim\t-f", "vim\n-f", "vim\u00a0-f"):
            with self.subTest(value=value), self.assertRaisesRegex(ApplyError, whitespace):
                _resolve_editor_command(None, value)
        for value in (str(temp_dir), str(fifo), str(plain)):
            with self.subTest(value=value), self.assertRaisesRegex(
                ApplyError, f"^EDITOR is not an executable regular file: {value}$"
            ):
                _resolve_editor_command(None, value)
        with patch.dict(os.environ, {"PATH": str(temp_dir)}):
            with self.assertRaisesRegex(ApplyError, f"^EDITOR is not an executable regular file: {fifo}$"):
                _resolve_editor_command(None, "fifo-editor")
            self.assertEqual(str(editor), _resolve_editor_command(None, " editor\n"))
        self.assertEqual(str(editor), _resolve_editor_command(None, str(editor)))
        with self.assertRaisesRegex(ApplyError, "^Editor not found: "):
            _resolve_editor_command(None, str(temp_dir / "missing"))

    def test_validate_rules_after_edit_uses_loader_check_only_path(self):
        paths = self._paths()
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
        make_directory(paths.etc_dir)
        paths.loha_conf.write_text(render_canonical_text(config), encoding="utf-8")
        paths.rules_conf.write_text(render_rules_text(type("Rules", (), {"backends": (), "ports": ()})()), encoding="utf-8")
        runtime = build_runtime_i18n_for_paths(paths)
        with patch("loha.loader.LoaderService.check", return_value="checked") as apply_mock:
            message = _validate_rules_after_edit(paths, runtime, RecordingAdapter())
        self.assertEqual("checked", message)
        apply_mock.assert_called_once_with(runtime=runtime)

    def test_edit_rules_conf_opens_on_a_pair_that_does_not_fit_and_saves_only_a_pair_that_does(self):
        # A save cut between its two renames can leave rules.conf naming an
        # address loha.conf no longer lists; the editor is one way to repair it.
        paths = self._paths()
        config = normalize_mapping({
            "EXTERNAL_IFS": "eth0",
            "LISTEN_IPS": "203.0.113.10", "DEFAULT_SNAT_IP": "203.0.113.10",
            "LAN_IFS": "eth1", "LAN_NETS": "192.168.10.0/24",
        })
        make_directory(paths.etc_dir)
        paths.loha_conf.write_text(render_canonical_text(config), encoding="utf-8")
        paths.rules_conf.write_text("BACKEND\tWEB\t192.168.10.20\nPORT\ttcp\t203.0.113.11:8443\tWEB\t443\n", encoding="utf-8")
        runtime = build_runtime_i18n_for_paths(paths)

        bad = "BACKEND\tWEB\t192.168.10.20\nPORT\ttcp\t203.0.113.12:8443\tWEB\t443\n"
        fitting = "BACKEND\tWEB\t192.168.10.20\nPORT\ttcp\t8443\tWEB\t443\n"
        seen = []

        def run_editor(argv, check=False):
            # The second round opens the copy the first round left behind.
            copy = Path(argv[1])
            seen.append(copy.read_text(encoding="utf-8"))
            copy.write_text(bad if len(seen) == 1 else fitting, encoding="utf-8")
            return subprocess.CompletedProcess(argv, 0)

        saved = (paths.loha_conf.read_bytes(), paths.rules_conf.read_bytes())
        out = io.StringIO()
        with patch("loha.cli_menu._resolve_editor_command", return_value="/usr/bin/test-editor"), patch(
            "loha.loader.LoaderService.check", return_value="checked"
        ), patch("builtins.input", side_effect=lambda prompt: self.assertEqual(saved[1], paths.rules_conf.read_bytes()) or ""), redirect_stdout(out):
            self.assertEqual(0, _edit_rules_conf(paths, runtime, adapter=RecordingAdapter(), run_editor=run_editor))
        self.assertEqual([saved[1].decode("utf-8"), bad], seen)
        self.assertIn("203.0.113.12, which is not in LISTEN_IPS", out.getvalue())
        self.assertEqual(saved[0], paths.loha_conf.read_bytes())
        self.assertEqual(fitting, paths.rules_conf.read_text(encoding="utf-8"))
        self.assertEqual([], list(paths.run_dir.iterdir()))

    def test_edit_rules_conf_after_a_failed_check_discards_or_keeps_the_copy(self):
        paths = self._paths()
        self._write_config(paths, history_mode="off")
        runtime = build_runtime_i18n_for_paths(paths)
        saved = paths.rules_conf.read_bytes()

        def run_editor(argv, check=False):
            Path(argv[1]).write_text("PORT\ttcp\t8080\tVM_WEB\n", encoding="utf-8")
            return subprocess.CompletedProcess(argv, 0)

        def edit(answer):
            out = io.StringIO()
            with patch("loha.cli_menu._resolve_editor_command", return_value="/usr/bin/test-editor"), patch(
                "builtins.input", side_effect=answer
            ), redirect_stdout(out):
                result = _run_menu_action(runtime, _edit_rules_conf, paths, runtime, adapter=RecordingAdapter(), run_editor=run_editor)
            return result, out.getvalue()

        result, rendered = edit(["n"])
        self.assertEqual(1, result)
        self.assertIn("Edits discarded; rules.conf is unchanged.", rendered)
        self.assertEqual([], list(paths.run_dir.iterdir()))
        for label, interrupt in (("Ctrl-C", KeyboardInterrupt), ("end of input", EOFError)):
            with self.subTest(label):
                result, rendered = edit(interrupt)
                self.assertIsNone(result)
                (stage_dir,) = paths.run_dir.iterdir()
                kept = stage_dir / "rules.conf"
                self.assertEqual("PORT\ttcp\t8080\tVM_WEB\n", kept.read_text(encoding="utf-8"))
                self.assertIn(f"your edits are kept in {kept} until the next reboot.", rendered)
                self.assertTrue(rendered.endswith("Cancelled.\n"))
                shutil.rmtree(stage_dir)
        self.assertEqual(saved, paths.rules_conf.read_bytes())

    def test_edit_rules_conf_refuses_to_open_the_editor_without_loha_conf(self):
        paths = self._paths()
        make_directory(paths.etc_dir)
        paths.rules_conf.write_text("", encoding="utf-8")
        launched = []
        for locale, message in (
            ("en_US", "loha.conf is missing; run 'sudo loha setup' first"),
            ("zh_CN", "缺少 loha.conf；请先运行 'sudo loha setup'"),
        ):
            runtime = build_runtime_i18n_for_paths(paths, requested_locale=locale)
            with self.subTest(locale), patch(
                "loha.cli_menu._resolve_editor_command", return_value="/usr/bin/test-editor"
            ), self.assertRaises(ConfigMissingError) as raised:
                _edit_rules_conf(
                    paths,
                    runtime,
                    adapter=RecordingAdapter(),
                    run_editor=lambda argv, check=False: launched.append(argv),
                )
            self.assertEqual(message, _localized_exception_message(runtime, raised.exception))
        self.assertEqual([], launched)
        self.assertFalse(paths.loha_conf.exists())
        self.assertFalse(paths.run_dir.exists() and any(paths.run_dir.iterdir()))

    def test_edit_rules_conf_does_not_overwrite_a_loha_conf_changed_while_the_editor_runs(self):
        paths = self._paths()
        self._write_config(paths, history_mode="off")
        runtime = build_runtime_i18n_for_paths(paths)
        changed = paths.loha_conf.read_text(encoding="utf-8").replace('LOCALE="en_US"', 'LOCALE="zh_CN"')

        def run_editor(argv, check=False):
            Path(argv[1]).write_text("BACKEND\tWEB\t192.168.10.20\nPORT\ttcp\t8443\tWEB\t443\n", encoding="utf-8")
            paths.loha_conf.write_text(changed, encoding="utf-8")
            return subprocess.CompletedProcess(argv, 0)

        rules_before = paths.rules_conf.read_bytes()
        out = io.StringIO()
        with patch("loha.cli_menu._resolve_editor_command", return_value="/usr/bin/test-editor"), patch(
            "loha.loader.LoaderService.check", return_value="checked"
        ), redirect_stdout(out), self.assertRaisesRegex(ControlStateError, "stale plan"):
            _edit_rules_conf(paths, runtime, adapter=RecordingAdapter(), run_editor=run_editor)
        self.assertEqual(changed, paths.loha_conf.read_text(encoding="utf-8"))
        self.assertEqual(rules_before, paths.rules_conf.read_bytes())
        # The refused edits stay in the copy, and the menu says where.
        (stage_dir,) = paths.run_dir.iterdir()
        self.assertIn("PORT\ttcp\t8443", (stage_dir / "rules.conf").read_text(encoding="utf-8"))
        self.assertIn(f"your edits are kept in {stage_dir / 'rules.conf'} until the next reboot.", out.getvalue())

    def test_edit_rules_conf_treats_a_copy_that_is_not_utf8_as_a_failed_check(self):
        paths = self._paths()
        self._write_config(paths, history_mode="off", locale="zh_CN")
        runtime = build_runtime_i18n_for_paths(paths)
        prompts = []

        def run_editor(argv, check=False):
            Path(argv[1]).write_bytes(b"PORT\ttcp\t8080\t\xff\n")
            return subprocess.CompletedProcess(argv, 0)

        def interrupt(prompt):
            prompts.append(prompt)
            raise KeyboardInterrupt

        out = io.StringIO()
        with patch("loha.cli_menu._resolve_editor_command", return_value="/usr/bin/test-editor"), patch(
            "builtins.input", side_effect=interrupt
        ), redirect_stdout(out), self.assertRaises(KeyboardInterrupt):
            _edit_rules_conf(paths, runtime, adapter=RecordingAdapter(), run_editor=run_editor)
        (stage_dir,) = paths.run_dir.iterdir()
        kept = stage_dir / "rules.conf"
        self.assertIn(f"{kept} 不是 UTF-8 文本：字节 0xff（偏移 14）无法解码", out.getvalue())
        self.assertEqual(["是否重新编辑同一份副本？输入 n 放弃这次的修改（Y/n）: "], prompts)
        self.assertEqual(b"PORT\ttcp\t8080\t\xff\n", kept.read_bytes())
        self.assertIn(f"这次的修改保留在 {kept}", out.getvalue())

    def test_edit_rules_conf_interrupted_before_any_edit_deletes_the_copy(self):
        paths = self._paths()
        self._write_config(paths, history_mode="off")
        runtime = build_runtime_i18n_for_paths(paths)

        def run_editor(argv, check=False):
            raise KeyboardInterrupt

        out = io.StringIO()
        with patch("loha.cli_menu._resolve_editor_command", return_value="/usr/bin/test-editor"), redirect_stdout(
            out
        ), self.assertRaises(KeyboardInterrupt):
            _edit_rules_conf(paths, runtime, adapter=RecordingAdapter(), run_editor=run_editor)
        self.assertEqual([], list(paths.run_dir.iterdir()))
        self.assertNotIn("kept", out.getvalue())

    def test_edit_rules_conf_validates_after_editor_returns(self):
        paths = self._paths()
        self._write_config(paths, history_mode="off")
        runtime = build_runtime_i18n_for_paths(paths)
        out = io.StringIO()
        edited = []

        def run_editor(argv, check=False):
            edited.append(Path(argv[1]))
            return subprocess.CompletedProcess(argv, 0)

        with patch("loha.cli_menu._resolve_editor_command", return_value="/usr/bin/test-editor"), patch(
            "loha.cli_menu._validate_rules_after_edit",
            return_value="checked",
        ), redirect_stdout(out):
            exit_code = _edit_rules_conf(
                paths,
                runtime,
                adapter=RecordingAdapter(),
                run_editor=run_editor,
            )
        self.assertEqual(0, exit_code)
        # The editor's copy lives in the runtime directory and is gone afterwards.
        self.assertEqual(paths.run_dir, edited[0].parent.parent)
        self.assertFalse(edited[0].parent.exists())
        rendered = out.getvalue()
        self.assertIn("Validating edited rules.conf...", rendered)
        self.assertIn("checked", rendered)
        self.assertIn("rules.conf validation passed.", rendered)

    def test_edit_rules_conf_reports_localized_rules_syntax_error_in_tui_flow(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on", locale="zh_CN")
        runtime = build_runtime_i18n_for_paths(paths)
        out = io.StringIO()
        with patch("loha.cli_menu._resolve_editor_command", return_value="/usr/bin/test-editor"), patch(
            "loha.cli_menu._validate_rules_after_edit",
            side_effect=RulesSyntaxError("port_columns", lineno=3),
        ), patch("builtins.input", return_value="n"), redirect_stdout(out):
            result = _run_menu_action(
                runtime,
                _edit_rules_conf,
                paths,
                runtime,
                adapter=RecordingAdapter(),
                run_editor=lambda argv, check=False: subprocess.CompletedProcess(argv, 0),
            )
        self.assertEqual(1, result)
        rendered = out.getvalue()
        self.assertIn("rules.conf 校验失败", rendered)
        self.assertIn("第 3 行：PORT 需要正好 4 列", rendered)
        self.assertIn("已放弃这次的修改；rules.conf 没有改动。", rendered)

    def test_main_rules_render_reports_localized_rules_syntax_error(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on", locale="zh_CN")
        paths.rules_conf.write_text("PORT\ttcp\t8080\tVM_WEB\n", encoding="utf-8")
        out = io.StringIO()
        with patch("loha.cli.require_root"), patch("loha.cli.Paths.for_host", return_value=paths), redirect_stdout(out):
            exit_code = main(
                [
                    "rules",
                    "render",
                ]
            )
        self.assertEqual(2, exit_code)
        self.assertIn("第 1 行：PORT 需要正好 4 列", out.getvalue())

    def test_main_refuses_non_ascii_digits_like_any_other_invalid_number(self):
        # Exit status 2 for an argument, as argparse refuses one; 3 for a
        # value in rules.conf, as for a port out of range.
        paths = self._paths()
        self._write_config(paths, history_mode="off")
        cases = (
            ("rules.conf", ["rules", "render"], "\u00b2", 3, "invalid port syntax: \u00b2"),
            ("rules.conf out of range", ["rules", "render"], "70000", 3, "port must be within 1..65535"),
            ("argument", ["conntrack", "set", "\u00b3\u00b2"], "80", 2, "invalid int value: '\u00b3\u00b2'"),
            ("Arabic-Indic argument", ["conntrack", "set", "\u0663\u0660\u0660\u0660\u0660\u0660"], "80", 2, "invalid int value"),
            ("underscored argument", ["conntrack", "set", "300_000"], "80", 2, "invalid int value: '300_000'"),
        )
        for label, argv, port, status, message in cases:
            with self.subTest(label):
                paths.rules_conf.write_text(f"BACKEND\tVM_WEB\t192.168.10.20\nPORT\ttcp\t{port}\tVM_WEB\t80\n", encoding="utf-8")
                out = io.StringIO()
                with patch("loha.cli.require_root"), patch("loha.cli.Paths.for_host", return_value=paths), redirect_stdout(
                    out
                ), redirect_stderr(out):
                    exit_code = main(argv)
                self.assertEqual(status, exit_code, out.getvalue())
                self.assertIn(message, out.getvalue())
                self.assertNotIn("Traceback", out.getvalue())

    def test_edit_rules_conf_reports_editor_launch_failure(self):
        paths = self._paths()
        self._write_config(paths, history_mode="off")
        runtime = build_runtime_i18n_for_paths(paths)
        with patch("loha.cli_menu._resolve_editor_command", return_value="/usr/bin/test-editor"), self.assertRaises(ApplyError):
            _edit_rules_conf(
                paths,
                runtime,
                adapter=RecordingAdapter(),
                run_editor=lambda argv, check=False: subprocess.CompletedProcess(argv, 3),
            )

    def test_confirm_rules_conf_edit_returns_false_on_enter(self):
        paths = self._paths()
        runtime = build_runtime_i18n_for_paths(paths)
        out = io.StringIO()
        prompts = []
        with redirect_stdout(out):
            self.assertFalse(_confirm_rules_conf_edit(runtime, input_func=lambda prompt: prompts.append(prompt) or ""))
        rendered = out.getvalue()
        self.assertIn("raw rules.conf editor", rendered)
        self.assertIn("Comments in rules.conf are not kept", rendered)
        self.assertTrue(prompts)
        self.assertIn("Continue editing rules.conf? [y/N]", prompts[0])

    def test_confirm_rules_conf_edit_accepts_yes(self):
        paths = self._paths()
        runtime = build_runtime_i18n_for_paths(paths)
        with patch("builtins.input", return_value="y"), redirect_stdout(io.StringIO()):
            self.assertTrue(_confirm_rules_conf_edit(runtime))
        zh_out = io.StringIO()
        with patch("builtins.input", return_value="y"), redirect_stdout(zh_out):
            _confirm_rules_conf_edit(build_runtime_i18n_for_paths(paths, requested_locale="zh_CN"))
        self.assertIn("rules.conf 里的注释不会保留", zh_out.getvalue())

    def test_cli_yes_no_prompt_retries_invalid_input(self):
        runtime = build_runtime_i18n_for_paths(None, requested_locale="en_US")
        answers = iter(["maybe", "y"])
        out = io.StringIO()
        with redirect_stdout(out):
            result = _prompt_yes_no(
                runtime,
                "history.rollback.apply_prompt",
                "Apply restored configuration immediately with `loha reload`? [y/N]",
                default=False,
                input_func=lambda _prompt="": next(answers),
            )
        self.assertTrue(result)
        self.assertIn("Invalid choice.", out.getvalue())

    def test_port_add_refuses_only_listeners_on_an_address_the_rule_maps(self):
        paths = self._paths()
        self._write_config(paths, history_mode="off")
        adapter = RecordingAdapter()
        # Loopback is not a listen address; 81 is taken on every address, and the UDP socket is another protocol.
        adapter.listeners = {("tcp", 80, "127.0.0.1"), ("tcp", 81, "0.0.0.0"), ("udp", 80, "203.0.113.10")}
        args = Namespace(proto="tcp", dest_addr="192.168.10.20", dest_port_spec=None, force=False, check=True)
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), redirect_stdout(io.StringIO()):
            self.assertEqual(0, cmd_port_add(Namespace(**vars(args), orig_port_spec="80"), paths))
            with self.assertRaisesRegex(RulesValidationError, "listener conflict detected on tcp 81;"):
                cmd_port_add(Namespace(**vars(args), orig_port_spec="80-81"), paths)

    def test_menu_backend_retries_invalid_and_loopback_ipv4_in_place(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on", locale="zh_CN")
        runtime = build_runtime_i18n_for_paths(paths)
        captured = {}

        def fake_cmd(args, given_paths):
            captured["paths"] = given_paths
            captured["name"] = args.name
            captured["ip"] = args.ip
            return 0

        output = io.StringIO()
        with patch("loha.cli_menu.cmd_backend_add", side_effect=fake_cmd), patch(
            "builtins.input",
            side_effect=["1", "vm_web", "not-an-ip", "127.0.0.1", "192.168.10.20", "0"],
        ), redirect_stdout(output):
            _menu_backend(paths, runtime)
        self.assertIs(paths, captured["paths"])
        self.assertEqual("VM_WEB", captured["name"])
        self.assertEqual("192.168.10.20", captured["ip"])
        self.assertIn("回环地址不能作为后端：127.0.0.1", output.getvalue())

    def test_menu_add_port_can_continue_when_listener_scan_unavailable(self):
        paths = self._paths()
        runtime = build_runtime_i18n_for_paths(paths)
        captured = {}

        def fake_cmd(args, given_paths):
            captured["paths"] = given_paths
            captured["force"] = args.force
            return 0

        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=RecordingAdapter()), patch(
            "loha.cli_menu.cmd_port_add",
            side_effect=fake_cmd,
        ), patch(
            "builtins.input",
            side_effect=["1", "8080", "192.168.10.2", "", "y", "0"],
        ):
            _menu_add_port(paths, runtime)
        self.assertIs(paths, captured["paths"])
        self.assertTrue(captured["force"])

    def test_menu_add_port_asks_nothing_for_a_listener_the_rule_does_not_map_or_a_config_it_cannot_read(self):
        adapter = RecordingAdapter()
        adapter.listeners = {("tcp", 8080, "127.0.0.1")}
        for broken in (False, True):
            with self.subTest(broken=broken):
                paths = self._paths()
                self._write_config(paths, history_mode="off")
                if broken:
                    paths.loha_conf.write_text("THIS IS NOT A CONFIG\n", encoding="utf-8")
                forced = []
                # No confirmation is asked: the inputs after the backend port only leave the menu.
                with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), patch(
                    "loha.cli_menu.cmd_port_add", side_effect=lambda args, _paths: forced.append(args.force) or 0
                ), patch("builtins.input", side_effect=["1", "8080", "192.168.10.2", "", "0"]):
                    _menu_add_port(paths, build_runtime_i18n_for_paths(paths))
                # An unreadable loha.conf is left to the command, which reports it without --force.
                self.assertEqual([False], forced)

    def test_menu_add_port_retries_invalid_port_spec_in_place(self):
        paths = self._paths()
        runtime = build_runtime_i18n_for_paths(paths)
        captured = {}

        def fake_cmd(args, given_paths):
            captured["paths"] = given_paths
            captured["orig"] = args.orig_port_spec
            captured["dest_port"] = args.dest_port_spec
            return 0

        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=RecordingAdapter()), patch(
            "loha.cli_menu.cmd_port_add",
            side_effect=fake_cmd,
        ), patch(
            "builtins.input",
            side_effect=["1", "bad", "8080", "192.168.10.2", "", "y", "0"],
        ):
            _menu_add_port(paths, runtime)
        self.assertIs(paths, captured["paths"])
        self.assertEqual("8080", captured["orig"])
        self.assertEqual("8080", captured["dest_port"])

    def test_menu_config_history_can_toggle_and_exit(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        runtime = build_runtime_i18n_for_paths(paths)
        called = []
        called_paths = []

        def fake_history(args, given_paths):
            called_paths.append(given_paths)
            called.append(args.subcommand)
            return 0

        with patch("loha.cli_settings_menu.cmd_config_history", side_effect=fake_history), patch(
            "builtins.input",
            side_effect=["1", "0"],
        ):
            _menu_config_history(paths, runtime)
        self.assertTrue(all(given is paths for given in called_paths))
        self.assertEqual(["disable"], called)

    def test_menu_config_history_refuses_a_non_ascii_index_before_asking_more(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        runtime = build_runtime_i18n_for_paths(paths)
        out = io.StringIO()
        with patch("loha.cli_settings_menu._run_rollback") as rollback, patch(
            "builtins.input", side_effect=["4", "\u00b2", "4", "\u0661", "0"]
        ), redirect_stdout(out):
            _menu_config_history(paths, runtime)
        rollback.assert_not_called()
        self.assertEqual(2, out.getvalue().count("History index must be a positive integer."))

    def test_update_status_supports_json_output(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        make_directory(paths.etc_dir)
        paths.update_state_file.write_text(
            json.dumps(
                {
                    "current_version": __version__,
                    "checked_at_epoch": 100,
                    "source": "github",
                    "repo_status": "active",
                    "latest_version": "9.9.9",
                    "latest_tag": "v9.9.9",
                    "published_at": "2026-04-27T00:00:00Z",
                    "update_available": True,
                }
            ),
            encoding="utf-8",
        )
        out = io.StringIO()
        with system_adapter_for_commands(RecordingAdapter()), redirect_stdout(out):
            exit_code = cmd_update_status(
                Namespace(
                    json=True,
                ),
                paths,
            )
        payload = json.loads(out.getvalue())
        self.assertEqual(0, exit_code)
        self.assertEqual("update_status", payload["result"]["category"])
        self.assertTrue(payload["update_available"])
        self.assertEqual("9.9.9", payload["latest_version"])

    def test_update_auto_status_supports_json_output(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on", update_auto="on")
        out = io.StringIO()
        with system_adapter_for_commands(RecordingAdapter()), redirect_stdout(out):
            exit_code = cmd_update_auto(
                Namespace(
                    subcommand="status",
                    json=True,
                ),
                paths,
            )
        payload = json.loads(out.getvalue())
        self.assertEqual(0, exit_code)
        self.assertEqual("update_auto", payload["result"]["category"])
        self.assertTrue(payload["automatic_checks_enabled"])

    def test_menus_hand_their_paths_to_each_command(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        runtime = build_runtime_i18n_for_paths(paths)
        cases = (
            (_menu_backend, "loha.cli_menu.cmd_backend_rm", ["2", "VM_WEB", "0"]),
            (_menu_del_port, "loha.cli_menu.cmd_port_rm", ["1", "8080", "0"]),
            (_menu_conntrack, "loha.cli_settings_menu.cmd_conntrack_system", ["1", "0"]),
            (_menu_advanced, "loha.cli_settings_menu.cmd_config_wizard", ["1", "0"]),
            (_menu_updates, "loha.cli_settings_menu.cmd_update_status", ["1", "0"]),
            (_menu_updates, "loha.cli_settings_menu.cmd_update_check", ["2", "0"]),
            (lambda given, _runtime: _interactive_menu(given), "loha.cli_menu.cmd_list", ["1", "0"]),
        )
        for menu, target, answers in cases:
            with self.subTest(command=target), patch(target, return_value=0) as command, patch(
                "loha.cli_state.SubprocessSystemAdapter", return_value=RecordingAdapter()
            ), patch("loha.cli_settings_menu._conntrack_selection_is_applied", return_value=False), patch(
                "builtins.input", side_effect=answers
            ), redirect_stdout(io.StringIO()):
                menu(paths, runtime)
                self.assertIs(paths, command.call_args.args[1])

    def test_menu_updates_can_toggle_auto_checks(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on", update_auto="on")
        runtime = build_runtime_i18n_for_paths(paths)
        called = []
        called_paths = []

        def fake_cmd(args, given_paths):
            called_paths.append(given_paths)
            called.append(args.subcommand)
            return 0

        with patch("loha.cli_settings_menu.cmd_update_auto", side_effect=fake_cmd), patch(
            "builtins.input",
            side_effect=["3", "0"],
        ):
            _menu_updates(paths, runtime)
        self.assertTrue(all(given is paths for given in called_paths))
        self.assertEqual(["disable"], called)

    def test_removed_update_apply_is_an_unknown_json_command(self):
        out = io.StringIO()
        err = io.StringIO()

        with patch("loha.cli_commands.check_for_updates") as check_mock, redirect_stdout(out), redirect_stderr(err):
            exit_code = main(["--json", "update", "apply"])

        payload = json.loads(out.getvalue())
        self.assertEqual(2, exit_code)
        self.assertEqual("", err.getvalue())
        self.assertFalse(check_mock.called)
        self.assertEqual(2, payload["schema_version"])
        self.assertEqual("invalid_request", payload["error"]["code"])
        self.assertEqual("ArgumentParseError", payload["error"]["type"])

    def test_menu_wan_to_wan_updates_setting_and_exits(self):
        paths = self._paths()
        runtime = build_runtime_i18n_for_paths(paths)
        captured = {}

        def fake_cmd(args, given_paths):
            captured["paths"] = given_paths
            captured["key"] = args.key
            captured["value"] = args.value
            return 0

        with patch(
            "loha.cli_settings_menu._load_or_default_config",
            return_value={"ENABLE_WAN_TO_WAN": "off"},
        ), patch(
            "loha.cli_settings_menu.cmd_config_set",
            side_effect=fake_cmd,
        ), patch(
            "builtins.input",
            side_effect=["1", "0"],
        ):
            _menu_wan_to_wan(paths, runtime)
        self.assertIs(paths, captured["paths"])
        self.assertEqual("ENABLE_WAN_TO_WAN", captured["key"])
        self.assertEqual("on", captured["value"])

    def test_menu_tcpmss_clamp_skips_noop_changes(self):
        paths = self._paths()
        runtime = build_runtime_i18n_for_paths(paths)
        out = io.StringIO()

        with patch(
            "loha.cli_settings_menu._load_or_default_config",
            return_value={"ENABLE_TCPMSS_CLAMP": "on"},
        ), patch(
            "loha.cli_settings_menu.cmd_config_set",
        ) as fake_cmd, patch(
            "builtins.input",
            side_effect=["1", "0"],
        ), redirect_stdout(out):
            _menu_tcpmss_clamp(paths, runtime)
        self.assertFalse(fake_cmd.called)
        self.assertIn("Already applied.", out.getvalue())

    def test_menu_counter_mode_updates_setting_and_exits(self):
        paths = self._paths()
        runtime = build_runtime_i18n_for_paths(paths)
        captured = {}

        def fake_cmd(args, given_paths):
            captured["paths"] = given_paths
            captured["key"] = args.key
            captured["value"] = args.value
            return 0

        with patch(
            "loha.cli_settings_menu._load_or_default_config",
            return_value={"COUNTER_MODE": "off"},
        ), patch(
            "loha.cli_settings_menu.cmd_config_set",
            side_effect=fake_cmd,
        ), patch(
            "builtins.input",
            side_effect=["2", "0"],
        ):
            _menu_counter_mode(paths, runtime)
        self.assertIs(paths, captured["paths"])
        self.assertEqual("COUNTER_MODE", captured["key"])
        self.assertEqual("minimal", captured["value"])

    def test_menu_strict_validation_updates_toggle_and_exits(self):
        paths = self._paths()
        runtime = build_runtime_i18n_for_paths(paths)
        captured = {}

        def fake_cmd(args, given_paths):
            captured["paths"] = given_paths
            captured["key"] = args.key
            captured["value"] = args.value
            return 0

        with patch(
            "loha.cli_settings_menu._load_or_default_config",
            return_value={
                "ENABLE_STRICT_LAN_VALIDATION": "off",
                "INTERNAL_IFS": "eth1",
                "LAN_IFS": "eth1",
                "TRUSTED_INTERNAL_NETS": "192.168.10.0/24",
                "LAN_NETS": "192.168.10.0/24",
            },
        ), patch(
            "loha.cli_settings_menu.cmd_config_set",
            side_effect=fake_cmd,
        ), patch(
            "builtins.input",
            side_effect=["1", "0"],
        ):
            _menu_strict_validation(paths, runtime)
        self.assertIs(paths, captured["paths"])
        self.assertEqual("ENABLE_STRICT_LAN_VALIDATION", captured["key"])
        self.assertEqual("on", captured["value"])

    def test_menu_strict_validation_updates_internal_interfaces_and_exits(self):
        paths = self._paths()
        runtime = build_runtime_i18n_for_paths(paths)
        captured = {}

        def fake_cmd(args, given_paths):
            captured["paths"] = given_paths
            captured["key"] = args.key
            captured["value"] = args.value
            return 0

        with patch(
            "loha.cli_settings_menu._load_or_default_config",
            return_value={
                "ENABLE_STRICT_LAN_VALIDATION": "off",
                "INTERNAL_IFS": "eth1",
                "LAN_IFS": "eth1",
                "TRUSTED_INTERNAL_NETS": "192.168.10.0/24",
                "LAN_NETS": "192.168.10.0/24",
            },
        ), patch(
            "loha.cli_settings_menu.cmd_config_set",
            side_effect=fake_cmd,
        ), patch(
            "builtins.input",
            side_effect=["3", "eth1,eth2", "0"],
        ):
            _menu_strict_validation(paths, runtime)
        self.assertIs(paths, captured["paths"])
        self.assertEqual("INTERNAL_IFS", captured["key"])
        self.assertEqual("eth1,eth2", captured["value"])

    def test_menu_strict_validation_skips_noop_trusted_networks(self):
        paths = self._paths()
        runtime = build_runtime_i18n_for_paths(paths)
        out = io.StringIO()

        with patch(
            "loha.cli_settings_menu._load_or_default_config",
            return_value={
                "ENABLE_STRICT_LAN_VALIDATION": "off",
                "INTERNAL_IFS": "eth1",
                "LAN_IFS": "eth1",
                "TRUSTED_INTERNAL_NETS": "192.168.10.0/24",
                "LAN_NETS": "192.168.10.0/24",
            },
        ), patch(
            "loha.cli_settings_menu.cmd_config_set",
        ) as fake_cmd, patch(
            "builtins.input",
            side_effect=["4", "192.168.10.0/24", "0"],
        ), redirect_stdout(out):
            _menu_strict_validation(paths, runtime)
        self.assertFalse(fake_cmd.called)
        self.assertIn("Already applied.", out.getvalue())

    def test_menu_rpfilter_updates_mode_and_exits(self):
        paths = self._paths()
        runtime = build_runtime_i18n_for_paths(paths)
        captured = {}

        def fake_cmd(args, given_paths):
            captured["paths"] = given_paths
            captured["mode"] = args.mode
            return 0

        with patch(
            "loha.cli_settings_menu._load_or_default_config",
            return_value={},
        ), patch(
            "loha.cli_settings_menu._collect_rpfilter_report",
            return_value=object(),
        ), patch(
            "loha.cli_settings_menu.format_rp_filter_status_lines",
            return_value=("rp_filter status",),
        ), patch(
            "loha.cli_settings_menu._rpfilter_selection_is_applied",
            return_value=False,
        ), patch(
            "loha.cli_settings_menu.cmd_rpfilter",
            side_effect=fake_cmd,
        ), patch(
            "builtins.input",
            side_effect=["2", "0"],
        ):
            _menu_rpfilter(paths, runtime)
        self.assertIs(paths, captured["paths"])
        self.assertEqual("loose_scoped", captured["mode"])

    def test_menu_conntrack_profile_updates_setting_and_exits(self):
        paths = self._paths()
        runtime = build_runtime_i18n_for_paths(paths)
        captured = {}

        def fake_cmd(args, given_paths):
            captured["paths"] = given_paths
            captured["profile"] = args.profile
            return 0

        with patch(
            "loha.cli_settings_menu._load_or_default_config",
            return_value={
                "CONNTRACK_TARGET_MAX": "",
            },
        ), patch(
            "loha.cli_settings_menu._collect_conntrack_report",
            return_value=object(),
        ), patch(
            "loha.cli_settings_menu.format_conntrack_status_lines",
            return_value=("conntrack status",),
        ), patch(
            "loha.cli_settings_menu._conntrack_selection_is_applied",
            return_value=False,
        ), patch(
            "loha.cli_settings_menu.cmd_conntrack_profile",
            side_effect=fake_cmd,
        ), patch(
            "builtins.input",
            side_effect=["2", "0"],
        ):
            _menu_conntrack(paths, runtime)
        self.assertIs(paths, captured["paths"])
        self.assertEqual("conservative", captured["profile"])

    def test_menu_advanced_prints_shared_current_status_panel(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        runtime = build_runtime_i18n_for_paths(paths)
        out = io.StringIO()
        with patch(
            "loha.cli_settings_menu._build_advanced_status_lines",
            return_value=("Automatic snapshots: enabled", "External interface binding status: configured binding"),
        ), patch(
            "builtins.input",
            side_effect=["0"],
        ), redirect_stdout(out):
            _menu_advanced(paths, runtime)
        rendered = out.getvalue()
        self.assertIn("Advanced Settings", rendered)
        self.assertIn("Current Status", rendered)
        self.assertIn("Automatic snapshots: enabled", rendered)
        self.assertIn("External interface binding status: configured binding", rendered)
        self.assertIn("WAN-to-WAN Forwarding", rendered)
        self.assertIn("Strict Internal Source Validation", rendered)

    def test_menu_conntrack_retries_custom_target_above_max(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        runtime = build_runtime_i18n_for_paths(paths)
        captured = {}

        def fake_cmd(args, given_paths):
            captured["paths"] = given_paths
            captured["max_value"] = args.max_value
            return 0

        with patch("loha.cli_settings_menu.cmd_conntrack_set", side_effect=fake_cmd), patch(
            "builtins.input",
            side_effect=["5", "1048577", "12000", "0"],
        ), system_adapter_for_commands(RecordingAdapter()):
            _menu_conntrack(paths, runtime)
        self.assertIs(paths, captured["paths"])
        self.assertEqual(12000, captured["max_value"])

    def test_main_menu_language_switch_uses_interactive_selector(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        captured = {}

        def fake_cmd(args, given_paths):
            captured["paths"] = given_paths
            captured["key"] = args.key
            captured["value"] = args.value
            return 0

        with patch("loha.cli_menu.select_locale_interactive", return_value="zh_CN"), patch(
            "loha.cli_menu.cmd_config_set",
            side_effect=fake_cmd,
        ), patch(
            "builtins.input",
            side_effect=["9", "0"],
        ):
            _interactive_menu(paths)
        self.assertIs(paths, captured["paths"])
        self.assertEqual("LOCALE", captured["key"])
        self.assertEqual("zh_CN", captured["value"])

    def test_main_menu_non_english_language_entry_shows_bilingual_label(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on", locale="zh_CN")
        out = io.StringIO()
        with patch("builtins.input", side_effect=["0"]), redirect_stdout(out):
            _interactive_menu(paths)
        self.assertIn("切换语言 / Change Language", out.getvalue())

    def test_main_menu_uses_cached_update_banner_without_waiting_for_network(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        make_directory(paths.etc_dir)
        paths.update_state_file.write_text(
            json.dumps(
                {
                    "current_version": __version__,
                    "checked_at_epoch": 100,
                    "source": "github",
                    "repo_status": "active",
                    "latest_version": "9.9.9",
                    "update_available": True,
                }
            ),
            encoding="utf-8",
        )
        out = io.StringIO()
        with patch("loha.cli_menu.should_trigger_auto_check", return_value=False), patch(
            "loha.cli_menu.spawn_background_auto_check"
        ) as spawn_mock, patch("builtins.input", side_effect=["0"]), redirect_stdout(out):
            _interactive_menu(paths)
        rendered = out.getvalue()
        self.assertIn("Update available", rendered)
        self.assertFalse(spawn_mock.called)

    def test_main_menu_triggers_background_auto_check_after_render(self):
        paths = self._paths()
        self._write_config(paths, history_mode="off")
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=RecordingAdapter()), redirect_stdout(io.StringIO()):
            exit_code = cmd_update_auto(
                Namespace(
                    subcommand="enable",
                    json=False,
                ),
                paths,
            )
        self.assertEqual(0, exit_code)
        out = io.StringIO()
        with patch(
            "loha.cli_menu.spawn_background_auto_check",
            return_value=True,
        ) as spawn_mock, patch("builtins.input", side_effect=["0"]), redirect_stdout(out):
            _interactive_menu(paths)
        rendered = out.getvalue()
        self.assertIn(f"LOHA Port Forwarder v{__version__}", rendered)
        self.assertIn("List current status and rules", rendered)
        self.assertEqual(1, spawn_mock.call_count)

    def test_main_menu_of_default_install_does_not_check_for_updates(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on", update_auto=None)
        with patch("loha.cli_menu.spawn_background_auto_check") as spawn_mock, patch(
            "builtins.input", side_effect=["0"]
        ), redirect_stdout(io.StringIO()):
            _interactive_menu(paths)
        self.assertFalse(spawn_mock.called)

    def test_main_menu_title_is_fixed_and_includes_version(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on", locale="zh_CN")
        out = io.StringIO()
        with patch("builtins.input", side_effect=["0"]), redirect_stdout(out):
            _interactive_menu(paths)
        rendered = out.getvalue()
        self.assertIn(f"LOHA Port Forwarder v{__version__}", rendered)
        self.assertNotIn("LOHA 端口转发器", rendered)

    def test_main_menu_rendered_rules_label_clarifies_current_config_preview(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on", locale="zh_CN")
        out = io.StringIO()
        with patch("builtins.input", side_effect=["0"]), redirect_stdout(out):
            _interactive_menu(paths)
        self.assertIn("预览当前配置渲染的 nft 规则", out.getvalue())

    def test_main_menu_reload_goes_through_the_service_reload(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on", locale="zh_CN")
        out = io.StringIO()
        with patch("loha.cli_menu._apply_desired_runtime", return_value="ok") as apply_mock, patch(
            "builtins.input",
            side_effect=["5", "0"],
        ), redirect_stdout(out):
            _interactive_menu(paths)
        self.assertEqual("zh_CN", apply_mock.call_args.kwargs["runtime"].locale)
        self.assertIn("ok", out.getvalue())

    def test_main_menu_rendered_rules_renders_fresh_output_even_if_debug_snapshot_is_stale(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        make_directory(paths.run_dir)
        paths.debug_ruleset_file.write_text("stale snapshot\n", encoding="utf-8")
        rendered = SimpleNamespace(full_ruleset="table ip loha_port_forwarder {\n  # fresh\n}\n")
        out = io.StringIO()
        with patch("loha.loader.LoaderService.render", return_value=rendered), patch(
            "builtins.input",
            side_effect=["7", "0"],
        ), redirect_stdout(out):
            _interactive_menu(paths)
        shown = out.getvalue()
        self.assertIn(rendered.full_ruleset, shown)
        self.assertNotIn("stale snapshot", shown)

    def test_config_wizard_can_jump_from_summary_to_gateway_section_and_save(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        inputs = [
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "5",
            "1",
            "",
            "",
            "",
            "",
            "",
        ]
        with patch("builtins.input", side_effect=inputs):
            with patch("loha.cli_state.SubprocessSystemAdapter", return_value=RecordingAdapter()):
                exit_code = cmd_config_wizard(
                    Namespace(),
                    paths,
                )
        self.assertEqual(0, exit_code)
        rendered = paths.loha_conf.read_text(encoding="utf-8")
        self.assertIn('ENABLE_EGRESS_SNAT="on"', rendered)
        self.assertIn('EGRESS_NETS="192.168.10.0/24"', rendered)

    def test_config_wizard_cancel_exits_130_without_rewriting_config(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        original = paths.loha_conf.read_text(encoding="utf-8")
        out = io.StringIO()
        with patch(
            "loha.cli_config_commands.run_config_wizard_flow",
            side_effect=KeyboardInterrupt("wizard cancelled"),
        ), redirect_stdout(out):
            exit_code = cmd_config_wizard(
                Namespace(),
                paths,
            )
        self.assertEqual(130, exit_code)
        self.assertEqual(original, paths.loha_conf.read_text(encoding="utf-8"))
        self.assertIn("The configuration wizard was cancelled.", out.getvalue())

    def test_config_wizard_materializes_toggle_shortcuts_when_loading_initial_config(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        rendered = paths.loha_conf.read_text(encoding="utf-8").replace('ENABLE_HAIRPIN="on"', 'ENABLE_HAIRPIN="auto"')
        paths.loha_conf.write_text(rendered, encoding="utf-8")
        captured = {}

        def fake_flow(*_args, **kwargs):
            captured["initial"] = kwargs["initial"]
            raise KeyboardInterrupt("wizard cancelled")

        with patch("loha.cli_config_commands.run_config_wizard_flow", side_effect=fake_flow):
            exit_code = cmd_config_wizard(
                Namespace(),
                paths,
            )
        self.assertEqual(130, exit_code)
        self.assertEqual("on", captured["initial"]["ENABLE_HAIRPIN"])

    def test_config_wizard_saved_without_a_change_writes_nothing(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        before = paths.loha_conf.read_bytes()
        for json_enabled in (True, False):
            with self.subTest(json=json_enabled):
                out = io.StringIO()
                # Every answer at its default, then "Save configuration".
                with patch("builtins.input", side_effect=[""] * 11 + ["1"]), self._service_stopped(), redirect_stdout(out):
                    exit_code = cmd_config_wizard(Namespace(json=json_enabled), paths)
                self.assertEqual(0, exit_code)
                if json_enabled:
                    self.assertFalse(json.loads(out.getvalue())["changed"])
                else:
                    self.assertTrue(out.getvalue().endswith("Already applied.\n"), out.getvalue())
                self.assertEqual(before, paths.loha_conf.read_bytes())
                self.assertEqual([], holding(paths, list_snapshots))

    def test_config_history_enable_and_disable_report_whether_they_changed_anything(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="off")
        for subcommand, changed in (("enable", True), ("enable", False), ("disable", True), ("disable", False)):
            with self.subTest(subcommand=subcommand, changed=changed):
                out = io.StringIO()
                with self._service_stopped(), redirect_stdout(out):
                    exit_code = cmd_config_history(Namespace(subcommand=subcommand, json=True), paths)
                self.assertEqual(0, exit_code)
                self.assertIs(changed, json.loads(out.getvalue())["changed"])
        out = io.StringIO()
        with self._service_stopped(), redirect_stdout(out):
            cmd_config_history(Namespace(subcommand="disable"), paths)
        self.assertEqual("Already applied.\n", out.getvalue())

    def test_config_normalize_check_refuses_rules_that_do_not_fit_the_listen_addresses(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on")
        rules = "BACKEND\tWEB\t192.168.10.20\nPORT\ttcp\t203.0.113.11:8080\tWEB\t80\n"
        paths.rules_conf.write_text(rules, encoding="utf-8")
        before = paths.loha_conf.read_bytes()
        outputs = []
        for flags in ((), ("--json",)):
            out = io.StringIO()
            with patch("loha.cli.require_root"), patch("loha.cli.Paths.for_host", return_value=paths), patch(
                "loha.cli_state.SubprocessSystemAdapter", return_value=RecordingAdapter()
            ), redirect_stdout(out):
                self.assertEqual(3, main([*flags, "config", "normalize", "--check"]))
            outputs.append(out.getvalue())
        self.assertEqual(
            "ERROR: rule tcp 203.0.113.11:8080 uses 203.0.113.11, which is not in LISTEN_IPS\n", outputs[0]
        )
        self.assertEqual("validation", json.loads(outputs[1])["error"]["category"])
        self.assertEqual(before, paths.loha_conf.read_bytes())
        self.assertEqual(rules, paths.rules_conf.read_text(encoding="utf-8"))

    def test_exposed_ports_is_null_when_the_saved_state_cannot_be_read(self):
        paths = self._paths()
        self._write_config(paths, history_mode="on")
        for failure in (PermissionError(13, "Permission denied"), ControlLockError("busy")):
            with self.subTest(failure=type(failure).__name__):
                out = io.StringIO()
                with system_adapter_for_commands(RecordingAdapter()), patch("loha.cli_views.load_rules", side_effect=failure), redirect_stdout(out):
                    exit_code = cmd_config_history(Namespace(subcommand="status", json=True), paths)
                self.assertEqual(0, exit_code)
                self.assertIsNone(json.loads(out.getvalue())["control_plane"]["exposed_ports"])

    def test_a_failed_sysctl_synchronization_is_reported_in_the_configured_language(self):
        paths = self._cli_paths()
        self._write_config(paths, history_mode="on", locale="zh_CN")
        paths.conntrack_sysctl.write_text("foreign\n", encoding="utf-8")
        out = io.StringIO()
        with patch("loha.cli.require_root"), patch("loha.cli.Paths.for_host", return_value=paths), patch(
            "loha.cli_state.SubprocessSystemAdapter", return_value=RecordingAdapter()
        ), redirect_stdout(out):
            exit_code = main(["conntrack", "profile", "standard"])
        self.assertEqual(5, exit_code)
        self.assertEqual(
            f"错误：配置已保存，但运行时 sysctl 同步失败：拒绝替换 {paths.conntrack_sysctl}：它没有标记 LOHA 所写文件的那一行，"
            "属于其他程序或管理员；把它移走后重新运行命令\n",
            out.getvalue(),
        )
        self.assertEqual("foreign\n", paths.conntrack_sysctl.read_text(encoding="utf-8"))


    # The lines a saving command ends with, by locale.
    SAVE_LINES = {
        "en_US": {
            "saved": "Saved.",
            "unchanged": "No change: the saved files already hold this.",
            "reload": "Run `sudo loha reload` to apply it.",
            "stopped": "The LOHA service is not running; the change takes effect when it next starts.",
        },
        "zh_CN": {
            "saved": "已保存。",
            "unchanged": "没有变化：保存的文件里已经是这个值。",
            "reload": "运行 `sudo loha reload` 使其生效。",
            "stopped": "服务未运行，下次启动时生效。",
        },
    }
    SAVE_RULES = "BACKEND\tOLD\t192.168.10.40\nBACKEND\tWEB\t192.168.10.20\nPORT\ttcp\t8080\tWEB\t80\n"

    def _service_fixture(self, *, locale="en_US", running=True, history_mode="off", **config):
        """Saved state the service loaded; with ``running`` False, then stopped."""
        paths = self._cli_paths()
        self._write_config(paths, history_mode=history_mode, locale=locale, **config)
        commit_saved(paths, config_text=paths.loha_conf.read_text(encoding="utf-8"), rules_text=self.SAVE_RULES,
                     source="test", reason="fixture", capture_history=False)
        adapter = RuntimeAdapter(paths)
        LoaderService(paths=paths, adapter=adapter).reconcile()
        if not running:
            adapter.systemctl("stop")
        return paths, adapter

    def _save_lines(self, output, locale):
        """The saving command's own lines in ``output``, by name."""
        names = {line: name for name, line in self.SAVE_LINES[locale].items()}
        return [names[line] for line in output.splitlines() if line in names]

    def _run_saving_command(self, command, paths, adapter, **values):
        out = io.StringIO()
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), redirect_stdout(out):
            self.assertEqual(0, command(Namespace(**values), paths))
        return out.getvalue()

    # Run a second time, these refuse instead of changing nothing.
    NOT_REPEATABLE = frozenset({"backend rm", "port add", "port rm", "port prune"})
    SAVING_COMMANDS = (
        # name, command, arguments, fixture configuration, whether the change alters the table
        ("backend add", cmd_backend_add, {"name": "web", "ip": "192.168.10.30"}, {}, True),
        ("backend rm", cmd_backend_rm, {"name": "OLD"}, {}, False),
        ("port add", cmd_port_add, {"proto": "tcp", "orig_port_spec": "9090", "dest_addr": "WEB",
                                    "dest_port_spec": None, "force": True}, {}, True),
        ("port rm", cmd_port_rm, {"proto": "tcp", "orig_port_spec": "8080"}, {}, True),
        ("port prune", cmd_port_prune, {"dest": "WEB", "proto": None, "range": None}, {}, True),
        ("config set", cmd_config_set, {"key": "COUNTER_MODE", "value": "all"}, {}, True),
        ("config set, LOHA's own setting", cmd_config_set, {"key": "ENABLE_UPDATE_CHECK", "value": "on"}, {}, False),
        ("rpfilter set", cmd_rpfilter, {"mode": "loose-scoped"}, {}, False),
        ("conntrack profile", cmd_conntrack_profile, {"profile": "standard"}, {}, False),
        ("conntrack set", cmd_conntrack_set, {"max_value": 300000}, {}, False),
        ("conntrack system", cmd_conntrack_system, {}, {"CONNTRACK_MODE": "standard"}, False),
        ("update auto enable", cmd_update_auto, {"subcommand": "enable"}, {}, False),
        ("update auto disable", cmd_update_auto, {"subcommand": "disable"}, {"update_auto": "on"}, False),
    )

    def test_saving_commands_say_whether_they_saved_and_whether_a_reload_is_needed(self):
        for locale in ("en_US", "zh_CN"):
            for label, command, values, config, reaches_table in self.SAVING_COMMANDS:
                reload_line = ["reload"] if reaches_table else []
                with self.subTest(locale=locale, command=label, service="running"):
                    paths, adapter = self._service_fixture(locale=locale, **config)
                    output = self._run_saving_command(command, paths, adapter, **values)
                    self.assertEqual(["saved", *reload_line], self._save_lines(output, locale), output)
                    if label not in self.NOT_REPEATABLE:
                        # Unchanged, but what was saved before is still not loaded.
                        output = self._run_saving_command(command, paths, adapter, **values)
                        self.assertEqual(["unchanged", *reload_line], self._save_lines(output, locale), output)
                        LoaderService(paths=paths, adapter=adapter).reconcile()
                        output = self._run_saving_command(command, paths, adapter, **values)
                        self.assertEqual(["unchanged"], self._save_lines(output, locale), output)
                with self.subTest(locale=locale, command=label, service="stopped"):
                    paths, adapter = self._service_fixture(locale=locale, running=False, **config)
                    output = self._run_saving_command(command, paths, adapter, **values)
                    stopped_line = ["stopped"] if reaches_table else []
                    self.assertEqual(["saved", *stopped_line], self._save_lines(output, locale), output)
                for running in (True, False):
                    with self.subTest(locale=locale, command=label, service="running" if running else "stopped", json=True):
                        paths, adapter = self._service_fixture(locale=locale, running=running, **config)
                        payload = json.loads(self._run_saving_command(command, paths, adapter, json=True, **values))
                        self.assertTrue(payload["changed"])
                        self.assertIs(running and reaches_table, payload["reload_required"])
                        if running and label not in self.NOT_REPEATABLE:
                            again = json.loads(self._run_saving_command(command, paths, adapter, json=True, **values))
                            self.assertEqual((False, reaches_table), (again["changed"], again["reload_required"]))

    def test_reload_required_is_the_status_query_doctor_reports(self):
        from loha import cli_state
        from loha.doctor_runtime import control_plane_doctor_results

        for state in ("loaded", "pending"):
            with self.subTest(state=state):
                paths, adapter = self._service_fixture()
                if state == "pending":
                    commit_saved(paths, config_text=paths.loha_conf.read_text(encoding="utf-8"),
                                 rules_text=self.SAVE_RULES + "PORT\ttcp\t9091\tWEB\t91\n",
                                 source="test", reason="fixture", capture_history=False)
                with patch("loha.cli_state.inspect_control_plane_status", wraps=cli_state.inspect_control_plane_status) as judged:
                    payload = json.loads(self._run_saving_command(
                        cmd_config_set, paths, adapter, key="ENABLE_UPDATE_CHECK", value="on", json=True))
                judged.assert_called_once()
                doctor_keys = {result.summary_key for result in control_plane_doctor_results(paths, adapter=adapter)}
                self.assertIs(payload["reload_required"], "doctor.control.runtime_reason_config_not_applied" in doctor_keys)
                self.assertIs(state == "pending", payload["reload_required"])

    def test_reload_is_suggested_when_systemd_cannot_say_whether_the_service_runs(self):
        paths, adapter = self._service_fixture(running=False)
        with patch("loha.service_manager.is_active", return_value=None):
            output = self._run_saving_command(cmd_port_rm, paths, adapter, proto="tcp", orig_port_spec="8080")
        self.assertEqual(["saved", "reload"], self._save_lines(output, "en_US"))

    def test_a_status_query_that_fails_after_the_save_does_not_fail_the_command(self):
        # The status query takes the lock in control_tx; the saves take it elsewhere.
        lock_busy = patch("loha.control_tx.control_lock", side_effect=ControlLockError("Timed out waiting for the control lock"))
        rollback_done = {"en_US": "The latest configuration snapshot has been restored.", "zh_CN": "最新配置快照已恢复。"}
        for locale in ("en_US", "zh_CN"):
            for command, values in ((cmd_port_rm, {"proto": "tcp", "orig_port_spec": "8080"}),
                                    (cmd_config_set, {"key": "COUNTER_MODE", "value": "all"}),
                                    (cmd_config_rollback, {"selector": "latest", "apply": False})):
                for json_enabled in (False, True):
                    with self.subTest(locale=locale, command=command.__name__, values=values, json=json_enabled):
                        paths, adapter = self._service_fixture(locale=locale, history_mode="on")
                        if command is cmd_config_rollback:
                            # A snapshot to go back to.
                            self._run_saving_command(cmd_port_add, paths, adapter, proto="tcp", orig_port_spec="9090",
                                                     dest_addr="WEB", dest_port_spec=None, force=True)
                        before = paths.rules_conf.read_text(encoding="utf-8"), paths.loha_conf.read_text(encoding="utf-8")
                        with lock_busy:
                            output = self._run_saving_command(command, paths, adapter, json=json_enabled, **values)
                        self.assertNotEqual(before, (paths.rules_conf.read_text(encoding="utf-8"),
                                                     paths.loha_conf.read_text(encoding="utf-8")))
                        if json_enabled:
                            payload = json.loads(output)
                            self.assertEqual((True, None), (payload["ok"], payload["reload_required"]))
                            if command is cmd_config_rollback:
                                self.assertEqual((None, None), (payload["sync_status"], payload["sync_reason"]))
                            else:
                                self.assertTrue(payload["changed"])
                        elif command is cmd_config_rollback:
                            self.assertEqual(["reload"], self._save_lines(output, locale), output)
                            self.assertIn(rollback_done[locale], output.splitlines())
                        else:
                            self.assertEqual(["saved", "reload"], self._save_lines(output, locale), output)

    def test_rollback_reads_the_status_once_after_the_restore(self):
        from loha import control_tx

        paths, adapter = self._service_fixture(history_mode="on")
        self._run_saving_command(cmd_port_rm, paths, adapter, proto="tcp", orig_port_spec="8080")
        # Back to the pair the service loaded.
        with patch("loha.control_tx._judge_status", wraps=control_tx._judge_status) as judged:
            payload = json.loads(self._run_saving_command(
                cmd_config_rollback, paths, adapter, selector="latest", apply=False, json=True))
        judged.assert_called_once()
        self.assertEqual(("synced", "", False),
                         (payload["sync_status"], payload["sync_reason"], payload["reload_required"]))

    def test_check_output_has_no_reload_required(self):
        paths, adapter = self._service_fixture()
        for command, values in ((cmd_port_rm, {"proto": "tcp", "orig_port_spec": "8080"}),
                                (cmd_config_set, {"key": "COUNTER_MODE", "value": "all"})):
            with self.subTest(command=command.__name__):
                payload = json.loads(self._run_saving_command(command, paths, adapter, json=True, check=True, **values))
                self.assertNotIn("reload_required", payload)
                self.assertTrue(payload["would_change"])

    # Commands whose change removes one of LOHA's sysctl files, and the fixture configuration they change.
    RETURNS_TO_SYSTEM = (
        (cmd_rpfilter, {"mode": "system"}, {"RP_FILTER_MODE": "loose_scoped"}),
        (cmd_conntrack_system, {}, {"CONNTRACK_MODE": "standard"}),
        (cmd_config_set, {"key": "RP_FILTER_MODE", "value": "system"}, {"RP_FILTER_MODE": "loose_scoped"}),
        (cmd_config_set, {"key": "CONNTRACK_MODE", "value": "system"}, {"CONNTRACK_MODE": "standard"}),
    )

    def _forwarding_off_fixture(self, *, running=True, active_code=None, **config):
        """The service fixture, with another sysctl file that `sysctl -e --system` applies: ip_forward = 0."""
        paths, adapter = self._service_fixture(running=running, **config)
        run = adapter.run

        def run_with_file(argv, **kwargs):
            if active_code is not None and tuple(argv[:2]) == ("systemctl", "is-active"):
                return subprocess.CompletedProcess(argv, active_code, "", "")
            result = run(argv, **kwargs)
            if tuple(argv) == SYSCTL_RELOAD:
                adapter.values["net.ipv4.ip_forward"] = "0"
            return result

        adapter.run = run_with_file
        adapter.systemctl_calls.clear()
        return paths, adapter

    def _run_returning_to_system(self, command, values, paths, adapter, *, json_enabled=False):
        out, err = io.StringIO(), io.StringIO()
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), redirect_stdout(out), \
                redirect_stderr(err):
            self.assertEqual(0, command(Namespace(json=json_enabled, **values), paths))
        return out.getvalue(), err.getvalue()

    def test_returning_a_tuning_mode_to_system_reloads_a_running_service(self):
        """The reload runs once the command has released the control lock, which the loader takes itself.

        It applies the whole saved state, so a change saved earlier without a
        reload is loaded too.
        """
        for command, values, config in self.RETURNS_TO_SYSTEM:
            for json_enabled in (False, True):
                with self.subTest(command=command.__name__, values=values, json=json_enabled):
                    paths, adapter = self._forwarding_off_fixture(**config)
                    pending = self.SAVE_RULES + "PORT\ttcp\t9091\tWEB\t91\n"
                    commit_saved(paths, config_text=paths.loha_conf.read_text(encoding="utf-8"), rules_text=pending,
                                 source="test", reason="pending", capture_history=False)
                    self.assertEqual("config_not_applied", inspect_control_plane_status(paths, adapter=adapter).sync_reason)
                    out, err = self._run_returning_to_system(command, values, paths, adapter, json_enabled=json_enabled)
                    self.assertEqual([("reload", paths.service_unit.name)], adapter.systemctl_calls)
                    self.assertEqual("1", adapter.values["net.ipv4.ip_forward"])
                    # The live table is the one rendered from the saved pair, the pending port included.
                    self.assertEqual("synced", inspect_control_plane_status(paths, adapter=adapter).sync_status)
                    self.assertEqual("", err)
                    if json_enabled:
                        payload = json.loads(out)
                        self.assertEqual({"sysctl_system": True, "service_reload": True}, payload["actions"])
                        self.assertFalse(payload["reload_required"])
                        self.assertNotIn("warnings", payload)
                    else:
                        self.assertIn("Full ruleset initialized successfully.", out.splitlines())
                        self.assertEqual(["saved"], self._save_lines(out, "en_US"), out)

    def test_a_tuning_change_that_only_writes_a_file_does_not_reload(self):
        paths, adapter = self._forwarding_off_fixture()
        out, err = self._run_returning_to_system(cmd_rpfilter, {"mode": "loose-scoped"}, paths, adapter)
        self.assertEqual([], adapter.systemctl_calls)
        self.assertNotIn(SYSCTL_RELOAD, adapter.run_calls)
        self.assertEqual("", err)

    def test_returning_a_tuning_mode_to_system_only_warns_when_the_service_is_not_reloaded(self):
        warnings = {
            "stopped": ("mutation.sysctl_reload_service_stopped", "is not running, so forwarding was left as it is"),
            "unknown": ("mutation.sysctl_reload_service_unknown", "could not be determined, so it was not reloaded"),
        }
        for state, (key, text) in warnings.items():
            for command, values, config in self.RETURNS_TO_SYSTEM:
                for json_enabled in (False, True):
                    with self.subTest(state=state, command=command.__name__, values=values, json=json_enabled):
                        paths, adapter = self._forwarding_off_fixture(
                            running=state != "stopped", active_code=4 if state == "unknown" else None, **config
                        )
                        out, err = self._run_returning_to_system(command, values, paths, adapter, json_enabled=json_enabled)
                        self.assertEqual([], adapter.systemctl_calls)
                        # Forwarding stays as the host's configuration left it.
                        self.assertEqual("0", adapter.values["net.ipv4.ip_forward"])
                        if json_enabled:
                            payload = json.loads(out)
                            self.assertEqual({"sysctl_system": True, "service_reload": False}, payload["actions"])
                            self.assertEqual([key], [item["message_key"] for item in payload["warnings"]])
                            self.assertIn(text, payload["warnings"][0]["rendered"])
                        else:
                            self.assertIn("WARNING: `sysctl -e --system` reloaded", err)
                            self.assertIn(text, err)
                            self.assertIn(paths.service_unit.name, err)

    def test_the_warning_is_in_the_configured_language(self):
        paths, adapter = self._forwarding_off_fixture(running=False, locale="zh_CN", CONNTRACK_MODE="standard")
        _out, err = self._run_returning_to_system(cmd_conntrack_system, {}, paths, adapter)
        self.assertIn(f"{paths.service_unit.name} 未运行，转发保持现状。运行 `sudo loha start`", err)

    def test_a_failed_reload_after_returning_to_system_fails_the_command_and_keeps_the_save(self):
        paths, adapter = self._forwarding_off_fixture(CONNTRACK_MODE="standard")

        def failing(action, unit=""):
            raise ApplyError("Job for loha.service failed")

        adapter.systemctl = failing
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(ApplyError, "Job for loha.service failed"):
                cmd_conntrack_system(Namespace(), paths)
        self.assertIn('CONNTRACK_MODE="system"', paths.loha_conf.read_text(encoding="utf-8"))
        self.assertEqual("0", adapter.values["net.ipv4.ip_forward"])

    def test_rollback_wizard_normalize_and_history_report_whether_a_reload_is_needed(self):
        for locale in ("en_US", "zh_CN"):
            lines = self.SAVE_LINES[locale]
            with self.subTest(locale=locale, command="config rollback"):
                paths, adapter = self._service_fixture(locale=locale, history_mode="on")
                self._run_saving_command(cmd_port_rm, paths, adapter, proto="tcp", orig_port_spec="8080")
                LoaderService(paths=paths, adapter=adapter).reconcile()
                output = self._run_saving_command(cmd_config_rollback, paths, adapter, selector="latest", apply=False)
                self.assertIn(lines["reload"], output.splitlines())
                adapter.systemctl("stop")
                output = self._run_saving_command(cmd_config_rollback, paths, adapter, selector="latest", apply=False)
                self.assertIn(lines["stopped"], output.splitlines())
                self.assertNotIn(lines["reload"], output.splitlines())
            for label, command, values in (
                ("config normalize", cmd_config_normalize, {}),
                ("config history enable", cmd_config_history, {"subcommand": "enable"}),
            ):
                with self.subTest(locale=locale, command=label):
                    paths, adapter = self._service_fixture(locale=locale)
                    output = self._run_saving_command(command, paths, adapter, **values)
                    self.assertNotIn(lines["reload"], output.splitlines())
                    self._run_saving_command(cmd_port_rm, paths, adapter, proto="tcp", orig_port_spec="8080")
                    output = self._run_saving_command(command, paths, adapter, **values)
                    self.assertIn(lines["reload"], output.splitlines())
                    payload = json.loads(self._run_saving_command(command, paths, adapter, json=True, **values))
                    self.assertIs(True, payload["reload_required"])
            with self.subTest(locale=locale, command="config wizard"):
                paths, adapter = self._service_fixture(locale=locale)
                for pending in (False, True):
                    if pending:
                        self._run_saving_command(cmd_port_rm, paths, adapter, proto="tcp", orig_port_spec="8080")
                    for json_enabled in (False, True):
                        out = io.StringIO()
                        # Every answer at its default, then "Save configuration".
                        with patch("builtins.input", side_effect=[""] * 11 + ["1"]), patch(
                            "loha.cli_state.SubprocessSystemAdapter", return_value=adapter
                        ), redirect_stdout(out):
                            self.assertEqual(0, cmd_config_wizard(Namespace(json=json_enabled), paths))
                        if json_enabled:
                            self.assertIs(pending, json.loads(out.getvalue())["reload_required"])
                        else:
                            self.assertIs(pending, lines["reload"] in out.getvalue().splitlines())

    def test_rollback_json_reports_reload_required(self):
        paths, adapter = self._service_fixture(history_mode="on")
        self._run_saving_command(cmd_port_rm, paths, adapter, proto="tcp", orig_port_spec="8080")
        LoaderService(paths=paths, adapter=adapter).reconcile()
        payload = json.loads(self._run_saving_command(cmd_config_rollback, paths, adapter, selector="latest", apply=False, json=True))
        self.assertIs(True, payload["reload_required"])

    def test_menu_rules_edit_says_whether_a_reload_is_needed(self):
        edited = self.SAVE_RULES + "PORT\ttcp\t9091\tWEB\t91\n"
        for locale in ("en_US", "zh_CN"):
            for running in (True, False):
                with self.subTest(locale=locale, running=running):
                    paths, adapter = self._service_fixture(locale=locale, running=running)
                    runtime = build_runtime_i18n_for_paths(paths)

                    def run_editor(argv, check=False):
                        Path(argv[1]).write_text(edited, encoding="utf-8")
                        return subprocess.CompletedProcess(argv, 0)

                    out = io.StringIO()
                    with patch("loha.cli_menu._resolve_editor_command", return_value="/usr/bin/test-editor"), patch(
                        "loha.loader.LoaderService.check", return_value="checked"
                    ), redirect_stdout(out):
                        self.assertEqual(0, _edit_rules_conf(paths, runtime, adapter=adapter, run_editor=run_editor))
                    expected = "reload" if running else "stopped"
                    self.assertIn(self.SAVE_LINES[locale][expected], out.getvalue().splitlines())

    def test_backend_add_reports_the_address_it_replaces(self):
        changed = {
            "en_US": ("Backend WEB changed from 192.168.10.20 to 192.168.10.30.",
                      "Backend WEB would change from 192.168.10.20 to 192.168.10.30."),
            "zh_CN": ("后端 WEB 已从 192.168.10.20 改为 192.168.10.30。",
                      "后端 WEB 将从 192.168.10.20 改为 192.168.10.30。"),
        }
        for locale, (done, would) in changed.items():
            with self.subTest(locale=locale):
                paths, adapter = self._service_fixture(locale=locale)
                output = self._run_saving_command(cmd_backend_add, paths, adapter, name="web", ip="192.168.10.30", check=True)
                self.assertIn(would, output.splitlines())
                output = self._run_saving_command(cmd_backend_add, paths, adapter, name="web", ip="192.168.10.30")
                self.assertIn(done, output.splitlines())
                self.assertIn("BACKEND\tWEB\t192.168.10.30\n", paths.rules_conf.read_text(encoding="utf-8"))
                # The same address again changes nothing and says nothing about it.
                output = self._run_saving_command(cmd_backend_add, paths, adapter, name="web", ip="192.168.10.30")
                self.assertNotIn(done, output.splitlines())
        paths, adapter = self._service_fixture()
        # Given in the check too, null for a new name, and given for an unchanged address.
        for check, name, ip, previous in ((True, "WEB", "192.168.10.31", "192.168.10.20"),
                                          (True, "NEW", "192.168.10.50", None),
                                          (False, "WEB", "192.168.10.31", "192.168.10.20"),
                                          (False, "NEW", "192.168.10.50", None),
                                          (False, "WEB", "192.168.10.31", "192.168.10.31")):
            with self.subTest(check=check, name=name, previous=previous):
                payload = json.loads(self._run_saving_command(
                    cmd_backend_add, paths, adapter, name=name, ip=ip, check=check, json=True))
                self.assertEqual(previous, payload["previous"])

    def test_menu_backend_asks_before_changing_an_existing_backend(self):
        for locale, prompt in (("en_US", "Backend WEB points to 192.168.10.20. Change it to 192.168.10.30? [y/N]"),
                               ("zh_CN", "后端 WEB 当前指向 192.168.10.20，改为 192.168.10.30？[y/N]")):
            for answer, saved in (("n", "192.168.10.20"), ("y", "192.168.10.30")):
                with self.subTest(locale=locale, answer=answer):
                    paths, adapter = self._service_fixture(locale=locale)
                    runtime = build_runtime_i18n_for_paths(paths)
                    prompts = []

                    def answers(prompt_text, replies=iter(["1", "web", "192.168.10.30", answer, "0"])):
                        prompts.append(prompt_text)
                        return next(replies)

                    with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), patch(
                        "builtins.input", side_effect=answers
                    ), redirect_stdout(io.StringIO()):
                        _menu_backend(paths, runtime)
                    self.assertTrue(any(prompt in text for text in prompts), prompts)
                    self.assertIn(f"BACKEND\tWEB\t{saved}\n", paths.rules_conf.read_text(encoding="utf-8"))
        # A new name is saved without asking.
        paths, adapter = self._service_fixture()
        with patch("loha.cli_state.SubprocessSystemAdapter", return_value=adapter), patch(
            "builtins.input", side_effect=["1", "api", "192.168.10.60", "0"]
        ), redirect_stdout(io.StringIO()):
            _menu_backend(paths, build_runtime_i18n_for_paths(paths))
        self.assertIn("BACKEND\tAPI\t192.168.10.60\n", paths.rules_conf.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
