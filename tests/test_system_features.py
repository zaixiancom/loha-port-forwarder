import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from typing import get_args
from types import SimpleNamespace
from unittest.mock import patch

from loha.config import normalize_mapping
from loha.i18n import load_catalog
from loha.models import RPFilterStatusReport
from loha.secure_fs import write_shared_text_atomic
from nft_fixtures import FakeHostFilesAdapter
from loha.conntrack_status import (
    ConntrackRuntimeState,
    collect_conntrack_status,
    conntrack_doctor_results,
    describe_conntrack_runtime,
    format_conntrack_status_lines,
)
from loha.rp_filter_status import (
    collect_rp_filter_status,
    describe_rp_filter_runtime,
    format_rp_filter_status_lines,
    rp_filter_doctor_results,
    rp_filter_runtime_sysctl_results,
)
from loha.system_features import (
    apply_tuning_files,
    conntrack_effective_target,
)
from runtime_helpers import make_directory


def _remove(path):
    path.unlink(missing_ok=True)


class SystemFeatureFileTests(unittest.TestCase):
    def _paths(self):
        temp_dir = Path(tempfile.mkdtemp())
        return SimpleNamespace(
            forwarding_sysctl=temp_dir / "90-loha-forwarding.conf",
            conntrack_sysctl=temp_dir / "90-loha-conntrack.conf",
            conntrack_modprobe=temp_dir / "loha-conntrack.conf",
        )

    def _runtime_paths(self, base: Path):
        conf_base = base / "ipv4" / "conf"
        return {
            "ip_forward": base / "ipv4" / "ip_forward",
            "conf_base": conf_base,
            "default": conf_base / "default" / "rp_filter",
            "all": conf_base / "all" / "rp_filter",
            "max": base / "netfilter" / "nf_conntrack_max",
            "buckets": base / "netfilter" / "nf_conntrack_buckets",
        }

    def _adapter(self):
        return FakeHostFilesAdapter()

    def _rp_filter_host(self, mode: str, runtime_values):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        paths = SimpleNamespace(
            forwarding_sysctl=root / "90-loha-forwarding.conf",
            conntrack_sysctl=root / "90-loha-conntrack.conf",
            conntrack_modprobe=root / "loha-conntrack.conf",
        )
        runtime_paths = self._runtime_paths(root / "proc")
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "RP_FILTER_MODE": mode,
            }
        )
        apply_tuning_files(paths, config, ("forwarding_sysctl",), adapter=FakeHostFilesAdapter(), write_text=lambda path, text: path.write_text(text, encoding="utf-8"), remove_path=_remove)
        runtime_values = {"ip_forward": "1", **runtime_values}
        for name, value in runtime_values.items():
            path = runtime_paths.get(name, runtime_paths["conf_base"] / name / "rp_filter")
            make_directory(path.parent)
            path.write_text(value + "\n", encoding="utf-8")
        return paths, runtime_paths, config

    def test_rp_filter_files_render_from_shared_config(self):
        paths = self._paths()
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
                "RP_FILTER_MODE": "loose_scoped",
            }
        )
        apply_tuning_files(
            paths,
            config,
            ("forwarding_sysctl",),
            adapter=FakeHostFilesAdapter(),
            write_text=lambda path, text: path.write_text(text, encoding="utf-8"),
            remove_path=_remove,
        )
        content = paths.forwarding_sysctl.read_text(encoding="utf-8")
        self.assertNotIn("ip_forward", content)
        self.assertIn("net.ipv4.conf.eth0.rp_filter = 2", content)
        self.assertIn("net.ipv4.conf.eth1.rp_filter = 2", content)
        self.assertNotIn("conf.all.", content)
        self.assertNotIn("conf.default.", content)

    def test_conntrack_files_are_removed_in_system_mode(self):
        paths = self._paths()
        paths.conntrack_sysctl.write_text("stale\n", encoding="utf-8")
        paths.conntrack_modprobe.write_text("stale\n", encoding="utf-8")
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
                "CONNTRACK_MODE": "system",
            }
        )
        apply_tuning_files(
            paths,
            config,
            ("conntrack_sysctl", "conntrack_modprobe"),
            adapter=FakeHostFilesAdapter(),
            write_text=lambda path, text: path.write_text(text, encoding="utf-8"),
            remove_path=lambda path: path.unlink() if path.exists() else None,
        )
        self.assertFalse(paths.conntrack_sysctl.exists())
        self.assertFalse(paths.conntrack_modprobe.exists())

    def test_shared_feature_apply_leaves_no_partial_file_after_second_write_fails(self):
        paths = self._paths()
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
        written = []

        def write_text(path, text):
            if path == paths.conntrack_sysctl:
                raise OSError("simulated second shared write failure")
            write_shared_text_atomic(path, text, owner=os.getuid())
            written.append(path)

        with self.assertRaises(OSError):
            apply_tuning_files(
                paths,
                config,
                ("forwarding_sysctl", "conntrack_sysctl", "conntrack_modprobe"),
                adapter=FakeHostFilesAdapter(),
                write_text=write_text,
                remove_path=lambda path: path.unlink() if path.exists() else None,
            )

        self.assertEqual([paths.forwarding_sysctl], written)
        self.assertIn("rp_filter = 2", paths.forwarding_sysctl.read_text(encoding="utf-8"))
        self.assertFalse(paths.conntrack_sysctl.exists())
        self.assertFalse(paths.conntrack_modprobe.exists())

    def test_conntrack_profiles_and_custom_keep_explicit_capacity_targets(self):
        expected = {
            "conservative": (65536, 16384),
            "standard": (262144, 65536),
            "high": (1048576, 262144),
        }
        for mode, target in expected.items():
            with self.subTest(mode=mode):
                config = normalize_mapping(
                    {
                        "EXTERNAL_IFS": "eth0",
                        "LISTEN_IPS": "203.0.113.10",
                        "LAN_IFS": "eth1",
                        "LAN_NETS": "192.168.10.0/24",
                        "CONNTRACK_MODE": mode,
                    }
                )
                self.assertEqual(target, conntrack_effective_target(config))

        custom = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "CONNTRACK_MODE": "custom",
                "CONNTRACK_TARGET_MAX": "500000",
            }
        )
        self.assertEqual((500000, 131072), conntrack_effective_target(custom))

    def test_rp_filter_status_report_tracks_matching_runtime(self):
        paths = self._paths()
        runtime_root = Path(tempfile.mkdtemp())
        runtime_paths = self._runtime_paths(runtime_root)
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
                "RP_FILTER_MODE": "loose_scoped",
            }
        )
        apply_tuning_files(
            paths,
            config,
            ("forwarding_sysctl",),
            adapter=FakeHostFilesAdapter(),
            write_text=lambda path, text: path.write_text(text, encoding="utf-8"),
            remove_path=_remove,
        )
        make_directory(runtime_paths["ip_forward"].parent)
        runtime_paths["ip_forward"].write_text("1\n", encoding="utf-8")
        make_directory(runtime_paths["default"].parent)
        runtime_paths["default"].write_text("0\n", encoding="utf-8")
        make_directory(runtime_paths["all"].parent)
        make_directory(runtime_paths["all"].parent)
        runtime_paths["all"].write_text("0\n", encoding="utf-8")
        for iface in ("eth0", "eth1"):
            iface_path = runtime_paths["conf_base"] / iface / "rp_filter"
            make_directory(iface_path.parent)
            iface_path.write_text("2\n", encoding="utf-8")

        report = collect_rp_filter_status(paths, config, self._adapter(), runtime_paths=runtime_paths)

        self.assertTrue(report.file_matches_expected)
        self.assertEqual("match", report.runtime_state)
        self.assertEqual("loose_scoped", report.runtime_mode)
        rendered = "\n".join(format_rp_filter_status_lines(report))
        self.assertIn("Current scope:", rendered)
        self.assertIn("Effective hint:", rendered)
        self.assertIn("Runtime: matches the configured rp_filter mode", rendered)
        self.assertTrue(any(result.level == "pass" for result in rp_filter_doctor_results(report)))

    def test_rp_filter_uses_effective_target_values_when_defaults_are_zero(self):
        paths = self._paths()
        runtime_root = Path(tempfile.mkdtemp())
        runtime_paths = self._runtime_paths(runtime_root)
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
                "RP_FILTER_MODE": "loose_scoped",
            }
        )
        apply_tuning_files(
            paths,
            config,
            ("forwarding_sysctl",),
            adapter=FakeHostFilesAdapter(),
            write_text=lambda path, text: path.write_text(text, encoding="utf-8"),
            remove_path=_remove,
        )
        for relative, value in (
            ("ip_forward", "1"),
            ("default", "0"),
            ("all", "0"),
        ):
            make_directory(runtime_paths[relative].parent)
            runtime_paths[relative].write_text(value + "\n", encoding="utf-8")
        for iface in ("eth0", "eth1"):
            iface_path = runtime_paths["conf_base"] / iface / "rp_filter"
            make_directory(iface_path.parent)
            iface_path.write_text("2\n", encoding="utf-8")

        report = collect_rp_filter_status(paths, config, self._adapter(), runtime_paths=runtime_paths)

        self.assertEqual("loose_scoped", report.runtime_mode)
        self.assertEqual("match", report.runtime_state)
        self.assertEqual({"eth0": "2", "eth1": "2"}, report.runtime_target_effective_values)
        self.assertEqual("coherent", report.runtime_unmanaged_state)

    def test_rp_filter_reports_conflicting_effective_values_and_unmanaged_scope(self):
        paths = self._paths()
        runtime_root = Path(tempfile.mkdtemp())
        runtime_paths = self._runtime_paths(runtime_root)
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
                "RP_FILTER_MODE": "loose_scoped",
            }
        )
        apply_tuning_files(
            paths,
            config,
            ("forwarding_sysctl",),
            adapter=FakeHostFilesAdapter(),
            write_text=lambda path, text: path.write_text(text, encoding="utf-8"),
            remove_path=_remove,
        )
        for relative, value in (
            ("ip_forward", "1"),
            ("default", "7"),
            ("all", "0"),
        ):
            make_directory(runtime_paths[relative].parent)
            runtime_paths[relative].write_text(value + "\n", encoding="utf-8")
        for iface, value in (("eth0", "1"), ("eth1", "2"), ("eth9", "1")):
            iface_path = runtime_paths["conf_base"] / iface / "rp_filter"
            make_directory(iface_path.parent)
            iface_path.write_text(value + "\n", encoding="utf-8")

        report = collect_rp_filter_status(paths, config, self._adapter(), runtime_paths=runtime_paths)

        self.assertEqual({"eth0": "1", "eth1": "2"}, report.runtime_target_effective_values)
        self.assertEqual("mismatch", report.runtime_state)
        self.assertEqual("custom", report.runtime_unmanaged_state)
        self.assertEqual("7", report.runtime_unmanaged_values["default"])
        self.assertEqual("1", report.runtime_unmanaged_values["eth9"])

    def test_rp_filter_runtime_label_follows_mode_and_managed_effective_values(self):
        # all/default/interface defaults recorded on real hosts, a hardened host, and
        # a host whose all=2 alone makes the managed interfaces loose.
        hosts = {"debian12": ("0", "0", "0"), "debian13": ("0", "2", "2"), "hardened": ("1", "1", "1"),
                 "all_loose": ("2", "0", "0")}
        # host, mode, whether LOHA's 2 reached the managed interfaces, expected label
        expectations = (
            ("debian12", "system", False, "system"),
            ("debian12", "loose_scoped", True, "loose_scoped"),
            ("debian12", "loose_scoped", False, "custom"),
            ("debian13", "system", False, "system"),
            ("debian13", "loose_scoped", True, "loose_scoped"),
            ("debian13", "loose_scoped", False, "loose_scoped"),
            ("hardened", "system", False, "system"),
            ("hardened", "loose_scoped", True, "loose_scoped"),
            ("hardened", "loose_scoped", False, "custom"),
            ("all_loose", "system", False, "system"),
            ("all_loose", "loose_scoped", True, "loose_scoped"),
            ("all_loose", "loose_scoped", False, "loose_scoped"),
        )
        for host, mode, applied, expected in expectations:
            all_value, default_value, iface_value = hosts[host]
            with self.subTest(host=host, mode=mode, applied=applied):
                managed_value = "2" if applied else iface_value
                paths, runtime_paths, config = self._rp_filter_host(
                    mode,
                    {"all": all_value, "default": default_value, "eth0": managed_value,
                     "eth1": managed_value, "lo": iface_value},
                )

                report = collect_rp_filter_status(paths, config, self._adapter(), runtime_paths=runtime_paths)
                results = rp_filter_doctor_results(report)

                self.assertEqual(expected, report.runtime_mode)
                if expected == "custom":
                    self.assertEqual("mismatch", report.runtime_state)
                    self.assertIn("doctor.rpfilter.runtime.mismatch", [result.summary_key for result in results])
                else:
                    # The host's own unmanaged values never raise a warning.
                    self.assertEqual("system" if mode == "system" else "coherent", report.runtime_unmanaged_state)
                    self.assertEqual([], [result.summary_key for result in results if result.level != "pass"])

    def test_rp_filter_system_mode_with_leftover_loha_lines_is_custom(self):
        paths, runtime_paths, loose = self._rp_filter_host(
            "loose_scoped", {"all": "0", "default": "0", "eth0": "2", "eth1": "2"}
        )
        config = normalize_mapping({**loose.as_dict(), "RP_FILTER_MODE": "system"})

        report = collect_rp_filter_status(paths, config, self._adapter(), runtime_paths=runtime_paths)

        self.assertEqual("system_managed", report.runtime_state)
        self.assertEqual("custom", report.runtime_mode)
        self.assertIn(
            "doctor.rpfilter.config.system_still_managed",
            [result.summary_key for result in rp_filter_doctor_results(report)],
        )

    def test_rp_filter_system_mode_unreadable_file_is_unknown_not_still_managed(self):
        paths, runtime_paths, config = self._rp_filter_host(
            "system", {"all": "0", "default": "0", "eth0": "0", "eth1": "0"}
        )
        # System mode writes no file; this one is a leftover that cannot be read.
        paths.forwarding_sysctl.write_text("net.ipv4.conf.eth0.rp_filter = 2\n", encoding="utf-8")

        class BrokenFileAdapter(FakeHostFilesAdapter):
            def read_text_stable_with_identity(self, path, **kwargs):
                if path == paths.forwarding_sysctl:
                    raise PermissionError("denied")
                return super().read_text_stable_with_identity(path, **kwargs)

        report = collect_rp_filter_status(paths, config, BrokenFileAdapter(), runtime_paths=runtime_paths)
        status = "\n".join(format_rp_filter_status_lines(report))
        doctor_keys = [result.summary_key for result in rp_filter_doctor_results(report)]

        self.assertEqual("unavailable", report.runtime_mode)
        self.assertIn("whether LOHA still manages rp_filter is unknown", status)
        self.assertNotIn("still LOHA-managed", status)
        # The read error is the only finding: no runtime verdict either way.
        self.assertEqual(["doctor.rpfilter.config.file_read_error"], doctor_keys)

    def test_rp_filter_file_that_is_not_utf8_is_a_read_error(self):
        paths, runtime_paths, config = self._rp_filter_host(
            "loose_scoped", {"all": "0", "default": "0", "eth0": "2", "eth1": "2"}
        )
        paths.forwarding_sysctl.write_bytes(b"net.ipv4.conf.eth0.rp_filter = \xff\n")

        report = collect_rp_filter_status(paths, config, self._adapter(), runtime_paths=runtime_paths)

        self.assertTrue(report.file_read_error.startswith("UnicodeDecodeError: "), report.file_read_error)
        self.assertIn(
            "doctor.rpfilter.config.file_read_error",
            [result.summary_key for result in rp_filter_doctor_results(report)],
        )

    def test_rp_filter_empty_unmanaged_file_is_unavailable(self):
        paths = self._paths()
        runtime_root = Path(tempfile.mkdtemp())
        runtime_paths = self._runtime_paths(runtime_root)
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
                "RP_FILTER_MODE": "loose_scoped",
            }
        )
        apply_tuning_files(paths, config, ("forwarding_sysctl",), adapter=FakeHostFilesAdapter(), write_text=lambda path, text: path.write_text(text, encoding="utf-8"), remove_path=_remove)
        for relative, value in (("ip_forward", "1"), ("default", "0"), ("all", "0")):
            make_directory(runtime_paths[relative].parent)
            runtime_paths[relative].write_text(value + "\n", encoding="utf-8")
        for iface in ("eth0", "eth1"):
            iface_path = runtime_paths["conf_base"] / iface / "rp_filter"
            make_directory(iface_path.parent)
            iface_path.write_text("2\n", encoding="utf-8")
        empty = runtime_paths["conf_base"] / "eth9" / "rp_filter"
        make_directory(empty.parent)
        empty.write_text("", encoding="utf-8")

        report = collect_rp_filter_status(paths, config, self._adapter(), runtime_paths=runtime_paths)

        self.assertEqual("unavailable", report.runtime_unmanaged_state)
        self.assertEqual("unavailable", report.runtime_mode)
        self.assertIn("eth9", report.runtime_missing_values)

    def test_rp_filter_doctor_keeps_target_mismatch_when_unmanaged_scope_is_unavailable(self):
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
            runtime_iface_values={"eth0": "1"},
            runtime_target_effective_values={"eth0": "1"},
            runtime_target_state="mismatch",
            runtime_unmanaged_state="unavailable",
            runtime_missing_values=("eth9",),
            runtime_mode="unavailable",
            runtime_state="mismatch",
        )

        results = rp_filter_doctor_results(report)

        summaries = [result.summary_key for result in results]
        self.assertIn("doctor.rpfilter.runtime.unmanaged_unavailable", summaries)
        self.assertIn("doctor.rpfilter.runtime.mismatch", summaries)

    def test_rp_filter_doctor_exposes_unmanaged_scope_anomaly_separately(self):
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

        results = rp_filter_doctor_results(report)

        self.assertTrue(any(result.summary_key == "doctor.rpfilter.runtime.unmanaged_custom" for result in results))

    def test_rp_filter_does_not_compute_effective_value_when_all_is_missing(self):
        paths = self._paths()
        runtime_root = Path(tempfile.mkdtemp())
        runtime_paths = self._runtime_paths(runtime_root)
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
                "RP_FILTER_MODE": "loose_scoped",
            }
        )
        apply_tuning_files(
            paths,
            config,
            ("forwarding_sysctl",),
            adapter=FakeHostFilesAdapter(),
            write_text=lambda path, text: path.write_text(text, encoding="utf-8"),
            remove_path=_remove,
        )
        make_directory(runtime_paths["ip_forward"].parent)
        runtime_paths["ip_forward"].write_text("1\n", encoding="utf-8")
        make_directory(runtime_paths["default"].parent)
        runtime_paths["default"].write_text("0\n", encoding="utf-8")
        for iface in ("eth0", "eth1"):
            iface_path = runtime_paths["conf_base"] / iface / "rp_filter"
            make_directory(iface_path.parent)
            iface_path.write_text("2\n", encoding="utf-8")

        report = collect_rp_filter_status(paths, config, self._adapter(), runtime_paths=runtime_paths)

        self.assertEqual({"eth0": "N/A", "eth1": "N/A"}, report.runtime_target_effective_values)
        self.assertEqual("unavailable", report.runtime_target_state)
        self.assertEqual("runtime_unavailable", report.runtime_state)

    def test_rp_filter_distinguishes_file_read_failure_from_file_mismatch(self):
        paths = self._paths()
        paths.forwarding_sysctl.write_text("net.ipv4.ip_forward = 1\n", encoding="utf-8")
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
                "RP_FILTER_MODE": "loose_scoped",
            }
        )

        class BrokenFileAdapter(FakeHostFilesAdapter):
            def read_text_stable_with_identity(self, path, **kwargs):
                if path == paths.forwarding_sysctl:
                    raise PermissionError("denied")
                return super().read_text_stable_with_identity(path, **kwargs)

        report = collect_rp_filter_status(paths, config, BrokenFileAdapter(), runtime_paths={})

        self.assertTrue(report.file_present)
        self.assertEqual("read_error", report.file_mode)
        self.assertIn("denied", report.file_read_error)
        self.assertTrue(any(result.summary_key == "doctor.rpfilter.config.file_read_error" for result in rp_filter_doctor_results(report)))

    def test_status_reads_reject_managed_symlinks_without_following_them(self):
        paths = self._paths()
        target = paths.forwarding_sysctl.parent / "outside-forwarding.conf"
        target.write_text("net.ipv4.ip_forward = 1\n", encoding="utf-8")
        paths.forwarding_sysctl.symlink_to(target)
        conntrack_target = paths.conntrack_sysctl.parent / "outside-conntrack.conf"
        conntrack_target.write_text("external\n", encoding="utf-8")
        paths.conntrack_sysctl.symlink_to(conntrack_target)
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

        class RecordingAdapter(FakeHostFilesAdapter):
            def __init__(self):
                self.read_paths = []

            def read_text_stable_with_identity(self, path, **kwargs):
                self.read_paths.append(path)
                return super().read_text_stable_with_identity(path, **kwargs)

        adapter = RecordingAdapter()
        rp_report = collect_rp_filter_status(paths, config, adapter, runtime_paths={})
        conntrack_report = collect_conntrack_status(paths, config, adapter, runtime_paths={})

        self.assertIn("non-regular", rp_report.file_read_error)
        self.assertIn("non-regular", conntrack_report.sysctl_read_error)
        self.assertNotIn(paths.forwarding_sysctl, adapter.read_paths)
        self.assertNotIn(paths.conntrack_sysctl, adapter.read_paths)

    def test_status_reads_reject_fifo_without_opening_or_blocking(self):
        paths = self._paths()
        runtime_root = Path(tempfile.mkdtemp())
        runtime_paths = self._runtime_paths(runtime_root)
        make_directory(runtime_paths["all"].parent)
        os.mkfifo(runtime_paths["all"])
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
                "RP_FILTER_MODE": "loose_scoped",
            }
        )

        class RecordingAdapter(FakeHostFilesAdapter):
            def __init__(self):
                self.read_paths = []

            def read_text_stable_with_identity(self, path, **kwargs):
                self.read_paths.append(path)
                return super().read_text_stable_with_identity(path, **kwargs)

        adapter = RecordingAdapter()
        report = collect_rp_filter_status(paths, config, adapter, runtime_paths=runtime_paths)

        self.assertIn("non-regular", report.runtime_read_errors["all"])
        self.assertNotIn(runtime_paths["all"], adapter.read_paths)

    def test_status_read_rejects_symlink_replacement_after_initial_check(self):
        paths = self._paths()
        paths.forwarding_sysctl.write_text("net.ipv4.ip_forward = 1\n", encoding="utf-8")
        target = paths.forwarding_sysctl.parent / "race-target.conf"
        target.write_text("external\n", encoding="utf-8")
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
                "RP_FILTER_MODE": "loose_scoped",
            }
        )

        class RaceAdapter(FakeHostFilesAdapter):
            def read_text(self, path):
                raise AssertionError("unstable path reader was used")

            def read_text_stable_with_identity(self, path, **kwargs):
                path.unlink()
                path.symlink_to(target)
                return super().read_text_stable_with_identity(path, **kwargs)

        report = collect_rp_filter_status(paths, config, RaceAdapter(), runtime_paths={})

        self.assertIn("Too many levels", report.file_read_error)
        self.assertNotIn("unstable path reader", report.file_read_error)

    def test_status_read_rejects_fifo_replacement_after_initial_check(self):
        paths = self._paths()
        paths.forwarding_sysctl.write_text("net.ipv4.ip_forward = 1\n", encoding="utf-8")
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
                "RP_FILTER_MODE": "loose_scoped",
            }
        )

        class RaceAdapter(FakeHostFilesAdapter):
            def read_text(self, path):
                raise AssertionError("unstable path reader was used")

            def read_text_stable_with_identity(self, path, **kwargs):
                path.unlink()
                os.mkfifo(path)
                return super().read_text_stable_with_identity(path, **kwargs)

        report = collect_rp_filter_status(paths, config, RaceAdapter(), runtime_paths={})

        self.assertIn("non-regular", report.file_read_error)
        self.assertNotIn("unstable path reader", report.file_read_error)

    def test_status_read_rejects_regular_file_replacement_after_initial_check(self):
        paths = self._paths()
        paths.forwarding_sysctl.write_text("net.ipv4.ip_forward = 1\n", encoding="utf-8")
        replacement = paths.forwarding_sysctl.parent / "replacement.conf"
        replacement.write_text("net.ipv4.ip_forward = 0\n", encoding="utf-8")
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
                "RP_FILTER_MODE": "loose_scoped",
            }
        )

        class RaceAdapter(FakeHostFilesAdapter):
            def read_text_stable_with_identity(self, path, **kwargs):
                path.unlink()
                path.write_text(replacement.read_text(encoding="utf-8"), encoding="utf-8")
                return super().read_text_stable_with_identity(path, **kwargs)

        report = collect_rp_filter_status(paths, config, RaceAdapter(), runtime_paths={})

        self.assertIn("changed during read", report.file_read_error)

    def test_status_read_rejects_aba_regular_file_replacement(self):
        paths = self._paths()
        paths.forwarding_sysctl.write_text("net.ipv4.ip_forward = 1\n", encoding="utf-8")
        saved = paths.forwarding_sysctl.parent / "original.conf"
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
                "RP_FILTER_MODE": "loose_scoped",
            }
        )

        class RaceAdapter(FakeHostFilesAdapter):
            def read_text_stable_with_identity(self, path, **kwargs):
                path.rename(saved)
                path.write_text("net.ipv4.ip_forward = 0\n", encoding="utf-8")
                try:
                    return super().read_text_stable_with_identity(path, **kwargs)
                finally:
                    path.unlink()
                    saved.rename(path)

        report = collect_rp_filter_status(paths, config, RaceAdapter(), runtime_paths={})

        self.assertIn("changed during read", report.file_read_error)

    def test_rp_filter_unmanaged_read_failure_is_not_reported_as_match(self):
        paths = self._paths()
        runtime_root = Path(tempfile.mkdtemp())
        runtime_paths = self._runtime_paths(runtime_root)
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
                "RP_FILTER_MODE": "loose_scoped",
            }
        )
        apply_tuning_files(paths, config, ("forwarding_sysctl",), adapter=FakeHostFilesAdapter(), write_text=lambda path, text: path.write_text(text, encoding="utf-8"), remove_path=_remove)
        for relative, value in (("ip_forward", "1"), ("default", "0"), ("all", "0")):
            make_directory(runtime_paths[relative].parent)
            runtime_paths[relative].write_text(value + "\n", encoding="utf-8")
        for iface in ("eth0", "eth1", "eth9"):
            (runtime_paths["conf_base"] / iface).mkdir(parents=True, exist_ok=True)
        for iface in ("eth0", "eth1"):
            (runtime_paths["conf_base"] / iface / "rp_filter").write_text("2\n", encoding="utf-8")
        (runtime_paths["conf_base"] / "eth9" / "rp_filter").write_text("0\n", encoding="utf-8")

        class BrokenUnmanagedAdapter(FakeHostFilesAdapter):
            def read_text_stable_with_identity(self, path, **kwargs):
                if path == runtime_paths["conf_base"] / "eth9" / "rp_filter":
                    raise PermissionError("eth9 denied")
                return super().read_text_stable_with_identity(path, **kwargs)

        report = collect_rp_filter_status(paths, config, BrokenUnmanagedAdapter(), runtime_paths=runtime_paths)

        self.assertEqual("match", report.runtime_target_state)
        self.assertEqual("unavailable", report.runtime_unmanaged_state)
        self.assertIn("eth9", report.runtime_read_errors)
        self.assertTrue(any(result.summary_key == "doctor.rpfilter.runtime.unmanaged_unavailable" for result in rp_filter_doctor_results(report)))
        self.assertNotIn("matches the configured", format_rp_filter_status_lines(report)[-1])

    def test_rp_filter_ip_forward_read_failure_does_not_hide_target_state(self):
        paths = self._paths()
        runtime_root = Path(tempfile.mkdtemp())
        runtime_paths = self._runtime_paths(runtime_root)
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
                "RP_FILTER_MODE": "loose_scoped",
            }
        )
        apply_tuning_files(paths, config, ("forwarding_sysctl",), adapter=FakeHostFilesAdapter(), write_text=lambda path, text: path.write_text(text, encoding="utf-8"), remove_path=_remove)
        make_directory(runtime_paths["default"].parent)
        runtime_paths["default"].write_text("0\n", encoding="utf-8")
        make_directory(runtime_paths["all"].parent)
        runtime_paths["all"].write_text("0\n", encoding="utf-8")
        make_directory(runtime_paths["ip_forward"].parent)
        runtime_paths["ip_forward"].write_text("1\n", encoding="utf-8")
        for iface in ("eth0", "eth1"):
            iface_path = runtime_paths["conf_base"] / iface / "rp_filter"
            make_directory(iface_path.parent)
            iface_path.write_text("2\n", encoding="utf-8")

        class BrokenForwardingAdapter(FakeHostFilesAdapter):
            def read_text_stable_with_identity(self, path, **kwargs):
                if path == runtime_paths["ip_forward"]:
                    raise PermissionError("ip_forward denied")
                return super().read_text_stable_with_identity(path, **kwargs)

        report = collect_rp_filter_status(paths, config, BrokenForwardingAdapter(), runtime_paths=runtime_paths)

        self.assertEqual("match", report.runtime_target_state)
        self.assertEqual("coherent", report.runtime_unmanaged_state)
        self.assertIn("ip_forward", report.runtime_read_errors)

    def test_rp_filter_missing_default_or_unmanaged_interface_is_unavailable(self):
        paths = self._paths()
        runtime_root = Path(tempfile.mkdtemp())
        runtime_paths = self._runtime_paths(runtime_root)
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
                "RP_FILTER_MODE": "loose_scoped",
            }
        )
        apply_tuning_files(paths, config, ("forwarding_sysctl",), adapter=FakeHostFilesAdapter(), write_text=lambda path, text: path.write_text(text, encoding="utf-8"), remove_path=_remove)
        make_directory(runtime_paths["all"].parent)
        runtime_paths["all"].write_text("0\n", encoding="utf-8")
        for iface in ("eth0", "eth1", "eth9"):
            (runtime_paths["conf_base"] / iface).mkdir(parents=True, exist_ok=True)
        for iface in ("eth0", "eth1"):
            (runtime_paths["conf_base"] / iface / "rp_filter").write_text("2\n", encoding="utf-8")

        report = collect_rp_filter_status(paths, config, self._adapter(), runtime_paths=runtime_paths)

        self.assertEqual("match", report.runtime_target_state)
        self.assertEqual("unavailable", report.runtime_unmanaged_state)
        self.assertIn("default", report.runtime_missing_values)
        self.assertIn("eth9", report.runtime_missing_values)

    def test_rp_filter_interface_enumeration_failure_is_unavailable(self):
        paths = self._paths()
        runtime_root = Path(tempfile.mkdtemp())
        runtime_paths = self._runtime_paths(runtime_root)
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
                "RP_FILTER_MODE": "loose_scoped",
            }
        )
        apply_tuning_files(paths, config, ("forwarding_sysctl",), adapter=FakeHostFilesAdapter(), write_text=lambda path, text: path.write_text(text, encoding="utf-8"), remove_path=_remove)
        for relative, value in (("ip_forward", "1"), ("default", "0"), ("all", "0")):
            make_directory(runtime_paths[relative].parent)
            runtime_paths[relative].write_text(value + "\n", encoding="utf-8")
        for iface in ("eth0", "eth1"):
            iface_path = runtime_paths["conf_base"] / iface / "rp_filter"
            make_directory(iface_path.parent)
            iface_path.write_text("2\n", encoding="utf-8")

        with patch("pathlib.Path.iterdir", side_effect=OSError("conf enumeration denied")):
            report = collect_rp_filter_status(paths, config, self._adapter(), runtime_paths=runtime_paths)

        self.assertEqual("match", report.runtime_target_state)
        self.assertEqual("unavailable", report.runtime_unmanaged_state)
        self.assertIn("conf enumeration denied", report.runtime_interface_enumeration_error)
        self.assertTrue(any(result.summary_key == "doctor.rpfilter.runtime.unmanaged_unavailable" for result in rp_filter_doctor_results(report)))

    def test_rp_filter_runtime_sysctl_results_accept_disabled_defaults(self):
        report = RPFilterStatusReport(
            configured_mode="system",
            target_ifaces=("eth0", "eth1"),
            expected_file_content="net.ipv4.ip_forward = 1\n",
            file_present=True,
            file_matches_expected=True,
            file_mode="system",
            runtime_ip_forward="1",
            runtime_default_value="0",
            runtime_all_value="0",
            runtime_iface_values={"eth0": "0", "eth1": "0"},
            runtime_mode="custom",
            runtime_state="system",
        )
        results = rp_filter_runtime_sysctl_results(report)
        self.assertEqual(
            [
                "doctor.runtime_sysctl.ip_forward_ok",
                "doctor.runtime_sysctl.rp_all_ok",
                "doctor.runtime_sysctl.rp_default_ok",
            ],
            [result.summary_key for result in results],
        )
        self.assertTrue(all(result.level == "pass" for result in results))

    def test_conntrack_status_report_tracks_matching_runtime(self):
        paths = self._paths()
        runtime_root = Path(tempfile.mkdtemp())
        runtime_paths = self._runtime_paths(runtime_root)
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
                "CONNTRACK_MODE": "standard",
            }
        )
        apply_tuning_files(
            paths,
            config,
            ("conntrack_sysctl", "conntrack_modprobe"),
            adapter=FakeHostFilesAdapter(),
            write_text=lambda path, text: path.write_text(text, encoding="utf-8"),
            remove_path=lambda path: path.unlink() if path.exists() else None,
        )
        make_directory(runtime_paths["max"].parent)
        runtime_paths["max"].write_text("262144\n", encoding="utf-8")
        runtime_paths["buckets"].write_text("65536\n", encoding="utf-8")

        report = collect_conntrack_status(paths, config, self._adapter(), runtime_paths=runtime_paths)

        self.assertEqual("match", report.runtime_state)
        self.assertTrue(report.sysctl_matches_expected)
        self.assertTrue(report.modprobe_matches_expected)
        rendered = "\n".join(format_conntrack_status_lines(report))
        self.assertIn("Configured target: nf_conntrack_max=262144, nf_conntrack_buckets=65536", rendered)
        self.assertIn("Current runtime: nf_conntrack_max=262144, nf_conntrack_buckets=65536", rendered)
        self.assertIn("Runtime: matches runtime nf_conntrack_max=262144 for mode standard", rendered)
        self.assertTrue(any(result.level == "pass" for result in conntrack_doctor_results(report)))

    def _conntrack_host(self, mode: str, runtime_values):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        paths = SimpleNamespace(
            forwarding_sysctl=root / "90-loha-forwarding.conf",
            conntrack_sysctl=root / "90-loha-conntrack.conf",
            conntrack_modprobe=root / "loha-conntrack.conf",
        )
        runtime_paths = self._runtime_paths(root / "proc")
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "CONNTRACK_MODE": mode,
            }
        )
        apply_tuning_files(paths, config, ("conntrack_sysctl", "conntrack_modprobe"), adapter=FakeHostFilesAdapter(), write_text=lambda path, text: path.write_text(text, encoding="utf-8"), remove_path=_remove)
        for name, value in runtime_values.items():
            make_directory(runtime_paths[name].parent)
            runtime_paths[name].write_text(value + "\n", encoding="utf-8")
        return paths, runtime_paths, config

    @staticmethod
    def _doctor_rows(results):
        return [(result.level, result.summary_key, result.detail) for result in results]

    def _rp_filter_observation(self, mode, runtime_values, file_change):
        paths, runtime_paths, config = self._rp_filter_host(mode, runtime_values)
        if file_change == "remove":
            paths.forwarding_sysctl.unlink()
        elif file_change == "leftover":
            paths.forwarding_sysctl.write_text("net.ipv4.conf.eth0.rp_filter = 2\n", encoding="utf-8")
        report = collect_rp_filter_status(paths, config, self._adapter(), runtime_paths=runtime_paths)
        return self._doctor_rows(rp_filter_doctor_results(report)), describe_rp_filter_runtime(report)

    def _conntrack_observation(self, mode, runtime_values, modprobe_text):
        paths, runtime_paths, config = self._conntrack_host(mode, runtime_values)
        if modprobe_text is not None:
            paths.conntrack_modprobe.write_text(modprobe_text, encoding="utf-8")
        report = collect_conntrack_status(paths, config, self._adapter(), runtime_paths=runtime_paths)
        return self._doctor_rows(conntrack_doctor_results(report)), describe_conntrack_runtime(report)

    # (name, RP_FILTER_MODE, runtime values, change to LOHA's file after apply)
    RP_FILTER_STATES = (
        ("match_unmanaged_unavailable", "loose_scoped", {"all": "0", "eth0": "2", "eth1": "2"}, None),
        ("match_unmanaged_custom", "loose_scoped", {"all": "0", "default": "7", "eth0": "2", "eth1": "2"}, None),
        ("mismatch", "loose_scoped", {"all": "0", "default": "0", "eth0": "1", "eth1": "2"}, None),
        ("system", "system", {"all": "0", "default": "0", "eth0": "0", "eth1": "0"}, None),
        ("system_managed", "system", {"all": "0", "default": "0", "eth0": "2", "eth1": "0"}, "leftover"),
        ("no_file", "loose_scoped", {"all": "0", "default": "0", "eth0": "2", "eth1": "2"}, "remove"),
        ("runtime_unavailable", "loose_scoped", {"all": "0", "default": "0", "eth0": "2"}, None),
    )
    # (name, CONNTRACK_MODE, runtime values, replacement modprobe file text)
    CONNTRACK_STATES = (
        ("system", "system", {"max": "262144", "buckets": "65536"}, None),
        ("match", "standard", {"max": "262144", "buckets": "65536"}, None),
        (
            "component_mismatch",
            "standard",
            {"max": "262144", "buckets": "65536"},
            "options nf_conntrack hashsize=1024\n",
        ),
    )

    def test_rp_filter_doctor_results_and_runtime_text_per_state(self):
        for name, mode, runtime_values, file_change in self.RP_FILTER_STATES:
            with self.subTest(state=name):
                self.assertEqual(
                    self.RP_FILTER_EXPECTED[name],
                    self._rp_filter_observation(mode, runtime_values, file_change),
                )

    def test_conntrack_doctor_results_and_runtime_text_per_state(self):
        for name, mode, runtime_values, modprobe_text in self.CONNTRACK_STATES:
            with self.subTest(state=name):
                self.assertEqual(
                    self.CONNTRACK_EXPECTED[name],
                    self._conntrack_observation(mode, runtime_values, modprobe_text),
                )

    def test_every_conntrack_runtime_state_has_a_catalog_description(self):
        paths, runtime_paths, config = self._conntrack_host("standard", {"max": "262144", "buckets": "65536"})
        report = collect_conntrack_status(paths, config, self._adapter(), runtime_paths=runtime_paths)
        messages = load_catalog(Path(__file__).resolve().parents[1] / "locales" / "en_US.toml").messages
        for state in get_args(ConntrackRuntimeState):
            with self.subTest(state=state):
                # A key missing from the catalog raises KeyError here.
                description = describe_conntrack_runtime(
                    replace(report, runtime_state=state), translate=lambda key, _default: messages[key]
                )
                self.assertNotEqual(state, description)

    def test_status_read_propagates_exceptions_that_are_not_file_errors(self):
        paths, runtime_paths, config = self._rp_filter_host(
            "loose_scoped", {"all": "0", "default": "0", "eth0": "2", "eth1": "2"}
        )

        class BuggyAdapter(FakeHostFilesAdapter):
            def read_text_stable_with_identity(self, path, **kwargs):
                raise RuntimeError("adapter bug")

        # A bug in the adapter must surface, not be reported as an unreadable file.
        with self.assertRaisesRegex(RuntimeError, "adapter bug"):
            collect_rp_filter_status(paths, config, BuggyAdapter(), runtime_paths=runtime_paths)

    # Doctor rows (level, summary key, detail) in reporting order, then the runtime
    # description, as the status code produced them when these tables were written.
    RP_FILTER_EXPECTED = {
        "match_unmanaged_unavailable": (
            [
                ("pass", "doctor.rpfilter.config.file_match", ""),
                ("warn", "doctor.rpfilter.runtime.unmanaged_unavailable", "unavailable=default"),
            ],
            "target interface effective values match the configured rp_filter mode, but the unmanaged scope "
            "is unavailable (current=unavailable; default=unset, all=0; eth0=2(eff=2), eth1=2(eff=2))",
        ),
        "match_unmanaged_custom": (
            [
                ("pass", "doctor.rpfilter.config.file_match", ""),
                ("warn", "doctor.rpfilter.runtime.unmanaged_custom", "unmanaged=all=0, default=7"),
                ("pass", "doctor.rpfilter.runtime.coherent", "default=7, all=0; eth0=2(eff=2), eth1=2(eff=2)"),
            ],
            "target interface effective values match the configured rp_filter mode, but the unmanaged scope "
            "contains custom values (current=loose_scoped; default=7, all=0; eth0=2(eff=2), eth1=2(eff=2))",
        ),
        "mismatch": (
            [
                ("pass", "doctor.rpfilter.config.file_match", ""),
                ("warn", "doctor.rpfilter.runtime.mismatch", "configured=loose_scoped current=custom"),
            ],
            "does not match the configured rp_filter mode (current=custom; default=0, all=0; eth0=1(eff=1), "
            "eth1=2(eff=2))",
        ),
        "system": (
            [
                ("pass", "doctor.rpfilter.config.system_coherent", ""),
                ("pass", "doctor.rpfilter.runtime.coherent", "default=0, all=0; eth0=0(eff=0), eth1=0(eff=0)"),
            ],
            "system mode is configured and runtime rp_filter is not LOHA-managed (current=system; default=0, "
            "all=0; eth0=0(eff=0), eth1=0(eff=0))",
        ),
        "system_managed": (
            [
                ("warn", "doctor.rpfilter.config.system_still_managed", "detected_file_mode=loose_scoped"),
                ("warn", "doctor.rpfilter.runtime.system_managed", "current=custom"),
            ],
            "configured as system, but runtime rp_filter is still LOHA-managed (current=custom; default=0, "
            "all=0; eth0=2(eff=2), eth1=0(eff=0))",
        ),
        "no_file": (
            [
                ("warn", "doctor.rpfilter.config.file_missing", ""),
                ("warn", "doctor.rpfilter.runtime.no_file", ""),
            ],
            "configured mode cannot be enforced because the LOHA-managed sysctl file is missing "
            "(current=loose_scoped; default=0, all=0; eth0=2(eff=2), eth1=2(eff=2))",
        ),
        "runtime_unavailable": (
            [
                ("pass", "doctor.rpfilter.config.file_match", ""),
                ("warn", "doctor.rpfilter.runtime.unavailable", "target_effective=eth0=2, eth1=N/A"),
            ],
            "target interface effective rp_filter values are unavailable (current=unavailable; default=0, "
            "all=0; eth0=2(eff=2), eth1=unset(eff=N/A))",
        ),
    }
    CONNTRACK_EXPECTED = {
        "system": (
            [
                ("pass", "doctor.conntrack.config.system_coherent", ""),
            ],
            "system mode; LOHA does not manage conntrack",
        ),
        "match": (
            [
                ("pass", "doctor.conntrack.config.files_present", ""),
                ("pass", "doctor.conntrack.runtime.match", "nf_conntrack_max=262144 nf_conntrack_buckets=65536"),
            ],
            "matches runtime nf_conntrack_max=262144 for mode standard",
        ),
        "component_mismatch": (
            [
                ("warn", "doctor.conntrack.config.files_mismatch", ""),
                ("pass", "doctor.conntrack.runtime.match", "nf_conntrack_max=262144 nf_conntrack_buckets=65536"),
            ],
            "configured as standard, but the LOHA-managed conntrack tuning files differ from the configured target; "
            "run `loha reload` to rewrite them",
        ),
    }


if __name__ == "__main__":
    unittest.main()
