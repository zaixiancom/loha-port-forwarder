import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from loha.cli_state import _preview_config_side_effect_artifacts
from loha.config import normalize_mapping, render_canonical_text
from loha.exceptions import ApplyError
from loha.i18n import build_runtime_i18n, resolve_locale_directory, runtime_template
from loha.models import Paths
from nft_fixtures import FakeHostFilesAdapter
from loha.system_apply import sync_system_features
from loha.sysctl_readback import verify_managed_sysctl_values
from loha.conntrack_status import collect_conntrack_status, conntrack_doctor_results
from loha.rp_filter_status import (
    collect_rp_filter_status,
    format_rp_filter_status_lines,
    rp_filter_doctor_results,
)
from loha.system_features import (
    apply_tuning_files,
    parse_sysctl_key_name,
    render_forwarding_sysctl_content,
)
from saved_state import commit_saved, holding
from runtime_helpers import make_directory


class TuningPaths(Paths):
    @property
    def forwarding_sysctl(self):
        return self.etc_dir.parent / "sysctl.d/90-loha-forwarding.conf"

    @property
    def conntrack_sysctl(self):
        return self.etc_dir.parent / "sysctl.d/90-loha-conntrack.conf"

    @property
    def conntrack_modprobe(self):
        return self.etc_dir.parent / "modprobe.d/loha-conntrack.conf"


class PolicyAdapter(FakeHostFilesAdapter):
    def __init__(self):
        self.run_calls = []
        self.reads = []

    def command_exists(self, name):
        return name == "sysctl"

    def run(self, argv, *, input_text="", check=True):
        self.run_calls.append(tuple(argv))
        return subprocess.CompletedProcess(argv, 0, "", "")

    def read_sysctl_value(self, key):
        self.reads.append(key)
        return {
            "net.ipv4.ip_forward": "1",
            "net.ipv4.conf.all.rp_filter": "0",
            "net.ipv4.conf.eth0.rp_filter": "2",
            "net.ipv4.conf.eth1.rp_filter": "2",
            "net.ipv4.conf.eth2.rp_filter": "2",
            "net/ipv4/conf/eth1.100/rp_filter": "2",
        }.get(key)


def _config(**updates):
    values = {
        "EXTERNAL_IFS": "eth0",
        "LISTEN_IPS": "203.0.113.10",
        "DEFAULT_SNAT_IP": "203.0.113.10",
        "LAN_IFS": "eth1",
        "LAN_NETS": "192.168.10.0/24",
        "RP_FILTER_MODE": "loose_scoped",
        "CONNTRACK_MODE": "system",
    }
    values.update(updates)
    return normalize_mapping(values)


class SysctlConsumerTests(unittest.TestCase):
    def test_cli_preview_includes_sysctl_policy_change_for_vlan_interface(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = TuningPaths(owner_uid=os.getuid(), etc_dir=root / "etc", run_dir=root / "run")
            original = _config()
            apply_tuning_files(
                paths,
                original,
                ("forwarding_sysctl",),
                adapter=FakeHostFilesAdapter(),
                write_text=lambda path, text: _write(path, text),
                remove_path=lambda path: path.unlink(missing_ok=True),
            )

            updated = _config(LAN_IFS="eth1.100")
            artifacts, actions, sync = _preview_config_side_effect_artifacts(
                paths,
                updated,
                changed_keys={"LAN_IFS"},
                adapter=PolicyAdapter(),
            )

            forwarding = artifacts["forwarding_sysctl"]
            self.assertTrue(forwarding["would_change"])
            self.assertIn("net/ipv4/conf/eth1.100/rp_filter = 2", forwarding["content"])
            self.assertTrue(sync)
            self.assertFalse(actions["sysctl_system"])

    def test_external_interface_change_updates_preview_and_execution(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = TuningPaths(owner_uid=os.getuid(), etc_dir=root / "etc", run_dir=root / "run")
            original = _config()
            commit_saved(
                paths,
                config_text=render_canonical_text(original),
                rules_text="",
                source="test",
                reason="sysctl-consumer-primary-before",
                capture_history=False,
            )
            _write(paths.forwarding_sysctl, render_forwarding_sysctl_content(original))
            updated = _config(EXTERNAL_IFS="eth2")
            commit_saved(
                paths,
                config_text=render_canonical_text(updated),
                rules_text="",
                source="test",
                reason="sysctl-consumer-primary-interface",
                capture_history=False,
            )

            preview, actions, sync = _preview_config_side_effect_artifacts(
                paths,
                updated,
                changed_keys={"EXTERNAL_IFS"},
                adapter=PolicyAdapter(),
            )
            self.assertTrue(sync)
            self.assertFalse(actions["sysctl_system"])
            self.assertIn(
                "net.ipv4.conf.eth2.rp_filter = 2",
                preview["forwarding_sysctl"]["content"],
            )

            adapter = PolicyAdapter()
            holding(paths, lambda lock: sync_system_features(lock,
                updated,
                changed_keys={"EXTERNAL_IFS"},
                adapter=adapter,
                write_text=lambda path, text: _write(path, text),
                remove_path=lambda path: path.unlink(missing_ok=True),
            ))

            self.assertEqual(
                preview["forwarding_sysctl"]["content"],
                paths.forwarding_sysctl.read_text(encoding="utf-8"),
            )
            self.assertIn("net.ipv4.conf.eth2.rp_filter", adapter.reads)

    def test_installer_feature_writer_uses_the_same_vlan_policy_payload(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = TuningPaths(owner_uid=os.getuid(), etc_dir=root / "etc", run_dir=root / "run")
            config = _config(LAN_IFS="eth1.100")

            apply_tuning_files(
                paths,
                config,
                ("forwarding_sysctl", "conntrack_sysctl", "conntrack_modprobe"),
                adapter=FakeHostFilesAdapter(),
                write_text=lambda path, text: _write(path, text),
                remove_path=lambda path: path.unlink(missing_ok=True),
            )

            content = paths.forwarding_sysctl.read_text(encoding="utf-8")
            self.assertIn("net/ipv4/conf/eth1.100/rp_filter = 2", content)
            self.assertNotIn("net.ipv4.conf.eth1.100.rp_filter", content)

    def test_execution_applies_same_vlan_target_when_only_interface_policy_changes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = TuningPaths(owner_uid=os.getuid(), etc_dir=root / "etc", run_dir=root / "run")
            original = _config()
            commit_saved(
                paths,
                config_text=render_canonical_text(original),
                rules_text="",
                source="test",
                reason="sysctl-consumer-before",
                capture_history=False,
            )
            _write(
                paths.forwarding_sysctl,
                render_forwarding_sysctl_content(original),
            )
            updated = _config(LAN_IFS="eth1.100")
            commit_saved(
                paths,
                config_text=render_canonical_text(updated),
                rules_text="",
                source="test",
                reason="sysctl-consumer-vlan-interface",
                capture_history=False,
            )
            preview, actions, sync = _preview_config_side_effect_artifacts(
                paths,
                updated,
                changed_keys={"LAN_IFS"},
                adapter=PolicyAdapter(),
            )
            self.assertTrue(sync)
            self.assertFalse(actions["sysctl_system"])
            adapter = PolicyAdapter()

            holding(paths, lambda lock: sync_system_features(lock,
                updated,
                changed_keys={"LAN_IFS"},
                adapter=adapter,
                write_text=lambda path, text: _write(path, text),
                remove_path=lambda path: path.unlink(missing_ok=True),
            ))

            payload = paths.forwarding_sysctl.read_text(encoding="utf-8")
            self.assertEqual(preview["forwarding_sysctl"]["content"], payload)
            self.assertIn("net/ipv4/conf/eth1.100/rp_filter = 2", payload)
            self.assertEqual([("sysctl", "-p", str(paths.forwarding_sysctl))], adapter.run_calls)
            self.assertIn("net/ipv4/conf/eth1.100/rp_filter", adapter.reads)

    def test_switching_to_system_mode_removes_the_forwarding_file_and_leaves_forwarding_alone(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = TuningPaths(owner_uid=os.getuid(), etc_dir=root / "etc", run_dir=root / "run")
            original = _config()
            commit_saved(
                paths, config_text=render_canonical_text(original), rules_text="",
                source="test", reason="before", capture_history=False,
            )
            _write(paths.forwarding_sysctl, render_forwarding_sysctl_content(original))
            updated = _config(RP_FILTER_MODE="system")
            commit_saved(
                paths, config_text=render_canonical_text(updated), rules_text="",
                source="test", reason="system", capture_history=False,
            )
            removed = []
            adapter = PolicyAdapter()

            holding(paths, lambda lock: sync_system_features(lock,
                updated,
                changed_keys={"RP_FILTER_MODE"},
                adapter=adapter,
                write_text=lambda path, text: _write(path, text),
                remove_path=lambda path: (removed.append(path), path.unlink(missing_ok=True)),
            ))

            self.assertEqual([paths.forwarding_sysctl], removed)
            self.assertFalse(paths.forwarding_sysctl.exists())
            # Forwarding is the loader's, after the rules verify: not read or set here.
            # Removing the file hands its keys back to the host's configuration.
            self.assertEqual([("sysctl", "-e", "--system")], adapter.run_calls)
            self.assertNotIn("net.ipv4.ip_forward", adapter.reads)

    def test_failed_interface_target_readback_fails_and_a_retry_succeeds(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = TuningPaths(owner_uid=os.getuid(), etc_dir=root / "etc", run_dir=root / "run")
            original = _config()
            commit_saved(
                paths,
                config_text=render_canonical_text(original),
                rules_text="",
                source="test",
                reason="sysctl-consumer-before-unknown",
                capture_history=False,
            )
            updated = _config(LAN_IFS="eth1.100")
            commit_saved(
                paths,
                config_text=render_canonical_text(updated),
                rules_text="",
                source="test",
                reason="sysctl-consumer-unknown-target",
                capture_history=False,
            )

            class UnknownVlanAdapter(PolicyAdapter):
                def read_sysctl_value(self, key):
                    if key == "net/ipv4/conf/eth1.100/rp_filter":
                        self.reads.append(key)
                        return None
                    return super().read_sysctl_value(key)

            adapter = UnknownVlanAdapter()
            with self.assertRaisesRegex(ApplyError, "unknown"):
                holding(paths, lambda lock: sync_system_features(lock,
                    updated,
                    changed_keys={"LAN_IFS"},
                    adapter=adapter,
                    write_text=lambda path, text: _write(path, text),
                    remove_path=lambda path: path.unlink(missing_ok=True),
                ))

            retry_adapter = PolicyAdapter()
            holding(paths, lambda lock: sync_system_features(lock,
                updated,
                changed_keys={"LAN_IFS"},
                adapter=retry_adapter,
                write_text=lambda path, text: _write(path, text),
                remove_path=lambda path: path.unlink(missing_ok=True),
            ))
            self.assertIn("net/ipv4/conf/eth1.100/rp_filter", retry_adapter.reads)

    def test_sysctl_dotted_and_slash_names_follow_first_separator_rule(self):
        target = ("net", "ipv4", "conf", "eth1.100", "rp_filter")
        self.assertEqual(target, parse_sysctl_key_name("net/ipv4/conf/eth1.100/rp_filter"))
        self.assertEqual(target, parse_sysctl_key_name("net.ipv4.conf.eth1/100.rp_filter"))
        self.assertNotEqual(target, parse_sysctl_key_name("net.ipv4.conf.eth1.100.rp_filter"))

    def test_managed_verification_rejects_mismatch_without_interface_detail(self):
        config = _config()
        adapter = PolicyAdapter()
        with patch(
            "loha.sysctl_readback.evaluate_rp_filter_policy",
            return_value=("mismatch", {}),
        ):
            with self.assertRaisesRegex(ApplyError, "mismatch"):
                verify_managed_sysctl_values(adapter, config)

    def test_managed_verification_rejects_mismatch_without_owned_interface_targets(self):
        config = _config(RP_FILTER_MODE="system")
        adapter = PolicyAdapter()
        with patch(
            "loha.sysctl_readback.evaluate_rp_filter_policy",
            return_value=("mismatch", {}),
        ):
            with self.assertRaisesRegex(ApplyError, "mismatch"):
                verify_managed_sysctl_values(adapter, config)

    def test_doctor_reports_effective_mismatch_and_unknown_without_policy_pass(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = TuningPaths(owner_uid=os.getuid(), etc_dir=root / "etc", run_dir=root / "run")
            config = _config(LAN_IFS="eth1.100")
            apply_tuning_files(
                paths,
                config,
                ("forwarding_sysctl",),
                adapter=FakeHostFilesAdapter(),
                write_text=lambda path, text: _write(path, text),
                remove_path=lambda path: path.unlink(missing_ok=True),
            )
            runtime_root = root / "proc/sys"
            conf_base = runtime_root / "net/ipv4/conf"
            runtime_paths = {
                "ip_forward": runtime_root / "net/ipv4/ip_forward",
                "conf_base": conf_base,
                "default": conf_base / "default/rp_filter",
                "all": conf_base / "all/rp_filter",
            }
            _write(runtime_paths["ip_forward"], "1\n")
            _write(runtime_paths["default"], "0\n")
            _write(runtime_paths["all"], "0\n")
            for iface in ("eth0", "eth1.100"):
                _write(conf_base / iface / "rp_filter", "1\n")

            mismatch = collect_rp_filter_status(
                paths, config, FakeHostFilesAdapter(), runtime_paths=runtime_paths
            )
            mismatch_results = rp_filter_doctor_results(mismatch)
            self.assertEqual("mismatch", mismatch.runtime_target_state)
            self.assertTrue(any(item.summary_key == "doctor.rpfilter.runtime.mismatch" for item in mismatch_results))
            self.assertFalse(any(item.summary_key == "doctor.rpfilter.runtime.coherent" and item.level == "pass"
                                 for item in mismatch_results))
            self.assertIn("eth1.100=1", "\n".join(format_rp_filter_status_lines(mismatch)))

            runtime_paths["all"].unlink()
            unknown = collect_rp_filter_status(
                paths, config, FakeHostFilesAdapter(), runtime_paths=runtime_paths
            )
            unknown_results = rp_filter_doctor_results(unknown)
            self.assertEqual("unavailable", unknown.runtime_target_state)
            self.assertFalse(any(item.level == "pass" and "runtime.coherent" in item.summary_key
                                 for item in unknown_results))

    def test_missing_conntrack_bucket_is_unknown_not_a_doctor_pass(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = TuningPaths(owner_uid=os.getuid(), etc_dir=root / "etc", run_dir=root / "run")
            config = _config(CONNTRACK_MODE="standard")
            apply_tuning_files(
                paths,
                config,
                ("conntrack_sysctl", "conntrack_modprobe"),
                adapter=FakeHostFilesAdapter(),
                write_text=lambda path, text: _write(path, text),
                remove_path=lambda path: path.unlink(missing_ok=True),
            )
            runtime_root = root / "proc/sys/net/netfilter"
            max_path = runtime_root / "nf_conntrack_max"
            buckets_path = runtime_root / "nf_conntrack_buckets"
            _write(max_path, "262144\n")

            report = collect_conntrack_status(
                paths,
                config,
                FakeHostFilesAdapter(),
                runtime_paths={"max": max_path, "buckets": buckets_path},
            )
            results = conntrack_doctor_results(report)

            self.assertEqual("runtime_unavailable", report.runtime_state)
            self.assertIn("buckets", report.runtime_read_errors)
            self.assertFalse(any(item.level == "pass" and item.summary_key == "doctor.conntrack.runtime.match"
                                 for item in results))
            unavailable = next(
                item for item in results
                if item.summary_key == "doctor.conntrack.runtime.unavailable"
            )
            self.assertIn("nf_conntrack_buckets", unavailable.detail)
            # Each language names the value that could not be read, not nf_conntrack_max.
            self.assertEqual(
                ("Conntrack runtime check: unable to read nf_conntrack_buckets",
                 "Conntrack 运行检查：无法读取 nf_conntrack_buckets"),
                _localized_summaries(unavailable),
            )

    def test_non_ascii_digits_read_back_from_the_kernel_are_not_numbers(self):
        cases = (
            ("max", "\u00b2\n", "262144\n", "nf_conntrack_max is not numeric", "nf_conntrack_max 不是数字"),
            ("buckets", "262144\n", "\u0666\u0665\u0665\u0663\u0666\n", "nf_conntrack_buckets is not numeric",
             "nf_conntrack_buckets 不是数字"),
        )
        for label, max_text, buckets_text, summary, summary_zh in cases:
            with self.subTest(label), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                paths = TuningPaths(owner_uid=os.getuid(), etc_dir=root / "etc", run_dir=root / "run")
                config = _config(CONNTRACK_MODE="standard")
                apply_tuning_files(
                    paths,
                    config,
                    ("conntrack_sysctl", "conntrack_modprobe"),
                    adapter=FakeHostFilesAdapter(),
                    write_text=lambda path, text: _write(path, text),
                    remove_path=lambda path: path.unlink(missing_ok=True),
                )
                runtime_root = root / "proc/sys/net/netfilter"
                _write(runtime_root / "nf_conntrack_max", max_text)
                _write(runtime_root / "nf_conntrack_buckets", buckets_text)
                report = collect_conntrack_status(
                    paths,
                    config,
                    FakeHostFilesAdapter(),
                    runtime_paths={"max": runtime_root / "nf_conntrack_max", "buckets": runtime_root / "nf_conntrack_buckets"},
                )
                self.assertEqual("runtime_unavailable", report.runtime_state)
                results = conntrack_doctor_results(report)
                self.assertTrue(any(summary in item.summary for item in results), results)
                localized = [_localized_summaries(item) for item in results]
                self.assertTrue(any(summary in en and summary_zh in zh for en, zh in localized), localized)
                self.assertFalse(any(item.level == "pass" and "runtime" in item.summary_key for item in results))


def _localized_summaries(result):
    """The summary of ``result`` as the en_US and the zh_CN catalogs render it."""
    summaries = []
    for locale in ("en_US", "zh_CN"):
        runtime = build_runtime_i18n(resolve_locale_directory(), requested_locale=locale)
        summaries.append(result.render_summary(lambda key, default: runtime_template(runtime, key, default)))
    return tuple(summaries)


def _write(path: Path, text: str):
    make_directory(path.parent)
    path.write_text(text, encoding="utf-8")


if __name__ == "__main__":
    unittest.main()
