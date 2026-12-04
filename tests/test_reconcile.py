import io
import json
import subprocess
from pathlib import Path
import unittest
from unittest.mock import patch

from loha import cli_service
from loha.loader import LoaderService
from loha.control_tx import inspect_control_plane_status
from loha.doctor import run_doctor
from loha.doctor_runtime import capability_doctor_results
from loha.exceptions import ApplyError, CapabilityMissing, ControlStateError, HistoryError, RulesValidationError
from loha.config import normalize_mapping, render_canonical_text
from loha.rollback import rollback_snapshot
from loha.system_apply import (
    verify_conntrack_shrink_safety,
)
import test_system_apply
from test_system_apply import FailingSysctlAdapter
from runtime_helpers import RuntimeAdapter, applies_sysctl
from loha.nft_semantics import load_nft_drift_record, nft_drift_hash, parse_nft_table_document
from loha.nft_semantics import text_sha256
from loha.render import render_desired
from loha.runtime_binding import C9_REMEDY
from loha.secure_fs import with_marker
from saved_state import commit_saved, holding, read_saved_state
from nft_fixtures import foreign_forward_accept_rule, nft_table_document, with_rule_expressions


class ReconcileTests(unittest.TestCase):
    setUp = test_system_apply.SystemApplyTests.setUp

    def _commit_tuning(self, **modes):
        config = normalize_mapping({**read_saved_state(self.paths).config.as_dict(), **modes})
        commit_saved(self.paths, config_text=render_canonical_text(config), rules_text="",
                             source="test", reason="tuning", capture_history=False)

    @staticmethod
    def _sysctl_loads(adapter):
        return [call for call in adapter.run_calls if applies_sysctl(call)]

    @staticmethod
    def _with_foreign_forward_accept_rule(document: str) -> str:
        drifted = json.loads(document)
        drifted["nftables"].append(foreign_forward_accept_rule(handle=99))
        return json.dumps(drifted)

    def test_reconcile_loads_the_whole_table_before_the_listen_address_is_up(self):
        adapter = RuntimeAdapter(self.paths)
        adapter.iface_ips = {}
        status, detail = adapter.loader_exit("reconcile")
        self.assertEqual(0, status)
        self.assertEqual(
            "WARNING: LISTEN_IPS not on this host yet: 203.0.113.10; "
            "their mappings are not used until the address is added to this host, then they forward without a reload",
            detail,
        )
        # The protection rules are in place, so forwarding goes on without waiting.
        self.assertEqual("1", adapter.read_sysctl_value("net.ipv4.ip_forward"))
        self.assertEqual("synced", inspect_control_plane_status(self.paths, adapter=adapter).sync_status)

        adapter.iface_ips = {"eth0": ("203.0.113.10",)}
        self.assertEqual((0, ""), adapter.loader_exit("reconcile"))

    def test_reconcile_writes_the_tuning_files_the_configuration_implies_and_removes_the_rest(self):
        config = normalize_mapping({**read_saved_state(self.paths).config.as_dict(), "RP_FILTER_MODE": "system",
                                    "CONNTRACK_MODE": "custom", "CONNTRACK_TARGET_MAX": "500000"})
        commit_saved(self.paths, config_text=render_canonical_text(config), rules_text="",
                             source="test", reason="tuning", capture_history=False)
        self.paths.etc_dir.chmod(0o755)
        self.paths.forwarding_sysctl.write_text(with_marker("net.ipv4.conf.eth0.rp_filter = 2\n"), encoding="utf-8")

        self.assertEqual((0, ""), RuntimeAdapter(self.paths).loader_exit("reconcile"))

        self.assertIn("nf_conntrack_max = 500000", self.paths.conntrack_sysctl.read_text(encoding="utf-8"))
        self.assertFalse(self.paths.forwarding_sysctl.exists())

    def test_deterministic_reconcile_failure_exits_one(self):
        self._commit_tuning(RP_FILTER_MODE="loose_scoped")
        adapter = RuntimeAdapter(self.paths)
        adapter.fail_sysctl = True
        status, detail = adapter.loader_exit("reconcile")
        self.assertEqual(1, status)
        self.assertIn("sysctl failed", detail)
        self.assertEqual("0", adapter.read_sysctl_value("net.ipv4.ip_forward"))

    def test_forwarding_is_turned_on_only_after_the_rules_verify(self):
        events = []

        class OrderedAdapter(RuntimeAdapter):
            def nft_apply_with_evidence(self, ruleset, *, timeout_seconds=30.0):
                events.append("nft apply")
                return super().nft_apply_with_evidence(ruleset, timeout_seconds=timeout_seconds)

            def nft_table_listing(self, family, table, *, timeout_seconds=10.0):
                events.append("nft readback")
                return super().nft_table_listing(family, table, timeout_seconds=timeout_seconds)

            def run(self, argv, **kwargs):
                if list(argv[:2]) == ["sysctl", "-w"]:
                    events.append(" ".join(argv))
                return super().run(argv, **kwargs)

            def read_sysctl_value(self, key, *, timeout_seconds=None):
                if key == "net.ipv4.ip_forward":
                    events.append("forwarding readback")
                return super().read_sysctl_value(key, timeout_seconds=timeout_seconds)

        cli_service._apply_desired_runtime(self.paths, adapter=OrderedAdapter(self.paths))
        first_write = events.index("sysctl -w net.ipv4.ip_forward=1")
        # Applied, read back and verified first; then forwarding, then its readback.
        self.assertEqual(["nft apply", "nft readback"], [e for e in events[:first_write] if e.startswith("nft")])
        self.assertNotIn("forwarding readback", events[:first_write])
        self.assertEqual("forwarding readback", events[first_write + 1])

    def test_a_refused_forwarding_write_leaves_the_runtime_unsynced(self):
        class RefusingSysctlAdapter(RuntimeAdapter):
            def run(self, argv, **kwargs):
                if list(argv[:2]) == ["sysctl", "-w"]:
                    self.run_calls.append(tuple(argv))
                    return subprocess.CompletedProcess(argv, 1, "", "sysctl: permission denied")
                return super().run(argv, **kwargs)

        adapter = RefusingSysctlAdapter(self.paths)
        with self.assertRaisesRegex(ApplyError, "sysctl: permission denied"):
            cli_service._apply_desired_runtime(self.paths, adapter=adapter)
        self.assertEqual("0", adapter.read_sysctl_value("net.ipv4.ip_forward"))
        self.assertFalse(self.paths.nft_drift_file.exists())

    def test_reload_turns_forwarding_back_on_after_a_host_file_turns_it_off(self):
        seen_before_write = []

        class ConflictingHostAdapter(RuntimeAdapter):
            # Another sysctl file declares ip_forward = 0: `sysctl -e --system` applies it.
            def run(self, argv, **kwargs):
                result = super().run(argv, **kwargs)
                if tuple(argv) == ("sysctl", "-e", "--system"):
                    self.values["net.ipv4.ip_forward"] = "0"
                return result

            def nft_apply_with_evidence(self, ruleset, *, timeout_seconds=30.0):
                seen_before_write.append(self.read_sysctl_value("net.ipv4.ip_forward"))
                return super().nft_apply_with_evidence(ruleset, timeout_seconds=timeout_seconds)

        # Returning rp_filter to system removes LOHA's file, which reloads the host's configuration.
        self.paths.etc_dir.chmod(0o755)
        self.paths.forwarding_sysctl.write_text(with_marker("net.ipv4.conf.eth0.rp_filter = 2\n"), encoding="utf-8")
        adapter = ConflictingHostAdapter(self.paths)
        adapter.values["net.ipv4.ip_forward"] = "1"
        cli_service._apply_desired_runtime(self.paths, adapter=adapter)
        self.assertEqual([("sysctl", "-e", "--system")], self._sysctl_loads(adapter))
        self.assertEqual(["0"], seen_before_write)
        self.assertEqual("1", adapter.read_sysctl_value("net.ipv4.ip_forward"))
        self.assertEqual("synced", inspect_control_plane_status(self.paths, adapter=adapter).sync_status)

    def test_rules_that_fail_to_load_leave_forwarding_off(self):
        class RejectingNftAdapter(RuntimeAdapter):
            def nft_apply_with_evidence(self, ruleset, *, timeout_seconds=30.0):
                raise ApplyError("nft rejected the table")

        adapter = RejectingNftAdapter(self.paths)
        with self.assertRaisesRegex(ApplyError, "nft rejected the table"):
            cli_service._apply_desired_runtime(self.paths, adapter=adapter)
        self.assertEqual("0", adapter.read_sysctl_value("net.ipv4.ip_forward"))
        self.assertFalse(self.paths.nft_drift_file.exists())

    def test_reload_failure_keeps_the_saved_state_and_a_retry_reruns_every_effect(self):
        adapter = RuntimeAdapter(self.paths)
        original = self.paths.loha_conf.read_bytes()
        adapter.fail_reload = True
        with self.assertRaises(RuntimeError):
            cli_service._apply_desired_runtime(self.paths, adapter=adapter)
        self.assertEqual(original, self.paths.loha_conf.read_bytes())
        self.assertEqual("unsynced", inspect_control_plane_status(self.paths, adapter=adapter).sync_status)
        adapter.fail_reload = False
        cli_service._apply_desired_runtime(self.paths, adapter=adapter)
        self.assertEqual("synced", inspect_control_plane_status(self.paths, adapter=adapter).sync_status)
        cli_service._apply_desired_runtime(self.paths, adapter=adapter)
        self.assertEqual("synced", inspect_control_plane_status(self.paths, adapter=adapter).sync_status)

    def test_reconcile_rebuilds_non_map_nft_structure(self):
        class StructuredRuntimeAdapter(RuntimeAdapter):
            @staticmethod
            def full_table():
                return {
                    "chains": {
                        "forward": [
                            {
                                "expr": [
                                    {"match": {"left": {"ct": {"key": "state"}}, "op": "in", "right": "invalid"}},
                                    {"drop": None},
                                ]
                            }
                        ],
                        "port_forwarding": [
                            {"expr": [{"dnat": {"family": "ip", "addr": {"map": {"key": "dnat_rules", "data": "@dnat_rules"}}}}]}
                        ],
                    },
                    "maps": {"dnat_rules": {"elements": []}},
                }

            def __init__(self, paths):
                super().__init__(paths)
                self.live_table = self.full_table()

            def nft_apply(self, ruleset, *, check_only=False):
                super().nft_apply(ruleset, check_only=check_only)
                if not check_only and "table ip loha_port_forwarder {" in ruleset:
                    self.live_table = self.full_table()

        adapter = StructuredRuntimeAdapter(self.paths)
        service = LoaderService(self.paths, adapter)
        service.reconcile()
        expected_forward_rules = tuple(adapter.live_table["chains"]["forward"])
        adapter.live_table["chains"]["forward"].append(
            {
                "expr": [
                    {"match": {"left": {"meta": {"key": "iifname"}}, "op": "==", "right": "foreign0"}},
                    {"drop": None},
                ]
            }
        )

        service.reconcile()

        self.assertEqual(expected_forward_rules, tuple(adapter.live_table["chains"]["forward"]))
        self.assertEqual("synced", inspect_control_plane_status(self.paths, adapter=adapter).sync_status)

    def test_systemctl_reload_repairs_live_non_map_rule_drift(self):
        adapter = RuntimeAdapter(self.paths)
        cli_service._apply_desired_runtime(self.paths, adapter=adapter)
        expected = parse_nft_table_document(
            adapter.nft_table_listing("ip", "loha_port_forwarder"),
            "ip",
            "loha_port_forwarder",
        )
        adapter.live_nft_document = self._with_foreign_forward_accept_rule(adapter.live_nft_document)
        self.assertNotEqual(
            expected,
            parse_nft_table_document(adapter.live_nft_document, "ip", "loha_port_forwarder"),
        )

        cli_service._apply_desired_runtime(self.paths, adapter=adapter)

        self.assertEqual(("reload", self.paths.service_unit.name), adapter.systemctl_calls[-1])
        self.assertEqual(
            expected,
            parse_nft_table_document(adapter.nft_table_listing("ip", "loha_port_forwarder"), "ip", "loha_port_forwarder"),
        )
        self.assertEqual("synced", inspect_control_plane_status(self.paths, adapter=adapter).sync_status)

    def test_inactive_start_uses_full_loader_entry(self):
        adapter = RuntimeAdapter(self.paths)
        adapter.active = False

        result = cli_service._service_start_result(self.paths, adapter=adapter)

        self.assertTrue(result["changed"])
        self.assertTrue(adapter.active)
        self.assertEqual([("start", self.paths.service_unit.name)], adapter.systemctl_calls)
        self.assertEqual("synced", result["sync_status"])
        self.assertTrue(self.paths.nft_drift_file.exists())

    def test_active_start_rejects_live_nft_semantic_drift(self):
        adapter = RuntimeAdapter(self.paths)
        cli_service._apply_desired_runtime(self.paths, adapter=adapter)
        systemctl_calls = list(adapter.systemctl_calls)
        adapter.live_nft_document = self._with_foreign_forward_accept_rule(adapter.live_nft_document)

        with self.assertRaises(ApplyError):
            cli_service._service_start_result(self.paths, adapter=adapter)

        self.assertEqual(systemctl_calls, adapter.systemctl_calls)
        self.assertTrue(adapter.active)

    def test_a_start_after_the_live_rules_changed_fails_as_drift(self):
        adapter = RuntimeAdapter(self.paths)
        adapter.active = False
        result = cli_service._service_start_result(self.paths, adapter=adapter)
        self.assertEqual(("synced", ""), (result["sync_status"], result["sync_reason"]))

        # Same structure, other expressions: the recorded hash no longer holds (exit 5).
        adapter.live_nft_document = with_rule_expressions(adapter.live_nft_document, [{"accept": None}])
        with self.assertRaisesRegex(ApplyError, "runtime synchronization is not verified"):
            cli_service._service_start_result(self.paths, adapter=adapter)
        self.assertEqual("nft_drift", inspect_control_plane_status(self.paths, adapter=adapter).sync_reason)

    def test_a_refused_commit_names_the_missing_capability_and_doctor_reports_it(self):
        # Only C9 on the normal path; after nft refuses, probe and record.
        class RefusingNft(RuntimeAdapter):
            refuse_commit = True

            def nft_apply_with_evidence(self, ruleset, *, timeout_seconds=30.0):
                if self.refuse_commit:
                    raise ApplyError("Error: syntax error, unexpected ct")
                return super().nft_apply_with_evidence(ruleset, timeout_seconds=timeout_seconds)

        adapter = RefusingNft(self.paths)
        adapter.nft_probe.refuse = "ct original"

        with self.assertRaisesRegex(CapabilityMissing, r"^capability_missing: C2, C3 .*unexpected ct") as caught:
            LoaderService(self.paths, adapter).reconcile()
        self.assertEqual(("C2", "C3"), caught.exception.missing)
        self.assertFalse(self.paths.nft_drift_file.exists())
        failed = {r.summary_key: r for r in capability_doctor_results(self.paths, adapter)}
        self.assertEqual("fail", failed["doctor.capability.missing"].level)
        self.assertEqual("C2, C3", failed["doctor.capability.missing"].values["items"])
        self.assertEqual(set(), adapter.nft_probe.tables)

        # The same refusal on a system the probe finds complete keeps nft's own error.
        adapter.nft_probe.refuse = None
        with self.assertRaises(ApplyError) as caught:
            LoaderService(self.paths, adapter).reconcile()
        self.assertNotIsInstance(caught.exception, CapabilityMissing)
        self.assertFalse(self.paths.capability_diagnosis_file.exists())

        # A commit nft accepts probes C9 alone, and leaves no diagnosis.
        adapter.refuse_commit = False
        probes = len(adapter.nft_probe.loaded)
        LoaderService(self.paths, adapter).reconcile()
        self.assertEqual(probes + 1, len(adapter.nft_probe.loaded))
        self.assertIn("fib daddr type local accept", adapter.nft_probe.loaded[-1])
        self.assertFalse(self.paths.capability_diagnosis_file.exists())
        self.assertIn("doctor.capability.none", {r.summary_key for r in capability_doctor_results(self.paths, adapter)})

    def test_without_c9_the_fixed_mode_loads_entries_that_map_every_address_and_says_so(self):
        checked = "ip daddr @listen_ips fib daddr type local jump port_forwarding"
        unchecked = "ip daddr @listen_ips jump port_forwarding"
        adapter = RuntimeAdapter(self.paths)
        adapter.nft_probe.refuse = "fib daddr"
        status, detail = adapter.loader_exit("reconcile")
        self.assertEqual(0, status)
        # For the journal: the table is loaded, and the warning names what it cannot check.
        self.assertEqual(
            "WARNING: this system lacks C9, the nftables fib match, so LOHA cannot check that LISTEN_IPS are this "
            "host's addresses: traffic from internal clients and this host to mapped ports on a listen address that "
            "is not on this host is redirected to the backends. " + C9_REMEDY,
            detail,
        )
        # The remedy names what to load, how, and where in a container.
        for step in ("sudo modprobe nft_fib_ipv4", "sudo loha reload", "/etc/modules-load.d/nft_fib_ipv4.conf", "on the host"):
            self.assertIn(step, detail)
        loaded = self.paths.debug_ruleset_file.read_text(encoding="utf-8")
        self.assertEqual((2, 0), (loaded.count(unchecked), loaded.count(checked)))
        record = load_nft_drift_record(self.paths.nft_drift_file.read_bytes())
        self.assertFalse(record.listen_local_check)
        # The status query renders as the record says, not as the system is now.
        adapter.nft_probe.refuse = None
        status = inspect_control_plane_status(self.paths, adapter=adapter)
        self.assertEqual(("synced", False), (status.sync_status, status.listen_local_check))
        # Once C9 is there, the next reload loads the check.
        self.assertEqual((0, ""), adapter.loader_exit("reconcile"))
        loaded = self.paths.debug_ruleset_file.read_text(encoding="utf-8")
        self.assertEqual((0, 2), (loaded.count(unchecked), loaded.count(checked)))
        status = inspect_control_plane_status(self.paths, adapter=adapter)
        self.assertEqual(("synced", True), (status.sync_status, status.listen_local_check))

    def test_a_record_of_the_other_entries_than_were_loaded_reads_as_not_applied(self):
        adapter = RuntimeAdapter(self.paths)
        LoaderService(self.paths, adapter).reconcile()
        record = json.loads(self.paths.nft_drift_file.read_text(encoding="utf-8"))
        self.paths.nft_drift_file.write_text(json.dumps(dict(record, listen_local_check=False)), encoding="utf-8")
        status = inspect_control_plane_status(self.paths, adapter=adapter)
        self.assertEqual(("unsynced", "config_not_applied", False),
                         (status.sync_status, status.sync_reason, status.listen_local_check))
        # A record without the field is no record.
        del record["listen_local_check"]
        self.paths.nft_drift_file.write_text(json.dumps(record), encoding="utf-8")
        status = inspect_control_plane_status(self.paths, adapter=adapter)
        self.assertEqual(("apply_unrecorded", None), (status.sync_reason, status.listen_local_check))

    def test_the_loader_s_check_renders_the_entries_this_system_can_load(self):
        for refuse, entry in ((None, "@listen_ips fib daddr type local jump"), ("fib daddr", "@listen_ips jump")):
            with self.subTest(refuse=refuse):
                adapter = RuntimeAdapter(self.paths)
                adapter.nft_probe.refuse = refuse
                LoaderService(self.paths, adapter).check()
                ((mode, ruleset),) = adapter.applied
                self.assertEqual("check", mode)
                self.assertEqual(2, ruleset.count(entry))

    def test_the_dynamic_listen_mode_does_not_probe_c9_on_each_load(self):
        # It cannot load without C9, so there is nothing to choose.
        self._save(self._pair("dynamic", "PORT\ttcp\t8080\t192.168.10.20\t80\n"), "dynamic")
        adapter = RuntimeAdapter(self.paths)
        LoaderService(self.paths, adapter).reconcile()
        self.assertEqual([], adapter.nft_probe.loaded)
        self.assertTrue(load_nft_drift_record(self.paths.nft_drift_file.read_bytes()).listen_local_check)

    def test_the_dynamic_listen_mode_loads_synced_and_probes_its_own_table(self):
        class RefusingNft(RuntimeAdapter):
            refuse_commit = True

            def nft_apply_with_evidence(self, ruleset, *, timeout_seconds=30.0):
                if self.refuse_commit:
                    raise ApplyError("Error: syntax error, unexpected fib")
                return super().nft_apply_with_evidence(ruleset, timeout_seconds=timeout_seconds)

        self._save(self._pair("dynamic", "PORT\ttcp\t8080\t192.168.10.20\t80\n"), "dynamic")
        adapter = RefusingNft(self.paths)
        adapter.nft_probe.refuse = "fib daddr"
        with self.assertRaises(CapabilityMissing) as caught:
            LoaderService(self.paths, adapter).reconcile()
        self.assertEqual(("C9",), caught.exception.missing)

        adapter.refuse_commit = False
        adapter.nft_probe.refuse = None
        LoaderService(self.paths, adapter).reconcile()
        self.assertEqual("synced", inspect_control_plane_status(self.paths, adapter=adapter).sync_status)

    def test_the_diagnosis_bookkeeping_never_changes_the_commit_outcome(self):
        # Probing and recording are for doctor: they must not hide nft's refusal
        # nor fail a commit nft accepted.
        class RefusingNft(RuntimeAdapter):
            refuse_commit = True

            def nft_apply_with_evidence(self, ruleset, *, timeout_seconds=30.0):
                if self.refuse_commit:
                    raise ApplyError("Error: syntax error, unexpected ct")
                return super().nft_apply_with_evidence(ruleset, timeout_seconds=timeout_seconds)

        adapter = RefusingNft(self.paths)
        adapter.nft_probe.refuse = "ct original"
        unwritable = patch("loha.capability.write_private_text_atomic", side_effect=PermissionError("read-only"))
        with unwritable, patch("sys.stderr", new_callable=io.StringIO) as stderr:
            with self.assertRaises(CapabilityMissing) as caught:
                LoaderService(self.paths, adapter).reconcile()
        self.assertEqual(("C2", "C3"), caught.exception.missing)
        self.assertIn("cannot update the capability diagnosis", stderr.getvalue())

        with patch("loha.loader.probe_capabilities", side_effect=FileNotFoundError("nft")):
            with self.assertRaisesRegex(ApplyError, r"unexpected ct \(capability diagnosis failed: nft\)") as caught:
                LoaderService(self.paths, adapter).reconcile()
        self.assertNotIsInstance(caught.exception, CapabilityMissing)

        adapter.refuse_commit = False
        unremovable = patch("loha.capability.remove_path", side_effect=PermissionError("read-only"))
        with unremovable, patch("sys.stderr", new_callable=io.StringIO) as stderr:
            LoaderService(self.paths, adapter).reconcile()
        self.assertIn("cannot update the capability diagnosis", stderr.getvalue())
        self.assertEqual("synced", inspect_control_plane_status(self.paths, adapter=adapter).sync_status)

    def test_doctor_marks_versions_below_the_verified_ones(self):
        adapter = RuntimeAdapter(self.paths)
        adapter.nft_probe.nft_version = "nftables v1.0.2 (Lester Gooch)"
        adapter.nft_probe.systemd_version = "systemd 247 (247.3-7)"
        with patch("loha.capability.platform.release", return_value="5.10.0-28-amd64"):
            results = [r for r in capability_doctor_results(self.paths, adapter) if r.summary_key == "doctor.capability.unverified"]
        self.assertEqual(
            {("kernel", "6.1"), ("nftables", "1.0.6"), ("systemd", "252")},
            {(r.values["component"], r.values["verified"]) for r in results},
        )
        self.assertTrue(all(r.level == "warn" for r in results))

    def test_doctor_reads_version_numbers_in_ascii_digits_only(self):
        adapter = RuntimeAdapter(self.paths)
        # Arabic-Indic "1.0.2" would otherwise be read as a number and compared.
        adapter.nft_probe.nft_version = "nftables v\u0661.\u0660.\u0662 (Lester Gooch) 1.0.6"
        with patch("loha.capability.platform.release", return_value="6.1.0-28-amd64"):
            results = [r for r in capability_doctor_results(self.paths, adapter) if r.summary_key == "doctor.capability.unverified"]
        self.assertNotIn("nftables", {r.values["component"] for r in results})

    def test_active_start_without_a_drift_record_fails_closed(self):
        adapter = RuntimeAdapter(self.paths)
        cli_service._apply_desired_runtime(self.paths, adapter=adapter)
        self.paths.nft_drift_file.unlink()
        systemctl_calls = list(adapter.systemctl_calls)

        with self.assertRaises(ApplyError):
            cli_service._service_start_result(self.paths, adapter=adapter)

        self.assertEqual(systemctl_calls, adapter.systemctl_calls)
        self.assertTrue(adapter.active)

    def test_reconcile_records_what_it_loaded_and_stop_removes_the_record(self):
        adapter = RuntimeAdapter(self.paths)
        service = LoaderService(self.paths, adapter)
        service.reconcile()

        record = load_nft_drift_record(self.paths.nft_drift_file.read_bytes())
        observed = parse_nft_table_document(
            adapter.nft_table_listing("ip", "loha_port_forwarder"),
            "ip",
            "loha_port_forwarder",
        )
        # The drift hash is the hash of the listing the apply verified, and the
        # ruleset hash names the ruleset it loaded, without the reset commands.
        self.assertEqual(nft_drift_hash(observed), record.nft_sha256)
        # The fake nft loads the C9 probe item, so the table checks for local addresses.
        self.assertTrue(record.listen_local_check)
        desired = render_desired(read_saved_state(self.paths), listen_local_check=True).full_ruleset
        self.assertEqual(text_sha256(desired), record.ruleset_sha256)

        service.stop()
        self.assertFalse(self.paths.nft_drift_file.exists())

    def test_live_nft_rule_mismatch_fails_the_reconcile_unrecorded(self):
        class MismatchedLiveTable(RuntimeAdapter):
            def nft_table_listing(self, family, table, *, timeout_seconds=10.0):
                return nft_table_document(extra_rule=True)

        adapter = MismatchedLiveTable(self.paths)
        service = LoaderService(self.paths, adapter)

        with self.assertRaisesRegex(ApplyError, "semantic state does not match"):
            service.reconcile()
        self.assertFalse(self.paths.nft_drift_file.exists())

    def test_service_inactive_after_loader_success_is_unsynced(self):
        class InactiveAdapter(RuntimeAdapter):
            def systemctl(self, action, unit=""):
                super().systemctl(action, unit)
                self.active = False

        adapter = InactiveAdapter(self.paths)
        with self.assertRaisesRegex(ApplyError, "not active"):
            cli_service._apply_desired_runtime(self.paths, adapter=adapter)
        self.assertEqual("unsynced", inspect_control_plane_status(self.paths, adapter=adapter).sync_status)

    def test_missing_nft_table_cannot_be_verified_from_metadata(self):
        class MissingTable(RuntimeAdapter):
            def systemctl(self, action, unit=""):
                super().systemctl(action, unit)
                self.tables.clear()

        adapter = MissingTable(self.paths)
        with self.assertRaisesRegex(ApplyError, "table is missing"):
            cli_service._apply_desired_runtime(self.paths, adapter=adapter)
        self.assertEqual("unsynced", inspect_control_plane_status(self.paths, adapter=adapter).sync_status)

    def test_external_override_during_reload_is_unsynced(self):
        adapter = RuntimeAdapter(self.paths)
        adapter.override_after_reload = True
        with self.assertRaisesRegex(ApplyError, "readback mismatch"):
            cli_service._apply_desired_runtime(self.paths, adapter=adapter)
        self.assertEqual("unsynced", inspect_control_plane_status(self.paths, adapter=adapter).sync_status)

    def test_loader_interrupt_leaves_no_record_and_is_retryable(self):
        adapter = RuntimeAdapter(self.paths)
        with patch.object(adapter, "nft_apply", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                cli_service._apply_desired_runtime(self.paths, adapter=adapter)
        self.assertFalse(self.paths.nft_drift_file.exists())
        cli_service._apply_desired_runtime(self.paths, adapter=adapter)
        self.assertEqual("synced", inspect_control_plane_status(self.paths, adapter=adapter).sync_status)

    def test_loader_failure_after_nft_commit_leaves_no_record(self):
        class InterruptAfterNft(RuntimeAdapter):
            def nft_apply(self, content, check_only=False):
                super().nft_apply(content, check_only=check_only)
                if not check_only:
                    raise KeyboardInterrupt("after nft commit")

        adapter = InterruptAfterNft(self.paths)
        with self.assertRaisesRegex(KeyboardInterrupt, "after nft commit"):
            cli_service._apply_desired_runtime(self.paths, adapter=adapter)
        self.assertIn(("ip", "loha_port_forwarder"), adapter.tables)
        self.assertFalse(self.paths.nft_drift_file.exists())

    def test_runtime_sysctl_command_failure_stays_unsynced_across_retries(self):
        self._commit_tuning(RP_FILTER_MODE="loose_scoped")
        adapter = RuntimeAdapter(self.paths)
        adapter.fail_sysctl = True
        # The first run writes the file; each retry finds it written but not in
        # the kernel and loads it again.
        load = ("sysctl", "-p", str(self.paths.forwarding_sysctl))
        for expected_attempts in (1, 2):
            with self.assertRaises(ApplyError):
                cli_service._apply_desired_runtime(self.paths, adapter=adapter)
            self.assertEqual("unsynced", inspect_control_plane_status(self.paths, adapter=adapter).sync_status)
            self.assertEqual([load] * expected_attempts, self._sysctl_loads(adapter))
            self.assertEqual([], adapter.applied)

        adapter.fail_sysctl = False
        cli_service._apply_desired_runtime(self.paths, adapter=adapter)
        self.assertEqual([load] * 3, self._sysctl_loads(adapter))
        self.assertEqual("synced", inspect_control_plane_status(self.paths, adapter=adapter).sync_status)

    def test_unknown_runtime_sysctl_readback_stays_unsynced(self):
        class UnknownReadbackAdapter(RuntimeAdapter):
            def read_sysctl_value(self, key):
                if key == "net.ipv4.ip_forward":
                    return None
                return super().read_sysctl_value(key)

        adapter = UnknownReadbackAdapter(self.paths)
        with self.assertRaisesRegex(ApplyError, "readback.*unknown"):
            cli_service._apply_desired_runtime(self.paths, adapter=adapter)
        # Forwarding is read back only once the rules are in place.
        self.assertTrue(adapter.applied)
        self.assertEqual("unsynced", inspect_control_plane_status(self.paths, adapter=adapter).sync_status)

    def test_unknown_nft_semantic_observation_stays_unsynced(self):
        class UnknownNftObservationAdapter(RuntimeAdapter):
            def nft_table_listing(self, family, table, *, timeout_seconds=10.0):
                raise ApplyError("nft table observation unavailable")

        adapter = UnknownNftObservationAdapter(self.paths)
        with self.assertRaisesRegex(ApplyError, "observation unavailable"):
            cli_service._apply_desired_runtime(self.paths, adapter=adapter)
        self.assertEqual("0", adapter.read_sysctl_value("net.ipv4.ip_forward"))
        self.assertEqual("unsynced", inspect_control_plane_status(self.paths, adapter=adapter).sync_status)

    def test_a_repeated_reconcile_reverifies_every_effect(self):
        adapter = RuntimeAdapter(self.paths)
        cli_service._apply_desired_runtime(self.paths, adapter=adapter)
        first_nft_count = len(adapter.applied)

        cli_service._apply_desired_runtime(self.paths, adapter=adapter)

        self.assertEqual(first_nft_count + 1, len(adapter.applied))
        self.assertEqual("synced", inspect_control_plane_status(self.paths, adapter=adapter).sync_status)

    def test_with_both_tuning_modes_at_system_no_run_loads_sysctl_files(self):
        adapter = RuntimeAdapter(self.paths)
        for _ in range(2):
            cli_service._apply_desired_runtime(self.paths, adapter=adapter)
        # Only turning forwarding on, after the rules verify, runs sysctl.
        self.assertEqual(
            [("sysctl", "-w", "net.ipv4.ip_forward=1")] * 2,
            [call for call in adapter.run_calls if call[0] == "sysctl"],
        )
        self.assertEqual("synced", inspect_control_plane_status(self.paths, adapter=adapter).sync_status)

    def test_only_a_written_file_is_loaded_and_an_unchanged_one_is_left_alone(self):
        self._commit_tuning(RP_FILTER_MODE="loose_scoped", CONNTRACK_MODE="custom", CONNTRACK_TARGET_MAX="500000")
        adapter = RuntimeAdapter(self.paths)
        cli_service._apply_desired_runtime(self.paths, adapter=adapter)
        loads = [("sysctl", "-p", str(self.paths.forwarding_sysctl)), ("sysctl", "-p", str(self.paths.conntrack_sysctl))]
        self.assertEqual(loads, self._sysctl_loads(adapter))
        cli_service._apply_desired_runtime(self.paths, adapter=adapter)
        self.assertEqual(loads, self._sysctl_loads(adapter))
        self.assertEqual("synced", inspect_control_plane_status(self.paths, adapter=adapter).sync_status)

    def test_a_written_file_and_an_unchanged_file_whose_values_are_gone_both_load_in_one_run(self):
        class PerFileSysctlAdapter(RuntimeAdapter):
            # `sysctl -p FILE` sets only what that file declares.
            def run(self, argv, **kwargs):
                if tuple(argv[:2]) == ("sysctl", "-p"):
                    self.run_calls.append(tuple(argv))
                    for line in Path(argv[2]).read_text(encoding="utf-8").splitlines():
                        key, separator, value = line.split("#", 1)[0].partition("=")
                        if separator:
                            self.values[key.strip().replace("/", ".")] = value.strip()
                    return subprocess.CompletedProcess(argv, 0, "", "")
                return super().run(argv, **kwargs)

        self._commit_tuning(RP_FILTER_MODE="loose_scoped", CONNTRACK_MODE="custom", CONNTRACK_TARGET_MAX="500000")
        adapter = PerFileSysctlAdapter(self.paths)
        cli_service._apply_desired_runtime(self.paths, adapter=adapter)
        conntrack_file = self.paths.conntrack_sysctl.read_bytes()
        # nf_conntrack loaded after systemd-sysctl ran, so the kernel has its
        # default; the change itself only rewrites the forwarding file.
        adapter.values["net.netfilter.nf_conntrack_max"] = "65536"
        adapter.run_calls.clear()
        self._commit_tuning(LAN_IFS="eth2")

        cli_service._apply_desired_runtime(self.paths, adapter=adapter)

        self.assertEqual(conntrack_file, self.paths.conntrack_sysctl.read_bytes())
        self.assertEqual(
            [("sysctl", "-p", str(self.paths.forwarding_sysctl)), ("sysctl", "-p", str(self.paths.conntrack_sysctl))],
            self._sysctl_loads(adapter),
        )
        self.assertEqual("500000", adapter.values["net.netfilter.nf_conntrack_max"])
        self.assertEqual("synced", inspect_control_plane_status(self.paths, adapter=adapter).sync_status)

    def test_a_failed_host_reload_after_a_removal_fails_the_run(self):
        self.paths.etc_dir.chmod(0o755)
        self.paths.forwarding_sysctl.write_text(with_marker("net.ipv4.conf.eth0.rp_filter = 2\n"), encoding="utf-8")
        adapter = RuntimeAdapter(self.paths)
        adapter.fail_sysctl = True
        with self.assertRaisesRegex(ApplyError, "sysctl failed"):
            cli_service._apply_desired_runtime(self.paths, adapter=adapter)
        self.assertEqual([("sysctl", "-e", "--system")], self._sysctl_loads(adapter))
        self.assertEqual([], adapter.applied)

    def test_a_readback_that_still_differs_after_loading_fails_the_run(self):
        class OverridingAdapter(RuntimeAdapter):
            def read_sysctl_value(self, key, *, timeout_seconds=None):
                if key == "net.ipv4.conf.eth0.rp_filter":
                    return "1"
                return super().read_sysctl_value(key, timeout_seconds=timeout_seconds)

        self._commit_tuning(RP_FILTER_MODE="loose_scoped")
        adapter = OverridingAdapter(self.paths)
        with self.assertRaisesRegex(ApplyError, "readback mismatch"):
            cli_service._apply_desired_runtime(self.paths, adapter=adapter)
        self.assertEqual([("sysctl", "-p", str(self.paths.forwarding_sysctl))], self._sysctl_loads(adapter))
        self.assertEqual([], adapter.applied)

    def _pair(self, listen_ips, rules_text, *, history="on"):
        base = read_saved_state(self.paths).config.as_dict()
        config = normalize_mapping({**base, "ENABLE_CONFIG_HISTORY": history, "LISTEN_IPS": listen_ips})
        return render_canonical_text(config), rules_text

    def _save(self, pair, reason):
        commit_saved(self.paths, config_text=pair[0], rules_text=pair[1], source="test", reason=reason)

    def _save_cut_between_renames(self, pair):
        """Save ``pair`` as a power loss would leave it: loha.conf renamed, rules.conf not."""
        from loha import control_tx

        rename = control_tx.write_private_text_atomic

        def write(path, text, *, owner):
            if path == self.paths.rules_conf:
                raise KeyboardInterrupt("power lost")
            rename(path, text, owner=owner)

        with patch("loha.control_tx.write_private_text_atomic", side_effect=write):
            with self.assertRaises(KeyboardInterrupt):
                self._save(pair, "cut")
        self.assertEqual(pair[0], self.paths.loha_conf.read_text(encoding="utf-8"))

    _BY_ADDRESS = "BACKEND\tWEB\t192.168.10.20\nPORT\ttcp\t203.0.113.11:8443\tWEB\t443\n"

    def test_a_save_cut_between_renames_stops_the_load_and_rollback_restores_the_pair(self):
        adapter = RuntimeAdapter(self.paths)
        adapter.iface_ips = {"eth0": ("203.0.113.10", "203.0.113.11")}
        before = self._pair("203.0.113.10,203.0.113.11", self._BY_ADDRESS)
        self._save(before, "before")
        LoaderService(self.paths, adapter).reconcile()
        # Dropping the address and its rule; the cut leaves the old rule
        # naming an address the new loha.conf no longer lists.
        self._save_cut_between_renames(self._pair("203.0.113.10", ""))

        applied = len(adapter.applied)
        with self.assertRaisesRegex(ControlStateError, "do not fit together.*203.0.113.11.*'loha config history show'.*'loha config rollback'"):
            LoaderService(self.paths, adapter).reconcile()
        self.assertEqual(applied, len(adapter.applied))
        self.assertEqual("config_not_applied", inspect_control_plane_status(self.paths, adapter=adapter).sync_reason)

        rollback_snapshot(self.paths, "latest")
        self.assertEqual(before, (self.paths.loha_conf.read_text(encoding="utf-8"),
                                  self.paths.rules_conf.read_text(encoding="utf-8")))
        LoaderService(self.paths, adapter).reconcile()
        self.assertEqual("synced", inspect_control_plane_status(self.paths, adapter=adapter).sync_status)

    def _load_error_after_a_cut_save_switching_history(self, before, after):
        commit_saved(self.paths, config_text=self._pair("203.0.113.10,203.0.113.11", self._BY_ADDRESS,
                                                                history=before)[0],
                             rules_text=self._BY_ADDRESS, source="test", reason="before", capture_history=False)
        self._save_cut_between_renames(self._pair("203.0.113.10", "", history=after))
        with self.assertRaises(ControlStateError) as caught:
            LoaderService(self.paths, RuntimeAdapter(self.paths)).reconcile()
        return str(caught.exception)

    def test_a_cut_save_that_switches_history_off_still_points_at_its_snapshot(self):
        # The new loha.conf says off, but the save took its snapshot while history was on.
        message = self._load_error_after_a_cut_save_switching_history("on", "off")
        self.assertIn("'loha config history show'", message)
        self.assertIn("'loha config rollback'", message)

    def test_a_cut_save_that_switches_history_on_names_the_files_to_correct(self):
        # The new loha.conf says on, but no snapshot was taken while history was off.
        message = self._load_error_after_a_cut_save_switching_history("off", "on")
        self.assertIn("correct LISTEN_IPS in loha.conf or the rule in rules.conf by hand", message)
        self.assertNotIn("loha config rollback", message)

    def test_an_unreadable_history_does_not_hide_that_the_pair_does_not_fit(self):
        self._save(self._pair("203.0.113.10,203.0.113.11", self._BY_ADDRESS), "before")
        self._save_cut_between_renames(self._pair("203.0.113.10", ""))
        for meta in self.paths.history_dir.glob("*/meta.json"):
            meta.write_text("{not json", encoding="utf-8")

        with self.assertRaisesRegex(
            ControlStateError, "do not fit together.*'loha config rollback'.*correct LISTEN_IPS in loha.conf"
        ):
            LoaderService(self.paths, RuntimeAdapter(self.paths)).reconcile()
        results = run_doctor(paths=self.paths, adapter=RuntimeAdapter(self.paths))
        self.assertTrue(any("do not fit together" in result.detail for result in results))

    def test_rollback_latest_after_a_cut_save_restores_the_pair_before_that_save(self):
        older = self._pair("203.0.113.10", "")
        newer = self._pair("203.0.113.10", "BACKEND\tVM_API\t192.168.10.20\n")
        self._save(older, "older")
        self._save(newer, "newer")
        rollback_snapshot(self.paths, "latest")  # back to older; its checkpoint holds newer
        self._save_cut_between_renames(self._pair("203.0.113.10,203.0.113.11", ""))

        rollback_snapshot(self.paths, "latest")

        self.assertEqual(older, (self.paths.loha_conf.read_text(encoding="utf-8"),
                                 self.paths.rules_conf.read_text(encoding="utf-8")))

    def test_a_failed_rollback_apply_does_not_put_back_a_previous_pair_that_does_not_load(self):
        before = self._pair("203.0.113.10,203.0.113.11", self._BY_ADDRESS)
        self._save(before, "before")
        self._save_cut_between_renames(self._pair("203.0.113.10", ""))
        calls = []

        def apply_fails():
            calls.append("apply")
            raise ApplyError("reload failed")

        with self.assertRaises(HistoryError) as caught:
            rollback_snapshot(self.paths, "latest", apply_callback=apply_fails)
        self.assertIn("do not load", str(caught.exception))
        self.assertIn("not in LISTEN_IPS", str(caught.exception))
        self.assertFalse(caught.exception.recovered)
        self.assertTrue((caught.exception.rescue_dir / "loha.conf").exists())
        self.assertEqual(["apply"], calls)
        # The rolled-back pair stays saved; it is the one that loads.
        self.assertEqual(before, (self.paths.loha_conf.read_text(encoding="utf-8"),
                                  self.paths.rules_conf.read_text(encoding="utf-8")))

    def test_a_pair_that_does_not_fit_is_refused_before_anything_changes(self):
        self._save(self._pair("203.0.113.10", ""), "before")
        saved = (self.paths.loha_conf.read_bytes(), self.paths.rules_conf.read_bytes())
        history = sorted(self.paths.history_dir.iterdir())
        with self.assertRaisesRegex(RulesValidationError, "not in LISTEN_IPS"):
            self._save(self._pair("203.0.113.10", self._BY_ADDRESS), "refused")
        self.assertEqual(saved, (self.paths.loha_conf.read_bytes(), self.paths.rules_conf.read_bytes()))
        self.assertEqual(history, sorted(self.paths.history_dir.iterdir()))

    def test_rollback_recovery_keeps_a_change_saved_while_the_apply_ran(self):
        original = read_saved_state(self.paths)
        history_on = normalize_mapping({**original.config.as_dict(), "ENABLE_CONFIG_HISTORY": "on"})
        commit_saved(self.paths, config_text=render_canonical_text(history_on),
                             rules_text="", source="test", reason="older")
        commit_saved(self.paths, config_text=render_canonical_text(history_on),
                             rules_text="BACKEND\tVM_API\t192.168.10.20\n", source="test", reason="newer")
        concurrent = "BACKEND\tVM_DB\t192.168.10.30\n"

        def apply_fails_after_another_change():
            # Another command saves a change while the reload runs, then the reload fails.
            commit_saved(self.paths, config_text=render_canonical_text(history_on),
                                 rules_text=concurrent, source="test", reason="meanwhile")
            raise ApplyError("reload failed")

        with self.assertRaises(HistoryError) as caught:
            rollback_snapshot(self.paths, "latest", apply_callback=apply_fails_after_another_change)
        self.assertFalse(caught.exception.recovered)
        self.assertIsNotNone(caught.exception.rescue_dir)
        self.assertIn("changed by another command", str(caught.exception))
        self.assertEqual(concurrent, read_saved_state(self.paths).rules_text)

    def test_rollback_and_recovery_apply_rules_and_both_tuning_policies(self):
        original = read_saved_state(self.paths)
        old_config = normalize_mapping({**original.config.as_dict(), "ENABLE_CONFIG_HISTORY": "on",
                                        "RP_FILTER_MODE": "system", "CONNTRACK_MODE": "custom",
                                        "CONNTRACK_TARGET_MAX": "100000"})
        commit_saved(self.paths, config_text=render_canonical_text(old_config),
                             rules_text="", source="test", reason="older")
        current_config = normalize_mapping({**old_config.as_dict(), "RP_FILTER_MODE": "loose_scoped",
                                            "CONNTRACK_TARGET_MAX": "500000"})
        current = commit_saved(self.paths, config_text=render_canonical_text(current_config),
                                       rules_text="BACKEND\tVM_API\t192.168.10.20\nPORT\ttcp\t8080\tVM_API\t80\n",
                                       source="test", reason="newer")
        adapter = RuntimeAdapter(self.paths)
        callbacks = []

        def apply():
            callbacks.append(read_saved_state(self.paths).config["CONNTRACK_TARGET_MAX"])
            adapter.fail_reload = len(callbacks) == 1
            return cli_service._apply_desired_runtime(self.paths, adapter=adapter)

        with self.assertRaises(HistoryError) as caught:
            rollback_snapshot(self.paths, "latest", apply_callback=apply)
        self.assertTrue(caught.exception.recovered)
        self.assertIsNone(caught.exception.rescue_dir)
        self.assertEqual(["100000", "500000"], callbacks)
        restored = read_saved_state(self.paths)
        self.assertEqual(current.config_text, restored.config_text)
        self.assertEqual(current.rules_text, restored.rules_text)
        self.assertEqual("2", adapter.values["net.ipv4.conf.eth0.rp_filter"])
        self.assertEqual("500000", adapter.values["net.netfilter.nf_conntrack_max"])
        self.assertTrue(
            any(
                "tcp . 8080 : 192.168.10.20 . 80" in content
                for _mode, content in adapter.applied
            )
        )
        self.assertEqual([], list(self.paths.etc_dir.glob("loha-rollback-*")))
    def test_reload_acknowledgement_without_loader_evidence_is_not_success(self):
        self.adapter.fail = False
        with patch.object(cli_service, "_service_reload", return_value="reloaded"):
            with self.assertRaises(ApplyError):
                cli_service._apply_desired_runtime(self.paths, adapter=self.adapter)
        self.assertFalse(self.paths.nft_drift_file.exists())

    def test_unreadable_current_capacity_does_not_skip_shrink_safety(self):
        from loha.config import normalize_mapping
        config = normalize_mapping({**read_saved_state(self.paths).config.as_dict(),
                                    "CONNTRACK_MODE": "custom", "CONNTRACK_TARGET_MAX": "100000"})
        # Other scripts' digits and superscripts are not numbers the kernel writes.
        cases = (
            ("unknown", "1000", "current conntrack capacity could not be read"),
            ("\u00b2", "1000", "current conntrack capacity could not be read"),
            ("\u0665\u0660\u0660\u0660\u0660\u0660", "1000", "current conntrack capacity could not be read"),
            ("500000", "\u00b2", "active conntrack flows could not be read"),
            ("500000", "\u0663\u0660\u0660\u0660\u0660\u0660", "active conntrack flows could not be read"),
        )
        for current_max, active, message in cases:
            class UnknownCapacity(FailingSysctlAdapter):
                def read_sysctl_value(self, key, current_max=current_max, active=active):
                    if key == "net.netfilter.nf_conntrack_max":
                        return current_max
                    if key == "net.netfilter.nf_conntrack_count":
                        return active
                    return super().read_sysctl_value(key)

            with self.subTest(current_max=current_max, active=active), self.assertRaisesRegex(ApplyError, message):
                verify_conntrack_shrink_safety(UnknownCapacity(), config)

    def test_install_rejects_unsafe_shrink_before_publishing_boot_policy(self):
        from loha.setup import _write_tuning_files
        from loha.setup_prompts import setup_i18n
        adapter = RuntimeAdapter(self.paths)
        adapter.values.update({"net.netfilter.nf_conntrack_max": "500000",
                               "net.netfilter.nf_conntrack_count": "300000"})
        desired = read_saved_state(self.paths)
        config = normalize_mapping({**desired.config.as_dict(), "CONNTRACK_MODE": "custom",
                                    "CONNTRACK_TARGET_MAX": "100000"})
        result = holding(self.paths, lambda lock: _write_tuning_files(
            self.paths, config, adapter, lock=lock, i18n=setup_i18n(self.paths, non_interactive=True)
        ))
        self.assertFalse(result.ok)
        self.assertFalse(self.paths.conntrack_sysctl.exists())
        self.assertFalse(self.paths.conntrack_modprobe.exists())
        self.assertEqual([], adapter.run_calls)

if __name__ == "__main__":
    unittest.main()
