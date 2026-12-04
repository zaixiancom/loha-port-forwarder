import json
import os
import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from loha.cli import main
from loha.cli_state import system_adapter_for_commands
from loha.cli_views import _json_control_plane_payload
from loha.control_tx import inspect_control_plane_status, recorded_listen_local_check
from loha.doctor_runtime import control_plane_doctor_results
from loha.exceptions import ApplyError, CommandTimeoutError, ControlStateError, LohaError
from loha.secure_fs import write_private_text_atomic
from loha.loader import LoaderService
from loha.models import Paths
from saved_state import commit_saved, read_saved_state
from nft_fixtures import foreign_forward_accept_rule
from runtime_helpers import RuntimeAdapter, make_directory, other_install_markers


class ControlStatePaths(Paths):
    @property
    def forwarding_sysctl(self):
        return self.etc_dir / "forwarding.conf"

    @property
    def conntrack_sysctl(self):
        return self.etc_dir / "conntrack.conf"

    @property
    def conntrack_modprobe(self):
        return self.etc_dir / "modprobe.conf"


def _state_reason(paths):
    status = inspect_control_plane_status(paths, adapter=RuntimeAdapter(paths))
    return status.sync_status, status.sync_reason


class ControlStateTests(unittest.TestCase):
    def _paths(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        paths = ControlStatePaths(
            owner_uid=os.getuid(),
            etc_dir=root / "etc",
            run_dir=root / "run",
            prefix=root / "prefix",
            systemd_unit_dir=root / "systemd",
            other_install_markers=other_install_markers(root),
        )
        make_directory(paths.etc_dir)
        paths.loha_conf.write_text(
            '\n'.join(
                (
                    'EXTERNAL_IFS="eth0"',
                    'LISTEN_IPS="203.0.113.10"',
                    'DEFAULT_SNAT_IP="203.0.113.10"',
                    'LAN_IFS="eth1"',
                    'LAN_NETS="192.168.10.0/24"',
                    'PROTECTION_MODE="backends"',
                )
            )
            + "\n",
            encoding="utf-8",
        )
        paths.rules_conf.write_text("", encoding="utf-8")
        return paths

    def _applied_runtime(self):
        paths = self._paths()
        adapter = RuntimeAdapter(paths)
        LoaderService(paths, adapter).reconcile()
        return paths, adapter

    def test_status_names_why_the_saved_state_is_not_what_runs(self):
        # An unsynced status always carries a sync_reason.
        paths = self._paths()
        self.assertEqual(("unsynced", "apply_unrecorded"), _state_reason(paths))
        adapter = RuntimeAdapter(paths)
        LoaderService(paths, adapter).reconcile()
        self.assertEqual("synced", inspect_control_plane_status(paths, adapter=adapter).sync_status)
        LoaderService(paths, adapter).stop()
        self.assertEqual(("unsynced", "apply_unrecorded"), _state_reason(paths))

    def test_a_saved_change_that_keeps_the_structure_is_not_applied_until_reload(self):
        # Only rule expressions differ, so the live table's structure and drift
        # hash still match; the record of what was loaded tells them apart.
        paths, adapter = self._applied_runtime()
        config_text = paths.loha_conf.read_text(encoding="utf-8")
        commit_saved(
            paths,
            config_text=config_text + 'COUNTER_MODE="off"\n',
            rules_text="",
            source="test",
            reason="expressions only",
            capture_history=False,
        )
        status = inspect_control_plane_status(paths, adapter=adapter)
        self.assertEqual(("unsynced", "config_not_applied"), (status.sync_status, status.sync_reason))
        LoaderService(paths, adapter).reconcile()
        self.assertEqual("synced", inspect_control_plane_status(paths, adapter=adapter).sync_status)

    def test_state_files_from_earlier_versions_are_ignored(self):
        paths, adapter = self._applied_runtime()
        record = paths.nft_drift_file.read_text(encoding="utf-8")
        paths.nft_drift_file.unlink()
        # What earlier versions kept, all claiming the saved state is applied.
        (paths.etc_dir / "state.json").write_text(json.dumps({"revision": 1}), encoding="utf-8")
        (paths.run_dir / "runtime_state.json").write_text(
            json.dumps({"version": 2, "desired_revision": 1, "applied_revision": 1, "last_apply_status": "applied",
                        "pending_actions": []}),
            encoding="utf-8",
        )
        (paths.run_dir / "nft_semantics.json").write_text(
            json.dumps({"schema_version": 2, "desired_revision": 1, "applied_nft_hash": "0" * 64}),
            encoding="utf-8",
        )
        self.assertEqual(("unsynced", "apply_unrecorded"), _state_reason(paths))
        for schema_version in (0, 2):
            with self.subTest(schema_version=schema_version):
                write_private_text_atomic(
                    paths.nft_drift_file, json.dumps(dict(json.loads(record), schema_version=schema_version)), owner=os.getuid()
                )
                status = inspect_control_plane_status(paths, adapter=adapter)
                self.assertEqual(("unsynced", "apply_unrecorded"), (status.sync_status, status.sync_reason))
        paths.nft_drift_file.write_bytes(b"\xff\xfe not UTF-8")
        self.assertEqual(("unsynced", "apply_unrecorded"), _state_reason(paths))
        write_private_text_atomic(paths.nft_drift_file, record, owner=os.getuid())
        self.assertEqual("synced", inspect_control_plane_status(paths, adapter=adapter).sync_status)

    def test_a_reconcile_that_fails_leaves_no_record(self):
        paths, adapter = self._applied_runtime()
        with patch.object(adapter, "nft_apply_with_evidence", side_effect=ApplyError("nft refused")):
            with self.assertRaisesRegex(ApplyError, "nft refused"):
                LoaderService(paths, adapter).reconcile()
        self.assertFalse(paths.nft_drift_file.exists())
        self.assertEqual(("unsynced", "apply_unrecorded"), _state_reason(paths))

    def test_runtime_sync_without_adapter_fails_closed(self):
        paths, _adapter = self._applied_runtime()
        status = inspect_control_plane_status(paths)
        self.assertEqual("unsynced", status.sync_status)
        self.assertEqual("adapter_unavailable", status.sync_reason)

    def test_synced_requires_live_nft_semantic_match(self):
        paths, adapter = self._applied_runtime()
        self.assertEqual("synced", inspect_control_plane_status(paths, adapter=adapter).sync_status)
        runtime_before = paths.nft_drift_file.read_bytes()
        desired_before = paths.loha_conf.read_bytes()
        original_listing = adapter.live_nft_document
        nft_document = json.loads(original_listing)
        nft_document["nftables"].append(foreign_forward_accept_rule(handle=99))
        adapter.live_nft_document = json.dumps(nft_document)
        apply_calls_before_status = list(adapter.applied)

        status = inspect_control_plane_status(paths, adapter=adapter)

        self.assertEqual("unsynced", status.sync_status)
        self.assertEqual("nft_semantic_mismatch", status.sync_reason)
        self.assertEqual(runtime_before, paths.nft_drift_file.read_bytes())
        self.assertEqual(desired_before, paths.loha_conf.read_bytes())
        self.assertEqual(apply_calls_before_status, adapter.applied)
        self.assertEqual("unsynced", inspect_control_plane_status(paths, adapter=adapter).sync_status)

        adapter.live_nft_document = original_listing
        LoaderService(paths, adapter).reconcile()
        self.assertEqual("synced", inspect_control_plane_status(paths, adapter=adapter).sync_status)

    def test_runtime_sync_rejects_missing_unknown_and_timed_out_nft_observations(self):
        paths, adapter = self._applied_runtime()
        adapter.tables.clear()
        status = inspect_control_plane_status(paths, adapter=adapter)
        self.assertEqual("unsynced", status.sync_status)
        self.assertEqual("nft_table_missing", status.sync_reason)

        adapter.tables.add(("ip", "loha_port_forwarder"))
        adapter.live_nft_document = "not-json"
        status = inspect_control_plane_status(paths, adapter=adapter)
        self.assertEqual("unsynced", status.sync_status)
        self.assertEqual("nft_observation_unknown", status.sync_reason)

        with patch.object(adapter, "nft_table_listing", side_effect=ApplyError("listing failed")):
            status = inspect_control_plane_status(paths, adapter=adapter)
        self.assertEqual("unsynced", status.sync_status)
        self.assertEqual("nft_observation_unknown", status.sync_reason)

        with patch.object(
            adapter,
            "nft_table_listing",
            side_effect=CommandTimeoutError(["nft", "--json", "list"], 10.0),
        ):
            status = inspect_control_plane_status(paths, adapter=adapter)
        self.assertEqual("unsynced", status.sync_status)
        self.assertEqual("observation_timeout", status.sync_reason)

    def test_runtime_sync_rejects_service_and_sysctl_mismatch(self):
        paths, adapter = self._applied_runtime()
        adapter.active = False
        status = inspect_control_plane_status(paths, adapter=adapter)
        self.assertEqual("unsynced", status.sync_status)
        self.assertEqual("service_inactive", status.sync_reason)

        adapter.active = True
        adapter.values["net.ipv4.ip_forward"] = "0"
        status = inspect_control_plane_status(paths, adapter=adapter)
        self.assertEqual("unsynced", status.sync_status)
        self.assertEqual("sysctl_unverified", status.sync_reason)

    def test_runtime_sync_rejects_observation_timeouts(self):
        paths, adapter = self._applied_runtime()
        real_run = adapter.run

        def timeout_service_probe(argv, **kwargs):
            if tuple(argv) == ("systemctl", "is-active", "--quiet", paths.service_unit.name):
                raise CommandTimeoutError(argv, kwargs.get("timeout_seconds", 10.0))
            return real_run(argv, **kwargs)

        with patch.object(adapter, "run", side_effect=timeout_service_probe):
            status = inspect_control_plane_status(paths, adapter=adapter)
        self.assertEqual("unsynced", status.sync_status)
        self.assertEqual("observation_timeout", status.sync_reason)

        with patch.object(
            adapter,
            "read_sysctl_value",
            side_effect=CommandTimeoutError(["sysctl", "-n"], 10.0),
        ):
            status = inspect_control_plane_status(paths, adapter=adapter)
        self.assertEqual("unsynced", status.sync_status)
        self.assertEqual("observation_timeout", status.sync_reason)

    def test_runtime_sync_rechecks_state_after_live_observation(self):
        class CommitDuringListingAdapter(RuntimeAdapter):
            committed = False
            mutate_on_listing = False

            def nft_table_listing(self, family, table, *, timeout_seconds=10.0):
                listing = super().nft_table_listing(
                    family, table, timeout_seconds=timeout_seconds
                )
                if self.mutate_on_listing and not self.committed:
                    desired = read_saved_state(self.paths)
                    changed_config = desired.config_text.replace(
                        'LAN_NETS="192.168.10.0/24"',
                        'LAN_NETS="192.168.11.0/24"',
                    )
                    commit_saved(
                        self.paths,
                        config_text=changed_config,
                        rules_text=desired.rules_text,
                        source="concurrent-status-test",
                        reason="status observation race",
                        capture_history=False,
                    )
                    self.committed = True
                return listing

        paths = self._paths()
        adapter = CommitDuringListingAdapter(paths)
        LoaderService(paths, adapter).reconcile()
        adapter.mutate_on_listing = True
        status = inspect_control_plane_status(paths, adapter=adapter)
        self.assertEqual("unsynced", status.sync_status)
        self.assertEqual("state_changed_during_observation", status.sync_reason)

    def test_doctor_fails_once_another_program_changes_the_live_table(self):
        paths = self._paths()
        paths.rules_conf.write_text("PORT\ttcp\t8080\t192.168.10.20\t80\n", encoding="utf-8")
        adapter = RuntimeAdapter(paths)
        LoaderService(paths, adapter).reconcile()
        applied = adapter.live_nft_document

        def doctor():
            return {result.summary_key: result for result in control_plane_doctor_results(paths, adapter=adapter)}

        self.assertEqual("pass", doctor()["doctor.control.runtime_synced"].level)
        live = json.loads(applied)
        live["nftables"][-1]["rule"]["comment"] = "ignored"
        adapter.live_nft_document = json.dumps(live)
        self.assertEqual("pass", doctor()["doctor.control.runtime_synced"].level)

        # The simulated listing carries no rule expressions, so these edits pick a
        # forward rule by position: rewriting one is drift, adding or removing one is a
        # structure mismatch.
        def forward_rules(document):
            return [index for index, record in enumerate(document["nftables"]) if record.get("rule", {}).get("chain") == "forward"]

        def rewrite_forward_rule(document):
            rule = document["nftables"][forward_rules(document)[5]]["rule"]
            rule["expr"] = [{"match": {"op": "in", "left": {"ct": {"key": "status"}}, "right": "dnat"}}, {"accept": None}]

        def insert_mark_rule(document):
            mark_rule = foreign_forward_accept_rule(handle=99)
            mark_rule["rule"]["expr"] = [{"match": {"op": "==", "left": {"meta": {"key": "mark"}}, "right": 1}}, {"accept": None}]
            document["nftables"].insert(forward_rules(document)[5], mark_rule)

        def delete_forward_rule(document):
            del document["nftables"][forward_rules(document)[5]]

        def change_listen_ip(document):
            element = next(record["element"] for record in document["nftables"] if record.get("element", {}).get("name") == "listen_ips")
            element["elem"] = ["203.0.113.99"]

        for mutate, reason in (
            (rewrite_forward_rule, "nft_drift"),
            (insert_mark_rule, "nft_semantic_mismatch"),
            (delete_forward_rule, "nft_semantic_mismatch"),
            (change_listen_ip, "nft_semantic_mismatch"),
        ):
            with self.subTest(change=mutate.__name__):
                document = json.loads(applied)
                mutate(document)
                adapter.live_nft_document = json.dumps(document)
                results = doctor()
                self.assertEqual(["doctor.control.runtime_table_changed"], list(results))
                self.assertEqual("fail", results["doctor.control.runtime_table_changed"].level)
                self.assertEqual(reason, results["doctor.control.runtime_table_changed"].values["reason"])

    def test_service_and_sysctl_are_judged_before_nft(self):
        paths, adapter = self._applied_runtime()
        adapter.tables.clear()
        adapter.values["net.ipv4.ip_forward"] = "0"
        status = inspect_control_plane_status(paths, adapter=adapter)
        self.assertEqual(("unsynced", "sysctl_unverified"), (status.sync_status, status.sync_reason))

    def test_the_recorded_local_address_check_is_none_without_a_usable_record(self):
        paths, _adapter = self._applied_runtime()
        self.assertIs(True, recorded_listen_local_check(paths))
        record = json.loads(paths.nft_drift_file.read_text(encoding="utf-8"))
        paths.nft_drift_file.write_text(json.dumps(dict(record, listen_local_check=False)), encoding="utf-8")
        self.assertIs(False, recorded_listen_local_check(paths))
        for text in ("not json", json.dumps({key: value for key, value in record.items() if key != "listen_local_check"})):
            with self.subTest(text=text):
                paths.nft_drift_file.write_text(text, encoding="utf-8")
                self.assertIsNone(recorded_listen_local_check(paths))
        paths.nft_drift_file.unlink()
        self.assertIsNone(recorded_listen_local_check(paths))

    def test_doctor_and_control_json_report_drift_with_its_reason(self):
        paths, adapter = self._applied_runtime()
        live = json.loads(adapter.live_nft_document)
        live["nftables"].append(foreign_forward_accept_rule(handle=99))
        adapter.live_nft_document = json.dumps(live)

        doctor_results = control_plane_doctor_results(paths, adapter=adapter)
        self.assertIn(
            "doctor.control.runtime_table_changed",
            {result.summary_key for result in doctor_results},
        )
        payload = _json_control_plane_payload(paths, adapter=adapter)
        self.assertEqual(("unsynced", "nft_semantic_mismatch"), (payload["sync_status"], payload["sync_reason"]))
        self.assertEqual(
            {"sync_status", "sync_reason", "exposed_ports", "missing_listen_ips", "listen_local_check"},
            set(payload),
        )
        self.assertIs(True, payload["listen_local_check"])
        self.assertEqual((), payload["missing_listen_ips"])

    def _main_json(self, paths, adapter, *argv):
        out = io.StringIO()
        with patch("loha.cli.require_root"), patch("loha.cli.Paths.for_host", return_value=paths), \
                system_adapter_for_commands(adapter), redirect_stdout(out), redirect_stderr(io.StringIO()):
            status = main(["--json", *argv])
        return status, json.loads(out.getvalue())

    def test_every_json_control_plane_is_the_live_status_config_show_reports(self):
        paths, adapter = self._applied_runtime()
        status, shown = self._main_json(paths, adapter, "config", "show")
        self.assertEqual(0, status, shown)
        self.assertEqual(
            ("synced", "", []),
            tuple(shown["control_plane"][key] for key in ("sync_status", "sync_reason", "missing_listen_ips")),
        )
        for argv in (
            ("list",),
            ("config", "get", "LAN_NETS"),
            ("config", "history", "status"),
            ("config", "history", "show"),
            ("rules", "render"),
            ("port", "add", "tcp", "9999", "192.168.10.20", "--force", "--check"),
            ("rpfilter", "status"),
            ("conntrack", "status"),
            ("update", "status"),
            ("update", "auto", "status"),
        ):
            with self.subTest(argv=argv):
                status, payload = self._main_json(paths, adapter, *argv)
                self.assertEqual(0, status, payload)
                self.assertEqual(shown["control_plane"], payload["control_plane"])

    def test_an_error_document_reports_a_failed_observation_and_keeps_the_error(self):
        paths, adapter = self._applied_runtime()

        def unreadable(*_args, **_kwargs):
            raise ApplyError("nft list table failed")

        adapter.nft_table_listing = unreadable
        for name, failure, code in (
            ("cancelled", KeyboardInterrupt(), 130),
            ("failed", ControlStateError("boom"), 5),
        ):
            with self.subTest(name), patch("loha.cli.cmd_list", side_effect=failure):
                status, payload = self._main_json(paths, adapter, "list")
                self.assertEqual((code, code), (status, payload["error"]["exit_code"]), payload)
                self.assertFalse(payload["ok"])
                self.assertEqual(
                    ("unsynced", "nft_observation_unknown"),
                    (payload["control_plane"]["sync_status"], payload["control_plane"]["sync_reason"]),
                )
        # A status query that fails as a whole leaves control_plane out; the error stays.
        with patch("loha.cli_views.inspect_control_plane_status", side_effect=ApplyError("lost")), patch(
            "loha.cli.cmd_list", side_effect=ControlStateError("boom")
        ):
            status, payload = self._main_json(paths, adapter, "list")
        self.assertEqual((5, False), (status, "control_plane" in payload))
        self.assertIn("boom", payload["error"]["message"])

    def test_runtime_sync_rejects_live_chain_rule_map_and_set_drift(self):
        paths, adapter = self._applied_runtime()
        expected = adapter.live_nft_document

        def extra_rule(document):
            document["nftables"].append(foreign_forward_accept_rule(handle=99))

        def remove_forward_chain(document):
            document["nftables"] = [
                record
                for record in document["nftables"]
                if record.get("chain", {}).get("name") != "forward"
            ]

        def remove_forward_rule(document):
            index = next(
                index
                for index, record in enumerate(document["nftables"])
                if record.get("rule", {}).get("chain") == "forward"
            )
            del document["nftables"][index]

        def extra_chain(document):
            chain_record = next(
                record
                for record in document["nftables"]
                if record.get("chain", {}).get("name") == "forward"
            )
            new_record = json.loads(json.dumps(chain_record))
            new_record["chain"]["name"] = "foreign_chain"
            new_record["chain"]["handle"] = 999
            document["nftables"].append(new_record)

        def extra_map_element(document):
            nft_map = next(
                record["map"]
                for record in document["nftables"]
                if record.get("map", {}).get("name") == "dnat_rules"
            )
            nft_map.setdefault("elem", []).append(
                [
                    {"concat": ["tcp", 80]},
                    {"concat": ["198.51.100.99", 8080]},
                ]
            )

        def extra_set_element(document):
            nft_set = next(
                record["set"]
                for record in document["nftables"]
                if record.get("set", {}).get("name") == "listen_ips"
            )
            nft_set.setdefault("elem", []).append("198.51.100.99")

        mutations = (
            ("extra rule", extra_rule),
            ("missing chain", remove_forward_chain),
            ("missing rule", remove_forward_rule),
            ("extra chain", extra_chain),
            ("extra map element", extra_map_element),
            ("extra set element", extra_set_element),
        )
        for name, mutate in mutations:
            with self.subTest(name=name):
                document = json.loads(expected)
                mutate(document)
                adapter.live_nft_document = json.dumps(document)
                status = inspect_control_plane_status(paths, adapter=adapter)
                self.assertEqual("unsynced", status.sync_status)
                self.assertIn(
                    status.sync_reason,
                    {"nft_semantic_mismatch", "nft_observation_unknown"},
                )

    def test_wizard_plan_reads_the_saved_pair_as_written_or_starts_from_defaults(self):
        from loha.cli_state import _read_config_wizard_plan
        from loha.config import parse_canonical_text, recommended_config
        from loha.models import CanonicalConfig

        paths = self._paths()
        # A rule outside LISTEN_IPS: the wizard reads the pair without checking that it fits.
        rules_text = "BACKEND\tVM_WEB\t192.168.10.20\nPORT\ttcp\t198.51.100.9:8080\tVM_WEB\t80\n"
        paths.rules_conf.write_text(rules_text, encoding="utf-8")
        config_text = paths.loha_conf.read_text(encoding="utf-8")
        snapshot, _config, _notices = _read_config_wizard_plan(paths, adapter=RuntimeAdapter(paths))
        # Exactly the saved keys: no defaults filled in.
        self.assertEqual(CanonicalConfig(parse_canonical_text(config_text)), snapshot.config)
        self.assertEqual((config_text, rules_text), (snapshot.config_text, snapshot.rules_text))
        self.assertEqual(1, len(snapshot.rules.ports))

        paths.loha_conf.unlink()
        snapshot, config, _notices = _read_config_wizard_plan(paths, adapter=RuntimeAdapter(paths))
        self.assertEqual((recommended_config(), recommended_config()), (snapshot.config, config))
        self.assertEqual(("", rules_text), (snapshot.config_text, snapshot.rules_text))

        paths.loha_conf.write_text("", encoding="utf-8")
        with self.assertRaisesRegex(FileNotFoundError, "loha.conf is missing"):
            _read_config_wizard_plan(paths, adapter=RuntimeAdapter(paths))

    def test_a_broken_rules_file_is_reported_before_a_broken_config(self):
        paths = self._paths()
        paths.loha_conf.write_text("not valid config\n", encoding="utf-8")
        paths.rules_conf.write_text("garbage\n", encoding="utf-8")
        with self.assertRaisesRegex(LohaError, r"^line 1: unknown rule type \(garbage\)$"):
            read_saved_state(paths)

    def test_missing_config_without_a_default_fails_closed(self):
        paths = self._paths()
        paths.loha_conf.unlink()
        # Without a default the read must refuse, not go on with an empty config.
        with self.assertRaisesRegex(FileNotFoundError, "loha.conf is missing"):
            read_saved_state(paths)

    def _committed_paths(self):
        paths = self._paths()
        commit_saved(
            paths,
            config_text=paths.loha_conf.read_text(encoding="utf-8"),
            rules_text="",
            source="test",
            reason="initial",
        )
        return paths

    def test_a_stale_plan_is_rejected_without_overwriting_new_state(self):
        paths = self._committed_paths()
        config_text = paths.loha_conf.read_text(encoding="utf-8")
        planned_from = (config_text, "")
        commit_saved(
            paths,
            config_text=config_text.replace("eth1", "eth2"),
            rules_text="",
            source="test",
            reason="fresh",
        )
        with self.assertRaisesRegex(ControlStateError, "stale plan"):
            commit_saved(
                paths,
                config_text=config_text.replace("eth1", "eth9"),
                rules_text="",
                source="test",
                reason="stale",
                expected_texts=planned_from,
            )
        self.assertIn("eth2", paths.loha_conf.read_text(encoding="utf-8"))
        self.assertNotIn("eth9", paths.loha_conf.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
