"""`loha reload --drop-connections` end to end: the request, the reconcile that claims it, and the outcome."""

import io
import json
import os
import subprocess
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from loha import cli, cli_state, conntrack_revoke
from loha.config import normalize_mapping, render_canonical_text
from loha.conntrack_revoke import Ctnetlink, process_start_time, saved_pair_sha256
from loha.control_tx import inspect_control_plane_status, read_desired_state
from loha.exceptions import ApplyError
from loha.loader import LoaderService
from loha.locks import control_lock
from runtime_helpers import RuntimeAdapter, isolated_paths, make_directory
from saved_state import commit_saved
from test_conntrack_revoke import RECORDED, FakeKernel

RULES = "BACKEND\tWEB\t192.0.2.2\nPORT\ttcp\t8080-8081\tWEB\t80-81\n"
# The recorded connections of the two mappings removed below.
DROPPED = ("loha_listen_8080", "loha_zone1_second_listen_8081")


class DropRequestTests(unittest.TestCase):
    def setUp(self):
        self.paths = isolated_paths(self)
        make_directory(self.paths.etc_dir)
        self.adapter = RuntimeAdapter(self.paths)
        self.kernel = FakeKernel(RECORDED.values())
        self.save(RULES)
        self.assertEqual(0, self.loha("reload")[0])

    def save(self, rules_text, **config):
        values = {
            "EXTERNAL_IFS": "eth0", "LISTEN_IPS": "198.51.100.1,198.51.100.6", "DEFAULT_SNAT_IP": "198.51.100.1",
            "LAN_IFS": "eth1", "LAN_NETS": "192.168.10.0/24", **config,
        }
        commit_saved(
            self.paths, config_text=render_canonical_text(normalize_mapping(values)), rules_text=rules_text,
            source="test", reason="test", capture_history=False,
        )

    def loha(self, *argv, json_output=True):
        """Run the command against the fake host, whose reload runs the real loader.

        Returns the exit status and the JSON it printed, or its text without ``json_output``.
        """
        output = io.StringIO()
        with patch.object(cli.Paths, "for_host", return_value=self.paths), patch.object(
            cli_state, "SubprocessSystemAdapter", return_value=self.adapter
        ), patch.object(cli, "require_root"), patch.object(
            conntrack_revoke, "Ctnetlink", lambda: Ctnetlink(self.kernel)
        ), redirect_stdout(output), redirect_stderr(io.StringIO()):
            status = cli.main(["--json", *argv] if json_output else list(argv))
        return status, json.loads(output.getvalue()) if json_output else output.getvalue()

    def left(self):
        return [name for name, entry in RECORDED.items() if entry in self.kernel.table]

    def leave_request(self, **fields):
        """Leave the file a pending request of this process would be, with ``fields`` changed."""
        own = os.getpid()
        request = {
            "schema_version": 1, "id": "other", "requester_pid": own, "requester_start": process_start_time(own),
            "saved_sha256": saved_pair_sha256(self.paths.loha_conf.read_text(), self.paths.rules_conf.read_text()),
            "state": "requested", "claimant_pid": None, "outcome": None, **fields,
        }
        make_directory(self.paths.run_dir, 0o700)
        self.paths.drop_request_file.write_text(json.dumps(request))

    def test_the_reload_drops_the_connections_of_the_mappings_it_removes(self):
        self.save("")
        status, payload = self.loha("reload", "--drop-connections")
        self.assertEqual(0, status, payload)
        self.assertEqual({"revoked_mappings": 4, "matched": 2, "deleted": 2}, payload["connections"])
        self.assertEqual([name for name in RECORDED if name not in DROPPED], self.left())
        self.assertFalse(os.path.lexists(self.paths.drop_request_file))

    def test_the_text_output_says_what_was_dropped(self):
        self.save("")
        status, text = self.loha("reload", "--drop-connections", json_output=False)
        self.assertEqual(0, status, text)
        self.assertEqual("Dropped 2 connections of 4 removed mappings", text.splitlines()[-1])

    def test_a_mapping_another_reload_removed_first_keeps_its_connections(self):
        # The other reload did not ask to drop connections; by the time this
        # one runs, the table it starts from no longer has the mapping.
        self.save("")
        self.assertEqual(0, self.loha("reload")[0])
        status, payload = self.loha("reload", "--drop-connections")
        self.assertEqual(0, status, payload)
        self.assertEqual({"revoked_mappings": 0, "matched": 0, "deleted": 0}, payload["connections"])
        self.assertEqual(list(RECORDED), self.left())

    def test_a_change_saved_after_the_request_drops_nothing_and_exits_4(self):
        self.save("")
        run_loader = self.adapter.systemctl

        def another_command_saves_first(action, unit=""):
            # Saved while this command waits for systemd, so before any reconcile claims its request.
            self.save(RULES.replace("8080-8081\tWEB\t80-81", "8080\tWEB\t80"))
            run_loader(action, unit)

        with patch.object(self.adapter, "systemctl", another_command_saves_first):
            status, payload = self.loha("reload", "--drop-connections")
        self.assertEqual(4, status, payload)
        self.assertIn("another command changed the configuration", payload["error"]["message"])
        self.assertIn("no connections were dropped", payload["error"]["message"])
        self.assertEqual(list(RECORDED), self.left())
        self.assertFalse(os.path.lexists(self.paths.drop_request_file))
        # The reconcile itself ran, with the other command's pair.
        self.assertEqual("synced", inspect_control_plane_status(self.paths, adapter=self.adapter).sync_status)

    def test_a_second_request_while_one_is_pending_exits_4_and_leaves_it(self):
        with subprocess.Popen(["sleep", "30"]) as other:
            self.addCleanup(other.kill)
            self.leave_request(requester_pid=other.pid, requester_start=process_start_time(other.pid))
            before = self.paths.drop_request_file.read_bytes()
            status, payload = self.loha("reload", "--drop-connections")
            self.assertEqual(4, status, payload)
            self.assertIn(f"(process {other.pid}) is in progress", payload["error"]["message"])
            self.assertEqual(before, self.paths.drop_request_file.read_bytes())
            other.kill()

    def test_a_request_whose_command_is_gone_is_discarded_by_the_reconcile(self):
        gone = subprocess.Popen(["true"])
        gone.wait()
        for name, fields in (
            ("exited", {"requester_pid": gone.pid, "requester_start": "1"}),
            # The same PID given to a later process: its start time differs.
            ("pid reused", {"requester_start": "0"}),
        ):
            with self.subTest(name):
                self.save("")
                self.leave_request(**fields)
                journal = io.StringIO()
                with patch.object(conntrack_revoke, "Ctnetlink", side_effect=AssertionError("no drop")), redirect_stderr(
                    journal
                ):
                    LoaderService(self.paths, self.adapter).reconcile()
                self.assertIn("discarded the connection-drop request of process", journal.getvalue())
                self.assertFalse(os.path.lexists(self.paths.drop_request_file))
                self.assertEqual(list(RECORDED), self.left())
                self.save(RULES)
                LoaderService(self.paths, self.adapter).reconcile()

    def test_a_claimed_request_is_not_run_again(self):
        self.save("")
        self.leave_request(state=conntrack_revoke.CLAIMED, claimant_pid=1)
        with patch.object(conntrack_revoke, "Ctnetlink", side_effect=AssertionError("no drop")):
            LoaderService(self.paths, self.adapter).reconcile()
        request = json.loads(self.paths.drop_request_file.read_text())
        self.assertEqual(("claimed", None), (request["state"], request["outcome"]))

    def test_without_conntrack_netlink_nothing_changes_and_it_exits_8(self):
        self.save("")
        self.kernel.stats_error = 1  # EPERM
        applied = len(self.adapter.applied)
        status, payload = self.loha("reload", "--drop-connections")
        self.assertEqual(8, status, payload)
        self.assertEqual(
            ("conntrack_unavailable", "connections", 8, {"committed": False, "errors": {"EPERM": 1}}),
            tuple(payload["error"][key] for key in ("code", "category", "exit_code", "details")),
        )
        self.assertEqual(applied, len(self.adapter.applied))
        self.assertTrue(self.paths.nft_drift_file.exists())
        self.assertFalse(os.path.lexists(self.paths.drop_request_file))

    def test_a_drop_that_fails_after_the_commit_keeps_the_rules_and_exits_8(self):
        self.save("")
        self.kernel.delete_error = 16  # EBUSY
        status, payload = self.loha("reload", "--drop-connections")
        self.assertEqual(8, status, payload)
        self.assertEqual("connections_not_dropped", payload["error"]["code"])
        self.assertTrue(payload["error"]["details"]["committed"])
        self.assertEqual("synced", inspect_control_plane_status(self.paths, adapter=self.adapter).sync_status)

    def test_the_request_is_removed_when_the_reload_fails(self):
        self.adapter.active = False
        status, payload = self.loha("reload", "--drop-connections")
        self.assertEqual(5, status, payload)
        self.assertFalse(os.path.lexists(self.paths.drop_request_file))

    def test_a_loader_killed_at_the_unit_time_limit_fails_the_command_with_systemd_s_message(self):
        # What systemctl prints when loha.service's TimeoutStartSec kills a stuck
        # loader: a reload keeps the unit active, a start leaves it failed.
        reload_text = (
            'Job for loha.service failed.\n'
            'See "systemctl status loha.service" and "journalctl -xeu loha.service" for details.'
        )
        start_text = reload_text.replace("failed.", "failed because a timeout was exceeded.", 1)

        def killed_after_claiming(action, unit=""):
            # The loader took the lock, claimed any request and removed the
            # drift record, then hung until systemd killed it.
            with control_lock(self.paths) as lock:
                desired = read_desired_state(lock)
                conntrack_revoke.claim_drop_request(lock, (desired.config_text, desired.rules_text))
            self.paths.nft_drift_file.unlink(missing_ok=True)
            if action == "start":
                self.adapter.active = False
            raise ApplyError(start_text if action == "start" else reload_text)

        self.save("")
        for argv, text in (
            (("reload",), reload_text),
            (("reload", "--drop-connections"), reload_text),
            (("start",), start_text),
        ):
            with self.subTest(argv):
                self.assertEqual(0, self.loha("stop" if argv == ("start",) else "reload")[0])
                with patch.object(self.adapter, "systemctl", killed_after_claiming):
                    status, payload = self.loha(*argv)
                self.assertEqual(5, status, payload)
                self.assertEqual("apply", payload["error"]["category"])
                self.assertEqual(text, payload["error"]["message"])
                self.assertFalse(os.path.lexists(self.paths.drop_request_file))
                self.assertEqual("unsynced", inspect_control_plane_status(self.paths, adapter=self.adapter).sync_status)
        self.assertEqual(list(RECORDED), self.left())

    def test_a_reload_that_ran_no_reconcile_is_not_taken_for_a_drop(self):
        with patch.object(self.adapter, "systemctl", lambda action, unit="": None):
            status, payload = self.loha("reload", "--drop-connections")
        self.assertEqual(5, status, payload)
        self.assertIn("did not finish", payload["error"]["message"])
        self.assertFalse(os.path.lexists(self.paths.drop_request_file))


    def test_an_outcome_this_version_did_not_write_is_taken_for_none(self):
        valid = {"code": None, "connections": {"revoked_mappings": 4, "matched": 2, "deleted": 2}}
        for name, outcome in (
            ("a field missing", {"code": None}),
            ("a count of the wrong type", {**valid, "connections": {**valid["connections"], "deleted": "2"}}),
            ("a bool for a count", {**valid, "connections": {**valid["connections"], "deleted": True}}),
            ("a failure without its details", {"code": "connections_not_dropped", "message": "not dropped"}),
        ):
            with self.subTest(name):
                def reconcile_writing(action, unit="", outcome=outcome):
                    # Stands in for a loader that leaves an outcome this version does not know.
                    request = json.loads(self.paths.drop_request_file.read_text())
                    request.update(state="done", claimant_pid=1, outcome=outcome)
                    self.paths.drop_request_file.write_text(json.dumps(request))

                with patch.object(self.adapter, "systemctl", reconcile_writing):
                    status, payload = self.loha("reload", "--drop-connections")
                self.assertEqual(5, status, payload)
                self.assertIn("did not finish", payload["error"]["message"])
                self.assertFalse(os.path.lexists(self.paths.drop_request_file))

    def test_a_bool_is_not_taken_for_a_number_in_the_request(self):
        # json reads true as a bool, which Python counts as the int 1.
        for field in ("schema_version", "requester_pid"):
            with self.subTest(field):
                self.save("")
                self.leave_request(**{field: True})
                journal = io.StringIO()
                with patch.object(conntrack_revoke, "Ctnetlink", side_effect=AssertionError("no drop")), redirect_stderr(
                    journal
                ):
                    LoaderService(self.paths, self.adapter).reconcile()
                self.assertIn("removed an unreadable connection-drop request", journal.getvalue())
                self.assertFalse(os.path.lexists(self.paths.drop_request_file))
                self.assertEqual(list(RECORDED), self.left())
                self.save(RULES)
                LoaderService(self.paths, self.adapter).reconcile()

    def test_connections_dropped_before_the_runtime_failed_to_verify_are_in_the_details(self):
        self.save("")
        # Another program turns forwarding off right after the reconcile.
        self.adapter.override_after_reload = True
        status, payload = self.loha("reload", "--drop-connections")
        self.assertEqual(5, status, payload)
        self.assertEqual(
            {"connections": {"revoked_mappings": 4, "matched": 2, "deleted": 2}}, payload["error"]["details"]
        )
        self.assertIn("the reload dropped 2 connections of 4 removed mappings", payload["error"]["message"])


if __name__ == "__main__":
    unittest.main()
