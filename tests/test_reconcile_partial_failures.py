import multiprocessing
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from loha.config import normalize_mapping, render_canonical_text
from loha.control_tx import commit_desired_state, inspect_control_plane_status
from loha.exceptions import ApplyError, ControlLockError
from loha.loader import LoaderService
from loha.locks import control_lock
from loha.models import Paths
from saved_state import commit_saved, saved_state_under_held_lock
from runtime_helpers import applies_sysctl, managed_sysctl_values, service_action_result, sysctl_file_values, sysctl_write_result
from test_loader import FakeAdapter
from nft_fixtures import FakeNftProbe, simulate_nft_listing_from_desired


def _save_a_change_when_told(paths, go, outcome):
    go.wait(5)
    try:
        with control_lock(paths, timeout_seconds=0.1, poll_interval_seconds=0.01) as lock:
            commit_desired_state(
                lock,
                config_text=paths.loha_conf.read_text(encoding="utf-8"),
                rules_text="BACKEND\tVM_API\t192.0.2.20\n",
                source="concurrent-admin",
                reason="change-interleave",
                capture_history=False,
            )
        outcome.put("saved")
    except ControlLockError:
        outcome.put("refused")


class ReconcilePaths(Paths):
    @property
    def forwarding_sysctl(self):
        return self.etc_dir / "sysctl.d" / "90-loha-forwarding.conf"

    @property
    def conntrack_sysctl(self):
        return self.etc_dir / "sysctl.d" / "90-loha-conntrack.conf"

    @property
    def conntrack_modprobe(self):
        return self.etc_dir / "modprobe.d" / "loha-conntrack.conf"


class ReconcileAdapter(FakeAdapter):
    def __init__(self, paths, config):
        super().__init__()
        self.paths = paths
        self.live_nft_document = None
        self.values = managed_sysctl_values(config)
        self.values.update({
            "net.netfilter.nf_conntrack_max": "262144",
            "net.netfilter.nf_conntrack_count": "0",
        })
        self.run_calls = []
        self.active = True
        self.fail_sysctl = False
        self.fail_nft = False
        self.fail_readback = False
        self.interrupt_after_nft = False
        self.after_nft = None

    def run(self, argv, *, input_text="", check=True, timeout_seconds=None):
        self.run_calls.append(tuple(argv))
        if applies_sysctl(argv):
            if self.fail_sysctl:
                return subprocess.CompletedProcess(argv, 1, "", "sysctl failed")
            self.values.update(sysctl_file_values(
                saved_state_under_held_lock(self.paths).config
            ))
            return subprocess.CompletedProcess(argv, 0, "", "")
        written = sysctl_write_result(self.values, argv)
        if written is not None:
            return written
        if list(argv) == ["systemctl", "is-active", "--quiet", self.paths.service_unit.name]:
            return subprocess.CompletedProcess(argv, 0 if self.active else 3, "", "")
        # A service action reaches the hook, which raises the reconciler-specific
        # AssertionError; any other argv falls through to the generic one.
        service_action_result(self, argv)
        reply = FakeNftProbe().answer(argv, input_text)
        if reply is not None:
            return reply
        raise AssertionError(f"unexpected command: {argv!r}")

    def read_sysctl_value(self, key, *, timeout_seconds=None):
        if self.fail_readback and key == "net.ipv4.ip_forward":
            return "0"
        return self.values.get(key, "0")

    def nft_apply(self, ruleset, *, check_only=False):
        if self.fail_nft and not check_only:
            raise ApplyError("nft apply failed")
        super().nft_apply(ruleset, check_only=check_only)
        if not check_only and self.after_nft is not None:
            self.after_nft()
        if not check_only and self.interrupt_after_nft:
            raise KeyboardInterrupt("nft interrupted after commit")

    def nft_apply_with_evidence(self, ruleset, *, timeout_seconds=30.0):
        self.nft_apply(ruleset)
        self.live_nft_document = simulate_nft_listing_from_desired(self.paths)
        return "fake native nft echo\n"

    def nft_table_listing(self, family, table, *, timeout_seconds=10.0):
        if self.nft_table_presence(family, table) is not True:
            return None
        return self.live_nft_document

    def systemctl(self, action, unit=""):
        raise AssertionError("the reconciler must not call or wait for its own systemd unit")


def _judged(paths, adapter):
    status = inspect_control_plane_status(paths, adapter=adapter)
    return status.sync_status, status.sync_reason


UNRECORDED = ("unsynced", "apply_unrecorded")
SYNCED = ("synced", "")


class ReconcilePartialFailureTests(unittest.TestCase):
    def _paths(self, *, config_overrides=None):
        self.temp = tempfile.TemporaryDirectory(prefix="loha-reconcile-")
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        paths = ReconcilePaths(owner_uid=os.getuid(), etc_dir=root / "etc", run_dir=root / "run")
        # Model the non-group-writable /etc tree independently of the
        # developer's umask; production shared writes reject replaceable parents.
        (root / "etc").mkdir(mode=0o755)
        (root / "etc" / "sysctl.d").mkdir(mode=0o755)
        (root / "etc" / "modprobe.d").mkdir(mode=0o755)
        config = normalize_mapping({
            "EXTERNAL_IFS": "eth0",
            "LISTEN_IPS": "203.0.113.10",
            "DEFAULT_SNAT_IP": "203.0.113.10",
            "LAN_IFS": "eth1",
            "LAN_NETS": "192.168.10.0/24",
            "RP_FILTER_MODE": "loose_scoped",
        } | (config_overrides or {}))
        desired = commit_saved(
            paths,
            config_text=render_canonical_text(config),
            rules_text="",
            source="ticket-05",
            reason="fixture",
            capture_history=False,
        )
        return paths, config, desired

    def test_cold_start_rebuilds_from_durable_desired_state_when_run_metadata_is_missing(self):
        paths, config, _desired = self._paths()
        adapter = ReconcileAdapter(paths, config)
        self.assertTrue(paths.loha_conf.exists())
        shutil.rmtree(paths.run_dir, ignore_errors=True)

        LoaderService(paths, adapter).reconcile()

        self.assertEqual(SYNCED, _judged(paths, adapter))
        self.assertTrue(adapter.tables)

    def test_sysctl_success_then_nft_failure_is_unsynced(self):
        paths, config, _desired = self._paths()
        adapter = ReconcileAdapter(paths, config)
        adapter.fail_nft = True

        with self.assertRaises(ApplyError):
            LoaderService(paths, adapter).reconcile()

        self.assertFalse(paths.nft_drift_file.exists())
        self.assertEqual(UNRECORDED, _judged(paths, adapter))

    def test_nft_success_then_sysctl_readback_failure_is_unsynced(self):
        paths, config, _desired = self._paths()
        adapter = ReconcileAdapter(paths, config)
        adapter.after_nft = lambda: setattr(adapter, "fail_readback", True)

        with self.assertRaises(ApplyError):
            LoaderService(paths, adapter).reconcile()

        self.assertEqual(UNRECORDED, _judged(paths, adapter))
        self.assertTrue(adapter.tables)

    def test_a_drift_record_that_cannot_be_written_leaves_the_runtime_unsynced(self):
        paths, config, _desired = self._paths()
        adapter = ReconcileAdapter(paths, config)
        from loha import loader
        real_write = loader.write_private_text_atomic

        def fail_record(path, text, **kwargs):
            if path == paths.nft_drift_file:
                raise OSError("drift record disk full")
            return real_write(path, text, **kwargs)

        with patch("loha.loader.write_private_text_atomic", side_effect=fail_record):
            with self.assertRaisesRegex(OSError, "drift record disk full"):
                LoaderService(paths, adapter).reconcile()

        self.assertEqual(UNRECORDED, _judged(paths, adapter))

    def test_a_retry_rechecks_sysctl_and_nft_from_the_beginning(self):
        paths, config, _desired = self._paths()
        adapter = ReconcileAdapter(paths, config)
        adapter.fail_nft = True
        with self.assertRaises(ApplyError):
            LoaderService(paths, adapter).reconcile()
        first_sysctl_count = len([call for call in adapter.run_calls if applies_sysctl(call)])
        first_nft_count = len([item for item in adapter.applied if item[0] == "apply"])
        # Another program changed a managed value in between: the unchanged
        # file is loaded again because the readback no longer matches.
        adapter.values["net.ipv4.conf.eth0.rp_filter"] = "1"

        adapter.fail_nft = False
        LoaderService(paths, adapter).reconcile()

        loads = [call for call in adapter.run_calls if applies_sysctl(call)]
        self.assertEqual(first_sysctl_count + 1, len(loads))
        self.assertEqual(("sysctl", "-p", str(paths.forwarding_sysctl)), loads[-1])
        self.assertEqual(first_nft_count + 1, len([item for item in adapter.applied if item[0] == "apply"]))
        self.assertEqual(SYNCED, _judged(paths, adapter))

    def test_a_change_cannot_be_saved_while_a_reconcile_runs(self):
        paths, config, _desired = self._paths()
        adapter = ReconcileAdapter(paths, config)
        # Another command in its own process, started before the reconcile
        # takes the lock, tries to save once the table is committed.
        context = multiprocessing.get_context("fork")
        go, outcome = context.Event(), context.Queue()
        other = context.Process(target=_save_a_change_when_told, args=(paths, go, outcome))
        other.start()
        self.addCleanup(other.join, 5)

        def commit_a_change():
            go.set()
            self.assertEqual("refused", outcome.get(timeout=5))

        adapter.after_nft = commit_a_change
        LoaderService(paths, adapter).reconcile()

        self.assertNotIn("192.0.2.20", paths.rules_conf.read_text(encoding="utf-8"))
        self.assertEqual(SYNCED, _judged(paths, adapter))

    def test_process_interruption_after_nft_is_fail_closed_and_retryable(self):
        paths, config, _desired = self._paths()
        adapter = ReconcileAdapter(paths, config)
        adapter.interrupt_after_nft = True
        with self.assertRaises(KeyboardInterrupt):
            LoaderService(paths, adapter).reconcile()
        self.assertEqual(UNRECORDED, _judged(paths, adapter))

        adapter.interrupt_after_nft = False
        LoaderService(paths, adapter).reconcile()
        self.assertEqual(SYNCED, _judged(paths, adapter))

    def test_complete_coordinator_chain_is_the_only_success_path(self):
        paths, config, _desired = self._paths()
        adapter = ReconcileAdapter(paths, config)

        message = LoaderService(paths, adapter).reconcile()

        self.assertIn("Full ruleset initialized successfully", message)
        self.assertEqual(SYNCED, _judged(paths, adapter))

    def test_runtime_query_requires_live_service_and_nft_facts(self):
        paths, config, _desired = self._paths()
        adapter = ReconcileAdapter(paths, config)
        LoaderService(paths, adapter).reconcile()
        adapter.active = False
        self.assertEqual("unsynced", inspect_control_plane_status(paths, adapter=adapter).sync_status)
        adapter.active = True
        adapter.tables.clear()
        self.assertEqual("unsynced", inspect_control_plane_status(paths, adapter=adapter).sync_status)


if __name__ == "__main__":
    unittest.main()
