import io
import json
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from loha import cli, cli_state
from loha.config import normalize_mapping, render_canonical_text
from loha.exceptions import ControlStateError
from loha.system_apply import sync_system_features
from loha.models import Paths
from saved_state import commit_saved, holding, read_saved_state
from runtime_helpers import applies_sysctl
from test_cli import RecordingAdapter


class TuningPaths(Paths):
    @property
    def forwarding_sysctl(self):
        return self.etc_dir / "forwarding.conf"

    @property
    def conntrack_sysctl(self):
        return self.etc_dir / "conntrack.conf"

    @property
    def conntrack_modprobe(self):
        return self.etc_dir / "modprobe.conf"


class FailingSysctlAdapter(RecordingAdapter):
    fail = True
    available = True
    expected_max = "262144"
    expected_buckets = "65536"

    def command_exists(self, name):
        return self.available and super().command_exists(name)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # What the kernel holds: only a sysctl run that succeeds changes it.
        self.live = (self.expected_max, self.expected_buckets)

    def run(self, argv, **kwargs):
        result = super().run(argv, **kwargs)
        if self.fail:
            return subprocess.CompletedProcess(argv, 1, "", "test sysctl failure")
        if applies_sysctl(argv):
            self.live = (self.expected_max, self.expected_buckets)
        return result

    def read_sysctl_value(self, key):
        return {
            "net.ipv4.ip_forward": "1",
            "net.ipv4.conf.eth0.rp_filter": "2",
            "net.ipv4.conf.eth1.rp_filter": "2",
            "net.netfilter.nf_conntrack_max": self.live[0],
            "net.netfilter.nf_conntrack_buckets": self.live[1],
            "net.netfilter.nf_conntrack_count": "0",
        }.get(key, "0")


class MismatchedSysctlAdapter(FailingSysctlAdapter):
    def read_sysctl_value(self, key):
        if key == "net.netfilter.nf_conntrack_max":
            return "1"
        return super().read_sysctl_value(key)


class SystemApplyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.paths = TuningPaths(owner_uid=os.getuid(), etc_dir=base / "etc", run_dir=base / "run")
        config = normalize_mapping({
            "EXTERNAL_IFS": "eth0",
            "LISTEN_IPS": "203.0.113.10", "DEFAULT_SNAT_IP": "203.0.113.10",
            "LAN_IFS": "eth1", "LAN_NETS": "192.168.10.0/24",
        })
        commit_saved(self.paths, config_text=render_canonical_text(config),
                             rules_text="", source="test", reason="fixture", capture_history=False)
        self.adapter = FailingSysctlAdapter()

    def invoke(self, *args):
        if args[:2] == ("conntrack", "set"):
            self.adapter.expected_max = str(args[2])
            self.adapter.expected_buckets = "131072" if args[2] == "500000" else "32768"
        with patch.object(cli.Paths, "for_host", return_value=self.paths), \
                patch.object(cli_state, "SubprocessSystemAdapter", return_value=self.adapter), \
                patch.object(cli, "require_root"), redirect_stdout(io.StringIO()) as output:
            code = cli.main(["--json", *args])
        return code, json.loads(output.getvalue())

    def test_failed_sync_is_nonzero_and_identical_request_retries(self):
        for attempt in (1, 2):
            code, payload = self.invoke("conntrack", "set", "500000")
            self.assertNotEqual(0, code)
            self.assertFalse(payload["ok"])
            self.assertEqual(attempt, len(self.adapter.run_calls))
        self.adapter.fail = False
        code, payload = self.invoke("conntrack", "set", "500000")
        self.assertEqual(0, code)
        self.assertTrue(payload["ok"])
        self.assertEqual(3, len(self.adapter.run_calls))
        self.invoke("conntrack", "set", "500000")
        self.assertEqual(3, len(self.adapter.run_calls))

    def test_missing_sysctl_is_failure_and_remains_retryable(self):
        self.adapter.available = False
        code, _ = self.invoke("conntrack", "set", "500000")
        self.assertNotEqual(0, code)
        self.adapter.available = True
        self.adapter.fail = False
        self.assertEqual(0, self.invoke("conntrack", "set", "500000")[0])
        self.assertEqual(1, len(self.adapter.run_calls))

    def test_interrupted_file_write_is_repaired_by_repeating_the_request(self):
        with patch.object(cli_state, "write_shared_text_atomic", side_effect=OSError("test disk failure")):
            code, payload = self.invoke("conntrack", "set", "500000")
        self.assertNotEqual(0, code)
        self.assertIn("test disk failure", payload["error"]["message"])
        self.assertEqual([], self.adapter.run_calls)
        self.adapter.fail = False
        self.assertEqual(0, self.invoke("conntrack", "set", "500000")[0])
        self.assertIn("nf_conntrack_max = 500000", self.paths.conntrack_sysctl.read_text())
        self.assertTrue(self.paths.conntrack_modprobe.exists())

    def test_a_saved_change_loads_only_the_file_it_wrote(self):
        self.adapter.fail = False
        code, payload = self.invoke("conntrack", "set", "500000")
        self.assertEqual(0, code, payload)
        self.assertTrue(payload["changed"])
        self.assertEqual([("sysctl", "-p", str(self.paths.conntrack_sysctl))], self.adapter.run_calls)
        self.assertEqual({"sysctl_system": False}, payload["actions"])
        self.assertEqual({"loha_conf", "rules_conf", "conntrack_sysctl", "conntrack_modprobe"}, set(payload["artifacts"]))
        self.assertTrue(payload["artifacts"]["conntrack_sysctl"]["would_change"])

    def test_check_runs_nothing_for_a_pending_retry(self):
        self.invoke("conntrack", "set", "500000")
        code, payload = self.invoke("conntrack", "set", "500000", "--check")
        self.assertEqual(0, code)
        # The retry loads LOHA's own file again; only a removal reloads the host's configuration.
        self.assertFalse(payload["actions"]["sysctl_system"])
        self.assertEqual(1, len(self.adapter.run_calls))

    def test_returning_to_system_mode_reloads_the_host_configuration_and_says_so(self):
        self.adapter.fail = False
        self.invoke("conntrack", "set", "500000")
        code, payload = self.invoke("conntrack", "system", "--check")
        self.assertEqual(0, code, payload)
        self.assertTrue(payload["actions"]["sysctl_system"])
        code, payload = self.invoke("conntrack", "system")
        self.assertEqual(0, code, payload)
        self.assertTrue(payload["actions"]["sysctl_system"])
        self.assertEqual(("sysctl", "-e", "--system"), self.adapter.run_calls[-1])
        self.assertFalse(self.paths.conntrack_sysctl.exists())

    def test_target_readback_mismatch_is_failure_and_remains_pending(self):
        self.adapter = MismatchedSysctlAdapter()
        self.adapter.fail = False
        code, payload = self.invoke("conntrack", "set", "500000")

        self.assertNotEqual(0, code)
        self.assertFalse(payload["ok"])
        self.assertIn("readback", payload["error"]["message"])

    def test_conntrack_shrink_is_rejected_when_active_flows_exceed_target(self):
        class ShrinkAdapter(FailingSysctlAdapter):
            def read_sysctl_value(self, key):
                if key == "net.netfilter.nf_conntrack_max":
                    return "500000"
                if key == "net.netfilter.nf_conntrack_count":
                    return "300000"
                return super().read_sysctl_value(key)

        self.adapter = ShrinkAdapter()
        self.adapter.fail = False
        code, payload = self.invoke("conntrack", "set", "100000")

        self.assertNotEqual(0, code)
        self.assertFalse(payload["ok"])
        self.assertIn("active conntrack flows", payload["error"]["message"])

    def test_rejected_shrink_does_not_publish_unsafe_boot_tuning(self):
        class ShrinkAdapter(FailingSysctlAdapter):
            def read_sysctl_value(self, key):
                if key == "net.netfilter.nf_conntrack_max":
                    return "500000"
                if key == "net.netfilter.nf_conntrack_count":
                    return "300000"
                return super().read_sysctl_value(key)

        self.adapter = ShrinkAdapter()
        self.adapter.fail = False
        code, payload = self.invoke("conntrack", "set", "100000")
        self.assertNotEqual(0, code)
        self.assertIn("active conntrack flows", payload["error"]["message"])
        self.assertFalse(self.paths.conntrack_sysctl.exists())
        self.assertFalse(self.paths.conntrack_modprobe.exists())

    def test_stale_sysctl_request_is_rejected_before_writing_or_running(self):
        old = read_saved_state(self.paths)
        commit_saved(self.paths, config_text=old.config_text.replace('LAN_IFS="eth1"', 'LAN_IFS="eth2"'),
                             rules_text="", source="test", reason="newer", capture_history=False)
        self.adapter.fail = False
        writer = Mock()
        with self.assertRaises(ControlStateError):
            holding(self.paths, lambda lock: sync_system_features(lock, old.config, changed_keys={"RP_FILTER_MODE"},
                                 adapter=self.adapter,
                                 write_text=writer, remove_path=lambda path: None))
        writer.assert_not_called()
        self.assertEqual([], self.adapter.run_calls)
