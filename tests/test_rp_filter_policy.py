import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from loha.config import normalize_mapping
from loha.exceptions import ApplyError
from nft_fixtures import FakeHostFilesAdapter
from loha.sysctl_readback import verify_managed_sysctl_values
from loha.rp_filter_status import collect_rp_filter_status
from loha.system_features import (
    ALL_RP_FILTER_KEY,
    build_sysctl_policy,
    render_forwarding_sysctl_content,
    sysctl_key_to_runtime_name,
)
from runtime_helpers import managed_sysctl_values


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


class PolicyAdapter(FakeHostFilesAdapter):
    def __init__(self, values):
        self.values = dict(values)
        self.reads = []

    def command_exists(self, name):
        return name == "sysctl"

    def run(self, argv, *, input_text="", check=True):
        return subprocess.CompletedProcess(argv, 0, "", "")

    def read_sysctl_value(self, key):
        self.reads.append(key)
        return self.values.get(key)


class RpFilterPolicyTests(unittest.TestCase):
    def test_loose_scoped_policy_observes_all_without_owning_it(self):
        config = _config()
        policy = build_sysctl_policy(config)

        self.assertIn(ALL_RP_FILTER_KEY, policy.observation_keys)
        self.assertNotIn(ALL_RP_FILTER_KEY, {target.key for target in policy.owned_targets})

    def test_loose_scoped_consistent_effective_values_pass(self):
        config = _config()
        values = managed_sysctl_values(config)
        values["net.ipv4.conf.all.rp_filter"] = "0"
        adapter = PolicyAdapter(values)

        observed = verify_managed_sysctl_values(adapter, config)

        self.assertEqual("0", observed["net.ipv4.conf.all.rp_filter"])
        self.assertIn("net.ipv4.conf.all.rp_filter", adapter.reads)

    def test_unknown_all_value_fails_closed(self):
        config = _config()
        values = managed_sysctl_values(config)
        values["net.ipv4.conf.all.rp_filter"] = "unknown"

        with self.assertRaises(ApplyError):
            verify_managed_sysctl_values(PolicyAdapter(values), config)

    def test_system_mode_has_no_rp_filter_targets(self):
        config = _config(RP_FILTER_MODE="system")
        policy = build_sysctl_policy(config)

        self.assertEqual(("net", "ipv4", "ip_forward"), policy.owned_targets[0].key)
        self.assertFalse(any(target.key[:3] == ("net", "ipv4", "conf") for target in policy.owned_targets))
        self.assertNotIn("rp_filter", render_forwarding_sysctl_content(config))

    def test_dotted_interface_uses_one_key_segment_for_file_and_readback(self):
        config = _config(LAN_IFS="eth1.100")
        policy = build_sysctl_policy(config)
        dotted_key = ("net", "ipv4", "conf", "eth1.100", "rp_filter")
        values = managed_sysctl_values(config)
        values["net.ipv4.conf.all.rp_filter"] = "0"
        adapter = PolicyAdapter(values)

        verify_managed_sysctl_values(adapter, config)
        rendered = render_forwarding_sysctl_content(config)

        self.assertIn(dotted_key, {target.key for target in policy.owned_targets})
        self.assertIn("net/ipv4/conf/eth1.100/rp_filter = 2", rendered)
        self.assertIn("net/ipv4/conf/eth1.100/rp_filter", adapter.reads)
        self.assertEqual(
            "net/ipv4/conf/eth1.100/rp_filter",
            sysctl_key_to_runtime_name(dotted_key),
        )
        self.assertNotIn("net.ipv4.conf.eth1.100.rp_filter = 2", rendered)

    def test_dotted_file_payload_is_consumed_by_status_reader(self):
        with tempfile.TemporaryDirectory(prefix="loha-rp-filter-") as raw_root:
            root = Path(raw_root)
            paths = SimpleNamespace(
                forwarding_sysctl=root / "90-loha-forwarding.conf",
                conntrack_sysctl=root / "90-loha-conntrack.conf",
                conntrack_modprobe=root / "loha-conntrack.conf",
            )
            config = _config(LAN_IFS="eth1.100")
            paths.forwarding_sysctl.write_text(render_forwarding_sysctl_content(config), encoding="utf-8")
            runtime_root = root / "proc"
            conf_base = runtime_root / "net" / "ipv4" / "conf"
            runtime_paths = {
                "ip_forward": runtime_root / "net" / "ipv4" / "ip_forward",
                "conf_base": conf_base,
                "default": conf_base / "default" / "rp_filter",
                "all": conf_base / "all" / "rp_filter",
            }
            runtime_paths["ip_forward"].parent.mkdir(parents=True, exist_ok=True)
            runtime_paths["ip_forward"].write_text("1\n", encoding="utf-8")
            for scope, value in (("default", "0"), ("all", "0"), ("eth0", "2"), ("eth1.100", "2")):
                path = conf_base / scope / "rp_filter"
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(value + "\n", encoding="utf-8")
            report = collect_rp_filter_status(
                paths,
                config,
                FakeHostFilesAdapter(),
                runtime_paths=runtime_paths,
            )

            self.assertTrue(report.file_matches_expected)
            self.assertEqual("loose_scoped", report.file_mode)
            self.assertEqual("match", report.runtime_state)
            self.assertEqual({"eth0": "2", "eth1.100": "2"}, report.runtime_target_effective_values)


if __name__ == "__main__":
    unittest.main()
