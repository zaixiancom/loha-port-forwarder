import io
import json
import os
import stat
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from loha.cli import main
from loha.config import normalize_mapping, render_canonical_text
from loha.exceptions import ConfigSyntaxError, HistoryError
from loha.secure_fs import remove_path
from loha.history import (
    capture_snapshot,
    capture_snapshot_if_enabled,
    list_snapshots,
    load_rollback_checkpoint,
)
from loha.rollback import rollback_snapshot
from loha.models import Paths
from loha.rules import parse_rules_text, render_rules_text
from saved_state import commit_saved, holding
from runtime_helpers import make_directory


def _config_text(snat_ip="203.0.113.10"):
    return render_canonical_text(
        normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": f"203.0.113.10,{snat_ip}" if snat_ip != "203.0.113.10" else "203.0.113.10",
                "DEFAULT_SNAT_IP": snat_ip,
                "LAN_IFS": "br0",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
            }
        )
    )


class HistoryTests(unittest.TestCase):
    def _paths(self):
        temp_dir = Path(tempfile.mkdtemp())
        return Paths(owner_uid=os.getuid(), etc_dir=temp_dir / "etc", run_dir=temp_dir / "run")

    def test_snapshot_deduplicates_same_content(self):
        paths = self._paths()
        rules = render_rules_text(parse_rules_text("BACKEND\tVM_WEB\t192.168.10.20\n"))
        commit_saved(paths, config_text=_config_text(), rules_text=rules, source="test", reason="first")
        holding(paths, lambda lock: capture_snapshot(lock, source="test", reason="manual"))
        holding(paths, lambda lock: capture_snapshot(lock, source="test", reason="manual"))
        self.assertEqual(1, len(holding(paths, list_snapshots)))

    def test_transactions_tighten_management_tree_permissions(self):
        paths = self._paths()
        make_directory(paths.etc_dir)
        paths.etc_dir.chmod(0o755)
        paths.loha_conf.write_text("old\n", encoding="utf-8")
        paths.rules_conf.write_text("", encoding="utf-8")
        paths.loha_conf.chmod(0o644)
        paths.rules_conf.chmod(0o644)
        rules = render_rules_text(parse_rules_text("BACKEND\tVM_WEB\t192.168.10.20\n"))

        commit_saved(paths, config_text=_config_text(), rules_text=rules, source="test", reason="first")
        commit_saved(
            paths,
            config_text=_config_text("198.51.100.20"),
            rules_text=rules,
            source="test",
            reason="second",
        )

        self.assertEqual(0o700, stat.S_IMODE(paths.etc_dir.stat().st_mode))
        for path in (paths.loha_conf, paths.rules_conf):
            self.assertEqual(0o600, stat.S_IMODE(path.stat().st_mode), path)
        snapshots = holding(paths, list_snapshots)
        self.assertEqual(["second", "first"], [entry.reason for entry in snapshots])
        self.assertEqual(0o700, stat.S_IMODE(paths.history_dir.stat().st_mode))
        for entry in snapshots:
            self.assertEqual(0o700, stat.S_IMODE(entry.path.stat().st_mode), entry.path)
            for path in entry.path.iterdir():
                self.assertEqual(0o600, stat.S_IMODE(path.stat().st_mode), path)

    def test_rollback_restores_previous_files(self):
        paths = self._paths()
        rules = render_rules_text(parse_rules_text("BACKEND\tVM_WEB\t192.168.10.20\n"))
        commit_saved(paths, config_text=_config_text(), rules_text=rules, source="test", reason="base")
        holding(paths, lambda lock: capture_snapshot(lock, source="test", reason="before-change"))
        commit_saved(paths, config_text=_config_text("198.51.100.20"), rules_text=rules, source="test", reason="change")
        rollback_snapshot(paths, "latest")
        self.assertIn('DEFAULT_SNAT_IP="203.0.113.10"', paths.loha_conf.read_text(encoding="utf-8"))

    def test_rollback_without_a_configuration_directory_exits_6_and_creates_nothing(self):
        paths = self._paths()
        output = io.StringIO()
        with patch("loha.cli.Paths.for_host", return_value=paths), patch("loha.cli.require_root"), redirect_stdout(output):
            status = main(["--json", "config", "rollback", "latest"])
        self.assertEqual(6, status)
        self.assertIn("no configuration snapshots", json.loads(output.getvalue())["error"]["message"])
        self.assertFalse(paths.etc_dir.exists())

    def test_rollback_index_is_written_in_ascii_digits_only(self):
        paths = self._paths()
        commit_saved(paths, config_text=_config_text(), rules_text="", source="test", reason="base")
        holding(paths, lambda lock: capture_snapshot(lock, source="test", reason="before-change"))
        commit_saved(paths, config_text=_config_text("198.51.100.20"), rules_text="", source="test", reason="change")
        current = paths.loha_conf.read_text(encoding="utf-8")
        for selector in ("\u00b2", "\u0661"):
            with self.subTest(selector=selector), self.assertRaisesRegex(
                HistoryError, "rollback selector must be latest or a 1-based index"
            ):
                rollback_snapshot(paths, selector)
        self.assertEqual(current, paths.loha_conf.read_text(encoding="utf-8"))

    def test_rollback_refuses_a_snapshot_with_a_removed_authorization_key(self):
        paths = self._paths()
        commit_saved(paths, config_text=_config_text(), rules_text="", source="test", reason="base")
        holding(paths, lambda lock: capture_snapshot(lock, source="test", reason="before-upgrade"))
        # A snapshot written by 0.7.x still carries its authorization mode.
        snapshot_conf = holding(paths, list_snapshots)[0].path / "loha.conf"
        snapshot_conf.write_text(snapshot_conf.read_text(encoding="utf-8") + 'AUTH_MODE="mark"\n', encoding="utf-8")
        commit_saved(paths, config_text=_config_text("198.51.100.20"), rules_text="", source="test", reason="change")
        current = paths.loha_conf.read_text(encoding="utf-8")

        with self.assertRaisesRegex(ConfigSyntaxError, "unsupported config key: AUTH_MODE"):
            rollback_snapshot(paths, "1")

        self.assertEqual(current, paths.loha_conf.read_text(encoding="utf-8"))
        self.assertEqual([], list(paths.etc_dir.glob("loha-rollback-*")))

    def test_rollback_updates_separate_checkpoint_without_consuming_regular_history_slot(self):
        paths = self._paths()
        rules = render_rules_text(parse_rules_text("BACKEND\tVM_WEB\t192.168.10.20\n"))
        commit_saved(paths, config_text=_config_text(), rules_text=rules, source="test", reason="base")
        holding(paths, lambda lock: capture_snapshot(lock, source="test", reason="before-change"))
        commit_saved(paths, config_text=_config_text("198.51.100.20"), rules_text=rules, source="test", reason="change")

        rollback_snapshot(paths, "latest")

        # The rollback write is itself a change with its own regular snapshot;
        # the checkpoint is kept separately and is not listed among them.
        snapshots = holding(paths, list_snapshots)
        self.assertEqual(["rollback-latest", "before-change"], [entry.reason for entry in snapshots])
        self.assertIn(
            'DEFAULT_SNAT_IP="203.0.113.10"', snapshots[1].path.joinpath("loha.conf").read_text(encoding="utf-8")
        )
        checkpoint = holding(paths, load_rollback_checkpoint)
        self.assertIsNotNone(checkpoint)
        self.assertEqual("rollback", checkpoint.source)
        self.assertEqual("checkpoint", checkpoint.reason)
        self.assertIn('DEFAULT_SNAT_IP="198.51.100.20"', checkpoint.path.joinpath("loha.conf").read_text(encoding="utf-8"))

    def test_capture_snapshot_if_enabled_skips_when_history_is_disabled(self):
        paths = self._paths()
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "br0",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
                "ENABLE_CONFIG_HISTORY": "off",
            }
        )
        make_directory(paths.etc_dir)
        paths.loha_conf.write_text(render_canonical_text(config), encoding="utf-8")
        paths.rules_conf.write_text("", encoding="utf-8")

        snapshot = holding(paths, lambda lock: capture_snapshot_if_enabled(lock, source="installer", reason="install-apply"))

        self.assertIsNone(snapshot)
        self.assertEqual([], holding(paths, list_snapshots))

    def test_rollback_preserves_rescue_dir_when_recovery_also_fails(self):
        paths = self._paths()
        rules = render_rules_text(parse_rules_text("BACKEND\tVM_WEB\t192.168.10.20\n"))
        commit_saved(paths, config_text=_config_text(), rules_text=rules, source="test", reason="base")
        holding(paths, lambda lock: capture_snapshot(lock, source="test", reason="before-change"))
        commit_saved(paths, config_text=_config_text("198.51.100.20"), rules_text=rules, source="test", reason="change")

        with self.assertRaises(HistoryError) as ctx:
            rollback_snapshot(paths, "latest", apply_callback=lambda: (_ for _ in ()).throw(RuntimeError("boom")))
        message = str(ctx.exception)
        self.assertIn("rescue files kept in", message)
        rescue_dir = ctx.exception.rescue_dir
        self.assertIsNotNone(rescue_dir)
        self.assertTrue(rescue_dir.exists())

    def test_rollback_cleanup_failure_reports_remaining_rescue(self):
        for failure in (OSError("cleanup failed"), KeyboardInterrupt("cleanup interrupted")):
            with self.subTest(failure=type(failure).__name__):
                paths = self._paths()
                commit_saved(paths, config_text=_config_text(), rules_text="", source="test", reason="base")
                previous = _config_text("198.51.100.20")
                commit_saved(paths, config_text=previous, rules_text="", source="test", reason="change")
                caught = None
                def fail_backup_cleanup(path, *, owner):
                    if path.name.startswith("loha-rollback-"):
                        raise failure
                    return remove_path(path, owner=owner)

                with patch("loha.rollback.remove_path", side_effect=fail_backup_cleanup):
                    try:
                        rollback_snapshot(paths, "latest")
                    except BaseException as exc:
                        caught = exc
                self.assertIsInstance(caught, HistoryError)
                self.assertIsNotNone(caught.rescue_dir)
                self.assertEqual(previous, (caught.rescue_dir / "loha.conf").read_text())
                self.assertIn("cleanup", str(caught))

    def test_rollback_interrupt_restores_previous_state_when_recovery_succeeds(self):
        paths = self._paths()
        commit_saved(paths, config_text=_config_text(), rules_text="", source="test", reason="base")
        commit_saved(paths, config_text=_config_text("198.51.100.20"), rules_text="", source="test", reason="change")
        calls = []

        def interrupted_apply():
            calls.append("apply")
            if len(calls) == 1:
                raise KeyboardInterrupt()
            return "recovered"

        with self.assertRaises(HistoryError) as ctx:
            rollback_snapshot(paths, "latest", apply_callback=interrupted_apply)
        self.assertTrue(ctx.exception.recovered)
        self.assertEqual(2, len(calls))
        self.assertIn('DEFAULT_SNAT_IP="198.51.100.20"', paths.loha_conf.read_text())
        self.assertIsNone(holding(paths, load_rollback_checkpoint))

    def test_rollback_recovery_interrupt_preserves_rescue(self):
        paths = self._paths()
        commit_saved(paths, config_text=_config_text(), rules_text="", source="test", reason="base")
        previous = _config_text("198.51.100.20")
        commit_saved(paths, config_text=previous, rules_text="", source="test", reason="change")

        def interrupted_apply():
            raise KeyboardInterrupt()

        with self.assertRaises(HistoryError) as ctx:
            rollback_snapshot(paths, "latest", apply_callback=interrupted_apply)
        self.assertFalse(ctx.exception.recovered)
        self.assertIsNotNone(ctx.exception.rescue_dir)
        self.assertEqual(previous, (ctx.exception.rescue_dir / "loha.conf").read_text())

    def test_rollback_restores_pre_rollback_files_when_apply_recovery_succeeds(self):
        paths = self._paths()
        base_rules = render_rules_text(parse_rules_text("BACKEND\tVM_WEB\t192.168.10.20\n"))
        changed_rules = render_rules_text(parse_rules_text("BACKEND\tVM_WEB\t192.168.10.20\nBACKEND\tVM_API\t192.0.2.20\n"))
        commit_saved(paths, config_text=_config_text(), rules_text=base_rules, source="test", reason="base")
        holding(paths, lambda lock: capture_snapshot(lock, source="test", reason="before-change"))
        commit_saved(
            paths,
            config_text=_config_text("198.51.100.20"),
            rules_text=changed_rules,
            source="test",
            reason="change",
        )

        calls = []

        def flaky_apply():
            calls.append("apply")
            if len(calls) == 1:
                raise RuntimeError("boom")
            return "recovered"

        with self.assertRaises(HistoryError) as ctx:
            rollback_snapshot(paths, "latest", apply_callback=flaky_apply)

        self.assertTrue(ctx.exception.recovered)
        self.assertIsNone(ctx.exception.rescue_dir)
        self.assertIn("previous files were restored", str(ctx.exception))
        self.assertEqual(["apply", "apply"], calls)
        self.assertIn('DEFAULT_SNAT_IP="198.51.100.20"', paths.loha_conf.read_text(encoding="utf-8"))
        self.assertIn("BACKEND\tVM_API\t192.0.2.20", paths.rules_conf.read_text(encoding="utf-8"))
        self.assertIsNone(holding(paths, load_rollback_checkpoint))

    def test_rollback_latest_prefers_checkpoint_for_toggle_behavior(self):
        paths = self._paths()
        base_rules = render_rules_text(parse_rules_text("BACKEND\tVM_WEB\t192.168.10.20\n"))
        changed_rules = render_rules_text(parse_rules_text("BACKEND\tVM_WEB\t192.168.10.20\nBACKEND\tVM_API\t192.0.2.20\n"))
        commit_saved(paths, config_text=_config_text(), rules_text=base_rules, source="test", reason="base")
        holding(paths, lambda lock: capture_snapshot(lock, source="test", reason="before-change"))
        commit_saved(
            paths,
            config_text=_config_text("198.51.100.20"),
            rules_text=changed_rules,
            source="test",
            reason="change",
        )

        first = rollback_snapshot(paths, "latest")
        self.assertEqual("snapshot", first.restored_from)
        self.assertIn('DEFAULT_SNAT_IP="203.0.113.10"', paths.loha_conf.read_text(encoding="utf-8"))

        second = rollback_snapshot(paths, "latest")
        self.assertEqual("rollback_checkpoint", second.restored_from)
        self.assertIn('DEFAULT_SNAT_IP="198.51.100.20"', paths.loha_conf.read_text(encoding="utf-8"))
        self.assertEqual(
            ["rollback-latest", "rollback-latest", "before-change"],
            [entry.reason for entry in holding(paths, list_snapshots)],
        )
        checkpoint = holding(paths, load_rollback_checkpoint)
        self.assertIsNotNone(checkpoint)
        self.assertIn('DEFAULT_SNAT_IP="203.0.113.10"', checkpoint.path.joinpath("loha.conf").read_text(encoding="utf-8"))

    def test_regular_write_clears_rollback_checkpoint(self):
        paths = self._paths()
        rules = render_rules_text(parse_rules_text("BACKEND\tVM_WEB\t192.168.10.20\n"))
        commit_saved(paths, config_text=_config_text(), rules_text=rules, source="test", reason="base")
        holding(paths, lambda lock: capture_snapshot(lock, source="test", reason="before-change"))
        commit_saved(paths, config_text=_config_text("198.51.100.20"), rules_text=rules, source="test", reason="change")
        rollback_snapshot(paths, "latest")

        self.assertIsNotNone(holding(paths, load_rollback_checkpoint))

        commit_saved(
            paths,
            config_text=_config_text("198.51.100.30"),
            rules_text=rules,
            source="test",
            reason="new-change",
        )

        self.assertIsNone(holding(paths, load_rollback_checkpoint))


class HistoryPerChangeSnapshotTests(unittest.TestCase):
    """Every change keeps its own snapshot; nothing is coalesced."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.paths = Paths(owner_uid=os.getuid(), etc_dir=root / "etc", run_dir=root / "run")
        self.config = _config_text()

    def _rules(self, host):
        return render_rules_text(parse_rules_text(f"BACKEND\tVM_WEB\t192.168.10.{host}\n"))

    def _write(self, host, reason):
        commit_saved(
            self.paths, config_text=self.config, rules_text=self._rules(host), source="cli", reason=reason
        )

    def test_rapid_changes_each_keep_a_snapshot_whose_name_matches_its_content(self):
        self._write(10, "initial")
        for host, reason in ((11, "first-change"), (12, "second-change"), (13, "third-change")):
            self._write(host, reason)

        snapshots = holding(self.paths, list_snapshots)
        # Newest first: each snapshot holds the state before the change it is named after.
        expected = (("third-change", 12), ("second-change", 11), ("first-change", 10))
        self.assertEqual(len(expected), len(snapshots))
        for entry, (reason, host) in zip(snapshots, expected):
            self.assertEqual(reason, entry.reason)
            self.assertEqual("cli", entry.source)
            timestamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(entry.created_at_epoch))
            self.assertTrue(entry.path.name.startswith(timestamp + "-"), entry.path.name)
            self.assertTrue(entry.path.name.endswith(f"_cli-{reason}"), entry.path.name)
            self.assertEqual(
                self._rules(host), entry.path.joinpath("rules.conf").read_text(encoding="utf-8")
            )

    def test_snapshots_keep_their_order_across_the_end_of_daylight_saving_time(self):
        # New York leaves daylight saving time at 06:00 UTC on 2026-11-01: 01:30
        # EDT comes first, 01:10 EST forty minutes later, at an earlier local time.
        previous = os.environ.get("TZ")
        os.environ["TZ"] = "America/New_York"
        time.tzset()

        def restore():
            if previous is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = previous
            time.tzset()

        self.addCleanup(restore)
        moments = iter((1_793_511_000 * 10**9, 1_793_513_400 * 10**9))  # 05:30 and 06:10 UTC
        clock = Mock(wraps=time)
        clock.time_ns = lambda: next(moments)
        self._write(10, "initial")
        with patch("loha.history.time", clock):
            self._write(11, "before-the-change")
            self._write(12, "after-the-change")

        self.assertEqual(
            ["after-the-change", "before-the-change"], [entry.reason for entry in holding(self.paths, list_snapshots)]
        )

    def test_rollback_reaches_the_state_before_a_burst_of_changes(self):
        self._write(10, "initial")
        for host in (11, 12, 13):
            self._write(host, f"change-{host}")

        rollback_snapshot(self.paths, "3")

        self.assertEqual(self._rules(10), self.paths.rules_conf.read_text(encoding="utf-8"))

    def test_regular_history_keeps_the_twenty_newest_snapshots(self):
        self._write(10, "initial")
        for host in range(11, 33):
            self._write(host, f"change-{host}")

        snapshots = holding(self.paths, list_snapshots)
        self.assertEqual(20, len(snapshots))
        self.assertEqual("change-32", snapshots[0].reason)
        self.assertEqual("change-13", snapshots[-1].reason)
        self.assertEqual(
            self._rules(12), snapshots[-1].path.joinpath("rules.conf").read_text(encoding="utf-8")
        )

    def test_legacy_snapshot_metadata_remains_readable_and_restorable(self):
        self._write(10, "initial")
        self.paths.history_dir.mkdir()
        self.paths.history_dir.chmod(0o700)
        legacy = self.paths.history_dir / "20261009-020139-000000001_cli-port-add"
        legacy.mkdir()
        legacy.chmod(0o700)
        legacy.joinpath("loha.conf").write_text(self.config, encoding="utf-8")
        legacy.joinpath("rules.conf").write_text(self._rules(9), encoding="utf-8")
        for path in legacy.iterdir():
            path.chmod(0o600)
        legacy.joinpath("meta.json").write_text(
            json.dumps(
                {
                    "created_at_epoch": 1,
                    "updated_at_epoch": 2,
                    "source": "cli",
                    "reason": "port-add",
                    "config_hash": "legacy",
                    "rules_hash": "legacy",
                }
            ),
            encoding="utf-8",
        )
        legacy.joinpath("meta.json").chmod(0o600)

        (entry,) = holding(self.paths, list_snapshots)
        self.assertEqual(("cli", "port-add", 1), (entry.source, entry.reason, entry.created_at_epoch))
        rollback_snapshot(self.paths, "1")
        self.assertEqual(self._rules(9), self.paths.rules_conf.read_text(encoding="utf-8"))

    def test_snapshot_metadata_is_written_once_without_an_update_time(self):
        self._write(10, "initial")
        self._write(11, "change")
        (entry,) = holding(self.paths, list_snapshots)
        meta = json.loads(entry.path.joinpath("meta.json").read_text(encoding="utf-8"))
        self.assertEqual(
            {"created_at_epoch", "source", "reason", "config_hash", "rules_hash"}, set(meta)
        )


if __name__ == "__main__":
    unittest.main()
