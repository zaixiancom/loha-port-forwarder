import multiprocessing
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from loha import cli_config_commands, cli_state
from loha.config import normalize_mapping, render_canonical_text
from loha.locks import control_lock
from loha.exceptions import ConfigSyntaxError, ControlStateError
from loha.models import Paths
from saved_state import commit_saved, read_saved_state
from test_cli import RecordingAdapter


def _config(**updates):
    values = {
        "EXTERNAL_IFS": "eth0",
        "LISTEN_IPS": "203.0.113.10",
        "DEFAULT_SNAT_IP": "203.0.113.10",
        "LAN_IFS": "eth1",
        "LAN_NETS": "192.168.10.0/24",
        "COUNTER_MODE": "minimal",
    }
    values.update(updates)
    return normalize_mapping(values)


def _temporary_paths():
    return tempfile.TemporaryDirectory(prefix="loha-wizard-commit-")


def _durable_control_bytes(paths):
    files = (paths.loha_conf, paths.rules_conf)
    return {path: path.read_bytes() if path.exists() else None for path in files}


def _commit_a_concurrent_wizard_change(paths, ready, committed, result_queue):
    if not ready.wait(5):
        result_queue.put("wizard interaction was not reached")
        committed.set()
        return
    try:
        commit_saved(
            paths,
            config_text=render_canonical_text(_config(COUNTER_MODE="all")),
            rules_text="",
            source="concurrent-admin",
            reason="cross-process wizard interleave",
            capture_history=False,
        )
    except BaseException as exc:
        result_queue.put(f"commit failed: {exc!r}")
    else:
        result_queue.put("committed")
    finally:
        committed.set()


class WizardConcurrentCommitTests(unittest.TestCase):
    def _paths(self):
        self.temp = _temporary_paths()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        return Paths(owner_uid=os.getuid(), etc_dir=root / "etc", run_dir=root / "run")

    def test_wizard_rejects_stale_snapshot_without_overwriting_a_newer_change(self):
        paths = self._paths()
        commit_saved(
            paths,
            config_text=render_canonical_text(_config(COUNTER_MODE="minimal")),
            rules_text="",
            source="ticket-02-test",
            reason="initial",
            capture_history=False,
        )

        def accept_wizard(_adapter, **kwargs):
            # Another administrator saves while this one answers the questions.
            commit_saved(
                paths,
                config_text=render_canonical_text(_config(COUNTER_MODE="all")),
                rules_text="",
                source="concurrent-admin",
                reason="newer",
                capture_history=False,
            )
            return SimpleNamespace(config=kwargs["initial"], persist_notices=())

        with patch.object(cli_state, "SubprocessSystemAdapter", return_value=RecordingAdapter()), \
                patch.object(cli_config_commands, "run_config_wizard_flow", side_effect=accept_wizard):
            rejected = False
            try:
                cli_config_commands.cmd_config_wizard(SimpleNamespace(json=True), paths)
            except ControlStateError as exc:
                rejected = True
                self.assertIn("stale plan", str(exc))

        final = read_saved_state(paths)
        self.assertTrue(
            rejected,
            f"stale wizard was accepted: COUNTER_MODE={final.config['COUNTER_MODE']}",
        )
        self.assertEqual("all", final.config["COUNTER_MODE"])

        def accept_retry(_adapter, **kwargs):
            self.assertEqual("all", kwargs["initial"]["COUNTER_MODE"])
            return SimpleNamespace(
                config=_config(COUNTER_MODE="minimal"),
                persist_notices=(),
            )

        with patch.object(cli_state, "SubprocessSystemAdapter", return_value=RecordingAdapter()), \
                patch.object(cli_config_commands, "run_config_wizard_flow", side_effect=accept_retry) as flow:
            self.assertEqual(0, cli_config_commands.cmd_config_wizard(SimpleNamespace(json=True), paths))

        retried = read_saved_state(paths)
        flow.assert_called_once()
        self.assertEqual("minimal", retried.config["COUNTER_MODE"])

    def test_wizard_rejects_stale_plan_after_cross_process_commit(self):
        paths = self._paths()
        commit_saved(
            paths,
            config_text=render_canonical_text(_config(COUNTER_MODE="minimal")),
            rules_text="",
            source="ticket-09-test",
            reason="initial",
            capture_history=False,
        )

        context = multiprocessing.get_context("fork")
        ready = context.Event()
        committed = context.Event()
        result_queue = context.Queue()
        process = context.Process(
            target=_commit_a_concurrent_wizard_change,
            args=(paths, ready, committed, result_queue),
        )
        process.start()

        def accept_after_concurrent_commit(_adapter, **kwargs):
            self.assertEqual("minimal", kwargs["initial"]["COUNTER_MODE"])
            ready.set()
            self.assertTrue(committed.wait(5), "concurrent commit did not finish")
            self.assertEqual("committed", result_queue.get(timeout=5))
            return SimpleNamespace(
                config=_config(COUNTER_MODE="minimal"),
                persist_notices=(),
            )

        try:
            with (
                patch.object(cli_state, "SubprocessSystemAdapter", return_value=RecordingAdapter()),
                patch.object(
                    cli_config_commands,
                    "run_config_wizard_flow",
                    side_effect=accept_after_concurrent_commit,
                ),
            ):
                with self.assertRaisesRegex(ControlStateError, "stale plan"):
                    cli_config_commands.cmd_config_wizard(SimpleNamespace(json=False), paths)
            process.join(5)
            self.assertFalse(process.is_alive(), "concurrent commit process did not exit")
            self.assertEqual(0, process.exitcode)
            final = read_saved_state(paths)
            self.assertEqual("all", final.config["COUNTER_MODE"])
        finally:
            if process.is_alive():
                process.terminate()
                process.join(5)
            result_queue.close()
            result_queue.join_thread()

    def test_wizard_saves_a_change_without_concurrent_commit(self):
        paths = self._paths()
        commit_saved(
            paths,
            config_text=render_canonical_text(_config(COUNTER_MODE="minimal")),
            rules_text="BACKEND\tVM_WEB\t192.0.2.20\n",
            source="ticket-04-test",
            reason="initial",
            capture_history=False,
        )
        updated = _config(COUNTER_MODE="all")

        def accept_wizard(_adapter, **kwargs):
            self.assertEqual("minimal", kwargs["initial"]["COUNTER_MODE"])
            return SimpleNamespace(config=updated, persist_notices=())

        with patch.object(cli_state, "SubprocessSystemAdapter", return_value=RecordingAdapter()), \
                patch.object(cli_config_commands, "run_config_wizard_flow", side_effect=accept_wizard):
            exit_code = cli_config_commands.cmd_config_wizard(SimpleNamespace(json=False), paths)

        final = read_saved_state(paths)
        self.assertEqual(0, exit_code)
        self.assertEqual("all", final.config["COUNTER_MODE"])
        self.assertEqual("BACKEND\tVM_WEB\t192.0.2.20\n", final.rules_text)

    def test_wizard_saves_first_config_without_concurrent_commit(self):
        paths = self._paths()
        config = _config(COUNTER_MODE="all")

        def accept_wizard(_adapter, **kwargs):
            self.assertEqual("", kwargs["initial"]["EXTERNAL_IFS"])
            return SimpleNamespace(config=config, persist_notices=())

        with patch.object(cli_state, "SubprocessSystemAdapter", return_value=RecordingAdapter()), \
                patch.object(cli_config_commands, "run_config_wizard_flow", side_effect=accept_wizard):
            exit_code = cli_config_commands.cmd_config_wizard(SimpleNamespace(json=False), paths)

        final = read_saved_state(paths)
        self.assertEqual(0, exit_code)
        self.assertEqual("all", final.config["COUNTER_MODE"])

    def test_wizard_rejects_first_config_when_another_admin_creates_it(self):
        paths = self._paths()
        def accept_wizard(_adapter, **kwargs):
            commit_saved(
                paths,
                config_text=render_canonical_text(_config(COUNTER_MODE="all")),
                rules_text="",
                source="concurrent-admin",
                reason="first-config",
                capture_history=False,
            )
            return SimpleNamespace(config=_config(COUNTER_MODE="minimal"), persist_notices=())

        with patch.object(cli_state, "SubprocessSystemAdapter", return_value=RecordingAdapter()), \
                patch.object(cli_config_commands, "run_config_wizard_flow", side_effect=accept_wizard):
            with self.assertRaisesRegex(ControlStateError, "stale plan"):
                cli_config_commands.cmd_config_wizard(SimpleNamespace(json=False), paths)

        final = read_saved_state(paths)
        self.assertEqual("all", final.config["COUNTER_MODE"])

    def test_wizard_cancel_preserves_existing_desired_state(self):
        paths = self._paths()
        commit_saved(
            paths,
            config_text=render_canonical_text(_config(COUNTER_MODE="minimal")),
            rules_text="BACKEND\tVM_WEB\t192.0.2.20\n",
            source="ticket-04-test",
            reason="initial",
            capture_history=False,
        )
        before = _durable_control_bytes(paths)
        interactions = []

        def cancel_wizard(_adapter, **kwargs):
            interactions.append(kwargs["initial"]["COUNTER_MODE"])
            raise KeyboardInterrupt("cancelled")

        with patch.object(cli_state, "SubprocessSystemAdapter", return_value=RecordingAdapter()), \
                patch.object(cli_config_commands, "run_config_wizard_flow", side_effect=cancel_wizard) as flow:
            exit_code = cli_config_commands.cmd_config_wizard(SimpleNamespace(json=False), paths)

        self.assertEqual(130, exit_code)
        self.assertEqual(["minimal"], interactions)
        flow.assert_called_once()
        self.assertEqual(before, _durable_control_bytes(paths))

    def test_wizard_json_cancel_raises_without_changing_desired_state(self):
        paths = self._paths()
        commit_saved(
            paths,
            config_text=render_canonical_text(_config()),
            rules_text="BACKEND\tVM_WEB\t192.0.2.20\n",
            source="ticket-04-test",
            reason="initial",
            capture_history=False,
        )
        before = _durable_control_bytes(paths)

        with patch.object(cli_state, "SubprocessSystemAdapter", return_value=RecordingAdapter()), \
                patch.object(cli_config_commands, "run_config_wizard_flow", side_effect=KeyboardInterrupt("cancelled")) as flow:
            with self.assertRaises(KeyboardInterrupt):
                cli_config_commands.cmd_config_wizard(SimpleNamespace(json=True), paths)
        flow.assert_called_once()
        self.assertEqual(before, _durable_control_bytes(paths))

    def test_wizard_rejects_syntax_invalid_config_before_interaction_without_state_change(self):
        paths = self._paths()
        commit_saved(
            paths,
            config_text=render_canonical_text(_config(COUNTER_MODE="minimal")),
            rules_text="BACKEND\tVM_WEB\t192.0.2.20\n",
            source="ticket-04-test",
            reason="initial",
            capture_history=False,
        )

        invalid_config_text = "this is not canonical config syntax\n"
        paths.loha_conf.write_text(invalid_config_text, encoding="utf-8")
        before = _durable_control_bytes(paths)

        with patch.object(cli_state, "SubprocessSystemAdapter", return_value=RecordingAdapter()), \
                patch.object(cli_config_commands, "run_config_wizard_flow") as flow:
            with self.assertRaises(ConfigSyntaxError):
                cli_config_commands.cmd_config_wizard(SimpleNamespace(json=False), paths)

        flow.assert_not_called()
        self.assertEqual(before, _durable_control_bytes(paths))

    def test_wizard_does_not_hold_control_lock_during_interaction(self):
        paths = self._paths()
        commit_saved(
            paths,
            config_text=render_canonical_text(_config()),
            rules_text="",
            source="ticket-04-test",
            reason="initial",
            capture_history=False,
        )
        lock_acquired = []

        def interact(_adapter, **kwargs):
            with control_lock(paths, timeout_seconds=0.1, poll_interval_seconds=0.01):
                lock_acquired.append(True)
            raise KeyboardInterrupt("cancelled")

        with patch.object(cli_state, "SubprocessSystemAdapter", return_value=RecordingAdapter()), \
                patch.object(cli_config_commands, "run_config_wizard_flow", side_effect=interact):
            exit_code = cli_config_commands.cmd_config_wizard(SimpleNamespace(json=False), paths)

        self.assertEqual(130, exit_code)
        self.assertEqual([True], lock_acquired)

if __name__ == "__main__":
    unittest.main()
