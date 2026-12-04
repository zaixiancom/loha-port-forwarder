import subprocess
import unittest
from pathlib import Path

from loha import service_manager
from loha.exceptions import ApplyError
from loha.models import Paths
from loha.system import UNBOUNDED


class ScriptedAdapter:
    """Answers `systemctl` argv with scripted (returncode, stdout, stderr) results."""

    def __init__(self, answers=None, *, systemctl_present=True):
        self.answers = answers or {}
        self.systemctl_present = systemctl_present
        self.run_calls = []

    def command_exists(self, name):
        return name != "systemctl" or self.systemctl_present

    def run(self, argv, *, input_text="", check=True, timeout_seconds=None):
        self.run_calls.append((tuple(argv), timeout_seconds))
        answer = self.answers.get(tuple(argv), (0, "", ""))
        if isinstance(answer, BaseException):
            raise answer
        code, stdout, stderr = answer
        return subprocess.CompletedProcess(argv, code, stdout=stdout, stderr=stderr)


LOAD_STATE = ("systemctl", "show", "--property=LoadState", "--value", "loha.service")


class ServiceManagerTests(unittest.TestCase):
    def test_only_the_actions_that_run_the_loader_wait_without_a_time_limit(self):
        adapter = ScriptedAdapter()
        for action in ("start", "stop", "reload", "reload-or-restart", "enable", "disable", "daemon-reload"):
            service_manager.run_action(adapter, action, "loha.service")
        for action in ("stop", "disable"):
            service_manager.cleanup_action(adapter, action, "loha.service")
        service_manager.is_enabled(adapter, "loha.service")
        unbounded = {argv[1] for argv, timeout in adapter.run_calls if timeout == UNBOUNDED}
        self.assertEqual({"start", "stop", "reload", "reload-or-restart"}, unbounded)
        # The rest leave it to the adapter's default limit.
        self.assertEqual({None}, {timeout for argv, timeout in adapter.run_calls if argv[1] not in unbounded})

    def test_availability_follows_the_systemctl_command(self):
        self.assertTrue(service_manager.available(ScriptedAdapter()))
        missing = ScriptedAdapter(systemctl_present=False)
        self.assertFalse(service_manager.available(missing))
        with self.assertRaisesRegex(ApplyError, "Missing 'systemctl' command"):
            service_manager.require_available(missing)

    def test_run_action_accepts_only_known_actions_and_reports_systemd_errors(self):
        adapter = ScriptedAdapter({("systemctl", "reload", "loha.service"): (1, "", "Job failed")})
        service_manager.run_action(adapter, "reload-or-restart", "loha.service")
        service_manager.run_action(adapter, "daemon-reload")
        with self.assertRaisesRegex(ApplyError, "^Job failed$"):
            service_manager.run_action(adapter, "reload", "loha.service")
        # No command restarts the service: a restart deletes the table before loading it again.
        for unsupported in ("mask", "restart"):
            with self.assertRaises(ValueError):
                service_manager.run_action(adapter, unsupported, "loha.service")
        self.assertEqual(
            [("systemctl", "reload-or-restart", "loha.service"), ("systemctl", "daemon-reload"), ("systemctl", "reload", "loha.service")],
            [argv for argv, _timeout in adapter.run_calls],
        )
        with self.assertRaisesRegex(ApplyError, "Missing 'systemctl' command"):
            service_manager.run_action(ScriptedAdapter(systemctl_present=False), "start", "loha.service")

    def test_unit_text_is_fixed_and_never_restarts_the_loader(self):
        paths = Paths(prefix=Path("/opt/loha"), run_dir=Path("/run/loha"))
        unit = service_manager.unit_text(paths)
        self.assertEqual(unit, service_manager.unit_text(paths))
        service_lines = unit.split("[Service]")[1].split("[Install]")[0].splitlines()
        for line in ("Type=oneshot", "ExecStart=/opt/loha/libexec/loha/loader.sh reconcile"):
            self.assertIn(line, service_lines)
        # A loader stuck outside its own command limits is killed: a oneshot
        # unit has no start limit of its own, and the start limit bounds reloads.
        self.assertIn("TimeoutStartSec=30min", service_lines)
        self.assertIn("TimeoutStopSec=90s", service_lines)
        # A failed start stays failed; nothing the loader reports is worth retrying.
        self.assertNotIn("Restart", unit)
        self.assertNotIn("StartLimit", unit)
        self.assertNotIn("sleep", unit)

    def test_host_dropin_orders_the_unit_after_the_detected_firewall(self):
        self.assertEqual(
            "# Written by the LOHA installer for this host; uninstall removes it.\n[Unit]\nAfter=pve-firewall.service\n",
            service_manager.host_dropin_text("pve-firewall.service"),
        )

    def test_activity_and_enablement_answer_only_documented_codes(self):
        cases = ((0, True), (3, False), (4, None))
        for code, expected in cases:
            with self.subTest(is_active=code):
                adapter = ScriptedAdapter({("systemctl", "is-active", "--quiet", "loha.service"): (code, "", "")})
                self.assertIs(expected, service_manager.is_active(adapter, "loha.service", timeout_seconds=5.0))
                self.assertEqual(5.0, adapter.run_calls[0][1])
        for code, expected in ((0, True), (1, False), (4, None)):
            with self.subTest(is_enabled=code):
                adapter = ScriptedAdapter({("systemctl", "is-enabled", "loha.service"): (code, "", "")})
                self.assertIs(expected, service_manager.is_enabled(adapter, "loha.service"))

    def test_unit_loaded_requires_one_recognized_load_state(self):
        cases = (
            ("loaded\n", True),
            ("masked\n", True),
            ("not-found\n", False),
            ("", None),
            ("future-state\n", None),
            ("bad-setting\n", None),
            ("error\n", None),
            ("stub\n", None),
            ("merged\n", None),
            ("loaded\nnot-found\n", None),
        )
        for load_state, expected in cases:
            with self.subTest(load_state=repr(load_state)):
                adapter = ScriptedAdapter({LOAD_STATE: (0, load_state, "")})
                self.assertIs(expected, service_manager.unit_loaded(adapter, "loha.service"))

    def test_unknown_manager_answers_stay_unknown(self):
        self.assertIsNone(service_manager.unit_loaded(ScriptedAdapter({LOAD_STATE: (4, "", "denied")}), "loha.service"))
        missing = ScriptedAdapter(systemctl_present=False)
        self.assertIsNone(service_manager.unit_loaded(missing, "loha.service"))
        self.assertIsNone(service_manager.active_or_enabled(missing, "firewalld.service"))
        enable_unknown = ScriptedAdapter({
            ("systemctl", "is-active", "--quiet", "firewalld.service"): (3, "", ""),
            ("systemctl", "is-enabled", "--quiet", "firewalld.service"): (4, "", "permission denied"),
        })
        self.assertIsNone(service_manager.active_or_enabled(enable_unknown, "firewalld.service"))
        load_state_unknown = ScriptedAdapter({
            ("systemctl", "is-active", "--quiet", "firewalld.service"): (4, "", "permission denied"),
            ("systemctl", "show", "--property=LoadState", "--value", "firewalld.service"): (4, "", "unavailable"),
        })
        self.assertIsNone(service_manager.active_or_enabled(load_state_unknown, "firewalld.service"))

    def test_active_or_enabled_treats_a_confirmed_absent_unit_as_off(self):
        adapter = ScriptedAdapter({
            ("systemctl", "is-active", "--quiet", "nftables.service"): (4, "", "unit not found"),
            ("systemctl", "show", "--property=LoadState", "--value", "nftables.service"): (0, "not-found\n", ""),
        })
        self.assertIs(False, service_manager.active_or_enabled(adapter, "nftables.service"))

    def test_cleanup_action_accepts_an_absent_unit_and_reports_other_failures(self):
        stop = ("systemctl", "stop", "loha.service")
        probe = ("systemctl", "is-active", "--quiet", "loha.service")
        absent = ScriptedAdapter({stop: (5, "", "Failed to stop loha.service: Unit loha.service not loaded.")})
        self.assertIsNone(service_manager.cleanup_action(absent, "stop", "loha.service"))
        self.assertEqual([stop], [argv for argv, _timeout in absent.run_calls])
        failing = ScriptedAdapter({stop: (1, "", "boom")})
        self.assertEqual("systemctl stop loha.service: boom", service_manager.cleanup_action(failing, "stop", "loha.service"))
        # Whether the service stayed stopped is checked by the uninstaller, under the control lock.
        stopped = ScriptedAdapter({probe: (0, "", "")})
        self.assertIsNone(service_manager.cleanup_action(stopped, "stop", "loha.service"))
        self.assertEqual([stop], [argv for argv, _timeout in stopped.run_calls])
        with self.assertRaises(ValueError):
            service_manager.cleanup_action(ScriptedAdapter(), "restart", "loha.service")

    def test_reload_definitions_verifies_a_removed_unit_is_gone(self):
        self.assertIsNone(service_manager.reload_definitions(ScriptedAdapter({LOAD_STATE: (0, "not-found\n", "")}), unit="loha.service"))
        self.assertEqual(
            "systemd manager still reports loha.service as loaded after daemon-reload",
            service_manager.reload_definitions(ScriptedAdapter({LOAD_STATE: (0, "loaded\n", "")}), unit="loha.service"),
        )
        failed = ScriptedAdapter({("systemctl", "daemon-reload"): (1, "", "bus error")})
        self.assertEqual("systemctl daemon-reload: bus error", service_manager.reload_definitions(failed))
        self.assertEqual(
            "Missing 'systemctl' command",
            service_manager.reload_definitions(ScriptedAdapter(systemctl_present=False)),
        )

    def test_reload_definitions_verifies_a_kept_unit_is_stopped_and_disabled(self):
        active, enabled = ("systemctl", "is-active", "--quiet", "loha.service"), ("systemctl", "is-enabled", "loha.service")

        def reload(answers):
            return service_manager.reload_definitions(ScriptedAdapter(answers), unit="loha.service", unit_removed=False)

        # The unit file is still there, so it stays loaded; that is not checked.
        self.assertIsNone(reload({active: (3, "", ""), enabled: (1, "disabled\n", ""), LOAD_STATE: (0, "loaded\n", "")}))
        for answers, expected in (
            ({active: (0, "", ""), enabled: (1, "disabled\n", "")}, "reports loha.service as active"),
            ({active: (4, "", ""), enabled: (1, "disabled\n", "")}, "reports loha.service as in an unknown state"),
            ({active: (3, "", ""), enabled: (0, "enabled\n", "")}, "reports loha.service as enabled"),
            ({active: (3, "", ""), enabled: (4, "", "")}, "reports loha.service as in an unknown enablement state"),
        ):
            with self.subTest(expected=expected):
                self.assertIn(expected, reload(answers))
        self.assertIn("cannot confirm that loha.service is stopped and disabled: timed out", reload({active: OSError("timed out")}))


if __name__ == "__main__":
    unittest.main()
