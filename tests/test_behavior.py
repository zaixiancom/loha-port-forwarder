"""Control-plane behaviour seen from outside: exit status, output and files on disk.

Every test drives LOHA through ``loha-install``, ``loha`` and the loader the
service runs, against a full installation in a temporary directory.  The
assertions only look at what an administrator can observe, so they keep
holding however the internals are reorganised.
"""

import hashlib
import importlib
import io
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from loha.control_tx import inspect_control_plane_status
from loha.environment import RuntimeEnvironment
from loha.exceptions import ApplyError, CommandTimeoutError
from loha.i18n import build_runtime_i18n, error_text, resolve_locale_directory
from loha.locks import control_lock
from loha.models import Paths
from loha.secure_fs import SHARED_FILE_MARKER
from loha.system import COMMAND_TIMEOUT_SECONDS, SubprocessSystemAdapter
from runtime_helpers import (
    HANGING_COMMAND,
    applies_sysctl,
    other_install_markers,
    FakeSmokeAdapter,
    control_lock_held,
    make_directory,
    service_action_result,
    staged_install_source,
    started_processes,
    sysctl_write_result,
)


TESTS_DIR = Path(__file__).resolve().parent
SRC_DIR = TESTS_DIR.parent / "src"
# `loha --help` documents exit status 4 as "another LOHA operation is in progress".
EXIT_BUSY = 4


def call_entry(entry, argv, **main_kwargs):
    """Call ``loha.<entry>.main(argv, **main_kwargs)``; return (status, stdout, stderr)."""

    module = importlib.import_module(f"loha.{entry}")
    stdout, stderr = io.StringIO(), io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        try:
            status = module.main(list(argv), **main_kwargs)
        except SystemExit as exc:
            status = exc.code
    return status, stdout.getvalue(), stderr.getvalue()


def run_entry(entry, argv, paths, host, environ=None):
    """Run ``loha.<entry>.main(argv)`` as root on ``host`` with ``paths``; return (status, stdout, stderr)."""

    with patch.dict(os.environ, environ or {}):
        environment = RuntimeEnvironment(
            paths=paths, adapter=host, is_root=True, install_source_root=staged_install_source()
        )
        return call_entry(entry, argv, environment=environment)


def layout(root):
    """The installed layout under ``root``, with the host-wide sysctl and modprobe files moved there too."""

    return Paths(
        owner_uid=os.getuid(),
        etc_dir=root / "etc" / "loha",
        prefix=root / "prefix",
        run_dir=root / "run" / "loha",
        systemd_unit_dir=root / "systemd",
        other_install_markers=other_install_markers(root),
        sysctl_dir=root / "etc" / "sysctl.d",
        modprobe_dir=root / "etc" / "modprobe.d",
    )


class FakeHost(FakeSmokeAdapter):
    """The smoke-test host with a systemd that runs the installed unit and a sysctl that reads its files."""

    def __init__(self, paths):
        super().__init__(paths)
        self.values = {
            "net.ipv4.ip_forward": "1",
            "net.netfilter.nf_conntrack_max": "262144",
            "net.netfilter.nf_conntrack_buckets": "2048",
            "net.netfilter.nf_conntrack_count": "0",
            "net.ipv6.conf.all.forwarding": "0",
        }
        self.applied_rulesets = []

    def run(self, argv, *, input_text="", check=True, timeout_seconds=None):
        command = tuple(argv)
        if command == ("systemctl", "stop", "loha.service"):
            # systemd runs the unit's ExecStop, as for every other action.
            return service_action_result(self, argv)
        if command[:4] == ("systemctl", "show", "--property=LoadState", "--value") and command[-1] == "loha.service":
            state = "loaded\n" if self.paths.service_unit.exists() else "not-found\n"
            return subprocess.CompletedProcess(argv, 0, stdout=state, stderr="")
        if applies_sysctl(command):
            sysctl_dir = self.paths.forwarding_sysctl.parent
            if command[1] == "-p":
                confs = [Path(command[2])]
            else:
                confs = sorted(sysctl_dir.glob("*.conf")) if sysctl_dir.is_dir() else []
            for conf in confs:
                for line in conf.read_text(encoding="utf-8").splitlines():
                    line = line.split("#", 1)[0]
                    if "=" in line:
                        key, value = line.split("=", 1)
                        self.values[key.strip()] = value.strip()
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        written = sysctl_write_result(self.values, argv)
        if written is not None:
            return written
        return super().run(argv, input_text=input_text, check=check, timeout_seconds=timeout_seconds)

    def read_sysctl_value(self, key, *, timeout_seconds=None):
        return self.values.get(key, "0")

    def read_text(self, path):
        text = str(path)
        if text.startswith("/proc/sys/"):
            key = text[len("/proc/sys/"):].replace("/", ".")
            if key in self.values:
                return self.values[key] + "\n"
        return super().read_text(path)

    def nft_apply_with_evidence(self, ruleset, *, timeout_seconds=30.0):
        self.applied_rulesets.append(ruleset)
        return super().nft_apply_with_evidence(ruleset, timeout_seconds=timeout_seconds)

    def systemctl(self, action, unit=""):
        if action in {"enable", "daemon-reload"}:
            return super().systemctl(action, unit)
        self.systemctl_calls.append((action, unit))
        if action == "stop" and "loha.service" not in self.active_units:
            return
        if action == "reload-or-restart":
            # As systemd does for a unit with ExecReload.
            action = "reload" if "loha.service" in self.active_units else "start"
        status, out, err = run_entry("loader", self._unit_command(action), self.paths, self)
        if status != 0:
            raise ApplyError(err or out or f"loader exited with status {status}")
        if action == "stop":
            self.active_units.discard("loha.service")
        else:
            self.active_units.add("loha.service")

    def _unit_command(self, action):
        """What systemd would run for ``action``: the Exec line's arguments."""

        wanted = {"reload": "ExecReload=", "stop": "ExecStop="}.get(action, "ExecStart=")
        for line in self.paths.service_unit.read_text(encoding="utf-8").splitlines():
            if line.startswith(wanted):
                return line.split("=", 1)[1].split()[1:]
        raise AssertionError(f"the installed unit has no {wanted} line")


class StuckReloadHost(FakeHost):
    """A host whose service reload never returns, so the command can be killed while it runs."""

    def __init__(self, paths, marker):
        super().__init__(paths)
        self.marker = marker

    def systemctl(self, action, unit=""):
        if action == "reload":
            self.marker.write_text("reloading", encoding="utf-8")
            time.sleep(60)
        return super().systemctl(action, unit)


def child_main(args):
    """Entry point of a child process: ``root mode loha-argv...``.

    ``together`` waits, once imported, until the parent creates ``go``, so
    that two children start their commands at the same moment;
    ``stuck-reload`` runs on a host whose service reload never returns.
    """

    root, mode, *argv = args
    root = Path(root)
    paths = layout(root)
    if mode == "together":
        (root / f"ready-{os.getpid()}").touch()
        deadline = time.monotonic() + 30
        while not (root / "go").exists() and time.monotonic() < deadline:
            time.sleep(0.001)
    elif mode != "stuck-reload":
        raise SystemExit(f"unknown child mode: {mode}")
    host = StuckReloadHost(paths, root / "reloading") if mode == "stuck-reload" else FakeHost(paths)
    # The parent installed LOHA, so its service is enabled and running.
    host.enabled_units.add("loha.service")
    host.active_units.add("loha.service")
    status, out, err = run_entry("cli", argv, paths, host)
    sys.stdout.write(out)
    sys.stderr.write(err)
    return status


class ControlPlaneBehaviourTest(unittest.TestCase):
    def install(self, host_class=None):
        paths, host, (status, out, err) = self.run_install(host_class)
        self.assertEqual(0, status, out + err)
        return paths, host

    def run_install(self, host_class=None):
        """Install on a fresh root; return the paths, the host and (status, stdout, stderr)."""

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        # A system /etc is not group-writable; LOHA refuses to lock under one that is.
        (root / "etc").mkdir(mode=0o755)
        paths = layout(root)
        host = (host_class or FakeHost)(paths)
        return paths, host, run_entry("install", ["--non-interactive"], paths, host)

    def uninstall_installed(self, paths, host):
        """Run the installed loha-install --uninstall."""

        with installed_loha(paths):
            installed = importlib.import_module("loha.install")
            self.assertTrue(Path(installed.__file__).is_relative_to(paths.package_root), installed.__file__)
            return run_entry("install", UNINSTALL, paths, host)

    def loha(self, paths, host, *argv):
        status, out, err = run_entry("cli", argv, paths, host)
        return status, out + err

    def loha_json(self, paths, host, *argv):
        status, out, err = run_entry("cli", ("--json", *argv), paths, host)
        return status, json.loads(out)

    def saved(self, paths):
        return paths.loha_conf.read_bytes(), paths.rules_conf.read_bytes()

    def snapshots(self, paths, host):
        status, payload = self.loha_json(paths, host, "config", "history", "show")
        self.assertEqual(0, status, payload)
        return payload["snapshots"]

    def spawn(self, paths, mode, *argv):
        environment = dict(os.environ)
        environment["PYTHONPATH"] = os.pathsep.join(
            filter(None, (str(TESTS_DIR), str(SRC_DIR), environment.get("PYTHONPATH")))
        )
        root = paths.etc_dir.parents[1]
        child = subprocess.Popen(
            [sys.executable, "-c", "import sys, test_behavior; sys.exit(test_behavior.child_main(sys.argv[1:]))",
             str(root), mode, *argv],
            cwd=root, env=environment, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        self.addCleanup(self._reap, child)
        return child

    @staticmethod
    def _reap(child):
        if child.poll() is None:
            child.kill()
        child.wait()
        child.stdout.close()


WEB = ("backend", "add", "web", "192.168.10.20")
WEB_PORT = ("port", "add", "tcp", "8080", "web", "80")
# The hairpin masquerade rule matches LAN-to-LAN traffic that was DNATed.
HAIRPIN_RULE = "ip saddr @lan_nets ip daddr @lan_nets"
WEB_MAPPING = "tcp . 8080 : 192.168.10.20 . 80"


class ChangeValidationTests(ControlPlaneBehaviourTest):
    def install_with_rules(self):
        paths, host = self.install()
        for argv in (WEB, WEB_PORT):
            status, output = self.loha(paths, host, *argv)
            self.assertEqual(0, status, output)
        return paths, host

    def test_rejected_changes_leave_both_files_unchanged(self):
        paths, host = self.install_with_rules()
        before = self.saved(paths)
        self.assertTrue(before[1])
        for argv in (
            ("config", "set", "LAN_NETS", "not-a-network"),
            ("config", "set", "NO_SUCH_KEY", "on"),
            ("config", "set", "ENABLE_HAIRPIN", "sometimes"),
            ("port", "add", "tcp", "70000", "web"),
            ("port", "add", "tcp", "8081", "nosuch"),
            ("port", "add", "icmp", "8081", "web"),
            ("backend", "add", "web2", "999.1.1.1"),
            ("backend", "add", "1web", "192.168.10.21"),
            ("port", "add", "tcp", "8081-8082", "web", "80"),
        ):
            for check in ((), ("--check",)):
                with self.subTest(argv=argv + check):
                    status, payload = self.loha_json(paths, host, *argv, *check)
                    self.assertNotEqual(0, status)
                    self.assertFalse(payload["ok"])
                    self.assertEqual(status, payload["error"]["exit_code"])
                    self.assertEqual(before, self.saved(paths))

    def test_accepted_changes_are_saved_and_applied_together(self):
        paths, host = self.install()
        conf = paths.loha_conf.read_bytes()
        self.assertIn(b'ENABLE_HAIRPIN="on"', conf)
        for argv in (WEB, WEB_PORT):
            status, output = self.loha(paths, host, *argv)
            self.assertEqual(0, status, output)
        rules = paths.rules_conf.read_bytes()
        self.assertEqual([b"BACKEND\tWEB\t192.168.10.20", b"PORT\ttcp\t8080\tWEB\t80"], rules.splitlines())
        self.assertEqual(conf, paths.loha_conf.read_bytes())
        status, listing = self.loha_json(paths, host, "list")
        self.assertEqual(0, status, listing)
        self.assertEqual(["WEB"], [backend["name"] for backend in listing["rules"]["backends"]])
        self.assertEqual(1, len(listing["rules"]["ports"]))

        status, output = self.loha(paths, host, "reload")
        self.assertEqual(0, status, output)
        self.assertIn(WEB_MAPPING, host.applied_rulesets[-1])
        self.assertIn(HAIRPIN_RULE, host.applied_rulesets[-1])

        for value, present in (("off", False), ("on", True)):
            with self.subTest(ENABLE_HAIRPIN=value):
                status, output = self.loha(paths, host, "config", "set", "ENABLE_HAIRPIN", value)
                self.assertEqual(0, status, output)
                self.assertIn(f'ENABLE_HAIRPIN="{value}"'.encode(), paths.loha_conf.read_bytes())
                self.assertEqual(rules, paths.rules_conf.read_bytes())
                status, output = self.loha(paths, host, "reload")
                self.assertEqual(0, status, output)
                self.assertIn(WEB_MAPPING, host.applied_rulesets[-1])
                self.assertEqual(present, HAIRPIN_RULE in host.applied_rulesets[-1])

    def test_check_changes_nothing(self):
        paths, host = self.install_with_rules()
        before = self.saved(paths), self.snapshots(paths, host)
        for argv in (
            ("config", "set", "ENABLE_HAIRPIN", "off", "--check"),
            ("backend", "add", "db", "192.168.10.30", "--check"),
            ("port", "add", "tcp", "8081", "web", "81", "--check"),
        ):
            with self.subTest(argv=argv):
                status, output = self.loha(paths, host, *argv)
                self.assertEqual(0, status, output)
                self.assertEqual(before, (self.saved(paths), self.snapshots(paths, host)))


class ConcurrencyTests(ControlPlaneBehaviourTest):
    # Each pair changes the same file, so running them without mutual
    # exclusion can lose one of the two changes.  Each command comes with the
    # bytes its change leaves in loha.conf or rules.conf.
    PAIRS = (
        ((WEB, b"BACKEND\tWEB\t192.168.10.20"), (("backend", "add", "db", "192.168.10.30"), b"BACKEND\tDB\t192.168.10.30")),
        (
            (("config", "set", "ENABLE_HAIRPIN", "off"), b'ENABLE_HAIRPIN="off"'),
            (("config", "set", "ENABLE_WAN_TO_WAN", "on"), b'ENABLE_WAN_TO_WAN="on"'),
        ),
    )
    ROUNDS = 3

    def run_in_order(self, *commands):
        paths, host = self.install()
        for argv in commands:
            status, output = self.loha(paths, host, *argv)
            self.assertEqual(0, status, output)
        return self.saved(paths)

    def test_concurrent_changes_end_in_one_order_or_report_busy(self):
        for (first, first_mark), (second, second_mark) in self.PAIRS:
            both = {self.run_in_order(first, second), self.run_in_order(second, first)}
            alone = {first: self.run_in_order(first), second: self.run_in_order(second)}
            for files in both:
                self.assertIn(first_mark, b"".join(files))
                self.assertIn(second_mark, b"".join(files))
            self.assertTrue(both.isdisjoint(alone.values()))
            for round_number in range(self.ROUNDS):
                with self.subTest(first=first, second=second, round=round_number):
                    statuses, files, outcomes = self.run_together(first, second)
                    if set(statuses.values()) == {0}:
                        self.assertIn(files, both, outcomes)
                        continue
                    busy = [argv for argv, status in statuses.items() if status == EXIT_BUSY]
                    self.assertEqual(1, len(busy), outcomes)
                    winner = second if busy[0] == first else first
                    self.assertEqual(0, statuses[winner], outcomes)
                    self.assertEqual(alone[winner], files, outcomes)

    def run_together(self, *commands):
        paths, _host = self.install()
        root = paths.etc_dir.parents[1]
        children = {argv: self.spawn(paths, "together", *argv) for argv in commands}
        deadline = time.monotonic() + 30
        while len(list(root.glob("ready-*"))) < len(children):
            self.assertLess(time.monotonic(), deadline, "the commands never got ready")
            time.sleep(0.005)
        (root / "go").touch()
        outcomes = {argv: (child.wait(timeout=60), child.stdout.read()) for argv, child in children.items()}
        statuses = {argv: status for argv, (status, _output) in outcomes.items()}
        return statuses, self.saved(paths), outcomes


class HangingSysctlHost(FakeHost):
    """A host whose ``sysctl -w`` runs a real process that hangs, once ``hangs`` is set."""

    hangs = False

    def run(self, argv, **kwargs):
        if not self.hangs or list(argv[:2]) != ["sysctl", "-w"]:
            return super().run(argv, **kwargs)
        return SubprocessSystemAdapter.run(self, HANGING_COMMAND, **kwargs)


class TimingOutHost(FakeHost):
    """A host on which, once ``times_out`` is set, the commands it matches time out; ``ran`` lists what ran since."""

    times_out = None

    def __init__(self, paths):
        super().__init__(paths)
        self.ran = []

    def _start(self, argv, input_text=""):
        if self.times_out is None:
            return
        self.ran.append(tuple(argv))
        if self.times_out(tuple(argv), input_text):
            raise CommandTimeoutError(argv, COMMAND_TIMEOUT_SECONDS)

    def run(self, argv, **kwargs):
        self._start(argv, kwargs.get("input_text", ""))
        return super().run(argv, **kwargs)

    def read_sysctl_value(self, key, *, timeout_seconds=None):
        self._start(["sysctl", "-n", key])
        return super().read_sysctl_value(key, timeout_seconds=timeout_seconds)

    def nft_apply_with_evidence(self, ruleset, *, timeout_seconds=30.0):
        self._start(["nft", "--echo", "-f", "-"], ruleset)
        return super().nft_apply_with_evidence(ruleset, timeout_seconds=timeout_seconds)


class HungCommandTests(ControlPlaneBehaviourTest):
    def test_a_hung_command_fails_the_reconcile_and_releases_the_lock(self):
        paths, host = self.install(HangingSysctlHost)
        host.hangs = True

        started = time.monotonic()
        with patch("loha.system.COMMAND_TIMEOUT_SECONDS", 0.5), started_processes() as processes:
            status, out, err = run_entry("loader", ["reconcile"], paths, host)

        self.assertLess(time.monotonic() - started, 4)
        self.assertEqual(1, status, out + err)
        self.assertIn("timed out after 0.5 seconds", err)
        # Killed, and reaped before the command failed.
        self.assertEqual([-signal.SIGKILL], [process.returncode for process in processes])
        with control_lock(paths, timeout_seconds=0):
            pass

    def timing_out(self, times_out, *settings):
        """An installed host, with ``settings`` saved and applied, where ``times_out`` then decides."""
        paths, host = self.install(TimingOutHost)
        for key, value in settings:
            self.assertEqual(0, self.loha(paths, host, "config", "set", key, value)[0])
        host.times_out = times_out
        return paths, host

    def test_a_readback_that_times_out_fails_the_reconcile_without_loading_the_files_again(self):
        # LOHA's rp_filter file exists, so a readback that differs would load it again.
        paths, host = self.timing_out(
            lambda argv, _input: argv[:2] == ("sysctl", "-n"), ("RP_FILTER_MODE", "loose_scoped")
        )

        status, out, err = run_entry("loader", ["reconcile"], paths, host)

        self.assertEqual(1, status, out + err)
        self.assertIn("timed out after 30 seconds", err)
        self.assertEqual([], [argv for argv in host.ran if argv[:2] == ("sysctl", "-p")])
        self.assertEqual(1, len([argv for argv in host.ran if argv[:2] == ("sysctl", "-n")]))

    def test_a_readback_that_times_out_fails_a_configuration_change_before_anything_runs(self):
        paths, host = self.timing_out(
            lambda argv, _input: argv[:2] == ("sysctl", "-n"), ("RP_FILTER_MODE", "loose_scoped")
        )
        before = self.saved(paths)

        # The same value again: the files already hold it, so only the readback decides whether to apply.
        status, payload = self.loha_json(paths, host, "config", "set", "RP_FILTER_MODE", "loose_scoped")

        self.assertEqual(5, status, payload)
        self.assertIn("timed out after 30 seconds", payload["error"]["message"])
        self.assertEqual(before, self.saved(paths))
        self.assertEqual([("sysctl", "-n")], sorted({argv[:2] for argv in host.ran if argv[0] == "sysctl"}))
        # The change's readback, then the error document's status query, which
        # times out as well: that is told in control_plane, and the error, its
        # message and exit status stay those of the change.
        self.assertEqual(2, len([argv for argv in host.ran if argv[0] == "sysctl"]))
        self.assertEqual(
            ("unsynced", "observation_timeout"),
            (payload["control_plane"]["sync_status"], payload["control_plane"]["sync_reason"]),
        )

    def test_a_commit_that_times_out_fails_the_reconcile_without_probing_capabilities(self):
        paths, host = self.timing_out(lambda argv, _input: argv == ("nft", "--echo", "-f", "-"))

        status, out, err = run_entry("loader", ["reconcile"], paths, host)

        self.assertEqual(1, status, out + err)
        self.assertIn("nft --echo -f timed out after 30 seconds", err)
        self.assertNotIn("capability", err)
        self.assertNotIn(("nft", "--version"), host.ran)
        self.assertEqual(host.ran[-1], ("nft", "--echo", "-f", "-"))

    def test_a_setup_whose_status_query_times_out_runs_nothing_more(self):
        paths, host = self.install(TimingOutHost)
        probe = ("systemctl", "is-active", "--quiet", "loha.service")
        queries = []

        def status_query_times_out(argv, _input):
            # The first probe of loha.service is the start's own check; the second, the status query's.
            if argv == probe:
                queries.append(argv)
            return argv == probe and len(queries) == 2

        host.times_out = status_query_times_out
        status, out, err = run_entry("cli", ("setup", "--non-interactive"), paths, host)

        self.assertEqual(1, status, out + err)
        self.assertIn("observation_timeout", out + err)
        timed_out = [index for index, argv in enumerate(host.ran) if argv == probe][1]
        self.assertEqual([], host.ran[timed_out + 1:])

    def test_a_setup_whose_last_enablement_query_times_out_reports_the_failed_step(self):
        paths, host = self.install(TimingOutHost)
        query = ("systemctl", "is-enabled", "loha.service")
        queries = []

        def last_query_times_out(argv, _input):
            # The first query of loha.service is the start's own check; the second, the confirmation's.
            if argv == query:
                queries.append(argv)
            return argv == query and len(queries) == 2

        host.times_out = last_query_times_out
        status, out, err = run_entry("cli", ("setup", "--non-interactive"), paths, host)

        self.assertEqual(1, status, out + err)
        self.assertIn(
            "The check after starting the service failed: "
            "systemctl is-enabled loha.service timed out after 30 seconds and was killed",
            out + err,
        )
        self.assertEqual(query, host.ran[-1])

    def test_a_capability_probe_that_times_out_fails_the_reconcile_instead_of_reading_as_missing(self):
        paths, host = self.timing_out(lambda argv, _input: argv == ("nft", "-f", "-"))

        status, out, err = run_entry("loader", ["reconcile"], paths, host)

        self.assertEqual(1, status, out + err)
        self.assertIn("nft -f - timed out after 30 seconds", err)
        self.assertNotIn(("nft", "--echo", "-f", "-"), host.ran)
        # Only the probe's own temporary table is removed after it.
        after = host.ran[host.ran.index(("nft", "-f", "-")) + 1:]
        self.assertEqual(1, len(after), after)
        self.assertEqual(("nft", "delete", "table", "ip"), after[0][:4])


class InterruptedCommandTests(ControlPlaneBehaviourTest):
    def test_change_succeeds_after_a_killed_management_command(self):
        paths, host = self.install()
        marker = paths.etc_dir.parents[1] / "reloading"
        child = self.spawn(paths, "stuck-reload", "reload")
        deadline = time.monotonic() + 30
        while not marker.exists():
            self.assertIsNone(child.poll(), child.stdout.read() if child.poll() is not None else "")
            self.assertLess(time.monotonic(), deadline, "the reload never reached systemd")
            time.sleep(0.02)
        child.send_signal(signal.SIGKILL)
        child.wait(timeout=30)

        status, output = self.loha(paths, host, "backend", "add", "web", "192.168.10.20")
        self.assertEqual(0, status, output)
        self.assertIn(b"192.168.10.20", paths.rules_conf.read_bytes())


class InterleavingHost(FakeHost):
    """A host that runs other LOHA commands right after given commands return.

    The command under test does not hold the control lock while systemctl
    runs, so this is where another administrator's command can land.  Steps
    fire in order, each once; a step may run several commands.
    """

    def __init__(self, paths):
        super().__init__(paths)
        self.steps = []
        self.outcomes = []

    def interleave(self, command, *runs):
        """After ``command`` returns, run each ``(entry, argv)`` in ``runs``; a callable is called instead."""
        self.steps.append((tuple(command), runs))

    @property
    def outcome(self):
        return self.outcomes[-1]

    def _run_after(self, command):
        if self.steps and self.steps[0][0] == command:
            _command, runs = self.steps.pop(0)
            if control_lock_held():
                # A real command would wait for the lock and run only once
                # the command under test is done; that order is tested apart.
                self.outcomes.append(None)
                return
            for run in runs:
                if callable(run):
                    run()
                else:
                    self.outcomes.append(run_entry(*run, self.paths, self))

    def run(self, argv, *, input_text="", check=True, timeout_seconds=None):
        result = super().run(argv, input_text=input_text, check=check, timeout_seconds=timeout_seconds)
        self._run_after(tuple(argv))
        return result

    def systemctl(self, action, unit=""):
        super().systemctl(action, unit)
        self._run_after(("systemctl", action, unit))


INSTALL = ("--non-interactive",)
UNINSTALL = ("--uninstall", "--non-interactive")
STOP = ("systemctl", "stop", "loha.service")
# The installer's last query before its final lock: it confirms the started service is active.
SERVICE_PROBE = ("systemctl", "is-active", "--quiet", "loha.service")


class InstallUninstallInterleavingTests(ControlPlaneBehaviourTest):
    """Install and uninstall may each report "not complete" when another command lands
    while systemctl runs, but never succeed while leaving the host inconsistent."""

    def assert_installed(self, paths, host):
        for path in (paths.service_unit, paths.loader_wrapper, paths.cli_wrapper, paths.package_root):
            self.assertTrue(path.exists(), path)
        self.assertIn("loha.service", host.active_units)
        self.assertIn("loha.service", host.enabled_units)
        self.assertTrue(host.live_ruleset, "the LOHA table is gone")
        self.assertEqual(0, run_entry("cli", ("config", "show"), paths, host)[0])

    def assert_uninstalled(self, paths, host):
        for path in (paths.service_unit, paths.loader_wrapper, paths.cli_wrapper, paths.run_dir):
            self.assertFalse(path.exists(), path)
        self.assertNotIn("loha.service", host.active_units)

    def test_uninstall_refuses_to_finish_after_an_install_in_its_stop_gap(self):
        paths, host = self.install(InterleavingHost)
        host.interleave(STOP, ("install", INSTALL))
        status, out, err = run_entry("install", UNINSTALL, paths, host)
        self.assertEqual(0, host.outcome[0], host.outcome)
        self.assertNotEqual(0, status, out + err)
        self.assertIn("nothing was removed, run the uninstall again", out + err)
        self.assert_installed(paths, host)

    def assert_consistent(self, paths, host, install, uninstall):
        """Whichever command reports success, the host is in the state it claims."""
        if install is not None and install[0] == 0:
            self.assertNotEqual(0, uninstall[0], uninstall)
            self.assert_installed(paths, host)
        elif uninstall[0] == 0:
            self.assert_uninstalled(paths, host)

    def test_uninstall_whose_stop_failed_refuses_once_the_service_runs_again(self):
        class Host(InterleavingHost):
            failed = False

            def systemctl(self, action, unit=""):
                if action == "stop" and not self.failed:
                    self.failed = True
                    raise ApplyError("ExecStop boom")
                super().systemctl(action, unit)

        paths, host = self.install(Host)
        host.interleave(STOP, ("install", INSTALL))
        uninstall = run_entry("install", UNINSTALL, paths, host)
        self.assertEqual(0, host.outcome[0], host.outcome)
        self.assertIn("nothing was removed", uninstall[1] + uninstall[2])
        self.assert_consistent(paths, host, host.outcome, uninstall)

    def test_a_command_after_the_uninstallers_check_waits_for_its_cleanup(self):
        paths, host = self.install(InterleavingHost)
        host.interleave(SERVICE_PROBE, ("install", INSTALL))
        uninstall = run_entry("install", UNINSTALL, paths, host)
        self.assertEqual([None], host.outcomes, "the install ran inside the uninstaller's lock")
        self.assertEqual(0, uninstall[0], uninstall)
        self.assert_uninstalled(paths, host)

    def install_with(self, after, entry, *argv):
        """Install while ``entry argv`` runs once ``after`` returns; return paths, host and the install's result."""

        class Host(InterleavingHost):
            def __init__(self, paths):
                super().__init__(paths)
                self.interleave(after, (entry, argv))

        return self.run_install(Host)

    def test_install_fails_when_the_service_was_stopped_before_it_finished(self):
        paths, host, (status, out, err) = self.install_with(SERVICE_PROBE, "cli", "stop")
        self.assertEqual(0, host.outcome[0], host.outcome)
        self.assertNotEqual(0, status, out + err)
        self.assertIn("is not running the installed configuration", out + err)
        self.assertNotIn("Installation files are in place.", out)

    def test_install_fails_when_the_configuration_changed_before_it_finished(self):
        paths, host, (status, out, err) = self.install_with(SERVICE_PROBE, "cli", *WEB)
        self.assertEqual(0, host.outcome[0], host.outcome)
        self.assertNotEqual(0, status, out + err)
        self.assertIn("the configuration changed meanwhile; run 'loha reload', then 'loha doctor'", out + err)
        self.assertIn(b"192.168.10.20", paths.rules_conf.read_bytes())

    def test_an_interrupted_install_says_it_did_not_complete(self):
        def interrupt():
            raise KeyboardInterrupt

        for after in (("systemctl", "enable", "loha.service"), ("systemctl", "reload-or-restart", "loha.service")):
            with self.subTest(after=after):
                class Host(InterleavingHost):
                    def __init__(self, paths):
                        super().__init__(paths)
                        self.interleave(after, interrupt)

                paths, host, (status, out, err) = self.run_install(Host)
                self.assertEqual(130, status, out + err)
                self.assertIn("Installation did not complete.", out)

    def test_install_fails_when_the_unit_was_disabled_before_it_finished(self):
        class Host(InterleavingHost):
            def __init__(self, paths):
                super().__init__(paths)
                self.interleave(SERVICE_PROBE, lambda: self.enabled_units.discard("loha.service"))

        paths, host, (status, out, err) = self.run_install(Host)
        self.assertNotEqual(0, status, out + err)
        self.assertIn("is not running the installed configuration", out + err)

    def test_install_fails_when_its_table_was_removed_before_it_finished(self):
        class Host(InterleavingHost):
            def __init__(self, paths):
                super().__init__(paths)
                self.interleave(SERVICE_PROBE, self.flush_ruleset)

            def flush_ruleset(self):
                # Another program on the host, such as a firewall reload, drops every table.
                self.live_ruleset = self.live_nft_document = ""

        paths, host, (status, out, err) = self.run_install(Host)
        self.assertIn("loha.service", host.active_units)
        self.assertNotEqual(0, status, out + err)
        self.assertIn("is not running the installed configuration (sync status unsynced", out + err)

    def test_uninstall_refuses_to_finish_after_rules_were_edited_in_its_stop_gap(self):
        paths, host = self.install(InterleavingHost)
        edited = paths.rules_conf.read_bytes() + b"# edited by hand\n"
        host.interleave(STOP, lambda: paths.rules_conf.write_bytes(edited))
        status, out, err = run_entry("install", UNINSTALL, paths, host)
        self.assertNotEqual(0, status, out + err)
        self.assertIn("the configuration changed while uninstalling; nothing was removed", out + err)
        self.assertEqual(edited, paths.rules_conf.read_bytes())
        for path in (paths.service_unit, paths.loader_wrapper, paths.cli_wrapper, paths.package_root):
            self.assertTrue(path.exists(), path)

    def test_install_leaves_nothing_behind_when_uninstalled_before_it_finished(self):
        for after in (SERVICE_PROBE, ("systemctl", "reload-or-restart", "loha.service")):
            with self.subTest(after=after):
                paths, host, (status, out, err) = self.install_with(after, "install", *UNINSTALL)
                self.assertEqual(0, host.outcome[0], host.outcome)
                self.assertNotEqual(0, status, out + err)
                self.assertIn("uninstalled meanwhile", out + err)
                self.assert_uninstalled(paths, host)
                self.assertFalse(paths.nft_drift_file.exists())

    def test_install_succeeds_only_if_an_uninstall_meanwhile_left_it_whole(self):
        # The uninstall stops the service; the service is started again before
        # the uninstall's cleanup, and the install finishes after that cleanup.
        class Host(InterleavingHost):
            def __init__(self, paths):
                super().__init__(paths)
                self.interleave(SERVICE_PROBE, ("install", UNINSTALL))
                self.interleave(STOP, ("cli", ("start",)))

        paths, host, (status, out, err) = self.run_install(Host)
        start, uninstall = host.outcomes
        self.assertEqual(0, start[0], start)
        self.assertNotEqual(0, uninstall[0], uninstall)
        self.assertEqual(0, status, out + err)
        self.assert_installed(paths, host)

    def test_a_failed_install_keeps_what_another_command_applied_meanwhile(self):
        class Host(InterleavingHost):
            failed = False

            def __init__(self, paths):
                super().__init__(paths)
                self.interleave(
                    ("systemctl", "reload-or-restart", "loha.service"),
                    ("cli", WEB),
                    ("cli", ("start",)),
                )

            def systemctl(self, action, unit=""):
                if action == "reload-or-restart" and not self.failed:
                    self.failed = True
                    raise ApplyError("start boom")
                super().systemctl(action, unit)

        paths, host, (status, out, err) = self.run_install(Host)
        self.assertEqual([0, 0], [outcome[0] for outcome in host.outcomes], host.outcomes)
        self.assertNotEqual(0, status, out + err)
        self.assert_installed(paths, host)
        self.assertIn(b"192.168.10.20", paths.rules_conf.read_bytes())
        self.assertEqual("synced", inspect_control_plane_status(paths, adapter=host).sync_status)

    def test_an_install_right_after_uninstall_removed_the_files_stays_whole(self):
        paths, host = self.install(InterleavingHost)
        from loha import install as installer

        real = installer._run_uninstall_operation

        def then_install(*args, **kwargs):
            result = real(*args, **kwargs)
            host.outcomes.append(run_entry("install", INSTALL, paths, host))
            return result

        with patch.object(installer, "_run_uninstall_operation", side_effect=then_install):
            status, out, err = run_entry("install", UNINSTALL, paths, host)
        self.assertEqual(0, status, out + err)
        self.assertEqual(0, host.outcome[0], host.outcome)
        self.assert_installed(paths, host)
        self.assertTrue(paths.cli_wrapper.with_name("loha-install").exists())


class FaultHost(FakeHost):
    """A host on which an armed command fails once, and a hook runs once after a given command."""

    armed = None

    def __init__(self, paths):
        super().__init__(paths)
        self.after = {}

    def run(self, argv, *, input_text="", check=True, timeout_seconds=None):
        command = tuple(argv)
        if command == self.armed:
            self.armed = None
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="injected failure")
        result = super().run(argv, input_text=input_text, check=check, timeout_seconds=timeout_seconds)
        hook = self.after.pop(command, None)
        if hook is not None:
            hook()
        return result


DAEMON_RELOAD = ("systemctl", "daemon-reload")


@contextmanager
def installed_loha(paths):
    """Import ``loha`` from the installed program directory, as the installed loha-install does.

    That copy finds its message catalogs only in the installed share
    directory, unlike the source tree.
    """

    def loha_modules():
        return [name for name in sys.modules if name == "loha" or name.startswith("loha.")]

    saved = {name: sys.modules.pop(name) for name in loha_modules()}
    sys.path.insert(0, str(paths.package_root))
    writes_bytecode = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        yield
    finally:
        sys.dont_write_bytecode = writes_bytecode
        sys.path.remove(str(paths.package_root))
        for name in loha_modules():
            del sys.modules[name]
        sys.modules.update(saved)


class RepeatedUninstallTests(ControlPlaneBehaviourTest):
    """An uninstall that fails at any step is finished by running it again.

    Removal failures are made by making the parent directory group-writable,
    which LOHA refuses to remove from whoever runs it.
    """

    def make_group_writable(self, directory):
        directory.chmod(0o775)
        self.addCleanup(lambda: directory.exists() and directory.chmod(0o755))

    def assert_nothing_left(self, paths, host):
        for path in (
            paths.run_dir, paths.package_root, paths.share_dir, paths.cli_wrapper,
            paths.cli_wrapper.with_name("loha-install"), paths.loader_wrapper.parent,
            paths.service_unit, paths.service_dropin.parent, paths.forwarding_sysctl,
            paths.conntrack_sysctl, paths.conntrack_modprobe,
        ):
            self.assertFalse(os.path.lexists(path), path)
        self.assertEqual("", host.live_ruleset)
        self.assertNotIn("loha.service", host.active_units | host.enabled_units)
        for kept in (paths.loha_conf, paths.rules_conf, paths.history_dir, paths.lock_dir):
            self.assertTrue(kept.exists(), kept)

    @staticmethod
    def loader_dir(paths):
        return paths.loader_wrapper.parent

    @staticmethod
    def unit_dir(paths):
        return paths.service_unit.parent

    @staticmethod
    def run_parent(paths):
        return paths.run_dir.parent

    def refuse_below(self, directory):
        return lambda paths, host: self.make_group_writable(directory(paths))

    def refuse_below_after_daemon_reload(self, directory):
        def inject(paths, host):
            host.after[DAEMON_RELOAD] = lambda: self.make_group_writable(directory(paths))
        return inject

    @staticmethod
    def arm(command):
        def inject(paths, host):
            host.armed = command
        return inject

    @staticmethod
    def unmark_installer(paths, host):
        installer = paths.cli_wrapper.with_name("loha-install")
        marked = installer.read_bytes()
        installer.write_bytes(b"#!/bin/sh\nexit 0\n")
        return lambda: installer.write_bytes(marked)

    @staticmethod
    def unsafe(directory):
        return lambda paths: f"{directory(paths)} is writable by group or others"

    @staticmethod
    def injected(paths):
        return "injected failure"

    def failed_run_cells(self):
        """``(name, inject, what the first run reports)`` for each step of the uninstall that can fail."""

        return (
            ("stop", self.arm(STOP), self.injected),
            # The stop already removed the table; the uninstall's own check of that fails.
            ("nft check", self.arm(("nft", "list", "table", "ip", "loha_port_forwarder")), self.injected),
            ("loader", self.refuse_below(self.loader_dir), self.unsafe(self.loader_dir)),
            ("unit", self.refuse_below(self.unit_dir), self.unsafe(self.unit_dir)),
            ("daemon-reload", self.arm(DAEMON_RELOAD), self.injected),
            (
                "runtime directory",
                self.refuse_below_after_daemon_reload(self.run_parent),
                self.unsafe(self.run_parent),
            ),
            (
                "installer",
                self.unmark_installer,
                lambda paths: f"refusing to remove {paths.cli_wrapper.with_name('loha-install')}",
            ),
        )

    def test_the_installed_uninstall_finishes_what_a_failed_run_left(self):
        for name, inject, reported in self.failed_run_cells():
            with self.subTest(cell=name):
                paths, host = self.install(FaultHost)
                repair = inject(paths, host)
                status, out, err = self.uninstall_installed(paths, host)
                self.assertEqual(1, status, out + err)
                self.assertIn(reported(paths), out + err)
                self.assertIn("Fix the reported problem, then run the same command again", out + err)
                # Everything the installed command runs from is still there for the second run.
                for path in (paths.cli_wrapper.with_name("loha-install"), paths.locale_dir, paths.package_root):
                    self.assertTrue(path.exists(), path)
                for directory in (self.loader_dir(paths), self.unit_dir(paths), self.run_parent(paths)):
                    if directory.exists():
                        directory.chmod(0o755)
                if callable(repair):
                    repair()
                status, out, err = self.uninstall_installed(paths, host)
                self.assertEqual(0, status, out + err)
                self.assert_nothing_left(paths, host)

    def test_directories_left_after_the_installer_is_gone_are_named(self):
        for name, refused, left in (
            ("share", lambda paths: paths.share_dir.parent, lambda paths: (paths.share_dir, paths.package_root)),
            ("program", lambda paths: paths.package_root.parent, lambda paths: (paths.package_root,)),
        ):
            with self.subTest(cell=name):
                paths, host = self.install()
                self.make_group_writable(refused(paths))
                status, out, err = self.uninstall_installed(paths, host)
                self.assertEqual(1, status, out + err)
                self.assertFalse(paths.cli_wrapper.with_name("loha-install").exists())
                remaining = ", ".join(str(path) for path in left(paths))
                self.assertIn(
                    f"loha-install is no longer installed; the program files still left are {remaining}. Remove "
                    "them by hand, or run the uninstall again from a verified release archive with --uninstall",
                    out + err,
                )
                self.assertNotIn("run the same command again", out + err)
                refused(paths).chmod(0o755)
                # A release archive runs the same program; the installed copy is still here to stand in for it.
                status, out, err = self.uninstall_installed(paths, host)
                self.assertEqual(0, status, out + err)
                self.assert_nothing_left(paths, host)

    def test_a_failure_that_leaves_no_program_files_says_so(self):
        paths, host = self.install()
        from loha import setup

        real = setup.remove_path

        def removed_then_failed(path, **kwargs):
            # The removal succeeds, then reports an error anyway.
            real(path, **kwargs)
            if path == paths.package_root:
                raise OSError("injected failure")

        # A removal that fails yet leaves nothing behind cannot be made with
        # file modes alone: a refused directory stays.  So the patch replaces
        # secure_fs.remove_path as loha.setup imported it, the one call every
        # uninstall removal of a directory goes through, and only for the
        # program directory.  The uninstall runs from the source tree, as from
        # a release archive, because the installed copy has its own modules,
        # which the patch would not reach.
        with patch.object(setup, "remove_path", side_effect=removed_then_failed):
            status, out, err = run_entry("install", UNINSTALL, paths, host)
        self.assertEqual(1, status, out + err)
        self.assertIn("injected failure", out + err)
        self.assertIn(
            "loha-install and the directories it ran from are already gone, so no program files are left to remove",
            out + err,
        )
        self.assertNotIn("run the same command again", out + err)
        self.assert_nothing_left(paths, host)

    def test_an_earlier_failure_without_the_installer_gets_the_usual_advice(self):
        # Run from a release archive on a host whose loha-install is already gone.
        paths, host = self.install()
        paths.cli_wrapper.with_name("loha-install").unlink()
        self.make_group_writable(paths.service_unit.parent)
        status, out, err = run_entry("install", UNINSTALL, paths, host)
        self.assertEqual(1, status, out + err)
        self.assertIn("Fix the reported problem, then run the same command again", out + err)
        self.assertNotIn("no longer installed", out + err)
        paths.service_unit.parent.chmod(0o755)
        status, out, err = run_entry("install", UNINSTALL, paths, host)
        self.assertEqual(0, status, out + err)
        self.assert_nothing_left(paths, host)

    def test_the_installed_uninstall_runs_in_english_when_its_catalogs_are_gone(self):
        paths, host = self.install()
        # The catalogs can only be gone once the service has stopped; the
        # loader needs them as well.
        self.assertEqual(0, self.loha(paths, host, "stop")[0])
        shutil.rmtree(paths.locale_dir)
        status, out, err = self.uninstall_installed(paths, host)
        self.assertEqual(0, status, out + err)
        self.assertIn("LOHA has been removed from the system.", out)
        self.assert_nothing_left(paths, host)


def at_terminal(entry, argv, paths, host, reply):
    """Run ``entry`` at a terminal; ``reply(output so far, number of the read)`` answers each read."""

    reads = []

    class Terminal(io.StringIO):
        def isatty(self):
            return True

        def readline(self, *_args):
            reads.append(None)
            line = reply(sys.stdout.getvalue(), len(reads))
            # None is the end of input, as when the terminal sends Ctrl-D.
            return "" if line is None else line + "\n"

    with patch("sys.stdin", Terminal()):
        result = run_entry(entry, argv, paths, host)
    return result, len(reads)


def answers(*given, at=None, summary="", interrupt_at=None, end_at=None):
    """A reply that gives ``summary`` once the summary titled ``at`` is shown, and before it each of ``given``
    in turn, then the defaults; at read number ``interrupt_at`` it presses Ctrl-C instead, and at
    ``end_at`` the input ends."""

    pending = list(given)

    def reply(output, read):
        if read == interrupt_at:
            raise KeyboardInterrupt
        if read == end_at:
            return None
        if at is not None and at in output:
            return summary
        return pending.pop(0) if pending else ""

    return reply


class InterruptedDeploymentTests(ControlPlaneBehaviourTest):
    """A reinstall that fails while it replaces the program trees leaves the installed ones whole."""

    def trees(self, paths):
        return (paths.package_root / "loha", paths.locale_dir, paths.keys_dir)

    def mark_installed(self, paths):
        """Install, mark each installed tree, and return a snapshot of their files."""
        for tree in self.trees(paths):
            (tree / "installed-before").write_text("old\n", encoding="utf-8")
        return self.snapshot(paths)

    def snapshot(self, paths):
        return {
            path: path.read_bytes() for tree in self.trees(paths) for path in sorted(tree.rglob("*")) if path.is_file()
        }

    def assert_usable(self, paths, host):
        for parent in (paths.package_root, paths.share_dir):
            self.assertEqual([], [name for name in os.listdir(parent) if name.startswith(".loha-")], parent)
        version = subprocess.run([str(paths.cli_wrapper), "version"], capture_output=True, text=True, check=False)
        self.assertEqual(0, version.returncode, version.stderr)
        status, out, err = self.uninstall_installed(paths, host)
        self.assertEqual(0, status, out + err)

    @staticmethod
    def failing_on(call, function):
        """``function``, raising instead on its ``call``-th call."""
        calls = []

        def wrapper(*args, **kwargs):
            calls.append(args)
            if len(calls) == call:
                raise OSError(28, "No space left on device")
            return function(*args, **kwargs)

        return wrapper

    def test_a_failure_at_any_copy_or_rename_keeps_the_installed_trees(self):
        import loha.install

        points = [("shutil", "copytree", call) for call in (1, 2, 3)]
        points += [("install", "_make_public", call) for call in (1, 2, 3)]
        # The renames go aside, in, aside, in, aside, in: loha, then locales, then keys.
        points += [("os", "rename", call) for call in range(1, 7)]
        modules = {"shutil": shutil, "install": loha.install, "os": os}
        for module, name, call in points:
            with self.subTest(fault=f"{name} call {call}"):
                paths, host = self.install()
                before = self.mark_installed(paths)
                target = modules[module]
                with patch.object(target, name, self.failing_on(call, getattr(target, name))):
                    status, out, err = run_entry("install", INSTALL, paths, host)
                self.assertEqual(1, status, out + err)
                self.assertIn("The installed program files are unchanged.", out)
                self.assertEqual(before, self.snapshot(paths))
                self.assert_usable(paths, host)

    def test_a_failed_first_install_leaves_no_trees(self):
        rename = os.rename
        # The second rename puts the locales in; the loha tree, already in, is taken out again.
        with patch.object(os, "rename", self.failing_on(2, rename)):
            paths, _host, (status, out, err) = self.run_install()
        self.assertEqual(1, status, out + err)
        self.assertIn("The installed program files are unchanged.", out)
        for tree in self.trees(paths):
            self.assertFalse(os.path.lexists(tree), tree)
        for parent in (paths.package_root, paths.share_dir):
            self.assertEqual([], [name for name in os.listdir(parent) if name.startswith(".loha-")], parent)

    def test_a_failed_move_back_is_reported_and_the_next_install_restores_it(self):
        paths, host = self.install()
        self.mark_installed(paths)
        # The fourth rename, the locales copy going in, fails, and so does the fifth, moving them back.
        rename = os.rename
        with patch.object(os, "rename", self.failing_on(4, self.failing_on(4, rename))):
            status, out, err = run_entry("install", INSTALL, paths, host)
        self.assertEqual(1, status, out + err)
        aside = paths.share_dir / ".loha-old-locales"
        self.assertIn(f"moving {aside} to {paths.locale_dir} failed", out)
        self.assertFalse(paths.locale_dir.exists())
        self.assertTrue((aside / "installed-before").is_file())
        status, out, err = run_entry("install", INSTALL, paths, host)
        self.assertEqual(0, status, out + err)
        for tree in self.trees(paths):
            self.assertFalse((tree / "installed-before").exists(), tree)
        self.assert_usable(paths, host)

    def test_an_install_cleans_up_what_an_interrupted_one_left(self):
        for fault in (None, "copytree"):
            with self.subTest(fault=fault):
                paths, host = self.install()
                self.mark_installed(paths)
                elsewhere = Path(self.enterContext(tempfile.TemporaryDirectory()))
                (elsewhere / "foreign").write_text("kept\n", encoding="utf-8")
                # Killed with the locales moved aside, the loha copy half made, and links in place of the rest.
                paths.locale_dir.rename(paths.share_dir / ".loha-old-locales")
                shutil.copytree(paths.locale_dir.parent / ".loha-old-locales", paths.package_root / ".loha-new-loha")
                (paths.share_dir / ".loha-old-keys").symlink_to(elsewhere)
                (paths.share_dir / ".loha-new-keys").symlink_to(elsewhere)
                (paths.package_root / ".loha-old-loha").write_text("not a tree\n", encoding="utf-8")
                copytree = shutil.copytree
                injected = self.failing_on(1, copytree) if fault else copytree
                with patch.object(shutil, "copytree", injected):
                    status, out, err = run_entry("install", INSTALL, paths, host)
                self.assertEqual(1 if fault else 0, status, out + err)
                for tree in self.trees(paths):
                    self.assertEqual(bool(fault), (tree / "installed-before").exists(), tree)
                self.assertEqual(["foreign"], os.listdir(elsewhere))
                self.assert_usable(paths, host)


class SetupTests(ControlPlaneBehaviourTest):
    """``loha setup`` configures an installed host and starts LOHA; loha-install runs the same steps."""

    def setup_command(self, paths, host, *argv):
        return run_entry("cli", ("setup", *argv), paths, host)

    def write_config(self, paths, name, **values):
        """A copy of the saved loha.conf with ``values`` replaced, as root would prepare it."""

        text = paths.loha_conf.read_text(encoding="utf-8")
        for key, value in values.items():
            text, count = re.subn(rf'^{key}=".*"$', f'{key}="{value}"', text, flags=re.M)
            self.assertEqual(1, count, key)
        path = paths.etc_dir.parents[1] / name
        path.write_text(text, encoding="utf-8")
        path.chmod(0o600)
        return path

    @staticmethod
    def tree(root, *, ignore=()):
        """Every path below ``root`` with its content and modification time."""

        state = {}
        for path in sorted(Path(root).rglob("*")):
            if any(path == skipped or skipped in path.parents for skipped in ignore):
                continue
            info = path.lstat()
            content = path.read_bytes() if path.is_file() and not path.is_symlink() else None
            state[path] = (info.st_mode, info.st_mtime_ns, content)
        return state

    def assert_running_what_is_saved(self, paths, host):
        self.assertIn("loha.service", host.active_units)
        self.assertIn("loha.service", host.enabled_units)
        self.assertEqual("synced", inspect_control_plane_status(paths, adapter=host).sync_status)

    def test_setup_applies_a_new_configuration_to_an_installed_host(self):
        paths, host = self.install()
        config = self.write_config(paths, "new.conf", CONNTRACK_MODE="standard")
        paths.service_dropin.unlink()
        self.assertIn("loha.service", host.active_units)
        calls = len(host.systemctl_calls)
        status, out, err = self.setup_command(paths, host, "--non-interactive", "--config", str(config))
        self.assertEqual(0, status, out + err)
        self.assertIn("LOHA is configured and running.", out)
        self.assertIn('CONNTRACK_MODE="standard"', paths.loha_conf.read_text(encoding="utf-8"))
        self.assertTrue(paths.conntrack_sysctl.exists())
        self.assertIn("After=firewalld.service", paths.service_dropin.read_text(encoding="utf-8"))
        # systemd reloads the running service; nothing stops it and deletes the table first.
        self.assertEqual(
            [("enable", "loha.service"), ("reload-or-restart", "loha.service")],
            host.systemctl_calls[calls:],
        )
        self.assert_running_what_is_saved(paths, host)
        # The setup checks the host, not the source files that only an install copies.
        self.assertIn("Setup Prechecks", out)
        self.assertNotIn("Asset:", out)
        self.assertEqual("setup", self.snapshots(paths, host)[0]["source"])

    def test_with_history_off_neither_setup_nor_install_snapshots_the_configuration_it_replaces(self):
        for entry, argv in (("cli", ("setup",)), ("install", ())):
            with self.subTest(entry=entry):
                paths, host = self.install()
                status, output = self.loha(paths, host, "config", "history", "disable")
                self.assertEqual(0, status, output)
                before = sorted(path.name for path in paths.history_dir.iterdir())
                config = self.write_config(paths, "new.conf", CONNTRACK_MODE="standard")
                status, out, err = run_entry(entry, (*argv, "--non-interactive", "--config", str(config)), paths, host)
                self.assertEqual(0, status, out + err)
                self.assertIn('CONNTRACK_MODE="standard"', paths.loha_conf.read_text(encoding="utf-8"))
                self.assertEqual(before, sorted(path.name for path in paths.history_dir.iterdir()))

    def test_running_setup_again_converges(self):
        paths, host = self.install()
        for _run in range(2):
            status, out, err = self.setup_command(paths, host, "--non-interactive")
            self.assertEqual(0, status, out + err)
            saved = self.saved(paths)
            self.assert_running_what_is_saved(paths, host)
        self.assertEqual(saved, self.saved(paths))

    def test_setup_tightens_the_configuration_directories(self):
        paths, host = self.install()
        for directory in (paths.etc_dir, paths.history_dir):
            directory.chmod(0o755)
        paths.rules_conf.chmod(0o644)
        status, out, err = self.setup_command(paths, host, "--non-interactive")
        self.assertEqual(0, status, out + err)
        for path, mode in ((paths.etc_dir, 0o700), (paths.history_dir, 0o700), (paths.rules_conf, 0o600)):
            self.assertEqual(mode, stat.S_IMODE(path.stat().st_mode), path)

    def test_interactive_setup_applies_what_was_confirmed(self):
        paths, host = self.install()
        (status, out, err), _reads = at_terminal(
            "cli", ("setup",), paths, host, answers(at="Setup Summary", summary="1")
        )
        self.assertEqual(0, status, out + err)
        self.assertIn("Confirm and apply", out)
        self.assertIn("LOHA is configured and running.", out)
        self.assert_running_what_is_saved(paths, host)

    def test_interactive_setup_cancelled_at_the_summary_changes_nothing(self):
        paths, host = self.install()
        before = self.tree(paths.etc_dir.parents[1])
        calls = list(host.systemctl_calls)
        (status, out, err), _reads = at_terminal(
            "cli", ("setup",), paths, host, answers(at="Setup Summary", summary="0")
        )
        self.assertEqual(130, status, out + err)
        self.assertIn("Setup was cancelled before applying changes.", out)
        self.assertEqual(before, self.tree(paths.etc_dir.parents[1]))
        self.assertEqual(calls, host.systemctl_calls)

    def test_ctrl_c_at_any_question_changes_nothing(self):
        def fresh():
            root = Path(self.enterContext(tempfile.TemporaryDirectory()))
            (root / "etc").mkdir(mode=0o755)
            paths = layout(root)
            return paths, FakeHost(paths)

        cases = (
            # (name, host, entry, argv, summary title, whether it asks for the starting configuration)
            ("install on a fresh host", fresh, "install", (), "Install Summary", False),
            ("install on an installed host", self.install, "install", (), "Install Summary", True),
            ("setup", self.install, "cli", ("setup",), "Setup Summary", True),
        )
        for name, make_host, entry, argv, title, asks_start in cases:
            paths, host = make_host()
            _result, reads = at_terminal(entry, argv, paths, host, answers(at=title, summary="0"))
            # Language, the starting configuration if offered, at least one wizard step, the summary.
            self.assertGreaterEqual(reads, 4 if asks_start else 3, name)
            for read in range(1, reads + 1):
                with self.subTest(case=name, read=read):
                    paths, host = make_host()
                    root = paths.etc_dir.parents[1]
                    before, calls = self.tree(root), list(host.systemctl_calls)
                    (status, out, err), _reads = at_terminal(
                        entry, argv, paths, host, answers(at=title, summary="0", interrupt_at=read)
                    )
                    self.assertEqual(130, status, out + err)
                    self.assertEqual(before, self.tree(root))
                    self.assertEqual(calls, host.systemctl_calls)

    def test_the_end_of_input_at_any_question_ends_it_like_ctrl_c(self):
        def fresh():
            root = Path(self.enterContext(tempfile.TemporaryDirectory()))
            (root / "etc").mkdir(mode=0o755)
            paths = layout(root)
            return paths, FakeHost(paths)

        def scripted(given, then, event_at, event):
            # The menu goes on after a cancelled wizard; "0" backs out of it.
            def reply(_output, read):
                if read == event_at:
                    if event == "ctrl-c":
                        raise KeyboardInterrupt
                    return None
                return given[read - 1] if read <= len(given) else then

            return reply

        def outcome(make_host, entry, argv, reply):
            paths, host = make_host()
            root = paths.etc_dir.parents[1]
            before = self.tree(root)
            (status, out, err), _reads = at_terminal(entry, argv, paths, host, reply)
            self.assertNotIn("Traceback", out + err)
            return status, out.replace(str(root), "<root>"), err.replace(str(root), "<root>"), before == self.tree(root)

        cases = (
            # (name, host, entry, argv, summary title, answers before, answer after, reads to try): with
            # None, every read of a run cancelled at the summary; with a number, every read of a run
            # interrupted at that read.
            ("install", fresh, "install", (), "Install Summary", (), "", None),
            ("setup", self.install, "cli", ("setup",), "Setup Summary", (), "", None),
            ("uninstall", self.install, "install", ("--uninstall",), None, (), "", None),
            ("config wizard", self.install, "cli", ("config", "wizard"), None, (), "", None),
            # Main menu, 8 advanced settings, 1 configuration wizard; cancelled at the wizard's first
            # question, the menus come back and "0" leaves them.
            ("menu wizard", self.install, "cli", (), None, ("8", "1"), "0", 3),
        )
        for name, make_host, entry, argv, title, given, then, reads in cases:
            if reads is None:
                paths, host = make_host()
                _result, count = at_terminal(entry, argv, paths, host, answers(at=title, summary="0"))
                self.assertGreaterEqual(count, 2, name)
                reads = range(1, count + 1)
            elif isinstance(reads, int):
                paths, host = make_host()
                _result, count = at_terminal(entry, argv, paths, host, scripted(given, then, reads, "ctrl-c"))
                self.assertGreater(count, reads, name)
                reads = range(1, count + 1)
            for read in reads:
                with self.subTest(case=name, read=read):
                    self.assertEqual(
                        outcome(make_host, entry, argv, scripted(given, then, read, "ctrl-c")),
                        outcome(make_host, entry, argv, scripted(given, then, read, "ctrl-d")),
                    )

    def test_the_end_of_input_is_reported_in_the_configured_language(self):
        for name, entry, argv in (
            ("install", "install", ()),
            ("setup", "cli", ("setup",)),
            ("uninstall", "install", ("--uninstall",)),
        ):
            with self.subTest(case=name):
                paths, host = self.install()
                text = paths.loha_conf.read_text(encoding="utf-8")
                paths.loha_conf.write_text(
                    re.sub(r'^LOCALE=.*$', 'LOCALE="zh_CN"', text, flags=re.M), encoding="utf-8"
                )
                (status, out, err), _reads = at_terminal(entry, argv, paths, host, answers(end_at=1))
                self.assertEqual(130, status, out + err)
                self.assertTrue(out.endswith(": 已取消。\n"), out + err)

    def test_an_install_cancelled_at_the_summary_creates_nothing(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "etc").mkdir(mode=0o755)
        paths = layout(root)
        host = FakeHost(paths)
        (status, out, err), _reads = at_terminal(
            "install", (), paths, host, answers(at="Install Summary", summary="0")
        )
        self.assertEqual(130, status, out + err)
        self.assertIn("Installation was cancelled before applying changes.", out)
        self.assertEqual([root / "etc"], sorted(root.rglob("*")))
        self.assertEqual([], host.systemctl_calls)

    def test_setup_dry_run_prints_the_plan_and_changes_nothing(self):
        paths, host = self.install()
        before = self.tree(paths.etc_dir.parents[1])
        calls = list(host.systemctl_calls)
        status, out, err = self.setup_command(paths, host, "--non-interactive", "--dry-run")
        self.assertEqual(0, status, out + err)
        for line in (
            "Detected upstream firewall target: firewalld.service",
            f"[dry-run] write {paths.service_dropin}",
            "[dry-run] systemctl reload-or-restart loha.service",
            "[dry-run] filesystem changes were not applied",
        ):
            self.assertIn(line, out)
        self.assertNotIn("LOHA is configured and running.", out)
        self.assertEqual(before, self.tree(paths.etc_dir.parents[1]))
        self.assertEqual(calls, host.systemctl_calls)

    def test_setup_dry_run_on_a_fresh_host_does_not_even_take_the_lock(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "etc").mkdir(mode=0o755)
        paths = layout(root)
        status, out, err = self.setup_command(paths, FakeHost(paths), "--non-interactive", "--dry-run")
        self.assertEqual(0, status, out + err)
        self.assertEqual([root / "etc"], sorted(root.rglob("*")))

    def test_setup_without_loha_installed_writes_no_configuration(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "etc").mkdir(mode=0o755)
        paths = layout(root)
        host = FakeHost(paths)
        status, out, err = self.setup_command(paths, host, "--non-interactive")
        self.assertEqual(1, status, out + err)
        self.assertIn(f"LOHA is not installed ({paths.service_unit} is missing), so nothing was configured.", out)
        # Running setup again cannot help without LOHA installed.
        self.assertNotIn("Setup did not complete", out)
        # Only the control lock, taken to check, is left.
        self.assertEqual([], [path for path in root.rglob("*") if path.is_file() and path != paths.control_lock_file])
        self.assertEqual([], host.systemctl_calls)

    def test_setup_after_an_uninstall_meanwhile_points_to_installing(self):
        paths, host = self.install(InterleavingHost)
        host.interleave(SERVICE_PROBE, ("install", UNINSTALL))
        status, out, err = self.setup_command(paths, host, "--non-interactive")
        self.assertEqual(0, host.outcome[0], host.outcome)
        self.assertEqual(1, status, out + err)
        self.assertIn("LOHA was uninstalled meanwhile; install it again", out)
        self.assertNotIn("Setup did not complete", out)

    def test_a_failed_setup_says_to_run_it_again(self):
        paths, host = self.install(FaultHost)
        host.armed = DAEMON_RELOAD
        status, out, err = self.setup_command(paths, host, "--non-interactive")
        self.assertEqual(1, status, out + err)
        self.assertIn("Setup did not complete. Run `loha setup` again to finish it.", out)
        status, out, err = self.setup_command(paths, host, "--non-interactive")
        self.assertEqual(0, status, out + err)

    def test_without_a_lan_to_detect_setup_and_install_refuse_alike(self):
        class NoLanHost(FakeHost):
            def ipv4_networks(self, interface):
                return ()

        message = "Non-interactive configuration requires LAN_IFS and LAN_NETS"
        for entry, argv in (("cli", ("setup", "--non-interactive")), ("install", ("--non-interactive",))):
            with self.subTest(entry=entry):
                root = Path(self.enterContext(tempfile.TemporaryDirectory()))
                (root / "etc").mkdir(mode=0o755)
                paths = layout(root)
                status, out, err = run_entry(entry, argv, paths, NoLanHost(paths))
                self.assertNotEqual(0, status, out + err)
                self.assertIn(message, out + err)
                self.assertEqual([root / "etc"], sorted(root.rglob("*")))

    def test_an_uninstall_between_the_deployment_and_the_setup_leaves_the_host_uninstalled(self):
        paths, host = self.install(InterleavingHost)
        from loha import install as installer

        real = installer.apply_setup

        def uninstall_first(*args, **kwargs):
            host.outcomes.append(run_entry("install", UNINSTALL, paths, host))
            return real(*args, **kwargs)

        with patch.object(installer, "apply_setup", side_effect=uninstall_first):
            status, out, err = run_entry("install", INSTALL, paths, host)
        self.assertEqual(0, host.outcome[0], host.outcome)
        self.assertEqual(1, status, out + err)
        self.assertIn("LOHA is not installed", out)
        for path in (
            paths.service_unit, paths.service_dropin.parent, paths.forwarding_sysctl,
            paths.cli_wrapper, paths.run_dir,
        ):
            self.assertFalse(path.exists(), path)
        self.assertNotIn("loha.service", host.active_units)

    def test_a_change_saved_while_setup_or_install_runs_is_kept_and_they_save_nothing(self):
        # Another command saves between the questions and the save, for the installer also between the
        # deployment of the program files and the setup, which take the lock separately.
        from loha import install as installer, setup

        for module, entry, argv in ((setup, "cli", ("setup", "--non-interactive")), (installer, "install", INSTALL)):
            with self.subTest(entry=entry):
                paths, host = self.install()
                real = module.apply_setup

                def change_first(*args, **kwargs):
                    status, output = self.loha(paths, host, "config", "set", "ENABLE_HAIRPIN", "off")
                    self.assertEqual(0, status, output)
                    return real(*args, **kwargs)

                with patch.object(module, "apply_setup", side_effect=change_first):
                    before = self.snapshots(paths, host)
                    status, out, err = run_entry(entry, argv, paths, host)
                self.assertEqual(1, status, out + err)
                self.assertIn(
                    "Another command changed loha.conf or rules.conf while this command was running, so nothing "
                    "was configured.", out,
                )
                self.assertIn('ENABLE_HAIRPIN="off"', paths.loha_conf.read_text(encoding="utf-8"))
                # Only the change's own snapshot was added: the setup took none.
                after = self.snapshots(paths, host)
                self.assertEqual((["cli"], before), ([entry["source"] for entry in after[:1]], after[1:]))

    def test_listen_ips_that_drop_a_saved_rule_fail_before_anything_is_written(self):
        for entry, argv in (("cli", ("setup",)), ("install", ())):
            for dry_run in ((), ("--dry-run",)):
                with self.subTest(entry=entry, dry_run=bool(dry_run)):
                    paths, host = self.install()
                    status, output = self.loha(paths, host, "port", "add", "tcp", "203.0.113.10:8080", "192.168.10.20")
                    self.assertEqual(0, status, output)
                    config = self.write_config(paths, "new.conf", LISTEN_IPS="dynamic", DEFAULT_SNAT_IP="")
                    before = self.tree(paths.etc_dir.parents[1])
                    calls = list(host.systemctl_calls)
                    status, out, err = run_entry(
                        entry, (*argv, "--non-interactive", "--config", str(config), *dry_run), paths, host
                    )
                    self.assertEqual(1, status, out + err)
                    self.assertIn(
                        "ERROR: LISTEN_IPS does not fit the saved rules.conf: rule tcp 203.0.113.10:8080 names a "
                        "listen address; with LISTEN_IPS=dynamic a rule gives only the port.", out,
                    )
                    self.assertEqual(before, self.tree(paths.etc_dir.parents[1]))
                    self.assertEqual(calls, host.systemctl_calls)

    def test_at_a_terminal_listen_ips_that_drop_a_saved_rule_ask_the_network_questions_again(self):
        paths, host = self.install()
        status, output = self.loha(paths, host, "port", "add", "tcp", "203.0.113.10:8080", "192.168.10.20")
        self.assertEqual(0, status, output)
        config = self.write_config(paths, "new.conf", LISTEN_IPS="dynamic", DEFAULT_SNAT_IP="")
        before = self.tree(paths.etc_dir.parents[1])
        error = "LISTEN_IPS does not fit the saved rules.conf"

        def reply(output, _read):
            # Once the error is shown, stop at the first question after it.
            if error in output:
                raise KeyboardInterrupt
            return ""

        (status, out, err), _reads = at_terminal("cli", ("setup", "--config", str(config)), paths, host, reply)
        self.assertEqual(130, status, out + err)
        self.assertNotIn("Setup Summary", out)
        self.assertIn("External Interface", out.split(error, 1)[1])
        self.assertEqual(before, self.tree(paths.etc_dir.parents[1]))

    def test_setup_refuses_json(self):
        paths, host = self.install()
        for argv in (("--json", "setup"), ("setup", "--json")):
            with self.subTest(argv=argv):
                status, out, err = run_entry("cli", argv, paths, host)
                self.assertEqual(2, status, out + err)
                self.assertEqual("ArgumentParseError", json.loads(out)["error"]["type"])

    def test_the_setup_modules_import_neither_the_installer_nor_each_other_backwards(self):
        # A package that ships only loha setup has no loha-install to import,
        # and the questions do not depend on the steps that apply them.
        environment = dict(os.environ, PYTHONPATH=str(SRC_DIR))
        for module, absent in (
            ("loha.setup_prompts", ("loha.setup", "loha.install")),
            ("loha.setup", ("loha.install",)),
            ("loha.cli", ("loha.install",)),
        ):
            with self.subTest(module=module):
                result = subprocess.run(
                    [sys.executable, "-c", f"import sys, {module}; sys.exit(any(m in sys.modules for m in {absent!r}))"],
                    env=environment, capture_output=True, text=True, check=False,
                )
                self.assertEqual(0, result.returncode, result.stderr)


class HistoryTests(ControlPlaneBehaviourTest):
    def test_a_damaged_snapshot_is_a_history_failure(self):
        damaged = {"not_json": b"{", "not_utf8": b"\xff", "missing_field": b"{}", "not_an_object": b"[]",
                   "null_field": b'{"created_at_epoch": null, "source": "cli", "reason": "x", '
                                 b'"config_hash": "a", "rules_hash": "b"}'}
        for name, content in damaged.items():
            with self.subTest(meta=name):
                paths, host = self.install()
                self.assertEqual(0, self.loha(paths, host, *WEB)[0])
                meta = next(paths.history_dir.glob("*/meta.json"))
                meta.write_bytes(content)
                for argv in (("config", "history", "show"), ("config", "rollback", "latest")):
                    status, payload = self.loha_json(paths, host, *argv)
                    self.assertEqual(6, status, payload)
                    self.assertEqual("history", payload["error"]["category"], payload)

    def test_history_is_listed_whole_while_a_change_prunes_it(self):
        paths, host = self.install()
        self.assertEqual(0, self.loha(paths, host, *WEB)[0])
        self.assertEqual(0, self.loha(paths, host, "config", "rollback", "latest")[0])
        import loha.history

        original = loha.history.read_private_text

        def pruned_meanwhile(path):
            # A change that prunes the snapshot, or discards the checkpoint,
            # just before its metadata is read: one that needs the control
            # lock can do so only while this command does not hold it.
            if path.name == "meta.json" and not control_lock_held():
                shutil.rmtree(path.parent)
            return original(path)

        for argv in (("config", "history", "show"), ("config", "history", "status")):
            with self.subTest(argv=argv), patch.object(loha.history, "read_private_text", pruned_meanwhile):
                status, payload = self.loha_json(paths, host, *argv)
                self.assertEqual(0, status, payload)
        self.assertTrue(paths.rollback_checkpoint_dir.is_dir())

    def test_a_change_that_would_snapshot_a_damaged_history_fails_as_history(self):
        paths, host = self.install()
        self.assertEqual(0, self.loha(paths, host, *WEB)[0])
        next(paths.history_dir.glob("*/meta.json")).write_bytes(b"{}")
        before = self.saved(paths)

        status, payload = self.loha_json(paths, host, *WEB_PORT)

        self.assertEqual(6, status, payload)
        self.assertEqual(("history", "HistoryError", "'created_at_epoch'"),
                         (payload["error"]["category"], payload["error"]["type"], payload["error"]["message"]))
        self.assertEqual(before, self.saved(paths))

    def test_rollback_restores_the_snapshot_taken_before_the_changes(self):
        paths, host = self.install()
        for argv in (WEB, WEB_PORT):
            self.assertEqual(0, self.loha(paths, host, *argv)[0])
        before = self.saved(paths)
        self.assertTrue(before[1])
        for argv in (("config", "set", "ENABLE_HAIRPIN", "off"), ("backend", "add", "db", "192.168.10.30")):
            self.assertEqual(0, self.loha(paths, host, *argv)[0])
        self.assertNotEqual(before[0], self.saved(paths)[0])
        self.assertNotEqual(before[1], self.saved(paths)[1])

        conf_hash, rules_hash = (hashlib.sha256(content).hexdigest() for content in before)
        matching = [
            snapshot["index"]
            for snapshot in self.snapshots(paths, host)
            if (snapshot["config_hash"], snapshot["rules_hash"]) == (conf_hash, rules_hash)
        ]
        self.assertEqual(1, len(matching), "no snapshot holds the files from before the changes")

        status, output = self.loha(paths, host, "config", "rollback", str(matching[0]))
        self.assertEqual(0, status, output)
        self.assertEqual(before, self.saved(paths))


class SharedFileTests(ControlPlaneBehaviourTest):
    FOREIGN = b"# written by the administrator\nnet.netfilter.nf_conntrack_max = 65536\n"

    def plant(self, path):
        if not path.parent.exists():
            # Like the host's own directories, writable only by their owner.
            make_directory(path.parent)
            path.parent.chmod(0o755)
        path.write_bytes(self.FOREIGN)
        return path

    def test_install_refuses_to_replace_a_shared_file_it_did_not_write(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "etc").mkdir(mode=0o755)
        paths = layout(root)
        planted = self.plant(paths.forwarding_sysctl)
        status, out, err = run_entry("install", ["--non-interactive"], paths, FakeHost(paths))
        self.assertNotEqual(0, status, out + err)
        self.assertIn(str(planted), out + err)
        self.assertEqual(self.FOREIGN, planted.read_bytes())

    def test_config_change_refuses_to_replace_a_shared_file_it_did_not_write(self):
        paths, host = self.install()
        planted = self.plant(paths.conntrack_sysctl)
        status, output = self.loha(paths, host, "conntrack", "set", "300000")
        self.assertNotEqual(0, status, output)
        self.assertIn(str(planted), output)
        self.assertEqual(self.FOREIGN, planted.read_bytes())

    def install_with_conntrack_files(self):
        paths, host = self.install()
        # Make LOHA own files in the shared sysctl.d and modprobe.d directories.
        status, output = self.loha(paths, host, "conntrack", "set", "300000")
        self.assertEqual(0, status, output)
        self.assertTrue(paths.conntrack_sysctl.exists())
        return paths, host

    def test_config_change_does_not_delete_a_shared_file_it_did_not_write(self):
        paths, host = self.install_with_conntrack_files()
        # The administrator rewrites LOHA's file; it is no longer LOHA's to delete.
        planted = self.plant(paths.conntrack_sysctl)
        self.loha(paths, host, "conntrack", "system")
        self.assertEqual(self.FOREIGN, planted.read_bytes())

    def test_uninstall_does_not_delete_a_shared_file_it_did_not_write(self):
        paths, host = self.install_with_conntrack_files()
        planted = self.plant(paths.conntrack_sysctl)
        run_entry("install", ["--uninstall", "--purge", "--non-interactive"], paths, host)
        self.assertEqual(self.FOREIGN, planted.read_bytes())

    def test_uninstall_removes_a_linked_config_directory_as_the_link_only(self):
        paths, host = self.install_with_conntrack_files()
        # Root moved /etc/loha elsewhere and left a link; none of the kept files is there.
        target = paths.etc_dir.with_name("loha-elsewhere")
        paths.etc_dir.rename(target)
        paths.etc_dir.symlink_to(target, target_is_directory=True)
        for name in ("loha.conf", "rules.conf"):
            (target / name).unlink()
        shutil.rmtree(target / "history")
        (target / "leftover.json").write_text("{}\n", encoding="utf-8")

        status, out, err = run_entry("install", UNINSTALL, paths, host)

        self.assertEqual(0, status, out + err)
        self.assertFalse(os.path.lexists(paths.etc_dir))
        self.assertTrue(target.is_dir())
        self.assertFalse(paths.conntrack_sysctl.exists())
        self.assertFalse(paths.conntrack_modprobe.exists())

    def test_uninstall_keeps_files_others_put_beside_loha(self):
        paths, host = self.install_with_conntrack_files()
        neighbours = [
            self.plant(paths.conntrack_sysctl.parent / "99-other.conf"),
            self.plant(paths.conntrack_modprobe.parent / "other.conf"),
            self.plant(paths.etc_dir.parent / "other.conf"),
            self.plant(paths.cli_wrapper.parent / "other-tool"),
            self.plant(paths.service_unit.parent / "other.service"),
        ]
        status, out, err = run_entry("install", ["--uninstall", "--purge", "--non-interactive"], paths, host)
        self.assertEqual(0, status, out + err)
        self.assertFalse(paths.conntrack_sysctl.exists())
        self.assertFalse(paths.etc_dir.exists())
        for neighbour in neighbours:
            with self.subTest(neighbour=neighbour):
                self.assertEqual(self.FOREIGN, neighbour.read_bytes())

    def test_the_marker_counts_only_in_the_first_two_lines(self):
        paths, host = self.install()
        late = f"# one\n# two\n{SHARED_FILE_MARKER}\nnet.netfilter.nf_conntrack_max = 65536\n".encode()
        make_directory(paths.conntrack_sysctl.parent)
        paths.conntrack_sysctl.parent.chmod(0o755)
        paths.conntrack_sysctl.write_bytes(late)
        status, output = self.loha(paths, host, "conntrack", "set", "300000")
        self.assertNotEqual(0, status, output)
        self.assertIn(str(paths.conntrack_sysctl), output)
        self.assertEqual(late, paths.conntrack_sysctl.read_bytes())

    def test_deleting_the_marker_line_takes_the_file_over(self):
        paths, host = self.install_with_conntrack_files()
        lines = paths.conntrack_sysctl.read_text(encoding="utf-8").splitlines(keepends=True)
        self.assertEqual(SHARED_FILE_MARKER + "\n", lines[0])
        taken_over = "".join(lines[1:]).encode()
        paths.conntrack_sysctl.write_bytes(taken_over)
        status, output = self.loha(paths, host, "conntrack", "system")
        self.assertNotEqual(0, status, output)
        self.assertIn(str(paths.conntrack_sysctl), output)
        self.assertEqual(taken_over, paths.conntrack_sysctl.read_bytes())
        status, out, err = run_entry("install", ["--uninstall", "--purge", "--non-interactive"], paths, host)
        self.assertNotEqual(0, status, out + err)
        self.assertIn(str(paths.conntrack_sysctl), out + err)
        self.assertEqual(taken_over, paths.conntrack_sysctl.read_bytes())

    def test_uninstall_reports_an_unmarked_installer_wrapper_in_the_configured_language(self):
        paths, host = self.install()
        text = paths.loha_conf.read_text(encoding="utf-8")
        paths.loha_conf.write_text(re.sub(r'^LOCALE=.*$', 'LOCALE="zh_CN"', text, flags=re.M), encoding="utf-8")
        installer = paths.cli_wrapper.with_name("loha-install")
        unmarked = b"#!/bin/sh\nexit 0\n"
        installer.write_bytes(unmarked)
        status, out, err = run_entry("install", ["--uninstall", "--purge", "--non-interactive"], paths, host)
        self.assertNotEqual(0, status, out + err)
        self.assertIn(f"拒绝删除 {installer}：它没有标记 LOHA 所写文件的那一行", out + err)
        self.assertEqual(unmarked, installer.read_bytes())

    def test_loader_and_installer_report_an_unsafe_lock_directory_in_the_configured_language(self):
        paths, host = self.install()
        text = paths.loha_conf.read_text(encoding="utf-8")
        paths.loha_conf.write_text(re.sub(r'^LOCALE=.*$', 'LOCALE="zh_CN"', text, flags=re.M), encoding="utf-8")
        # Another user who can write the directory above the lock could swap the lock directory.
        level = paths.lock_dir.parent
        level.chmod(0o775)
        self.addCleanup(level.chmod, 0o755)
        for entry, argv in (("loader", ["stop"]), ("install", ["--uninstall", "--non-interactive"])):
            with self.subTest(entry=entry):
                status, out, err = run_entry(entry, argv, paths, host)
                self.assertEqual(1, status, out + err)
                self.assertIn(f"错误：拒绝不安全的路径 {paths.lock_dir}：{level} 可被组或其他用户写入", out + err)
                self.assertNotIn("Traceback", out + err)
                self.assertTrue(paths.service_unit.exists())

    def test_an_unreadable_loha_conf_is_reported_by_the_loader_and_the_installer(self):
        def not_utf8(path):
            path.write_bytes(b'LOCALE="\xff"\n')

        def directory(path):
            path.unlink()
            path.mkdir(mode=0o700)

        commands = (
            # Stopping reads no configuration, so a broken loha.conf does not keep the rules in place.
            ("loader", ["stop"], 0, "LOHA live rules removed successfully."),
            ("loader", ["check"], 1, "ERROR: "),
            ("install", ["--non-interactive"], 1, "ERROR: "),
            ("cli", ["config", "show"], 1, "ERROR: "),
        )
        for make_unreadable in (not_utf8, directory):
            for entry, argv, expected, message in commands:
                with self.subTest(loha_conf=make_unreadable.__name__, entry=entry, argv=argv):
                    paths, host = self.install()
                    make_unreadable(paths.loha_conf)
                    status, out, err = run_entry(entry, argv, paths, host)
                    self.assertEqual(expected, status, out + err)
                    self.assertIn(message, out + err)
                    self.assertNotIn("Traceback", out + err)
                    if expected and make_unreadable is not_utf8:
                        self.assertIn(f"{paths.loha_conf} is not UTF-8 text", out + err)

    def test_an_uninstall_needs_loha_conf_only_to_be_a_file_it_can_compare(self):
        # The uninstall compares loha.conf before and after it stops the service; it never parses it.
        for argv in (UNINSTALL, (*UNINSTALL, "--purge")):
            with self.subTest(argv=argv, loha_conf="not_utf8"):
                paths, host = self.install()
                paths.loha_conf.write_bytes(b'LOCALE="\xff"\n')
                status, out, err = run_entry("install", argv, paths, host)
                self.assertEqual(0, status, out + err)
                self.assertFalse(paths.service_unit.exists())
                if "--purge" in argv:
                    self.assertFalse(paths.etc_dir.exists())
                else:
                    self.assertEqual(b'LOCALE="\xff"\n', paths.loha_conf.read_bytes())
            with self.subTest(argv=argv, loha_conf="directory"):
                paths, host = self.install()
                paths.loha_conf.unlink()
                paths.loha_conf.mkdir(mode=0o700)
                status, out, err = run_entry("install", argv, paths, host)
                self.assertEqual(1, status, out + err)
                self.assertIn("ERROR: ", out + err)
                self.assertNotIn("Traceback", out + err)
                self.assertTrue(paths.service_unit.exists())
                self.assertTrue(paths.loha_conf.is_dir())

    def test_a_rules_conf_that_is_not_utf8_is_named_in_the_configured_language(self):
        paths, host = self.install()
        text = paths.loha_conf.read_text(encoding="utf-8")
        paths.loha_conf.write_text(re.sub(r'^LOCALE=.*$', 'LOCALE="zh_CN"', text, flags=re.M), encoding="utf-8")
        paths.rules_conf.write_bytes(b"\xff\n")
        status, output = self.loha(paths, host, "config", "show")
        self.assertEqual(1, status, output)
        self.assertIn(f"{paths.rules_conf} 不是 UTF-8 文本：字节 0xff（偏移 0）无法解码", output)

    def test_a_rules_conf_that_is_not_utf8_is_named_by_setup_and_the_installer(self):
        for entry, argv in (("cli", ("setup", "--non-interactive")), ("install", ("--non-interactive",))):
            with self.subTest(entry=entry):
                paths, host = self.install()
                paths.rules_conf.write_bytes(b"\xff\n")
                status, out, err = run_entry(entry, argv, paths, host)
                self.assertEqual(1, status, out + err)
                self.assertIn(f"{paths.rules_conf} is not UTF-8 text: the byte 0xff at offset 0", out + err)
                self.assertNotIn("Traceback", out + err)

    def test_every_file_loha_writes_in_a_shared_directory_carries_the_marker(self):
        paths, host = self.install_with_conntrack_files()
        status, output = self.loha(paths, host, "rpfilter", "set", "loose-scoped")
        self.assertEqual(0, status, output)
        scripts = (paths.cli_wrapper, paths.cli_wrapper.with_name("loha-install"), paths.loader_wrapper)
        others = (paths.service_unit, paths.service_dropin, paths.forwarding_sysctl,
                  paths.conntrack_sysctl, paths.conntrack_modprobe)
        for path in scripts + others:
            with self.subTest(path=path):
                lines = path.read_text(encoding="utf-8").splitlines()
                if path in scripts:
                    self.assertTrue(lines[0].startswith("#!"))
                    self.assertEqual(SHARED_FILE_MARKER, lines[1])
                else:
                    self.assertEqual(SHARED_FILE_MARKER, lines[0])


class LockDirectoryTests(ControlPlaneBehaviourTest):
    def test_a_lock_directory_another_user_could_change_is_a_generic_failure(self):
        paths, host = self.install()
        # The lock directory sits beside /etc/loha; its parent turns group-writable.
        paths.lock_dir.parent.chmod(0o775)
        self.addCleanup(paths.lock_dir.parent.chmod, 0o755)

        status, payload = self.loha_json(paths, host, "config", "show")

        self.assertEqual(1, status, payload)
        self.assertEqual("internal", payload["error"]["category"])
        self.assertEqual("unexpected_failure", payload["error"]["code"])
        self.assertIn(f"{paths.lock_dir.parent} is writable by group or others", payload["error"]["message"])


class FailingReloadHost(FakeHost):
    """A host whose service reload raises ``failure``."""

    def __init__(self, paths, failure):
        super().__init__(paths)
        self.failure = failure

    def systemctl(self, action, unit=""):
        if action == "reload":
            raise self.failure
        return super().systemctl(action, unit)


class ErrorReportTests(ControlPlaneBehaviourTest):
    def test_a_failed_or_cancelled_json_command_reports_through_the_injected_host(self):
        for failure, error_type in ((RuntimeError("reload failed"), "RuntimeError"), (KeyboardInterrupt(), "KeyboardInterrupt")):
            with self.subTest(error_type=error_type):
                paths, _ = self.install()
                host = FailingReloadHost(paths, failure)
                host.enabled_units.add("loha.service")
                host.active_units.add("loha.service")
                # The CLI's only way to reach the real host.
                with patch("loha.cli_state.SubprocessSystemAdapter") as real_host:
                    status, payload = self.loha_json(paths, host, "reload")
                self.assertNotEqual(0, status, payload)
                self.assertEqual(error_type, payload["error"]["type"], payload)
                self.assertIn("control_plane", payload)
                self.assertEqual(0, real_host.call_count)


class ErrorClassTests(ControlPlaneBehaviourTest):
    """Each error says what is wrong and what to do, in the configured language, with the exit status --help gives."""

    def set_locale(self, paths, locale):
        text = paths.loha_conf.read_text(encoding="utf-8")
        paths.loha_conf.write_text(re.sub(r'^LOCALE=.*$', f'LOCALE="{locale}"', text, flags=re.M), encoding="utf-8")

    def write_listen(self, paths, listen_ips, default_snat_ip):
        text = paths.loha_conf.read_text(encoding="utf-8")
        text = re.sub(r'^LISTEN_IPS=.*$', f'LISTEN_IPS="{listen_ips}"', text, flags=re.M)
        text = re.sub(r'^DEFAULT_SNAT_IP=.*$', f'DEFAULT_SNAT_IP="{default_snat_ip}"', text, flags=re.M)
        paths.loha_conf.write_text(text, encoding="utf-8")

    def assert_reported(self, paths, host, argv, status, english, chinese, error, *, saves_nothing=True):
        """``argv`` fails the same way in English and Chinese text and in JSON, where the message is English.

        Without loha.conf the language comes from the environment.
        """
        before = self.saved(paths) if paths.loha_conf.exists() else None
        for locale, expected in (("en_US", english), ("zh_CN", chinese)):
            with self.subTest(argv=argv, locale=locale):
                if before is not None:
                    self.set_locale(paths, locale)
                code, out, err = run_entry("cli", argv, paths, host, {"LOHA_LANG": locale})
                self.assertEqual((status, expected), (code, (out + err).strip()))
        code, out, _err = run_entry("cli", ("--json", *argv), paths, host)
        expected_error = {"message": english.split(": ", 1)[1], "exit_code": status, **error}
        self.assertEqual((status, expected_error), (code, {key: json.loads(out)["error"][key] for key in expected_error}))
        if before is not None and saves_nothing:
            self.assertEqual(before[1], self.saved(paths)[1])

    def test_config_set_tells_a_rejected_value_from_an_invalid_loha_conf(self):
        paths, host = self.install()
        status, output = self.loha(paths, host, "config", "set", "LISTEN_IPS", "dynamic")
        self.assertEqual(0, status, output)
        conf = paths.loha_conf.read_text(encoding="utf-8")
        english = (
            "DEFAULT_SNAT_IP is required when LISTEN_IPS contains multiple addresses, and it is empty with "
            "LISTEN_IPS=dynamic; config set changes one key at a time, so use loha config wizard, or set "
            "LISTEN_IPS and DEFAULT_SNAT_IP together in loha.conf and run loha reload"
        )
        self.assert_reported(
            paths, host, ("config", "set", "LISTEN_IPS", "203.0.113.10,203.0.113.11"), 3,
            f"The value given for LISTEN_IPS was not saved: {english}",
            "LISTEN_IPS 的新值未保存：LISTEN_IPS 含多个地址时必须设置 DEFAULT_SNAT_IP，而 LISTEN_IPS=dynamic 时它为空；"
            "config set 一次只改一个键，请使用 loha config wizard，或在 loha.conf 中同时设置 LISTEN_IPS 与 "
            "DEFAULT_SNAT_IP 后运行 loha reload",
            {"message": english, "category": "validation", "type": "ConfigValueError", "details": {"keys": ["LISTEN_IPS"]}},
        )
        self.assertIn('LISTEN_IPS="dynamic"', paths.loha_conf.read_text(encoding="utf-8"))
        paths.loha_conf.write_text(re.sub(r'^COUNTER_MODE=.*$', 'COUNTER_MODE="bogus"', conf, flags=re.M), encoding="utf-8")
        self.assert_reported(
            paths, host, ("config", "set", "ENABLE_HAIRPIN", "off"), 3,
            "loha.conf is invalid for this command.\nDetail: COUNTER_MODE must be one of: off/minimal/all",
            "当前命令无法处理无效的 loha.conf。\n详情：COUNTER_MODE must be one of: off/minimal/all",
            {"message": "COUNTER_MODE must be one of: off/minimal/all", "category": "validation",
             "type": "ConfigValidationError", "details": {}},
        )

    def test_a_default_snat_ip_outside_listen_ips_is_translated(self):
        paths, host = self.install()
        self.assert_reported(
            paths, host, ("config", "set", "DEFAULT_SNAT_IP", "203.0.113.99"), 5,
            "ERROR: DEFAULT_SNAT_IP must be included in LISTEN_IPS", "错误：DEFAULT_SNAT_IP 必须是 LISTEN_IPS 中的地址",
            {"category": "apply", "type": "ApplyError"},
        )

    def test_an_unknown_service_state_after_stop_is_translated(self):
        error = ApplyError.coded("service_state_unknown_after_stop", unit="loha.service")
        self.assertEqual(
            ("unable to determine whether loha.service is active after stop", "停止后无法确定 loha.service 是否在运行"),
            tuple(error_text(build_runtime_i18n(resolve_locale_directory(), requested_locale=locale), error)
                  for locale in ("en_US", "zh_CN")),
        )

    def test_a_missing_loha_conf_is_its_own_class_and_names_setup(self):
        paths, host = self.install()
        paths.loha_conf.unlink()
        self.assert_reported(
            paths, host, ("reload",), 9,
            "ERROR: loha.conf is missing; run 'sudo loha setup' first",
            "错误：缺少 loha.conf；请先运行 'sudo loha setup'",
            {"category": "not_configured", "code": "config_missing", "type": "ConfigMissingError"},
        )

    def test_a_plan_overtaken_by_another_save_is_retried_like_a_lock_conflict(self):
        paths, host = self.install()
        # A loha.conf that normalize rewrites, so it saves what it planned.
        paths.loha_conf.write_text(
            re.sub(r'^ENABLE_HAIRPIN=.*\n', "", paths.loha_conf.read_text(encoding="utf-8"), flags=re.M), encoding="utf-8"
        )
        from loha import cli_config_commands

        plan = cli_config_commands._plan_config_normalize
        saves = []

        def plan_then_another_save(lock, **kwargs):
            planned = plan(lock, **kwargs)
            saves.append(f"BACKEND\tWEB{len(saves)}\t192.168.10.20\n")
            paths.rules_conf.write_text(saves[-1], encoding="utf-8")
            return planned

        with patch.object(cli_config_commands, "_plan_config_normalize", plan_then_another_save):
            self.assert_reported(
                paths, host, ("config", "normalize"), EXIT_BUSY,
                "ERROR [lock_conflict]: stale plan: the saved configuration or rules changed since the plan was made; "
                "nothing was saved, so run the command again",
                "错误 [lock_conflict]：计划已过期：生成计划后，已保存的配置或规则被改动；本次未保存任何内容，请重新执行命令",
                {"category": "lock", "code": "lock_conflict", "type": "StalePlanError"},
                saves_nothing=False,
            )
        self.assertEqual((False, saves[-1]), (b"ENABLE_HAIRPIN" in paths.loha_conf.read_bytes(),
                                              paths.rules_conf.read_text(encoding="utf-8")))

    def test_leaving_the_fixed_listen_mode_names_the_rule_to_change_first(self):
        paths, host = self.install()
        self.write_listen(paths, "203.0.113.10,203.0.113.11", "203.0.113.11")
        for argv in (WEB, ("port", "add", "tcp", "203.0.113.10:8443", "web", "443")):
            status, output = self.loha(paths, host, *argv)
            self.assertEqual(0, status, output)
        self.assert_reported(
            paths, host, ("config", "set", "LISTEN_IPS", "dynamic"), 3,
            "ERROR: rule tcp 203.0.113.10:8443 names a listen address, and with LISTEN_IPS=dynamic a rule gives only "
            "the port; first run loha port rm tcp 203.0.113.10:8443 and add the rule again with only the port, "
            "or edit rules.conf from the loha menu, then set LISTEN_IPS again",
            "错误：规则 tcp 203.0.113.10:8443 指定了监听地址，而 LISTEN_IPS=dynamic 时规则只写端口；请先运行 loha port rm "
            "tcp 203.0.113.10:8443，再只写端口重新添加该规则，或在 loha 菜单中编辑 rules.conf，然后再设置 LISTEN_IPS",
            {"category": "validation", "type": "RulesValidationError"},
        )
        from loha import cli_config_commands
        from loha.config import normalize_mapping

        def choose_dynamic(_adapter, **kwargs):
            config = normalize_mapping({**kwargs["initial"].as_dict(), "LISTEN_IPS": "dynamic"})
            return SimpleNamespace(config=config, persist_notices=())

        with patch.object(cli_config_commands, "run_config_wizard_flow", side_effect=choose_dynamic):
            self.assert_reported(
                paths, host, ("config", "wizard"), 3,
                "ERROR: rule tcp 203.0.113.10:8443 names a listen address, and with LISTEN_IPS=dynamic a rule gives "
                "only the port; first run loha port rm tcp 203.0.113.10:8443 and add the rule again with only the "
                "port, or edit rules.conf from the loha menu, then set LISTEN_IPS again",
                "错误：规则 tcp 203.0.113.10:8443 指定了监听地址，而 LISTEN_IPS=dynamic 时规则只写端口；请先运行 loha port "
                "rm tcp 203.0.113.10:8443，再只写端口重新添加该规则，或在 loha 菜单中编辑 rules.conf，然后再设置 LISTEN_IPS",
                {"category": "validation", "type": "RulesValidationError"},
            )
        self.assert_reported(
            paths, host, ("config", "set", "LISTEN_IPS", "203.0.113.11"), 3,
            "ERROR: rule tcp 203.0.113.10:8443 uses 203.0.113.10, which the new LISTEN_IPS does not include; keep "
            "203.0.113.10 in LISTEN_IPS, or first change that rule: run loha port rm tcp 203.0.113.10:8443 and add "
            "it again, or edit rules.conf from the loha menu",
            "错误：规则 tcp 203.0.113.10:8443 使用的 203.0.113.10 不在新的 LISTEN_IPS 中；请在 LISTEN_IPS 中保留 "
            "203.0.113.10，或先修改该规则：运行 loha port rm tcp 203.0.113.10:8443 后重新添加，或在 loha 菜单中编辑 rules.conf",
            {"category": "validation", "type": "RulesValidationError"},
        )

    def test_reload_errors_about_the_service_and_the_saved_pair_are_translated(self):
        paths, host = self.install()
        host.active_units.discard("loha.service")
        self.assert_reported(
            paths, host, ("reload",), 5,
            "ERROR: loha.service is not active", "错误：loha.service 未运行",
            {"category": "apply", "type": "ApplyError"},
        )
        for argv in (WEB, ("port", "add", "tcp", "203.0.113.10:8443", "web", "443")):
            status, output = self.loha(paths, host, *argv)
            self.assertEqual(0, status, output)
        # What a save cut off between its two renames can leave.
        self.write_listen(paths, "203.0.113.11", "203.0.113.11")
        remedy = {
            True: ("If a save was interrupted, check the snapshots with 'loha config history show', then restore the "
                   "pair saved before it with 'loha config rollback'.",
                   "如果有一次保存被中断，请用 'loha config history show' 查看快照，再用 'loha config rollback' "
                   "恢复那次保存之前的一对文件。"),
            False: ("There is no configuration snapshot to roll back to: correct LISTEN_IPS in loha.conf or the rule "
                    "in rules.conf by hand.",
                    "没有可回退的配置快照：请手动修正 loha.conf 中的 LISTEN_IPS 或 rules.conf 中的该规则。"),
        }[bool(list((paths.etc_dir / "history").glob("*")))]
        self.assert_reported(
            paths, host, ("reload",), 5,
            "ERROR: loha.conf and rules.conf do not fit together: rule tcp 203.0.113.10:8443 uses 203.0.113.10, "
            f"which is not in LISTEN_IPS. {remedy[0]}",
            "错误：loha.conf 与 rules.conf 不相容：规则 tcp 203.0.113.10:8443 使用的 203.0.113.10 不在 LISTEN_IPS 中。"
            + remedy[1],
            {"category": "apply", "type": "ControlStateError"},
        )


# Where each entry point builds its layout and its host adapter when it is given no environment.
_HOST_SEAMS = {
    "cli": ("loha.cli.Paths.for_host", "loha.cli_state.SubprocessSystemAdapter"),
    "loader": ("loha.loader.Paths.for_host", "loha.loader.SubprocessSystemAdapter"),
    "install": ("loha.install.Paths.for_host", "loha.install.SubprocessSystemAdapter"),
}


class RootCheckTests(unittest.TestCase):
    """Without root, each entry point stops before it reads any LOHA state or reaches the host."""

    COMMANDS = (
        ("cli", ("config", "show")),
        ("cli", ("setup", "--non-interactive")),
        ("loader", ("reconcile",)),
        ("install", ("--non-interactive",)),
    )

    def assert_refused(self, result):
        status, out, err = result
        self.assertEqual(7, status, out + err)
        self.assertIn("require root privileges", out + err)

    def test_an_injected_environment_without_root_is_refused(self):
        for entry, argv in self.COMMANDS:
            with self.subTest(entry=entry):
                root = Path(self.enterContext(tempfile.TemporaryDirectory()))
                paths = layout(root)
                # Any read of loha.conf, even the one for the locale, fails with another error.
                make_directory(paths.loha_conf)
                host = FakeHost(paths)
                environment = RuntimeEnvironment(paths=paths, adapter=host, is_root=False)
                self.assert_refused(call_entry(entry, argv, environment=environment))
                self.assertEqual([], host.run_calls)
                # Nothing was written either.
                self.assertEqual([paths.etc_dir.parent, paths.etc_dir, paths.loha_conf], sorted(root.rglob("*")))

    def test_without_an_environment_a_non_root_user_is_refused(self):
        for entry, argv in self.COMMANDS:
            with self.subTest(entry=entry):
                layout_seam, adapter_seam = _HOST_SEAMS[entry]
                with patch("os.geteuid", return_value=1000), patch(layout_seam) as build_layout, patch(
                    adapter_seam
                ) as build_adapter:
                    result = call_entry(entry, argv)
                self.assert_refused(result)
                self.assertEqual(0, build_layout.call_count)
                self.assertEqual(0, build_adapter.call_count)


class SourceInstallReleaseKeysTests(unittest.TestCase):
    """A source install puts the release keys where release/verify/verify-tag.txt reads them, and removes them."""

    def _install_from(self, source, argv=("--non-interactive",)):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "etc").mkdir(mode=0o755)
        paths = layout(root)
        host = FakeHost(paths)
        environment = RuntimeEnvironment(paths=paths, adapter=host, is_root=True, install_source_root=source)
        return paths, environment, call_entry("install", list(argv), environment=environment)

    def test_the_keys_are_readable_by_anyone_whatever_the_source_modes_and_the_uninstall_removes_them(self):
        source = Path(self.enterContext(tempfile.TemporaryDirectory())) / "source"
        shutil.copytree(staged_install_source(), source)
        keys = source / "release" / "keys"
        for key in keys.iterdir():
            key.chmod(0o600)
        keys.chmod(0o700)
        paths, environment, (status, out, err) = self._install_from(source)
        self.assertEqual(0, status, out + err)

        def entry(path):
            info = path.lstat()
            return stat.S_IFMT(info.st_mode), stat.S_IMODE(info.st_mode), info.st_uid

        repo_keys = TESTS_DIR.parent / "release" / "keys"
        self.assertEqual((stat.S_IFDIR, 0o755, paths.owner_uid), entry(paths.keys_dir))
        self.assertEqual(
            {key.name: (key.read_bytes(), (stat.S_IFREG, 0o644, paths.owner_uid)) for key in repo_keys.iterdir()},
            {key.name: (key.read_bytes(), entry(key)) for key in paths.keys_dir.iterdir()},
        )
        status, out, err = call_entry("install", list(UNINSTALL), environment=environment)
        self.assertEqual(0, status, out + err)
        self.assertFalse(os.path.lexists(paths.keys_dir))

    def test_keys_another_user_could_change_are_refused_before_anything_changes(self):
        source = Path(self.enterContext(tempfile.TemporaryDirectory())) / "source"
        shutil.copytree(staged_install_source(), source)
        writable = source / "release" / "keys" / "revoked"
        writable.chmod(0o664)
        paths, _environment, (status, out, err) = self._install_from(source)
        self.assertEqual(1, status, out + err)
        self.assertIn(f"{writable} is writable by group or others", out)
        self.assertFalse(os.path.lexists(paths.prefix))


class InstallSourceTests(unittest.TestCase):
    """The installer copies only from a tree that no one but root can change."""

    def test_a_source_another_user_could_change_is_refused_before_anything_changes(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        source = root / "source"
        shutil.copytree(staged_install_source(), source)
        writable = source / "src" / "loha"
        writable.chmod(0o775)
        paths = layout(make_directory(root / "host"))
        host = FakeHost(paths)
        environment = RuntimeEnvironment(paths=paths, adapter=host, is_root=True, install_source_root=source)

        status, out, err = call_entry("install", ["--non-interactive"], environment=environment)

        self.assertEqual(1, status, out + err)
        self.assertIn(f"Refusing to install from {writable}", out)
        self.assertIn(f"{writable} is writable by group or others", out)
        self.assertIn("Nothing was changed", out)
        self.assertEqual([], host.run_calls)
        self.assertEqual([], list((root / "host").iterdir()))

    @unittest.skipIf(os.geteuid() == 0, "root reads a directory whatever its mode")
    def test_a_source_directory_that_cannot_be_read_is_refused_before_anything_changes(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        source = root / "source"
        shutil.copytree(staged_install_source(), source)
        unreadable = source / "locales"
        unreadable.chmod(0o311)
        self.addCleanup(unreadable.chmod, 0o755)
        paths = layout(make_directory(root / "host"))
        host = FakeHost(paths)
        environment = RuntimeEnvironment(paths=paths, adapter=host, is_root=True, install_source_root=source)

        status, out, err = call_entry("install", ["--non-interactive"], environment=environment)

        self.assertEqual(1, status, out + err)
        self.assertIn("Refusing to install from", out)
        self.assertIn(str(unreadable), out)
        self.assertIn("Nothing was changed", out)
        self.assertNotIn("Traceback", out + err)
        self.assertEqual([], host.run_calls)
        self.assertEqual([], list((root / "host").iterdir()))

    def test_a_source_that_overlaps_the_target_is_refused_before_anything_changes(self):
        # Each case: where src/loha and locales of the source tree lead, as (link or None, target below the host).
        cases = {
            "source is a link to the target": (lambda paths: paths.package_root / "loha", None),
            "target below source": (lambda paths: paths.package_root, None),
            "source below target": (lambda paths: paths.package_root / "loha" / "nested", None),
            "locales only": (None, lambda paths: paths.locale_dir),
        }
        for name, (package_link, locale_link) in cases.items():
            with self.subTest(name):
                root = Path(self.enterContext(tempfile.TemporaryDirectory()))
                (root / "etc").mkdir(mode=0o755)
                paths = layout(root)
                host = FakeHost(paths)
                source = make_directory(root / "source")
                for relative, link in (("src/loha", package_link), ("locales", locale_link)):
                    if link is None:
                        shutil.copytree(staged_install_source() / relative, source / relative)
                        continue
                    existing = make_directory(link(paths))
                    for directory in (existing, *existing.parents):
                        if directory == root:
                            break
                        directory.chmod(0o755)
                    kept = existing / "marker"
                    kept.write_text("kept\n", encoding="utf-8")
                    make_directory((source / relative).parent)
                    (source / relative).symlink_to(existing, target_is_directory=True)
                    overlapping = source / relative
                environment = RuntimeEnvironment(paths=paths, adapter=host, is_root=True, install_source_root=source)

                status, out, err = call_entry("install", ["--non-interactive"], environment=environment)

                self.assertEqual(1, status, out + err)
                self.assertIn(f"The install source {overlapping} overlaps", out)
                self.assertEqual("kept\n", kept.read_text(encoding="utf-8"))
                self.assertFalse(paths.cli_wrapper.exists())
                self.assertEqual([], host.run_calls)

    def test_the_installed_installer_refuses_to_install_over_its_own_files(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "etc").mkdir(mode=0o755)
        paths = layout(root)
        host = FakeHost(paths)
        status, out, err = run_entry("install", ["--non-interactive"], paths, host)
        self.assertEqual(0, status, out + err)
        self._assert_refuses_to_install_over_its_own_files(paths, host)

    def test_the_package_installer_module_refuses_to_install_over_the_package_files(self):
        # The package has no loha-install, but its loha.install module can
        # still be run directly; it must not delete the files dpkg installed.
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "etc").mkdir(mode=0o755)
        paths = replace(
            layout(root), prefix=root / "usr", systemd_unit_dir=root / "usr/lib/systemd/system",
            systemd_config_dir=root / "etc/systemd/system", package_managed=True, other_install_markers=(),
        )
        source = staged_install_source()
        shutil.copytree(source / "src/loha", paths.package_root / "loha")
        shutil.copytree(source / "locales", paths.locale_dir)
        shutil.copytree(source / "release/keys", paths.keys_dir)
        paths.loha_conf.parent.mkdir(mode=0o700)
        paths.loha_conf.write_text("# saved configuration\n", encoding="utf-8")
        self._assert_refuses_to_install_over_its_own_files(paths, FakeHost(paths))

    def _assert_refuses_to_install_over_its_own_files(self, paths, host):
        def tree(top):
            return {path: path.read_bytes() for path in sorted(top.rglob("*")) if path.is_file()}

        before = {top: tree(top) for top in (paths.package_root, paths.locale_dir)}
        config = paths.loha_conf.read_bytes()
        # Installed, loha-install takes its source from the files it runs from.
        environment = RuntimeEnvironment(paths=paths, adapter=host, is_root=True)
        for argv in (["--non-interactive", "--dry-run"], ["--non-interactive"]):
            with self.subTest(argv=argv), installed_loha(paths):
                host.run_calls.clear()
                status, out, err = call_entry("install", argv, environment=environment)
                self.assertEqual(1, status, out + err)
                self.assertIn(f"The install source {paths.package_root / 'loha'} overlaps", out)
                self.assertIn("verified release archive", out)
                self.assertNotIn("Run the same install command again", out)
                self.assertNotIn("[dry-run] copy", out)
                self.assertEqual([], host.run_calls)
                self.assertEqual(before, {top: tree(top) for top in before})
                self.assertEqual(config, paths.loha_conf.read_bytes())

    def test_only_code_can_choose_where_the_installer_copies_from(self):
        # No option sets the source tree; argparse refuses the attempt as usage.
        from loha import install

        with self.assertRaises(SystemExit) as caught, redirect_stderr(io.StringIO()):
            install.main(["--install-source-root", str(staged_install_source()), "--non-interactive"])
        self.assertEqual(2, caught.exception.code)


if __name__ == "__main__":
    unittest.main()
