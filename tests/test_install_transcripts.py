"""loha-install and loha setup, run whole, compared with golden files.

Each scenario runs the installer or ``loha setup`` on a fresh root against a
scripted host and records what an administrator can observe: the output, the
exit status, the files left behind and the commands run.  The golden files in
``tests/fixtures/install`` were taken from a known-good version.
"""

import getpass
import math
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack, contextmanager
from pathlib import Path
from unittest.mock import patch

from loha.exceptions import ApplyError, CommandTimeoutError
from loha.system import COMMAND_TIMEOUT_SECONDS
from runtime_helpers import SYSCTL_RELOAD, make_directory, redirected_host_paths, staged_install_source
from test_behavior import (
    DAEMON_RELOAD,
    INSTALL,
    SERVICE_PROBE,
    SRC_DIR,
    STOP,
    TESTS_DIR,
    UNINSTALL,
    ControlPlaneBehaviourTest,
    FakeHost,
    answers,
    at_terminal,
    installed_loha,
    layout,
    run_entry,
)


INSTALL_GOLDEN_DIR = TESTS_DIR / "fixtures" / "install"
NFT_TABLE = ("nft", "list", "table", "ip", "loha_port_forwarder")
NFT_DESTROY = ("nft", "destroy", "table", "ip", "loha_port_forwarder")
NFT_CHECK = ("nft", "-c", "-f", "-")
RELOAD_OR_RESTART = ("systemctl", "reload-or-restart", "loha.service")
IS_ENABLED = ("systemctl", "is-enabled", "loha.service")
# A command the installer runs fails in each way running a command can: systemd or nft reports an error, the
# program cannot be started, or it does not finish in time.
COMMAND_FAILURES = {
    "error": ApplyError("injected failure"),
    "oserror": PermissionError(13, "Permission denied"),
    # Raised again for the command it is injected into, with that command's limit.
    "timeout": CommandTimeoutError(["injected"], 10),
}
# The files whose whole text a transcript shows, relative to the test root.
TRANSCRIBED_FILES = {
    "etc/loha/loha.conf", "etc/loha/rules.conf", "etc/sysctl.d/90-loha-forwarding.conf",
    "etc/sysctl.d/90-loha-conntrack.conf", "etc/modprobe.d/loha-conntrack.conf", "prefix/bin/loha",
    "prefix/bin/loha-install", "prefix/libexec/loha/loader.sh", "systemd/loha.service",
    "systemd/loha.service.d/host.conf",
}


def _limit_text(timeout):
    if timeout is None:
        return ""
    return " (no time limit)" if math.isinf(timeout) else f" (timeout {timeout:g}s)"


class ScriptedHost(FakeHost):
    """FakeHost that logs the commands LOHA runs itself and fails the ones it is told to.

    ``log`` holds each command with the time limit it ran with.
    ``faults`` maps a command to the exception it raises or the ``(status,
    stdout, stderr)`` it returns, every time; ``read_errors`` maps a sysctl
    key to the exception reading it raises; ``after`` runs a hook once after a
    command returns.  What the loader runs when systemd starts or stops the
    service is neither logged nor failed.
    """

    def __init__(self, paths):
        super().__init__(paths)
        self.faults, self.read_errors, self.after, self.log = {}, {}, {}, []
        self.in_loader = False

    def run(self, argv, *, input_text="", check=True, timeout_seconds=None):
        command = tuple(argv)
        if not self.in_loader:
            self.log.append((command, timeout_seconds))
            fault = self.faults.get(command)
            if isinstance(fault, CommandTimeoutError):
                raise CommandTimeoutError(argv, COMMAND_TIMEOUT_SECONDS if timeout_seconds is None else timeout_seconds)
            if isinstance(fault, BaseException):
                raise fault
            if fault is not None:
                return subprocess.CompletedProcess(argv, *fault)
        result = super().run(argv, input_text=input_text, check=check, timeout_seconds=timeout_seconds)
        hook = None if self.in_loader else self.after.pop(command, None)
        if hook is not None:
            hook()
        return result

    def systemctl(self, action, unit=""):
        nested, self.in_loader = self.in_loader, True
        try:
            super().systemctl(action, unit)
        finally:
            self.in_loader = nested

    def read_sysctl_value(self, key, *, timeout_seconds=None):
        error = None if self.in_loader else self.read_errors.get(key)
        if isinstance(error, CommandTimeoutError):
            raise CommandTimeoutError(["sysctl", "-n", key], timeout_seconds or COMMAND_TIMEOUT_SECONDS)
        if error is not None:
            raise error
        return super().read_sysctl_value(key, timeout_seconds=timeout_seconds)


def _runs(*runs, installed=True, prepare=None, from_installed_copy=False):
    """Runs of ``(entry, argv, reply)`` on a fresh root, after an install if ``installed`` and then ``prepare``.

    ``from_installed_copy`` runs them from the installed program files, as the installed commands run.
    """
    return {"installed": installed, "prepare": prepare, "runs": runs, "from_installed_copy": from_installed_copy}


def _uninstall_scenario(*argv, prepare=None, reply=None):
    return _runs(("install", ("--uninstall", *argv), reply), prepare=prepare)


def _install_scenario(*argv, installed=False, prepare=None, reply=None, entry="install"):
    return _runs((entry, argv, reply), installed=installed, prepare=prepare)


def _setup_scenario(*argv, prepare=None, reply=None, installed=True):
    return _install_scenario("setup", *argv, installed=installed, prepare=prepare, reply=reply, entry="cli")


def _fault(command, failure, *, after=None):
    """Make ``command`` fail with ``failure``, from the start or once ``after`` has returned."""

    def prepare(test, paths, host):
        if after is None:
            host.faults[command] = failure
        else:
            host.after[after] = lambda: host.faults.__setitem__(command, failure)

    return prepare


def _read_error(key, failure):
    def prepare(test, paths, host):
        host.read_errors[key] = failure
    return prepare


def _steps(*prepares):
    def prepare(test, paths, host):
        for step in prepares:
            step(test, paths, host)
    return prepare


def _group_writable(directory, *, after=None):
    """Make ``directory(paths)`` writable by its group, which LOHA refuses below; at once or after a command."""

    def prepare(test, paths, host):
        target = directory(paths)

        def loosen():
            target.chmod(0o775)
            test.addCleanup(lambda: target.exists() and target.chmod(0o755))

        if after is None:
            loosen()
        else:
            host.after[after] = loosen

    return prepare


def _unmarked(path):
    """Put a file without LOHA's marker line at ``path(paths)``: someone else owns it."""

    def prepare(test, paths, host):
        target = path(paths)
        if not target.parent.exists():
            make_directory(target.parent).chmod(0o755)
        target.write_text("# written by the administrator\n", encoding="utf-8")
        target.chmod(0o644)
    return prepare


def _directory_at(path):
    """Put a directory where LOHA expects a regular file."""

    def prepare(test, paths, host):
        target = path(paths)
        if target.exists():
            target.unlink()
        make_directory(target).chmod(0o755)
    return prepare


def _table_left_after_stop(test, paths, host):
    # The service stopped but its table is still there, so the uninstall deletes it itself.
    def leave_table():
        host.live_ruleset = "table ip loha_port_forwarder {\n}\n"
    host.after[STOP] = leave_table


def _ip_forward(value):
    def prepare(test, paths, host):
        host.values["net.ipv4.ip_forward"] = value
    return prepare


def _remove_tuning_files(test, paths, host):
    for path in (paths.forwarding_sysctl, paths.conntrack_sysctl, paths.conntrack_modprobe):
        if path.exists():
            path.unlink()


def _with_tuning_files(test, paths, host):
    # The conntrack profile makes LOHA own a sysctl and a modprobe file.
    status, output = test.loha(paths, host, "conntrack", "set", "300000")
    test.assertEqual(0, status, output)


def _foreign_file_in_loader_dir(test, paths, host):
    foreign = paths.loader_wrapper.parent / "other-tool"
    foreign.write_text("#!/bin/sh\n", encoding="utf-8")
    foreign.chmod(0o755)


def _only_generated_config_left(test, paths, host):
    # The administrator removed the user data by hand; what is left in /etc/loha is LOHA's own.
    for name in ("loha.conf", "rules.conf"):
        (paths.etc_dir / name).unlink()
    shutil.rmtree(paths.history_dir)
    _extra_config_file(test, paths, host)


def _extra_config_file(test, paths, host):
    leftover = paths.etc_dir / "leftover.json"
    leftover.write_text("{}\n", encoding="utf-8")
    leftover.chmod(0o600)


def _rescue_dir(test, paths, host):
    # What a rollback that could not finish leaves; its name is random, so the golden files use a fixed one.
    rescue = paths.etc_dir / "loha-rollback-golden01"
    rescue.mkdir(mode=0o700)
    shutil.copy2(paths.loha_conf, rescue / "loha.conf")


def _saved_locale(locale):
    def prepare(test, paths, host):
        text = paths.loha_conf.read_text(encoding="utf-8")
        paths.loha_conf.write_text(re.sub(r"^LOCALE=.*$", f'LOCALE="{locale}"', text, flags=re.M), encoding="utf-8")
    return prepare


def _config_file(**values):
    """Write ``config.conf`` beside the test root: the saved loha.conf, or the defaults, with ``values`` replaced."""

    def prepare(test, paths, host):
        source = paths.loha_conf if paths.loha_conf.exists() else None
        if source is None:
            from loha.config import recommended_config, render_canonical_text
            text = render_canonical_text(recommended_config())
        else:
            text = source.read_text(encoding="utf-8")
        for key, value in values.items():
            text, count = re.subn(rf'^{key}=".*"$', f'{key}="{value}"', text, flags=re.M)
            test.assertEqual(1, count, key)
        config = paths.etc_dir.parents[1] / "config.conf"
        config.write_text(text, encoding="utf-8")
        config.chmod(0o600)
    return prepare


CONFIG = "<root>/config.conf"
INTERFACES = {
    "EXTERNAL_IFS": "eth0", "LISTEN_IPS": "203.0.113.10",
    "DEFAULT_SNAT_IP": "203.0.113.10", "LAN_IFS": "eth1", "LAN_NETS": "192.168.10.0/24",
}

# Whole runs of loha-install and loha setup: what they print, their exit status, the files they leave and the
# commands they run, each in a golden file.
INSTALL_TRANSCRIPTS = {
    "install": _install_scenario("--non-interactive"),
    "install_again": _install_scenario("--non-interactive", installed=True),
    "install_dry_run": _install_scenario("--non-interactive", "--dry-run"),
    "install_dry_run_zh_CN_with_interfaces": _install_scenario(
        "--non-interactive", "--dry-run", "--config", CONFIG,
        prepare=_config_file(LOCALE="zh_CN", **INTERFACES),
    ),
    # Without interfaces the given configuration is refused before the dry run starts.
    "install_dry_run_zh_CN": _install_scenario(
        "--non-interactive", "--dry-run", "--config", CONFIG, prepare=_config_file(LOCALE="zh_CN")
    ),
    "install_at_terminal_cancelled": _install_scenario(reply=answers(at="Install Summary", summary="0")),
    "install_at_terminal_confirmed": _install_scenario(reply=answers(at="Install Summary", summary="1")),
    "uninstall": _uninstall_scenario("--non-interactive", prepare=_steps(_with_tuning_files, _rescue_dir)),
    "uninstall_purge": _uninstall_scenario(
        "--purge", "--non-interactive", prepare=_steps(_with_tuning_files, _rescue_dir)
    ),
    "uninstall_dry_run": _uninstall_scenario(
        "--non-interactive", "--dry-run", prepare=_steps(_with_tuning_files, _extra_config_file)
    ),
    "uninstall_purge_dry_run": _uninstall_scenario("--purge", "--non-interactive", "--dry-run"),
    "uninstall_zh_CN": _uninstall_scenario(
        "--non-interactive", prepare=_steps(_with_tuning_files, _saved_locale("zh_CN"))
    ),
    "uninstall_at_terminal_delete_data": _uninstall_scenario(reply=answers("y", "y")),
    "uninstall_at_terminal_keep_data": _uninstall_scenario(reply=answers("n", "y")),
    "uninstall_at_terminal_zh_CN": _uninstall_scenario(reply=answers("n", "y"), prepare=_saved_locale("zh_CN")),
    "uninstall_at_terminal_cancelled": _uninstall_scenario(reply=answers("y", "n")),
    "uninstall_at_terminal_invalid_answer": _uninstall_scenario(reply=answers("maybe", "", "")),
    "uninstall_purge_at_terminal": _uninstall_scenario("--purge", reply=answers("y")),
    "uninstall_again": _runs(("install", UNINSTALL, None), ("install", UNINSTALL, None)),
    "reinstall_after_uninstall": _runs(
        ("install", UNINSTALL, None), ("install", INSTALL, None), prepare=_with_tuning_files
    ),
    "setup": _setup_scenario("--non-interactive", "--config", CONFIG, prepare=_config_file(CONNTRACK_MODE="standard")),
    "setup_dry_run": _setup_scenario("--non-interactive", "--dry-run"),
    "setup_not_installed": _setup_scenario("--non-interactive", installed=False),
    "setup_at_terminal_cancelled": _setup_scenario(reply=answers(at="Setup Summary", summary="0")),
    "setup_zh_CN_dry_run": _setup_scenario("--non-interactive", "--dry-run", prepare=_saved_locale("zh_CN")),
    "purge_without_uninstall": _install_scenario("--purge"),
    "config_with_uninstall": _install_scenario("--uninstall", "--config", CONFIG),
}


def _without_catalogs(prepare):
    """Stop LOHA, delete its installed message catalogs, then ``prepare``; the installed commands run in English."""

    def remove(test, paths, host):
        status, output = test.loha(paths, host, "stop")
        test.assertEqual(0, status, output)
        shutil.rmtree(paths.locale_dir)
        prepare(test, paths, host)
    return remove


def _installed_copy(scenario):
    return {**scenario, "from_installed_copy": True}


def _uninstall_branch(prepare, *argv):
    return _uninstall_scenario(*(argv or ("--non-interactive",)), prepare=prepare)


def _uninstall_with_tuning_branch(prepare):
    return _uninstall_branch(_steps(_with_tuning_files, prepare))


def _setup_branch(prepare, *argv):
    return _setup_scenario(*(argv or ("--non-interactive",)), prepare=prepare)


def _install_branch(prepare):
    return _install_scenario("--non-interactive", prepare=prepare)


def _command_cells(name, command, scenario, *, limited=True, **kwargs):
    """One branch per way ``command`` can fail; one run without a time limit cannot time out."""

    return {
        f"{name}.{kind}": scenario(_fault(command, failure, **kwargs))
        for kind, failure in COMMAND_FAILURES.items()
        if limited or kind != "timeout"
    }


CONNTRACK_MAX = "net.netfilter.nf_conntrack_max"


def _changing_setup(prepare):
    """``loha setup`` that changes the saved configuration, so it snapshots it first and writes tuning files."""

    return _setup_scenario(
        "--non-interactive", "--config", CONFIG, prepare=_steps(_config_file(CONNTRACK_MODE="standard"), prepare)
    )


def _snapshot_meta(content):
    """Add a snapshot to the history whose metadata is ``content``."""

    def prepare(test, paths, host):
        snapshot = make_directory(paths.history_dir / "20200101-000000-000000000_cli-x")
        snapshot.chmod(0o700)
        meta = snapshot / "meta.json"
        meta.write_bytes(content if isinstance(content, bytes) else content.encode())
        meta.chmod(0o600)
    return prepare


def _rule_on_listen_address(test, paths, host):
    paths.rules_conf.write_text("BACKEND\tweb\t192.168.10.20\nPORT\ttcp\t203.0.113.10:8080\tweb\t80\n", encoding="utf-8")


def _dangling_link(path):
    def prepare(test, paths, host):
        target = path(paths)
        target.unlink()
        target.symlink_to(target.with_name("missing"))
    return prepare


def _file_at(path):
    """Put a regular file where LOHA expects a directory."""

    def prepare(test, paths, host):
        target = path(paths)
        shutil.rmtree(target)
        target.write_text("", encoding="utf-8")
        target.chmod(0o600)
    return prepare


def _conntrack_flows(count):
    def prepare(test, paths, host):
        host.values["net.netfilter.nf_conntrack_count"] = count
    return prepare


def _shrinking_setup(prepare):
    """``loha setup`` that lowers the conntrack capacity below the host's current 262144."""

    return _setup_scenario(
        "--non-interactive", "--config", CONFIG,
        prepare=_steps(_config_file(CONNTRACK_MODE="custom", CONNTRACK_TARGET_MAX="65536"), prepare),
    )


def _unit_dir(paths):
    return paths.service_unit.parent


# Each way a step of an install, an uninstall or a setup can fail or end, as one section of a golden file:
# the uninstall's in one file, the deployment's and the setup's in the other.
BRANCH_FILES = ("install_branches.txt", "uninstall_branches.txt")


def branch_file(name):
    return BRANCH_FILES[name.startswith("uninstall.")]


INSTALL_BRANCHES = {
    # Deploying the program files.
    "deploy.unsafe_directory": _install_branch(_steps(
        lambda test, paths, host: make_directory(paths.package_root.parent).chmod(0o755),
        _group_writable(lambda paths: paths.package_root.parent),
    )),
    "deploy.unmarked_wrapper": _install_branch(_unmarked(lambda paths: paths.cli_wrapper)),
    "deploy.directory_for_unit": _install_branch(_directory_at(lambda paths: paths.service_unit)),
    # Writing the configuration.
    "setup.files.unsafe_history": _setup_branch(_group_writable(lambda paths: paths.etc_dir)),
    "setup.files.dangling_rules_link": _setup_branch(_dangling_link(lambda paths: paths.rules_conf)),
    "setup.files.history_is_a_file": _setup_branch(_file_at(lambda paths: paths.history_dir)),
    # rules.conf is read while planning, before any file is written; the command line reports the error.
    "setup.rules_is_a_directory": _setup_branch(_directory_at(lambda paths: paths.rules_conf)),
    "setup.snapshot.unsafe_history": _changing_setup(_group_writable(lambda paths: paths.history_dir)),
    # A damaged snapshot in the history fails the snapshot taken before the change, whatever the damage.
    "setup.snapshot.meta_not_json": _changing_setup(_snapshot_meta("{")),
    "setup.snapshot.meta_not_utf8": _changing_setup(_snapshot_meta(b"\xff")),
    "setup.snapshot.meta_null_field": _changing_setup(_snapshot_meta(
        '{"created_at_epoch": null, "source": "cli", "reason": "x", "config_hash": "a", "rules_hash": "b"}'
    )),
    "setup.snapshot.meta_missing_field": _changing_setup(_snapshot_meta("{}")),
    "setup.snapshot.meta_not_an_object": _changing_setup(_snapshot_meta("[]")),
    # Found while planning, so a dry run reports it too and nothing is written.
    "setup.plan.rules_outside_listen_ips": _setup_scenario(
        "--non-interactive", "--config", CONFIG,
        prepare=_steps(_rule_on_listen_address, _config_file(LISTEN_IPS="203.0.113.11", DEFAULT_SNAT_IP="203.0.113.11")),
    ),
    # Without a summary to show it, the warning about a listen address not on this host is printed; it
    # is only a warning, so the command still succeeds. A record from the earlier load words it (setup);
    # a first install has none, so it names both outcomes.
    "setup.plan.listen_ip_not_on_this_host": _setup_scenario(
        "--non-interactive", "--config", CONFIG,
        prepare=_config_file(LISTEN_IPS="203.0.113.10,203.0.113.99", DEFAULT_SNAT_IP="203.0.113.10"),
    ),
    "install.listen_ip_not_on_this_host": _install_scenario(
        "--non-interactive", "--config", CONFIG,
        prepare=_config_file(**dict(INTERFACES, LISTEN_IPS="203.0.113.10,203.0.113.99")),
    ),
    "setup.tuning.unmarked": _changing_setup(_unmarked(lambda paths: paths.conntrack_sysctl)),
    "setup.tuning.unmarked_zh_CN": _setup_scenario(
        "--non-interactive", "--config", CONFIG,
        prepare=_steps(_config_file(CONNTRACK_MODE="standard", LOCALE="zh_CN"), _unmarked(lambda paths: paths.conntrack_sysctl)),
    ),
    "setup.files.unsafe_shared_directory": _changing_setup(_group_writable(lambda paths: paths.conntrack_modprobe.parent)),
    # The prechecks refuse a host without sysctl before the tuning step would.
    "setup.prechecks.no_sysctl": _setup_branch(lambda test, paths, host: setattr(
        host, "command_exists", lambda name: name in {"python3", "ip", "nft", "systemctl", "ss"})),
    **{
        f"setup.conntrack_safety.unreadable.{kind}": _shrinking_setup(_read_error(CONNTRACK_MAX, failure))
        for kind, failure in COMMAND_FAILURES.items()
    },
    "setup.conntrack_safety.too_many_flows": _shrinking_setup(_conntrack_flows("300000")),
    "setup.conntrack_safety.allowed": _shrinking_setup(_conntrack_flows("10")),
    "setup.dropin.unmarked": _setup_branch(_unmarked(lambda paths: paths.service_dropin)),
    **_command_cells("setup.service.reload_or_restart", RELOAD_OR_RESTART, _setup_branch, limited=False),
    "setup.service.reload_or_restart_refused": _setup_branch(_fault(RELOAD_OR_RESTART, (1, "", "Job for loha.service failed."))),
    **_command_cells("setup.service.verify", IS_ENABLED, _setup_branch),
    "setup.service.not_enabled": _setup_branch(_fault(IS_ENABLED, (1, "disabled\n", ""))),
    # Uninstall: stopping the service and removing its table.
    "uninstall.stop_refused": _uninstall_branch(_fault(STOP, (1, "", "Failed to stop loha.service: Access denied"))),
    # The stop failed, yet the service is not running: the table is still deleted, and both failures reported.
    "uninstall.stop_refused_service_stopped": _uninstall_branch(_steps(
        _fault(STOP, (1, "", "Failed to stop loha.service: Access denied")),
        _fault(SERVICE_PROBE, (3, "", "")),
        _fault(NFT_DESTROY, (1, "", "Error: Operation not permitted")),
    )),
    **_command_cells("uninstall.service_check", SERVICE_PROBE, _uninstall_branch),
    "uninstall.service_still_active": _uninstall_branch(_fault(SERVICE_PROBE, (0, "", ""))),
    "uninstall.service_state_unknown": _uninstall_branch(_fault(SERVICE_PROBE, (1, "", ""))),
    **{
        f"uninstall.table_delete.{kind}": _uninstall_branch(_steps(_table_left_after_stop, _fault(NFT_DESTROY, failure)))
        for kind, failure in COMMAND_FAILURES.items()
    },
    "uninstall.table_delete_refused": _uninstall_branch(
        _steps(_table_left_after_stop, _fault(NFT_DESTROY, (1, "", "Error: Operation not permitted")))
    ),
    **{
        f"uninstall.table_reset_probe.{kind}": _uninstall_branch(_steps(_table_left_after_stop, _fault(NFT_CHECK, failure)))
        for kind, failure in COMMAND_FAILURES.items()
    },
    # A dry run prints the command the uninstall would run: delete where nft has no destroy.
    "uninstall.dry_run.without_destroy": _uninstall_branch(
        _fault(NFT_CHECK, (1, "", "Error: syntax error, unexpected destroy")), "--non-interactive", "--dry-run"
    ),
    "uninstall.dry_run.without_destroy_zh_CN": _uninstall_branch(
        _steps(_saved_locale("zh_CN"), _fault(NFT_CHECK, (1, "", "Error: syntax error, unexpected destroy"))),
        "--non-interactive", "--dry-run",
    ),
    **{
        f"uninstall.dry_run.table_reset_probe.{kind}": _uninstall_branch(
            _fault(NFT_CHECK, failure), "--non-interactive", "--dry-run"
        )
        for kind, failure in COMMAND_FAILURES.items()
    },
    **_command_cells("uninstall.table_check", NFT_TABLE, _uninstall_branch, after=STOP),
    "uninstall.table_still_there": _uninstall_branch(_fault(NFT_TABLE, (0, "table ip loha_port_forwarder {\n}\n", ""), after=STOP)),
    # Uninstall: the files.
    "uninstall.data.unmarked_tuning": _uninstall_branch(_unmarked(lambda paths: paths.forwarding_sysctl)),
    "uninstall.data.unsafe_tuning_directory": _uninstall_branch(
        _steps(_with_tuning_files, _group_writable(lambda paths: paths.conntrack_modprobe.parent))
    ),
    "uninstall.data.only_generated_left": _uninstall_branch(_only_generated_config_left),
    "uninstall.data.dry_run_without_config_dir": _uninstall_branch(
        lambda test, paths, host: shutil.rmtree(paths.etc_dir), "--non-interactive", "--dry-run"
    ),
    # The reload runs only once LOHA's own sysctl files are gone, and its failure is only a warning.
    **_command_cells("uninstall.sysctl_reload", SYSCTL_RELOAD, _uninstall_with_tuning_branch),
    "uninstall.sysctl_reload_refused": _uninstall_with_tuning_branch(
        _fault(SYSCTL_RELOAD, (1, "", "sysctl: permission denied"))
    ),
    "uninstall.sysctl_reload_prints": _uninstall_with_tuning_branch(
        _fault(SYSCTL_RELOAD, (0, "* Applying /etc/sysctl.conf\n", "warning\n"))
    ),
    "uninstall.payload.unsafe_unit_dir": _uninstall_branch(_group_writable(_unit_dir)),
    "uninstall.payload.unmarked_loader": _uninstall_branch(_unmarked(lambda paths: paths.loader_wrapper)),
    "uninstall.payload.directory_for_unit": _uninstall_branch(_directory_at(lambda paths: paths.service_dropin)),
    "uninstall.payload.foreign_file_kept": _uninstall_branch(_foreign_file_in_loader_dir),
    "uninstall.runtime_dir.unsafe": _uninstall_branch(_group_writable(lambda paths: paths.run_dir.parent, after=DAEMON_RELOAD)),
    "uninstall.installer.unmarked": _uninstall_branch(_unmarked(lambda paths: paths.cli_wrapper.with_name("loha-install"))),
    "uninstall.program_dirs.unsafe": _uninstall_branch(_group_writable(lambda paths: paths.share_dir.parent, after=DAEMON_RELOAD)),
    # Once its message catalogs are gone, the installed uninstall reports in English; loha, and so loha setup,
    # refuses to start without them.
    "uninstall.without_catalogs.remove_failed": _installed_copy(
        _uninstall_branch(_without_catalogs(_unmarked(lambda paths: paths.forwarding_sysctl)))
    ),
    "setup.without_catalogs": _installed_copy(
        _setup_branch(_without_catalogs(_group_writable(lambda paths: paths.etc_dir)))
    ),
    # Uninstall: the summary.
    "uninstall.summary.no_tuning_files": _uninstall_branch(_remove_tuning_files),
    "uninstall.summary.ip_forward_off": _uninstall_branch(_ip_forward("0")),
    **{
        f"uninstall.summary.ip_forward_unreadable.{kind}": _uninstall_branch(_read_error("net.ipv4.ip_forward", failure))
        for kind, failure in COMMAND_FAILURES.items()
    },
}


# A step that writes or removes files, by the loha.setup function that handles one of its files, that file, the
# run that reaches the step and, for loha setup, the text of the step's failure.
FILE_STEPS = {
    "deploy": ("write_shared_text_atomic", lambda paths: paths.service_unit, _install_branch, None),
    "uninstall.payload": ("remove_shared_file", lambda paths: paths.loader_wrapper, _uninstall_branch, None),
    "uninstall.installer": (
        "remove_shared_file", lambda paths: paths.cli_wrapper.with_name("loha-install"), _uninstall_branch, None
    ),
    "uninstall.program_dirs": ("remove_path", lambda paths: paths.share_dir, _uninstall_branch, None),
    "uninstall.data": ("remove_shared_file", lambda paths: paths.forwarding_sysctl, _uninstall_branch, None),
    "setup.tuning": (
        "write_shared_text_atomic", lambda paths: paths.conntrack_sysctl, _changing_setup, "apply the kernel tuning"
    ),
    "setup.commit": ("commit_desired_state", lambda paths: paths, _setup_branch, "Saving the configuration"),
    "setup.files": ("ensure_private_directory", lambda paths: paths.history_dir, _setup_branch, "configuration files"),
    "setup.dropin": ("write_shared_text_atomic", lambda paths: paths.service_dropin, _setup_branch, "configuration files"),
}


class InstallTranscriptTests(ControlPlaneBehaviourTest):
    """loha-install and loha setup, run whole, against golden files taken from a known-good version."""

    def run_scenario(self, scenario):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        # A system /etc is not group-writable; LOHA refuses to lock under one that is.
        (root / "etc").mkdir(mode=0o755)
        paths = layout(root)
        host = ScriptedHost(paths)
        lines = []
        with self.isolated():
            if scenario["installed"]:
                status, out, err = run_entry("install", INSTALL, paths, host)
                self.assertEqual(0, status, out + err)
            if scenario["prepare"] is not None:
                scenario["prepare"](self, paths, host)
            host.log.clear()
            before = self.files(root, paths)
            stack = self.enterContext(ExitStack())
            if scenario["from_installed_copy"]:
                stack.enter_context(installed_loha(paths))
            for entry, argv, reply in scenario["runs"]:
                argv = tuple(str(paths.etc_dir.parents[1] / "config.conf") if arg == CONFIG else arg for arg in argv)
                if reply is None:
                    status, out, err = run_entry(entry, argv, paths, host)
                else:
                    (status, out, err), _reads = at_terminal(entry, argv, paths, host, reply)
                lines += [f"$ {'loha-install' if entry == 'install' else 'loha'} {' '.join(argv)}".rstrip()]
                lines += out.splitlines()
                lines += [f"stderr: {line}" for line in err.splitlines()]
                lines.append(f"exit status: {status}")
            stack.close()
        lines += [
            "-- host",
            f"active: {' '.join(sorted(host.active_units))}",
            f"enabled: {' '.join(sorted(host.enabled_units))}",
            f"LOHA table: {'present' if host.live_ruleset else 'absent'}",
            "-- files", *self.changes(before, self.files(root, paths)),
            # A command run with a time limit shows it, so a limit that stops reaching the command shows too.
            "-- commands", *(
                " ".join(command) + _limit_text(timeout) for command, timeout in host.log
            ),
        ]
        return self.normalized("\n".join(lines) + "\n", root)

    @contextmanager
    def isolated(self):
        """Keep the Python and kernel versions of this host out of the prechecks' output."""
        with patch("platform.python_version", return_value="3.11.2"), patch(
            "loha.capability.platform.release", return_value="6.12.0"
        ):
            yield

    @staticmethod
    def files(root, paths):
        """Every path below ``root``: its type and mode, and the text of the files LOHA writes for the host.

        The program, the message catalogs and the release keys are summarized as one entry each.  So a run that reports
        ``(no change)`` created, removed or retyped no path and changed no mode; of the contents, only those of
        the files in TRANSCRIBED_FILES are compared.
        """

        copied = {paths.package_root / "loha": SRC_DIR / "loha", paths.locale_dir: TESTS_DIR.parent / "locales",
                  paths.keys_dir: TESTS_DIR.parent / "release" / "keys"}

        def entries(top):
            return sorted(entry.relative_to(top).as_posix() for entry in top.rglob("*") if "__pycache__" not in entry.parts)

        state = {}
        for path in sorted(root.rglob("*")):
            if any(directory in path.parents for directory in copied):
                continue
            # A snapshot is named after the time it was taken.
            relative = re.sub(r"^(etc/loha/history/)\d{8}T\d{6}Z-\d{9}_", r"\1<time>_", path.relative_to(root).as_posix())
            info = path.lstat()
            kind = "l" if stat.S_ISLNK(info.st_mode) else "d" if stat.S_ISDIR(info.st_mode) else "f"
            body = ()
            if path in copied:
                body = (f"(a copy of the source tree: {'same' if entries(path) == entries(copied[path]) else 'different'} entries)",)
            elif relative in TRANSCRIBED_FILES and kind == "f":
                body = tuple(f"| {line}" for line in path.read_text(encoding="utf-8").splitlines())
            state[relative] = (f"{kind} {stat.S_IMODE(info.st_mode):04o} {relative}", body)
        return state

    @staticmethod
    def changes(before, after):
        """What the runs created (+), removed (-) or changed (~), with the new text of what they wrote."""

        lines = []
        for relative in sorted(before.keys() | after.keys()):
            old, new = before.get(relative), after.get(relative)
            if old == new:
                continue
            if new is None:
                lines.append(f"- {old[0]}")
                continue
            lines.append(f"{'+' if old is None else '~'} {new[0]}")
            lines += [f"    {line}" for line in new[1]]
        return lines or ["(no change)"]

    @staticmethod
    def normalized(text, root):
        text = text.replace(str(root), "<root>").replace(sys.executable, "<python>")
        text = text.replace(str(staged_install_source()), "<source>")
        # The capability probe names its scratch table at random.
        text = re.sub(r"\bloha_probe_[0-9a-f]{8}\b", "loha_probe_<random>", text)
        return re.sub(rf"\buid {os.getuid()}\b", "uid <uid>", text)

    def golden_sections(self, name):
        sections = {}
        for section in (INSTALL_GOLDEN_DIR / name).read_text(encoding="utf-8").split("\n## ")[1:]:
            title, _newline, body = section.partition("\n")
            sections[title] = body
        return sections

    def test_install_transcripts_match_their_golden_files(self):
        self.assertEqual(
            sorted([*(f"{name}.txt" for name in INSTALL_TRANSCRIPTS), *BRANCH_FILES]),
            sorted(path.name for path in INSTALL_GOLDEN_DIR.iterdir()),
        )
        for name, scenario in INSTALL_TRANSCRIPTS.items():
            with self.subTest(name):
                self.assertEqual((INSTALL_GOLDEN_DIR / f"{name}.txt").read_text(encoding="utf-8"),
                                 self.run_scenario(scenario))

    def test_install_transcripts_do_not_depend_on_a_proxmox_host(self):
        # The fake host is not a Proxmox VE node, whatever the machine running
        # the tests is: the setup plan sees /etc/pve only through the adapter.
        pve = Path(self.enterContext(tempfile.TemporaryDirectory()))
        node = pve / "nodes" / socket.gethostname().split(".", 1)[0]
        make_directory(node)
        (node / "host.fw").write_text("[OPTIONS]\nnftables: 1\n", encoding="utf-8")
        # A terminal reply keeps its answers between calls, so scenarios that
        # use one run only once, in the golden test.
        unattended = {
            name: scenario for name, scenario in INSTALL_TRANSCRIPTS.items()
            if all(reply is None for _entry, _argv, reply in scenario["runs"])
        }
        for name, scenario in unattended.items():
            with self.subTest(name), redirected_host_paths(Path("/etc/pve"), pve) as reached:
                self.assertEqual((INSTALL_GOLDEN_DIR / f"{name}.txt").read_text(encoding="utf-8"),
                                 self.run_scenario(scenario))
                self.assertEqual([], reached)

    def test_each_install_branch_matches_its_golden_section(self):
        golden = {}
        for name in BRANCH_FILES:
            golden.update(self.golden_sections(name))
        self.assertEqual(sorted(INSTALL_BRANCHES), sorted(golden))
        for name in INSTALL_BRANCHES:
            self.assertIn(name, self.golden_sections(branch_file(name)), name)
        for name, scenario in INSTALL_BRANCHES.items():
            with self.subTest(name):
                self.assertEqual(golden[name], self.run_scenario(scenario))

    def test_an_uninstall_removes_files_only_once_the_runtime_is_gone_and_the_program_last(self):
        seen = {}

        def present(paths):
            return {"program": paths.loader_wrapper.exists(), "tuning": paths.conntrack_sysctl.exists()}

        def prepare(test, paths, host):
            _with_tuning_files(test, paths, host)
            for name, command in (("stop", STOP), ("table check", NFT_TABLE), ("sysctl reload", SYSCTL_RELOAD)):
                host.after[command] = lambda name=name: seen.setdefault(name, present(paths))

        self.run_scenario(_uninstall_scenario("--purge", "--non-interactive", prepare=prepare))
        self.assertEqual({
            "stop": {"program": True, "tuning": True},
            "table check": {"program": True, "tuning": True},
            # The tuning files go before the reload that drops their values; the program after it.
            "sysctl reload": {"program": True, "tuning": False},
        }, seen)

    def test_errors_other_than_failed_commands_are_not_reported_as_a_failed_step(self):
        # Only what running a command raises is reported as a failed step; anything else is a bug. loha-install
        # lets it propagate; the loha command line reports it as an error of its own.
        bug = RuntimeError("a bug, not a failed command")
        for command, after in ((NFT_TABLE, STOP), (SERVICE_PROBE, None)):
            with self.subTest(command=command), self.assertRaisesRegex(RuntimeError, "a bug"):
                self.run_scenario(_uninstall_branch(_fault(command, bug, after=after)))
        with self.subTest(command=SYSCTL_RELOAD), self.assertRaisesRegex(RuntimeError, "a bug"):
            self.run_scenario(_uninstall_with_tuning_branch(_fault(SYSCTL_RELOAD, bug)))
        for command in (NFT_CHECK, NFT_DESTROY):
            with self.subTest(command=command), self.assertRaisesRegex(RuntimeError, "a bug"):
                self.run_scenario(_uninstall_branch(_steps(_table_left_after_stop, _fault(command, bug))))
        with self.subTest("ip_forward read"), self.assertRaisesRegex(RuntimeError, "a bug"):
            self.run_scenario(_uninstall_branch(_read_error("net.ipv4.ip_forward", bug)))
        for command, step in ((RELOAD_OR_RESTART, "Starting the service failed"), (IS_ENABLED, "The check after starting")):
            with self.subTest(command=command):
                transcript = self.run_scenario(_setup_branch(_fault(command, bug)))
                self.assertIn("\nERROR: a bug, not a failed command\nexit status: 1\n", transcript)
                self.assertNotIn(step, transcript)

    def test_errors_other_than_failed_file_operations_are_not_reported_as_a_failed_step(self):
        # Only an OSError from writing or removing a file is reported as a failed step, and for saving the
        # configuration also a LohaError; anything else is a bug and is let through the same way.
        from loha import setup
        from loha.locks import ControlLock

        bug = RuntimeError("a bug, not a failed file operation")
        for name, (function, target, scenario, step) in FILE_STEPS.items():
            armed = []
            real = getattr(setup, function)

            def fail_on_target(first, *args, real=real, armed=armed, **kwargs):
                # Saving takes the proof of holding the lock, which names the paths.
                if armed and (first.paths if isinstance(first, ControlLock) else first) == armed[0]:
                    raise bug
                return real(first, *args, **kwargs)

            def arm(test, paths, host, target=target, armed=armed):
                armed.append(target(paths))

            with self.subTest(name), patch.object(setup, function, fail_on_target):
                if not name.startswith("setup."):
                    with self.assertRaisesRegex(RuntimeError, "a bug"):
                        self.run_scenario(scenario(arm))
                    continue
                transcript = self.run_scenario(scenario(arm))
                self.assertIn("\nERROR: a bug, not a failed file operation\nexit status: 1\n", transcript)
                self.assertNotIn(step, transcript)

    def test_the_golden_files_name_nothing_of_the_host_that_made_them(self):
        names = {socket.gethostname(), str(Path.home()), tempfile.gettempdir()}
        user = getpass.getuser()
        for path in INSTALL_GOLDEN_DIR.iterdir():
            text = path.read_text(encoding="utf-8")
            with self.subTest(path.name):
                for name in names:
                    self.assertNotIn(name, text)
                # "root" is a word the messages use.
                if user != "root":
                    self.assertIsNone(re.search(rf"\b{re.escape(user)}\b", text))
                # Every absolute path is below the test root or the source, or one the installer writes itself.
                for found in re.findall(r"(?<![\w<>.:-])/[\w.-][\w./-]*", text):
                    self.assertTrue(found.startswith(("/usr/", "/sbin", "/bin", "/etc/", "/proc/", "/run/")), found)


if __name__ == "__main__":
    unittest.main()
