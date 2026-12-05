"""System adapter that exercises the real loader during runtime application."""

import atexit
import functools
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
from pathlib import Path
from types import MappingProxyType
from typing import Tuple
from unittest.mock import patch

from loha.exceptions import ApplyError
from loha import service_manager
from loha.models import LOCK_DIRECTORY_NAME
from loha.loader import main as loader_main
from loha.models import Paths
from loha.system import SystemAdapter
from loha.system_features import build_sysctl_policy, sysctl_key_to_runtime_name
from test_loader import FakeAdapter
from nft_fixtures import (
    FakeHostFiles,
    LocalRoutesFromInterfaces,
    UnexpectedSystemAccess,
    FakeNftProbe,
    nft_table_document,
    simulate_nft_listing_from_desired,
)
from saved_state import saved_state_under_held_lock


LOADER_RECONCILE_ENTRY = "reconcile"
# The product's own lists, so the fakes and the lock probe cannot drift from
# what LOHA runs; test_service_manager pins what they contain.
SERVICE_ACTIONS = service_manager._ACTIONS
# The actions for which systemd runs the loader.
LOADER_ACTIONS = service_manager._LOADER_ACTIONS


# How LOHA reloads the host's whole sysctl configuration, which it does only
# after removing one of its own sysctl files.
SYSCTL_RELOAD = ("sysctl", "-e", "--system")


def applies_sysctl(argv) -> bool:
    """Whether ``argv`` loads sysctl files: the host's whole configuration, or one file with -p."""
    command = tuple(argv)
    return command == SYSCTL_RELOAD or (len(command) == 3 and command[:2] == ("sysctl", "-p"))


def make_directory(path: Path, mode: int = 0o755) -> Path:
    """Create ``path`` and its missing parents with ``mode``, whatever the umask.

    LOHA refuses to write below a directory that group or others can write, so
    a test's directories must not take their mode from the caller's umask.
    """

    missing = []
    level = Path(path)
    while not level.exists():
        missing.append(level)
        level = level.parent
    for level in reversed(missing):
        level.mkdir()
        level.chmod(mode)
    return Path(path)


@functools.lru_cache(maxsize=None)
def staged_install_source() -> Path:
    """A copy of the release tree the installer accepts as its source.

    The installer refuses to copy from a directory anyone but root (here: the
    test's user) could change, and a checkout is often group-writable, so
    tests install from this copy, made once per run with explicit modes.
    """

    repo = Path(__file__).resolve().parents[1]
    root = Path(tempfile.mkdtemp(prefix="loha-install-source-"))
    atexit.register(shutil.rmtree, root, ignore_errors=True)
    for name in ("src/loha", "locales", "release/keys"):
        shutil.copytree(repo / name, root / name, ignore=shutil.ignore_patterns("__pycache__"))
    for directory, _subdirectories, files in os.walk(root):
        os.chmod(directory, 0o755)
        for name in files:
            os.chmod(os.path.join(directory, name), 0o644)
    return root


class IsolatedPaths(Paths):
    """Paths with the host-wide tuning files moved under the test's root.

    The sysctl.d and modprobe.d directories are separate fields of Paths that
    default to the host's, so moving etc_dir alone still leaves the host's real
    files in reach; this subclass moves them beside etc_dir instead.
    """

    @property
    def forwarding_sysctl(self) -> Path:
        return self.etc_dir.parent / "sysctl.d" / "90-loha-forwarding.conf"

    @property
    def conntrack_sysctl(self) -> Path:
        return self.etc_dir.parent / "sysctl.d" / "90-loha-conntrack.conf"

    @property
    def conntrack_modprobe(self) -> Path:
        return self.etc_dir.parent / "modprobe.d" / "loha-conntrack.conf"


# A command that sleeps far longer than any limit a test gives it.
HANGING_COMMAND = (sys.executable, "-c", "import time; time.sleep(60)")


@contextmanager
def started_processes():
    """Yield a list of every process the system adapter starts meanwhile, the real ones."""
    started = []
    real = subprocess.Popen

    def popen(*args, **kwargs):
        process = real(*args, **kwargs)
        started.append(process)
        return process

    with patch("loha.system.subprocess.Popen", side_effect=popen):
        yield started


def control_lock_held() -> bool:
    """Whether this process has the control lock file open.

    LOHA opens that file only to take the lock and closes it when it lets the
    lock go, so an open descriptor means the lock is held or being taken.
    """

    suffix = f"/{LOCK_DIRECTORY_NAME}/control.lock"
    for name in os.listdir("/proc/self/fd"):
        try:
            target = os.readlink(f"/proc/self/fd/{name}")
        except OSError:
            continue
        if target.endswith(suffix):
            return True
    return False


def assert_control_lock_free(action: str) -> None:
    """Fail when a systemctl action that runs the loader is called under the control lock.

    The loader takes the lock itself, so a caller still holding it would make
    the two wait on each other.
    """

    if action in LOADER_ACTIONS and control_lock_held():
        raise AssertionError(f"systemctl {action} was called while the control lock was held")


def _probe_service_actions() -> None:
    """Check the control lock before every service action LOHA runs in the tests.

    Every start, stop, reload and reload-or-restart goes through these two
    functions, so checking here covers each fake host, whatever it answers for
    the command; a check in each fake's run() would miss the fakes that answer
    systemctl themselves.  It is installed once, when this module is imported, because
    every test module that runs a service action imports it.  The wrapper
    passes its arguments through unchanged.
    """

    for name in ("run_action", "cleanup_action"):
        original = getattr(service_manager, name)

        @functools.wraps(original)
        def probed(adapter, action, *args, _original=original, **kwargs):
            assert_control_lock_free(action)
            return _original(adapter, action, *args, **kwargs)

        setattr(service_manager, name, probed)


_probe_service_actions()


def other_install_markers(root: Path) -> Tuple[Path, ...]:
    """The other kind of install's files, moved under root.

    The installer's prechecks look for them; left at their defaults they
    would be the host's real /usr/lib paths, so a test's result would depend
    on whether the Debian package is installed on the machine running it.
    """

    return (root / "other-install" / "loha.service", root / "other-install" / "loha-port-forwarder")


def paths_outside(paths: Paths, root: Path) -> list:
    """Every path ``paths`` gives LOHA's code, as (name, path), that is not below ``root``."""

    root = root.resolve()
    found = []
    for name in dir(type(paths)):
        if name.startswith("_") or name in ("sysctl_dir", "modprobe_dir"):
            # Those two are only read through the tuning-file paths, checked here.
            continue
        value = getattr(paths, name)
        for path in value if isinstance(value, tuple) else (value,):
            if isinstance(path, Path) and root not in path.resolve().parents:
                found.append((name, path))
    return found


def isolated_paths(test: unittest.TestCase) -> IsolatedPaths:
    """Every LOHA path under a fresh temporary root that is removed after ``test``."""

    root = Path(tempfile.mkdtemp())
    test.addCleanup(shutil.rmtree, root, ignore_errors=True)
    return IsolatedPaths(
        owner_uid=os.getuid(),
        etc_dir=root / "etc",
        prefix=root / "prefix",
        run_dir=root / "run",
        systemd_unit_dir=root / "systemd",
        other_install_markers=other_install_markers(root),
    )


@contextmanager
def redirected_host_paths(host_dir, directory):
    """Show ``directory`` in place of the host's ``host_dir`` to the Path methods that touch files.

    Yields the list of paths under ``host_dir`` that were reached, so a test can
    check that nothing looked there.  Calls that bypass Path, such as os.open,
    are not redirected.
    """

    reached = []

    def redirected(name):
        real = getattr(Path, name)

        def method(path, *args, **kwargs):
            if path.is_relative_to(host_dir):
                reached.append(path)
                path = directory / path.relative_to(host_dir)
            return real(path, *args, **kwargs)

        return patch.object(Path, name, method)

    with ExitStack() as stack:
        for name in (
            "stat", "lstat", "exists", "is_dir", "is_file", "is_symlink",
            "iterdir", "glob", "open", "read_text", "read_bytes",
        ):
            stack.enter_context(redirected(name))
        yield reached


def guard_system_adapter(test: unittest.TestCase) -> None:
    """Fail ``test`` if CLI code uses a system adapter the test did not inject.

    A test that needs an adapter patches ``loha.cli_state.SubprocessSystemAdapter``
    itself, which overrides this guard for the duration of that patch.
    """

    uses = []

    class GuardAdapter:
        def __getattr__(self, name):
            uses.append(name)
            raise UnexpectedSystemAccess(f"the real system adapter was used for {name!r}; inject a test double")

    patcher = patch("loha.cli_state.SubprocessSystemAdapter", GuardAdapter)
    patcher.start()
    test.addCleanup(patcher.stop)
    # Recorded as well as raised, in case a handler catches BaseException.
    test.addCleanup(lambda: test.assertEqual([], uses, "the real system adapter was used"))


def managed_sysctl_values(config):
    """The runtime values of the sysctl keys LOHA owns, by their adapter names."""

    return {
        sysctl_key_to_runtime_name(target.key): target.value
        for target in build_sysctl_policy(config).owned_targets
    }


def sysctl_file_values(config):
    """What `sysctl --system` sets from LOHA's files; forwarding is not among them."""

    return {
        sysctl_key_to_runtime_name(target.key): target.value
        for target in build_sysctl_policy(config).file_payloads
    }


def sysctl_write_result(values, argv):
    """Model ``sysctl -w key=value`` on ``values``; None for any other argv."""

    argv = list(argv)
    if len(argv) != 3 or argv[:2] != ["sysctl", "-w"] or "=" not in argv[2]:
        return None
    key, value = argv[2].split("=", 1)
    values[key] = value
    return subprocess.CompletedProcess(argv, 0, "", "")


def service_action_result(adapter, argv):
    """Answer ``systemctl <action> [unit]`` through the fake's ``systemctl`` hook.

    Returns None for any other argv, or when the fake has no hook.  A hook
    raising ApplyError models a failing systemctl run (exit 1, message on
    stderr); other exceptions propagate unchanged.
    """

    argv = tuple(argv)
    hook = getattr(adapter, "systemctl", None)
    if hook is None or len(argv) < 2 or argv[0] != "systemctl" or argv[1] not in SERVICE_ACTIONS:
        return None
    try:
        hook(argv[1], argv[2] if len(argv) > 2 else "")
    except ApplyError as exc:
        return subprocess.CompletedProcess(argv, 1, stdout="", stderr=str(exc))
    return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")


class RuntimeAdapter(FakeAdapter):
    def __init__(self, paths):
        super().__init__()
        self.paths = paths
        self.run_calls = []
        self.systemctl_calls = []
        self.values = {"net.netfilter.nf_conntrack_max": "262144",
                       "net.netfilter.nf_conntrack_count": "0"}
        self.active = True
        self.fail_reload = False
        self.fail_sysctl = False
        self.override_after_reload = False
        self.live_nft_document = nft_table_document()

    def run(self, argv, **kwargs):
        reply = self.nft_probe.answer(argv, kwargs.get("input_text", ""))
        if reply is not None:
            return reply
        self.run_calls.append(tuple(argv))
        service_result = service_action_result(self, argv)
        if service_result is not None:
            return service_result
        if applies_sysctl(argv):
            if self.fail_sysctl:
                return subprocess.CompletedProcess(argv, 1, "", "sysctl failed")
            self.values.update(sysctl_file_values(saved_state_under_held_lock(self.paths).config))
        written = sysctl_write_result(self.values, argv)
        if written is not None:
            return written
        code = 0
        if argv[:2] == ["systemctl", "is-active"] and not self.active:
            code = 3
        return subprocess.CompletedProcess(argv, code, "", "")

    def read_sysctl_value(self, key, *, timeout_seconds=None):
        return self.values.get(key, "0")

    @property
    def proc_sys(self):
        return self.values

    def nft_apply(self, ruleset, *, check_only=False):
        super().nft_apply(ruleset, check_only=check_only)
        if not check_only and "table ip loha_port_forwarder {" in ruleset:
            self.live_nft_document = nft_table_document()

    def nft_apply_with_evidence(self, ruleset, *, timeout_seconds=30.0):
        self.nft_apply(ruleset)
        self.live_nft_document = simulate_nft_listing_from_desired(self.paths)
        return "fake native nft echo\n"

    def nft_table_listing(self, family, table, *, timeout_seconds=10.0):
        if self.nft_table_presence(family, table) is not True:
            return None
        return self.live_nft_document

    def loader_exit(self, command):
        """Run the real loader, as systemd would; return (exit status, stderr)."""

        error_output = io.StringIO()
        with patch(
            "loha.loader.Paths.for_host", return_value=self.paths
        ), patch("loha.loader.require_root"), patch(
            "loha.loader.SubprocessSystemAdapter", return_value=self
        ), redirect_stdout(io.StringIO()), redirect_stderr(error_output):
            result = loader_main([command])
        return result, error_output.getvalue().strip()

    def _run_loader(self, command):
        result, detail = self.loader_exit(command)
        if result != 0:
            raise ApplyError(detail or f"loader {command} failed with exit status {result}")

    def systemctl(self, action, unit=""):
        self.systemctl_calls.append((action, unit))
        if self.fail_reload:
            raise RuntimeError("service reload failed")
        if action == "stop":
            self._run_loader("stop")
            self.active = False
            return
        self._run_loader(LOADER_RECONCILE_ENTRY)
        self.active = True
        if self.override_after_reload:
            self.values["net.ipv4.ip_forward"] = "0"


class FakeSmokeAdapter(FakeHostFiles, LocalRoutesFromInterfaces, SystemAdapter):
    def __init__(self, paths):
        self.paths = paths
        self.run_calls = []
        self.systemctl_calls = []
        self.enabled_units = {"firewalld.service"}
        self.active_units = {"firewalld.service"}
        self.live_ruleset = ""
        self.live_nft_document = ""

    def command_exists(self, name: str) -> bool:
        return name in {"python3", "ip", "nft", "sysctl", "systemctl", "ss"}

    def run(self, argv, *, input_text: str = "", check: bool = True, timeout_seconds=None):
        command = tuple(argv)
        self.run_calls.append(command)
        if command[:4] == ("systemctl", "show", "--property=LoadState", "--value"):
            unit = command[-1]
            state = "loaded\n" if unit in {"firewalld.service", "loha.service"} else "not-found\n"
            return subprocess.CompletedProcess(argv, 0, stdout=state, stderr="")
        if command == ("systemctl", "list-unit-files"):
            return subprocess.CompletedProcess(argv, 0, stdout="loha.service enabled\n", stderr="")
        if len(command) >= 2 and command[0] == "systemctl" and command[1] in {"is-active", "is-enabled"}:
            unit = command[-1]
            stem = unit[:-8] if unit.endswith(".service") else unit
            name = f"{stem}.service"
            state_set = self.active_units if command[1] == "is-active" else self.enabled_units
            return subprocess.CompletedProcess(argv, 0 if name in state_set else 3, stdout="", stderr="")
        if command == ("systemctl", "stop", "loha.service"):
            self.active_units.discard("loha.service")
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        if command == ("systemctl", "disable", "loha.service"):
            self.enabled_units.discard("loha.service")
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        if command == ("systemctl", "daemon-reload"):
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        if command == ("nft", "--version"):
            return subprocess.CompletedProcess(argv, 0, stdout="nftables v1.0.8", stderr="")
        if command == ("nft", "-c", "-f", "-"):
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        if command == ("nft", "list", "table", "ip", "loha_port_forwarder"):
            if self.live_ruleset:
                return subprocess.CompletedProcess(argv, 0, stdout=self.live_ruleset, stderr="")
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="No such file or directory")
        if command == ("nft", "destroy", "table", "ip", "loha_port_forwarder"):
            self.live_ruleset = ""
            self.live_nft_document = ""
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        if applies_sysctl(command) or command == ("sysctl", "-w", "net.ipv4.ip_forward=1"):
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        if command[:5] == ("ip", "-j", "-4", "addr", "show"):
            return subprocess.CompletedProcess(argv, 0, stdout="[]", stderr="")
        if command[:6] == ("ip", "-j", "-d", "link", "show", "dev"):
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps([{"ifname": command[6]}]), stderr="")
        service_result = service_action_result(self, argv)
        if service_result is not None:
            return service_result
        reply = FakeNftProbe().answer(argv, input_text)
        if reply is not None:
            return reply
        raise AssertionError(f"unexpected command in smoke adapter: {argv!r}")

    def default_ipv4_ifaces(self):
        return ("eth0",)

    def list_interfaces(self):
        return ("lo", "eth0", "eth1")

    def global_ipv4s(self, interface: str):
        return {"eth0": ("203.0.113.10",)}.get(interface, ())

    def ipv4_networks(self, interface: str):
        return {"eth1": ("192.168.10.0/24",)}.get(interface, ())

    def nft_apply(self, ruleset: str, *, check_only: bool = False) -> None:
        if not check_only:
            if ruleset.strip() == "destroy table ip loha_port_forwarder":
                self.live_ruleset = ""
                self.live_nft_document = ""
            else:
                self.live_ruleset = ruleset

    def nft_table_presence(self, family: str, table: str):
        return bool(self.live_ruleset)



    def nft_apply_with_evidence(self, ruleset: str, *, timeout_seconds: float = 30.0) -> str:
        self.nft_apply(ruleset)
        self.live_nft_document = simulate_nft_listing_from_desired(self.paths)
        self.live_ruleset = (
            "table ip loha_port_forwarder {\n"
            "    map dnat_rules { }\n"
            "    chain port_forwarding {\n"
            "        meta l4proto tcp dnat ip addr . port to meta l4proto . th dport map @dnat_rules\n"
            "        meta l4proto udp dnat ip addr . port to meta l4proto . th dport map @dnat_rules\n"
            "    }\n"
            "}\n"
        )
        return "fake native nft echo\n"

    def nft_table_listing(
        self,
        family: str,
        table: str,
        *,
        timeout_seconds: float = 10.0,
    ):
        if not self.live_nft_document:
            return None
        return self.live_nft_document

    def systemctl(self, action: str, unit: str = "") -> None:
        unit_name = unit if unit.endswith(".service") else f"{unit}.service"
        self.systemctl_calls.append((action, unit_name))
        if action == "enable":
            self.enabled_units.add(unit_name)
            return
        if action == "reload-or-restart":
            self.active_units.add(unit_name)
            return
        if action == "daemon-reload":
            return
        raise AssertionError(f"unexpected systemctl action in smoke adapter: {action} {unit}")

    def scan_listeners(self):
        return set()

    proc_sys = MappingProxyType({
        "net.ipv4.ip_forward": "1",
        "net.ipv4.conf.default.rp_filter": "0",
        "net.ipv4.conf.all.rp_filter": "0",
        "net.ipv4.conf.eth0.rp_filter": "0",
        "net.ipv4.conf.eth1.rp_filter": "0",
        "net.netfilter.nf_conntrack_max": "262144",
        "net.netfilter.nf_conntrack_buckets": "2048",
    })

    def read_sysctl_value(self, key: str, *, timeout_seconds=None) -> str:
        values = {
            "net.ipv4.ip_forward": "1",
            "net.netfilter.nf_conntrack_max": "262144",
            "net.netfilter.nf_conntrack_buckets": "2048",
            "net.netfilter.nf_conntrack_count": "0",
            "net.ipv6.conf.all.forwarding": "0",
        }
        if key in values:
            return values[key]
        raise AssertionError(f"unexpected sysctl read in smoke adapter: {key!r}")
