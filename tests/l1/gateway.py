"""A LOHA gateway between a WAN bridge and a LAN bridge, for the L1 dataplane tests.

client --WAN bridge-- LOHA --LAN bridge-- backend; more hosts join either bridge.
The rendered LOHA table is loaded into the LOHA namespace; other tables stand in
for third-party software sharing the host. Runtime runs LOHA's own loader and
status query against that namespace instead.
"""

import json
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import loha
from harness import WAIT, Topology
from loha.config import effective_config, normalize_mapping, render_canonical_text
from loha.constants import LOHA_NFT_TABLE_NAME
from loha.control_tx import build_desired_snapshot_from_texts, commit_desired_state, inspect_control_plane_status, read_desired_state
from loha.doctor_runtime import SystemdState, control_plane_doctor_results, nft_runtime_doctor_results
from loha.loader import LoaderService
from loha.locks import control_lock
from loha.models import Paths, RenderContext
from loha.render import render_ruleset
from loha.runtime_binding import missing_listen_ips
from loha.rules import parse_rules_text
from loha.system import SubprocessSystemAdapter
from loha.system_features import build_sysctl_policy, parse_sysctl_text, sysctl_key_to_runtime_name

LISTEN_IP, CLIENT_IP, WAN_HOST_IP, OTHER_WAN_HOST_IP = "198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4"
SECOND_LISTEN_IP = "198.51.100.6"
LAN_GATEWAY, BACKEND_IP, LAN_HOST_IP, LAN_GATEWAY_ALIAS = "192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.5"
LAN_NETS = "192.0.2.0/24"
SECOND_LAN_NET, SECOND_LAN_GATEWAY, SECOND_LAN_HOST_IP = "203.0.113.0/24", "203.0.113.1", "203.0.113.2"
# Documentation addresses (RFC 3849): the external segment and the internal one. The manual's
# IPv6 host firewall example names BACKEND_IP6, so the tests can load it as written.
WAN_GATEWAY6, CLIENT_IP6, WAN_HOST_IP6 = "2001:db8:ffff::1", "2001:db8:ffff::2", "2001:db8:ffff::3"
LAN_GATEWAY6, BACKEND_IP6, LAN_HOST_IP6 = "2001:db8:1::1", "2001:db8:1::10", "2001:db8:1::11"
MANUAL = Path(__file__).resolve().parents[2] / "MANUAL.md"
# What the loader puts in front of the table when the table already exists.
TABLE_RESET = (f"delete table ip {LOHA_NFT_TABLE_NAME}",)


# Runs in the LOHA namespace: `loha reload --drop-connections` as the command
# and the loader do it, with the loader called where the command has systemd
# reload; argv: src dir, tests/l1 dir, state dir, LOHA namespace, the
# configuration and rules as JSON.
DROP_RELOAD = """\
import json, sys
sys.path[:0] = sys.argv[1:3]
from pathlib import Path
from gateway import NamespaceAdapter, OwnPaths, commit_saved
from loha import conntrack_revoke
from loha.control_tx import saved_texts
from loha.exceptions import ConnectionsError
from loha.loader import LoaderService
from loha.locks import control_lock
base, netns, (config_text, rules_text) = Path(sys.argv[3]), sys.argv[4], json.loads(sys.argv[5])
paths = OwnPaths(etc_dir=base / "etc", run_dir=base / "run")
commit_saved(paths, config_text=config_text, rules_text=rules_text, source="l1", reason="l1", capture_history=False)
with control_lock(paths) as lock:
    request_id = conntrack_revoke.request_drop(lock, saved_texts(lock))
try:
    LoaderService(paths, NamespaceAdapter(netns, paths)).reconcile()
except ConnectionsError:
    pass
with control_lock(paths) as lock:
    outcome = conntrack_revoke.take_drop_request(lock, request_id).outcome
if outcome["code"] is None:
    result = dict(outcome["connections"], ok=True, committed=True)
else:
    result = dict(ok=False, code=outcome["code"], details=outcome["details"], committed=outcome["details"]["committed"])
print(json.dumps(result))
"""


# The two ways the loader hands nft a table to commit.
COMMIT = (["nft", "-f", "-"], ["nft", "--echo", "-f", "-"])

# Runs one reconcile in its own process and holds it just before or just after
# nft commits the table, until the test kills it; argv: src dir, tests/l1 dir,
# state dir, LOHA namespace, "before" or "after".
RECONCILE_UNTIL_KILLED = """\
import sys
sys.path[:0] = sys.argv[1:3]
from pathlib import Path
from gateway import COMMIT, NamespaceAdapter, OwnPaths
from loha.loader import LoaderService
base, netns, moment = Path(sys.argv[3]), sys.argv[4], sys.argv[5]
def hold(at):
    if at == moment:
        print(at, flush=True)
        sys.stdin.read()
        sys.exit("not killed")
class Holding(NamespaceAdapter):
    def run(self, argv, **kwargs):
        if list(argv) not in COMMIT:
            return super().run(argv, **kwargs)
        hold("before")
        result = super().run(argv, **kwargs)
        hold("after")
        return result
paths = OwnPaths(etc_dir=base / "etc", run_dir=base / "run")
LoaderService(paths, Holding(netns, paths)).reconcile()
sys.exit("the reconcile never reached the commit")
"""


def commit_saved(paths: Paths, **fields):
    """Save a pair as a management command does, in its own hold of the control lock."""
    with control_lock(paths) as lock:
        return commit_desired_state(lock, **fields)


def read_saved_state(paths: Paths):
    with control_lock(paths) as lock:
        return read_desired_state(lock)


def manual_example(heading: str) -> str:
    """The first code block in the English manual's section of that heading, exactly as shown."""
    section = MANUAL.read_text(encoding="utf-8").partition(f"\n### {heading}\n")[2].partition("\n### ")[0]
    blocks = section.split("\n```\n")
    if len(blocks) < 3:
        raise ValueError(f"no code block under the manual heading {heading!r}")
    return blocks[1] + "\n"


def rules(*ports: str) -> str:
    """A rules file declaring the backend, with the given PORT lines."""
    return f"BACKEND\tVM_BACKEND\t{BACKEND_IP}\n" + "".join(f"PORT\t{port}\n" for port in ports)


def dnat_chain(hook: str, priority: int, rule: str) -> str:
    """A nat chain for another software's table."""
    return f"    chain c {{\n        type nat hook {hook} priority {priority}; policy accept;\n        {rule}\n    }}"


class Gateway:
    def __init__(self, test: unittest.TestCase) -> None:
        topology = self.topology = Topology(test)
        self.client, self.loha, self.backend = (topology.netns(role) for role in ("client", "loha", "backend"))
        topology.make_router(self.loha)
        self.wan_if = topology.bridge(self.loha, LISTEN_IP + "/24")
        self.lan_if = topology.bridge(self.loha, LAN_GATEWAY + "/24")
        # Each host's own end of its link, by namespace.
        self.links: dict[str, str] = {}
        self._join(self.client, CLIENT_IP, self.wan_if, LISTEN_IP)
        self._join(self.backend, BACKEND_IP, self.lan_if, LAN_GATEWAY)

    def _join(self, netns: str, address: str, bridge: str, gateway: str) -> None:
        port, self.links[netns] = self.topology.link(self.loha, None, netns, address + "/24")
        self.topology.ip(self.loha, "link", "set", port, "master", bridge)
        self.topology.ip(netns, "route", "add", "default", "via", gateway)

    def second_lan_host(self, role: str) -> tuple[str, str]:
        """A host in a second LAN segment on its own bridge; returns (bridge, netns)."""
        bridge = self.topology.bridge(self.loha, SECOND_LAN_GATEWAY + "/24")
        netns = self.topology.netns(role)
        self._join(netns, SECOND_LAN_HOST_IP, bridge, SECOND_LAN_GATEWAY)
        return bridge, netns

    def unmanaged_host(self, role: str, gateway: str, address: str) -> str:
        """A host on its own bridge, which no LOHA setting names."""
        bridge = self.topology.bridge(self.loha, gateway + "/24")
        netns = self.topology.netns(role)
        self._join(netns, address, bridge, gateway)
        return netns

    def lan_host(self, role: str = "lanhost") -> str:
        netns = self.topology.netns(role)
        self._join(netns, LAN_HOST_IP, self.lan_if, LAN_GATEWAY)
        return netns

    def wan_host(self, role: str = "wanhost", address: str = WAN_HOST_IP) -> str:
        netns = self.topology.netns(role)
        self._join(netns, address, self.wan_if, LISTEN_IP)
        return netns

    def enable_ipv6(self) -> None:
        """IPv6 forwarding in LOHA's namespace, and IPv6 addresses on both bridges, the client and the backend.

        The IPv4 setup is left as it is. LOHA's table never matches IPv6, so what reaches a host
        over IPv6 is up to the host firewall alone."""
        self.topology.sysctl(self.loha, {"conf/all/forwarding": "1"}, family="ipv6")
        for bridge, address in ((self.wan_if, WAN_GATEWAY6), (self.lan_if, LAN_GATEWAY6)):
            # nodad: duplicate address detection would hold the address back for a second or more.
            self.topology.ip(self.loha, "addr", "add", address + "/64", "dev", bridge, "nodad")
            # Neighbor discovery is multicast. With snooping on and no MLD querier, what the bridge
            # forwards depends on which membership reports it happened to see; flooding does not.
            self.topology.ip(self.loha, "link", "set", "dev", bridge, "type", "bridge", "mcast_snooping", "0")
        self.add_ipv6(self.client, CLIENT_IP6, WAN_GATEWAY6)
        self.add_ipv6(self.backend, BACKEND_IP6, LAN_GATEWAY6)

    def add_ipv6(self, netns: str, address: str, gateway: str) -> None:
        """An IPv6 address and default route for a host already joined to a bridge."""
        self.topology.ip(netns, "addr", "add", address + "/64", "dev", self.links[netns], "nodad")
        self.topology.ip(netns, "-6", "route", "add", "default", "via", gateway)

    def add_listen_ip(self) -> None:
        """A second external address for LISTEN_IPS."""
        self.topology.ip(self.loha, "addr", "add", SECOND_LISTEN_IP + "/24", "dev", self.wan_if)

    def add_lan_alias(self) -> None:
        """A second LAN address on the gateway, after the primary one masquerade picks."""
        self.topology.ip(self.loha, "addr", "add", LAN_GATEWAY_ALIAS + "/24", "dev", self.lan_if)

    def settings(self, **config) -> dict:
        """This gateway's loha.conf values, with the given ones changed."""
        values = {
            "EXTERNAL_IFS": self.wan_if,
            "LISTEN_IPS": LISTEN_IP, "DEFAULT_SNAT_IP": LISTEN_IP,
            "LAN_IFS": self.lan_if, "LAN_NETS": LAN_NETS,
        }
        values.update(config)
        return values

    def _ruleset(self, rules_text: str, *, reload: bool = True, **config) -> str:
        # Same derivation as render_desired, which the loader renders with.
        context = RenderContext(effective_config(normalize_mapping(self.settings(**config))), parse_rules_text(rules_text))
        return render_ruleset(context, table_reset_commands=TABLE_RESET if reload else ()).full_ruleset

    def load(self, rules_text: str, *, reload: bool = False, inject: str = "", **config) -> None:
        """Load the rendered table; with reload, replace it in one transaction as the loader does.

        A first load flushes the namespace's whole ruleset, third-party tables included."""
        if not reload:
            self.topology.load_ruleset(self.loha, self._ruleset(rules_text, reload=False, **config))
            return
        self.topology.apply_ruleset(self.loha, self._ruleset(rules_text, **config) + inject)

    def drop_reload(self, rules_text: str, *, without_net_admin: bool = False, **config) -> dict:
        """Save and reload as `loha reload --drop-connections` does; the JSON outcome of the sequence."""
        state = tempfile.TemporaryDirectory()
        self.topology.test.addCleanup(state.cleanup)
        saved = [render_canonical_text(normalize_mapping(self.settings(**config))), rules_text]
        # Root without CAP_NET_ADMIN: ctnetlink refuses the probe with EPERM.
        prefix = ["setpriv", "--inh-caps=-net_admin", "--bounding-set=-net_admin"] if without_net_admin else []
        completed = subprocess.run(
            ["ip", "netns", "exec", self.loha, *prefix, sys.executable, "-I", "-c", DROP_RELOAD,
             str(Path(loha.__file__).parents[1]), str(Path(__file__).parent), state.name, self.loha, json.dumps(saved)],
            capture_output=True, text=True, timeout=60,
        )
        self.topology.test.assertEqual(completed.returncode, 0, completed.stderr)
        return json.loads(completed.stdout)

    def third_party(self, name: str, body: str) -> None:
        """Add (or replace) another software's table next to LOHA's."""
        # Declaring an empty table first lets the delete succeed whether or not it exists.
        self.topology.apply_ruleset(self.loha, f"table ip {name} {{}}\ndelete table ip {name}\ntable ip {name} {{\n{body}\n}}\n")


class Runtime:
    """LOHA's loader and status query run against a Gateway's LOHA namespace.

    Real: nft and the table in the namespace, the kernel's forwarding, and the
    probe connections. Answered here instead: systemctl, which reports the service
    active, and every sysctl except the namespace's own ip_forward. The installed
    commands cannot run in a test namespace: they read /etc/loha, act through the
    installed loha.service, and write the host's sysctl files. So the loader and the
    status query get a temporary state directory and NamespaceAdapter. Every call
    into LOHA's internals for these cases is in this class.
    """

    def __init__(self, gateway: Gateway, rules_text: str, *, adapter_type: type | None = None, **config) -> None:
        """``adapter_type``, a NamespaceAdapter subclass, stands in for a system that lacks something."""
        self.gateway = gateway
        temporary = tempfile.TemporaryDirectory()
        gateway.topology.test.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.paths = OwnPaths(etc_dir=self.base / "etc", run_dir=self.base / "run")
        self.adapter = (adapter_type or NamespaceAdapter)(gateway.loha, self.paths)
        self.save(rules_text, **config)

    def save(self, rules_text: str, **config) -> None:
        """Save a configuration and rules as a management command does; nothing is applied."""
        commit_saved(
            self.paths,
            config_text=render_canonical_text(normalize_mapping(self.gateway.settings(**config))),
            rules_text=rules_text,
            source="l1",
            reason="l1",
            capture_history=False,
        )

    def reconcile(self) -> None:
        """What the service runs on start and reload: apply the saved state, or raise."""
        LoaderService(self.paths, self.adapter).reconcile()

    def sync_status(self) -> str:
        """The sync_status the status query reports, "synced" when the live table matches."""
        return inspect_control_plane_status(self.paths, adapter=self.adapter).sync_status

    def sync_reason(self) -> str:
        """Why the status query reports the runtime unsynced; empty when synced."""
        return inspect_control_plane_status(self.paths, adapter=self.adapter).sync_reason

    def table_doctor(self, service_active: bool | None) -> dict:
        """Doctor's table presence and sync checks, by result id; the service state as given (None: no answer)."""
        systemd = SystemdState(manager_available=True, unit_exists=True, service_active=service_active)
        results = nft_runtime_doctor_results(self.paths, self.adapter, systemd_state=systemd)
        results += control_plane_doctor_results(self.paths, adapter=self.adapter)
        return {result.summary_key: result for result in results}

    def listen_local_check(self) -> bool | None:
        """Whether the loaded table maps a listen address only while it is on this host, as the status query reports."""
        return inspect_control_plane_status(self.paths, adapter=self.adapter).listen_local_check

    def missing_listen_ips(self) -> tuple[str, ...] | None:
        """The listen addresses that reload, start and doctor warn are not on this host yet."""
        config = read_saved_state(self.paths).config.as_dict()
        return missing_listen_ips(config, self.adapter, self.listen_local_check())[0]

    def reconcile_killed(self, moment: str) -> None:
        """Start a reconcile in another process and SIGKILL it just before or after the nft commit."""
        test = self.gateway.topology.test
        process = self.gateway.topology.spawn([
            sys.executable, "-I", "-c", RECONCILE_UNTIL_KILLED,
            str(Path(loha.__file__).parents[1]), str(Path(__file__).parent),
            str(self.base), self.gateway.loha, moment,
        ])
        reached = process.stdout.readline().strip()
        process.kill()
        _, stderr = process.communicate(timeout=WAIT + 10)
        test.assertEqual(moment, reached, stderr)
        test.assertEqual(-signal.SIGKILL, process.returncode, stderr)


class OwnPaths(Paths):
    """Paths whose sysctl and modprobe files stay in the temporary directory."""

    @property
    def forwarding_sysctl(self):
        return self.etc_dir / "forwarding.conf"

    @property
    def conntrack_sysctl(self):
        return self.etc_dir / "conntrack.conf"

    @property
    def conntrack_modprobe(self):
        return self.etc_dir / "modprobe.conf"


class NamespaceAdapter(SubprocessSystemAdapter):
    """Real nft and ip inside one namespace; systemd and sysctl answered here."""

    def __init__(self, netns, paths):
        self.netns = netns
        self.paths = paths
        self.sysctl = {"net.netfilter.nf_conntrack_max": "262144", "net.netfilter.nf_conntrack_count": "0"}

    def command_exists(self, name):
        return True

    def run(self, argv, *, input_text="", check=True, timeout_seconds=None):
        argv = list(argv)
        if argv[0] in ("nft", "ip", "ss"):
            return super().run(
                ["ip", "netns", "exec", self.netns, *argv],
                input_text=input_text,
                check=check,
                timeout_seconds=timeout_seconds,
            )
        if argv[0] == "systemctl":
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[:2] in (["sysctl", "-n"], ["sysctl", "-w"]) and argv[2].startswith("net.ipv4.ip_forward"):
            # Forwarding is per namespace, so this one is the real kernel value.
            return super().run(
                ["ip", "netns", "exec", self.netns, *argv],
                check=check,
                timeout_seconds=timeout_seconds,
            )
        if argv[:2] == ["sysctl", "-p"] and len(argv) == 3:
            # One of LOHA's own files, which never sets ip_forward.
            self.sysctl.update(parse_sysctl_text(Path(argv[2]).read_text(encoding="utf-8")))
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv == ["sysctl", "-e", "--system"]:
            # Only what LOHA's files set; the loader turns forwarding on itself.
            # The loader runs this while it holds the control lock, so read without it.
            desired = build_desired_snapshot_from_texts(
                self.paths.loha_conf.read_text(encoding="utf-8"), self.paths.rules_conf.read_text(encoding="utf-8")
            )
            self.sysctl.update(
                (sysctl_key_to_runtime_name(target.key), target.value)
                for target in build_sysctl_policy(desired.config).file_payloads
            )
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[:2] == ["sysctl", "-w"] and len(argv) == 3:
            key, value = argv[2].split("=", 1)
            self.sysctl[key] = value
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[:2] == ["sysctl", "-n"]:
            return subprocess.CompletedProcess(argv, 0, self.sysctl.get(argv[2], "0") + "\n", "")
        raise AssertionError(f"unexpected command in the L1 loader test: {argv}")
