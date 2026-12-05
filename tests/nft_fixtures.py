"""Canonical fake nft table documents shared by runtime adapters, and the fake host they run on."""

import json
import tempfile
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType

from loha.system import SubprocessSystemAdapter, SystemAdapter


class UnexpectedSystemAccess(BaseException):
    """A BaseException, so the product's ``except Exception`` handlers cannot swallow it."""


_PROC_SYS = Path("/proc/sys")
_PVE = Path("/etc/pve")


class FakeHostFiles:
    """The host files a system adapter double shows, so no test result depends on the host's.

    A path under the test run's temporary directory belongs to the test and is
    used for real.  Under /proc/sys only the dotted keys in ``proc_sys`` exist,
    and a directory holds the next part of each key below it.  The fake host is
    not a Proxmox VE node, so it has no /etc/pve, and it has no sysctl
    configuration files; any other host path is refused.
    """

    proc_sys: Mapping[str, str] = MappingProxyType({})

    def observe_optional_text(self, path):
        if _test_owned(path):
            return SubprocessSystemAdapter.observe_optional_text(self, path)
        value = self.proc_sys.get(".".join(_proc_sys_parts(path)))
        return ("", "", True) if value is None else (value + "\n", "", False)

    def read_text_stable_with_identity(self, path, **kwargs):
        _require_test_owned(path)
        return SystemAdapter.read_text_stable_with_identity(self, path, **kwargs)

    def subdirectory_names(self, path):
        if _test_owned(path):
            return SubprocessSystemAdapter.subdirectory_names(self, path)
        parts = list(_proc_sys_parts(path))
        keys = [key.split(".") for key in self.proc_sys]
        return tuple(dict.fromkeys(key[len(parts)] for key in keys if len(key) > len(parts) + 1 and key[: len(parts)] == parts))

    def expand_config_locations(self, locations):
        return SubprocessSystemAdapter.expand_config_locations(self, [path for path in locations if _test_owned(path)])

    def read_text(self, path):
        if not _absent_from_fake_host(path):
            return SubprocessSystemAdapter.read_text(self, path)
        raise FileNotFoundError(f"the fake host has no {path}")

    def path_exists(self, path):
        return not _absent_from_fake_host(path) and SubprocessSystemAdapter.path_exists(self, path)

    def is_directory(self, path):
        return not _absent_from_fake_host(path) and SubprocessSystemAdapter.is_directory(self, path)


class FakeHostFilesAdapter(FakeHostFiles, SystemAdapter):
    """An adapter that only reads files, from the fake host."""


def _test_owned(path):
    return Path(path).is_relative_to(tempfile.gettempdir())


def _require_test_owned(path):
    if not _test_owned(path):
        raise UnexpectedSystemAccess(f"the fake host has no {path}")


def _absent_from_fake_host(path):
    """True for a host path the fake host lacks; a test path is False, any other host path is refused."""
    if _test_owned(path):
        return False
    if not path.is_relative_to(_PVE):
        raise UnexpectedSystemAccess(f"the fake host has no {path}")
    return True


def _proc_sys_parts(path):
    if not path.is_relative_to(_PROC_SYS):
        raise UnexpectedSystemAccess(f"the fake host has no {path}")
    return path.relative_to(_PROC_SYS).parts


class LocalRoutesFromInterfaces:
    """The local routing table of a fake host: loopback and every interface's addresses.

    A fake that changes which addresses an interface has changes this too.
    """

    def local_ipv4_networks(self):
        return ("127.0.0.0/8", *(address for name in self.list_interfaces() for address in self.global_ipv4s(name)))


_FAMILY = "ip"
_TABLE = "loha_port_forwarder"


def foreign_forward_accept_rule(*, handle: int) -> dict[str, object]:
    """Return the canonical foreign accept rule used to simulate live drift."""
    return {
        "rule": {
            "family": _FAMILY,
            "table": _TABLE,
            "chain": "forward",
            "handle": handle,
            "expr": [{"accept": None}],
        }
    }


def nft_table_document(*, extra_rule: bool = False) -> str:
    records = [
        {"table": {"family": _FAMILY, "name": _TABLE, "handle": 1}},
        {
            "chain": {
                "family": _FAMILY,
                "table": _TABLE,
                "name": "forward",
                "handle": 2,
                "type": "filter",
                "hook": "forward",
                "prio": -5,
                "policy": "accept",
            }
        },
        {
            "rule": {
                "family": _FAMILY,
                "table": _TABLE,
                "chain": "forward",
                "handle": 3,
                "expr": [{"drop": None}],
            }
        },
    ]
    if extra_rule:
        records.append(foreign_forward_accept_rule(handle=4))
    return json.dumps(
        {
            "nftables": [
                {"metainfo": {"version": "1.1.3", "release_name": "fake", "json_schema_version": 1}},
                *records,
            ]
        }
    )




def simulate_nft_listing_from_desired(paths) -> str:
    """Model a successful fake apply by listing the rendered table structure.

    Its rules list no expressions; the judgement compares only their number.
    """

    from loha.render import render_desired
    from saved_state import saved_state_under_held_lock

    # The loader calls this while it holds the control lock, so read without it.
    snapshot = saved_state_under_held_lock(paths)
    # The structure lists no rule expressions, so the local-address check does not change it.
    return render_desired(snapshot, listen_local_check=True).expected_nft_structure


def with_rule_expressions(document: str, expressions: list, *, chain: str = "forward") -> str:
    """The listing with the first rule of ``chain`` listing ``expressions``.

    The rendered document carries no rule expressions; a live listing does, and
    its drift hash covers them.
    """
    payload = json.loads(document)
    rule = next(record["rule"] for record in payload["nftables"] if record.get("rule", {}).get("chain") == chain)
    rule["expr"] = expressions
    return json.dumps(payload)


class FakeNftProbe:
    """Answers the capability probe's commands.

    ``refuse`` makes nft reject any script containing that text, the way a
    system without one capability rejects it; ``leftovers`` are probe tables
    a killed probe left behind. It also answers doctor's read of the whole
    ruleset: ``ruleset`` holds the other tables' records (none by default).
    """

    def __init__(self, *, nft_version="nftables v1.1.3 (Commodore Bullmoose #4)",
                 systemd_version="systemd 257 (257.9-1~deb13u1)", refuse=None, leftovers=(), ruleset=()):
        import re

        self._table = re.compile(r"^table ip (\S+) \{", re.MULTILINE)
        self.nft_version = nft_version
        self.systemd_version = systemd_version
        self.refuse = refuse
        self.tables = set(leftovers)
        self.ruleset = list(ruleset)
        self.loaded = []
        self.deleted = []

    def answer(self, argv, input_text=""):
        """The probe command's result, or None for any other command."""
        import subprocess

        argv = list(argv)

        def done(stdout="", code=0, stderr=""):
            return subprocess.CompletedProcess(argv, code, stdout=stdout, stderr=stderr)

        if argv == ["nft", "--version"]:
            return done(self.nft_version + "\n")
        if argv == ["systemctl", "--version"]:
            return done(self.systemd_version + "\nfeatures\n")
        if argv == ["nft", "list", "tables", "ip"]:
            return done("".join(f"table ip {name}\n" for name in sorted(self.tables)))
        if argv == ["nft", "-f", "-"] and self._table.search(input_text or ""):
            name = self._table.search(input_text).group(1)
            if not name.startswith("loha_probe_"):
                return None
            if self.refuse and self.refuse in input_text:
                return done(code=1, stderr="Error: Could not process rule: No such file or directory")
            self.tables.add(name)
            self.loaded.append(input_text)
            return done()
        if argv == ["nft", "--json", "list", "ruleset"]:
            return done(json.dumps({"nftables": [{"metainfo": {"json_schema_version": 1}}, *self.ruleset]}))
        if argv[:4] == ["nft", "--json", "list", "table"] and argv[5].startswith("loha_probe_"):
            return done(json.dumps({"nftables": [
                {"metainfo": {"version": "1.1.3", "release_name": "fake", "json_schema_version": 1}},
                {"table": {"family": "ip", "name": argv[5], "handle": 1}},
            ]}))
        if argv[:3] == ["nft", "delete", "table"] and argv[4].startswith("loha_probe_"):
            self.tables.discard(argv[4])
            self.deleted.append(argv[4])
            return done()
        return None

