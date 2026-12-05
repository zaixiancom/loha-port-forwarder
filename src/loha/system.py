import contextlib
import json
import math
import os
import stat
import shutil
import subprocess
from ipaddress import IPv4Address, IPv4Interface, IPv6Address
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .exceptions import ApplyError, CommandTimeoutError
from .input_parsing import is_ascii_digits
from .locks import holds_control_lock


# How long any command LOHA runs may take unless its caller sets a limit. A
# hung command (a sysctl or ip waiting in the kernel, a stuck systemctl) is
# killed and fails the operation, which releases the control lock with it,
# instead of holding the lock, and every command waiting for it, indefinitely.
COMMAND_TIMEOUT_SECONDS = 30.0
# Only systemctl start, stop, reload and reload-or-restart wait without a limit
# of their own: they wait for the loader, which the unit's start and stop
# limits bound.
# They never run under the control lock, which the loader takes itself.
UNBOUNDED = math.inf
# How long to wait for a killed command to exit.  One waiting in the kernel
# uninterruptibly exits only when that wait ends, so it is left behind.
_KILL_WAIT_SECONDS = 1.0
STATUS_OBSERVATION_TIMEOUT_SECONDS = 10.0
# How long a change to the nft ruleset may take: applying, checking, or
# removing LOHA's table.
NFT_APPLY_TIMEOUT_SECONDS = 30.0

# What running a command through SystemAdapter.run raises: a command that cannot be
# started (OSError), one that times out or prints output that cannot be decoded
# (ApplyError, CommandTimeoutError for the timeout). With check=False a command that
# runs and fails returns its status; with check=True, the default, it raises
# CalledProcessError, a SubprocessError.
COMMAND_ERRORS = (ApplyError, OSError, subprocess.SubprocessError)


def parse_ip_json(stdout: str) -> List[Dict[str, Any]]:
    """The objects of an ``ip -j`` listing.

    A failed ``ip`` prints nothing on stdout, which reads as no objects, as it
    did when the text output was split. Output that is not a JSON list raises
    ApplyError rather than being taken for an empty listing.
    """
    if not stdout.strip():
        return []
    try:
        document = json.loads(stdout)
    except ValueError as exc:
        raise ApplyError(f"unexpected output from ip -j: {exc}") from exc
    if not isinstance(document, list):
        raise ApplyError("unexpected output from ip -j: not a JSON list")
    return [item for item in document if isinstance(item, dict)]


def ipv4_addr_info(stdout: str) -> List[Dict[str, Any]]:
    """The address entries of an ``ip -j -4 addr show`` listing.

    Older iproute2 versions list ``{}`` for a link that has no matching
    address; it has no ``addr_info`` and adds nothing.
    """
    return [
        entry
        for link in parse_ip_json(stdout)
        for entry in link.get("addr_info", [])
        if isinstance(entry, dict) and isinstance(entry.get("local"), str)
    ]


def ipv4_interface_text(entry: Dict[str, Any]) -> str:
    """An ``ip -j`` address entry as address/prefix.

    On a point-to-point link the prefix length belongs to the peer
    ("address"), not to this host's own address ("local"), so such an
    address stands alone, as /32.
    """
    peer = entry.get("address", entry["local"]) != entry["local"]
    return f"{entry['local']}/{32 if peer else entry.get('prefixlen', 32)}"


LISTEN_ANY = "0.0.0.0"


def listener_ipv4(text: str) -> Optional[str]:
    """The IPv4 address a socket in ``ss`` output receives on: LISTEN_ANY for all, None for none.

    ``ss`` writes an IPv4 wildcard as ``0.0.0.0``, an IPv6 one that also takes
    IPv4 (IPV6_V6ONLY off) as ``*``, and an IPv6-only one as ``[::]``; when the
    kernel does not report IPV6_V6ONLY it writes ``*``. Older versions write
    IPv6 addresses without brackets, ``::`` for either wildcard. A ``%device``
    suffix only narrows where the socket receives, so it is dropped. Anything
    unrecognized counts as every address: overreporting a conflict is safer
    than missing one.
    """
    if text.startswith("[") and "]" in text:
        # ss writes the suffix after the brackets (``[::1]%lo``); one inside them is cut too.
        ipv6 = text[1:text.index("]")].split("%", 1)[0]
    else:
        text = text.split("%", 1)[0]
        if text in (LISTEN_ANY, "*", "::"):
            return LISTEN_ANY
        if ":" not in text:
            try:
                return str(IPv4Address(text))
            except ValueError:
                return LISTEN_ANY
        ipv6 = text
    try:
        mapped = IPv6Address(ipv6).ipv4_mapped
    except ValueError:
        return LISTEN_ANY
    # LOHA maps IPv4 only, so a socket that cannot receive IPv4 is never shadowed.
    return None if mapped is None else str(mapped)


def nft_table_missing(detail: str) -> bool:
    detail = detail.casefold()
    return "no such file or directory" in detail or (
        "table" in detail and any(marker in detail for marker in ("does not exist", "not found"))
    )


# These reads cover sysctl and modprobe files and /proc values, all a few
# kilobytes at most. Some sit in directories another user's group may be able
# to write, such as /usr/local/lib/sysctl.d, so a planted huge file must not
# exhaust memory: past this length a file counts as unreadable.
SYSTEM_FILE_MAX_CHARS = 1 << 20


class SystemAdapter:
    def command_exists(self, name: str) -> bool:
        raise NotImplementedError

    def run(
        self,
        argv: Sequence[str],
        *,
        input_text: str = "",
        check: bool = True,
        timeout_seconds: Optional[float] = None,
    ) -> subprocess.CompletedProcess[str]:
        """Run ``argv``; it is killed after ``timeout_seconds``, or COMMAND_TIMEOUT_SECONDS when None.

        A command that runs past its limit raises CommandTimeoutError.
        UNBOUNDED waits for it however long it takes, and is refused while
        this process holds the control lock.
        """
        raise NotImplementedError

    def default_ipv4_ifaces(self) -> Tuple[str, ...]:
        raise NotImplementedError

    def list_interfaces(self) -> Tuple[str, ...]:
        raise NotImplementedError

    def global_ipv4s(self, interface: str) -> Tuple[str, ...]:
        raise NotImplementedError

    def local_ipv4_networks(self) -> Tuple[str, ...]:
        raise NotImplementedError

    def ipv4_networks(self, interface: str) -> Tuple[str, ...]:
        raise NotImplementedError

    def nft_apply(self, ruleset: str, *, check_only: bool = False) -> None:
        raise NotImplementedError

    def nft_apply_with_evidence(
        self,
        ruleset: str,
        *,
        timeout_seconds: float = NFT_APPLY_TIMEOUT_SECONDS,
    ) -> str:
        raise NotImplementedError

    def nft_table_listing(
        self,
        family: str,
        table: str,
        *,
        timeout_seconds: float = 10.0,
    ) -> Optional[str]:
        raise NotImplementedError

    def scan_listeners(self) -> Optional[Set[Tuple[str, int, str]]]:
        raise NotImplementedError

    def read_text(self, path: Path) -> str:
        raise NotImplementedError

    def path_exists(self, path: Path) -> bool:
        raise NotImplementedError

    def is_directory(self, path: Path) -> bool:
        raise NotImplementedError

    def read_text_stable_with_identity(
        self, path: Path, *, max_chars: Optional[int] = None
    ) -> Tuple[str, Tuple[int, int]]:
        """Read a regular file and return the identity of the opened descriptor.

        With max_chars, a longer file raises OSError after reading one
        character past the limit, however large it is or grows.
        """
        if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_NONBLOCK"):
            raise OSError("safe status reads require O_NOFOLLOW and O_NONBLOCK")
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(path, flags)
        try:
            file_stat = os.fstat(fd)
            if not stat.S_ISREG(file_stat.st_mode):
                raise OSError(f"refusing non-regular file: {path}")
            with os.fdopen(fd, "r", encoding="utf-8") as handle:
                fd = -1
                text = handle.read() if max_chars is None else handle.read(max_chars + 1)
                if max_chars is not None and len(text) > max_chars:
                    raise OSError(f"refusing file longer than {max_chars} characters: {path}")
                return text, (file_stat.st_dev, file_stat.st_ino)
        finally:
            if fd >= 0:
                os.close(fd)

    def observe_optional_text(self, path: Path) -> Tuple[str, str, bool]:
        """Read a small system file as (text, error, missing).

        A missing or blank file is missing. A file that is not a regular file,
        is longer than SYSTEM_FILE_MAX_CHARS, is not UTF-8 or changes while it
        is read gives an error instead.
        """
        raise NotImplementedError

    def subdirectory_names(self, path: Path) -> Tuple[str, ...]:
        """Name the directories in ``path``, not counting symbolic links; OSError when it cannot be listed."""
        raise NotImplementedError

    def expand_config_locations(self, locations: Sequence[Path]) -> Tuple[Path, ...]:
        """List the files ``locations`` name, in order.

        A directory stands for its ``*.conf`` files, sorted, and is skipped when
        a link already led to it (/lib is often a link to /usr/lib); any other
        location stands for itself. A location that cannot be examined is skipped.
        """
        raise NotImplementedError

    def read_sysctl_value(
        self,
        key: str,
        *,
        timeout_seconds: Optional[float] = None,
    ) -> str:
        if not self.command_exists("sysctl"):
            raise ApplyError("Missing 'sysctl' command")
        result = self.run(
            ["sysctl", "-n", key],
            check=False,
            timeout_seconds=timeout_seconds,
        )
        if result.returncode != 0:
            detail = result.stderr.strip() or result.stdout.strip() or f"unable to read {key}"
            raise ApplyError(detail)
        value = result.stdout.strip()
        if not value:
            raise ApplyError(f"sysctl readback for {key} was empty")
        return value

    def nft_supports_destroy(self, *, family: str = "ip", table: str = "__loha_destroy_probe__") -> bool:
        if not self.command_exists("nft"):
            return False
        result = self.run(
            ["nft", "-c", "-f", "-"],
            check=False,
            input_text=f"destroy table {family} {table}\n",
            timeout_seconds=STATUS_OBSERVATION_TIMEOUT_SECONDS,
        )
        return result.returncode == 0

    def nft_table_presence(self, family: str, table: str) -> Optional[bool]:
        return None

    def nft_table_reset_commands(self, family: str, table: str) -> Tuple[str, ...]:
        presence = self.nft_table_presence(family, table)
        if presence is None:
            raise ApplyError(f"unable to determine whether nft table {family} {table} exists")
        if not presence:
            return ()
        if self.nft_supports_destroy(family=family, table=table):
            return (f"destroy table {family} {table}",)
        return (f"delete table {family} {table}",)


def _kill(process: "subprocess.Popen[str]") -> None:
    """Kill ``process`` and reap it within _KILL_WAIT_SECONDS; past that, close its pipes and leave it."""
    process.kill()
    try:
        process.communicate(timeout=_KILL_WAIT_SECONDS)
    except subprocess.TimeoutExpired:
        for stream in [item for item in (process.stdin, process.stdout, process.stderr) if item is not None]:
            with contextlib.suppress(OSError):
                stream.close()
    except (OSError, ValueError, UnicodeDecodeError):
        # Output already read in part, or not decodable: the process is killed either way.
        pass


class SubprocessSystemAdapter(SystemAdapter):
    def command_exists(self, name: str) -> bool:
        return shutil.which(name) is not None

    def run(
        self,
        argv: Sequence[str],
        *,
        input_text: str = "",
        check: bool = True,
        timeout_seconds: Optional[float] = None,
    ) -> subprocess.CompletedProcess[str]:
        limit = COMMAND_TIMEOUT_SECONDS if timeout_seconds is None else timeout_seconds
        if math.isinf(limit) and holds_control_lock():
            raise RuntimeError(f"{argv[0]} would run without a time limit under the control lock")
        process = subprocess.Popen(
            list(argv), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        # Not subprocess.run: after killing a command at its limit it waits
        # for it to exit, without a limit of its own.
        try:
            stdout, stderr = process.communicate(input_text, timeout=None if math.isinf(limit) else limit)
        except BaseException as exc:
            _kill(process)
            if isinstance(exc, subprocess.TimeoutExpired):
                raise CommandTimeoutError(argv, limit) from None
            if isinstance(exc, UnicodeDecodeError):
                # Output that cannot be read is a failed command, not a crash.
                raise ApplyError(f"{argv[0]} printed output that cannot be decoded: {exc}") from exc
            raise
        if check and process.returncode:
            raise subprocess.CalledProcessError(process.returncode, list(argv), stdout, stderr)
        return subprocess.CompletedProcess(list(argv), process.returncode, stdout, stderr)

    def nft_apply_with_evidence(
        self,
        ruleset: str,
        *,
        timeout_seconds: float = NFT_APPLY_TIMEOUT_SECONDS,
    ) -> str:
        if not self.command_exists("nft"):
            raise ApplyError("Missing 'nft' command")
        result = self.run(
            ["nft", "--echo", "-f", "-"],
            check=False,
            input_text=ruleset,
            timeout_seconds=timeout_seconds,
        )
        if result.returncode != 0:
            detail = result.stderr.strip() or result.stdout.strip() or "nft apply failed"
            raise ApplyError(detail)
        if not result.stdout.strip():
            raise ApplyError("nft apply returned no command echo")
        return result.stdout

    def nft_table_listing(
        self,
        family: str,
        table: str,
        *,
        timeout_seconds: float = STATUS_OBSERVATION_TIMEOUT_SECONDS,
    ) -> Optional[str]:
        if not self.command_exists("nft"):
            raise ApplyError("Missing 'nft' command")
        result = self.run(
            ["nft", "--json", "list", "table", family, table],
            check=False,
            timeout_seconds=timeout_seconds,
        )
        if result.returncode == 0:
            if not result.stdout.strip():
                raise ApplyError("nft table listing returned empty output")
            return result.stdout
        detail = result.stderr.strip() or result.stdout.strip()
        if nft_table_missing(detail):
            return None
        raise ApplyError(detail or f"nft table listing failed with exit status {result.returncode}")

    def nft_table_presence(self, family: str, table: str) -> Optional[bool]:
        """Probe table presence, treating unknown command errors as unsafe."""

        if not self.command_exists("nft"):
            return None
        result = self.run(
            ["nft", "list", "table", family, table],
            check=False,
            timeout_seconds=STATUS_OBSERVATION_TIMEOUT_SECONDS,
        )
        if result.returncode == 0:
            return True
        detail = result.stderr or result.stdout
        if nft_table_missing(detail):
            return False
        return None


    def default_ipv4_ifaces(self) -> Tuple[str, ...]:
        if not self.command_exists("ip"):
            raise ApplyError("Missing 'ip' command; cannot probe default IPv4 interface")
        result = self.run(["ip", "-j", "-4", "route", "show", "table", "main", "default"], check=False)
        seen: Dict[str, None] = {}
        for route in parse_ip_json(result.stdout):
            # A multipath route names its devices on its nexthops instead.
            for hop in (route, *route.get("nexthops", [])):
                if isinstance(hop, dict) and isinstance(hop.get("dev"), str):
                    seen.setdefault(hop["dev"])
        return tuple(seen)

    def list_interfaces(self) -> Tuple[str, ...]:
        if not self.command_exists("ip"):
            raise ApplyError("Missing 'ip' command; cannot list interfaces")
        result = self.run(["ip", "-j", "link", "show"], check=False)
        # "ifname" is the bare name: the parent of a name@parent link is a separate field.
        names = (link.get("ifname") for link in parse_ip_json(result.stdout))
        return tuple(dict.fromkeys(name for name in names if isinstance(name, str)))

    def global_ipv4s(self, interface: str) -> Tuple[str, ...]:
        if not self.command_exists("ip"):
            raise ApplyError("Missing 'ip' command; cannot probe interface addresses")
        result = self.run(["ip", "-j", "-4", "addr", "show", "dev", interface, "scope", "global"], check=False)
        # "local" is this host's own address; on a point-to-point link "address" is the peer's.
        return tuple(entry["local"] for entry in ipv4_addr_info(result.stdout))

    def local_ipv4_networks(self) -> Tuple[str, ...]:
        """The destinations of the local routing table, the one fib daddr type local consults.

        Each is an address or a prefix (``ip route add local <prefix> dev lo``),
        on any interface. The table always holds loopback, so a failed ``ip``
        or an empty listing raises ApplyError rather than reading as no local
        address.
        """
        if not self.command_exists("ip"):
            raise ApplyError("Missing 'ip' command; cannot read the local routing table")
        result = self.run(["ip", "-j", "-4", "route", "show", "table", "local", "type", "local"], check=False)
        if result.returncode != 0:
            raise ApplyError(f"cannot read the local routing table: {(result.stderr or result.stdout).strip()}")
        routes = tuple(route["dst"] for route in parse_ip_json(result.stdout) if isinstance(route.get("dst"), str))
        if not routes:
            raise ApplyError("cannot read the local routing table: ip listed no local route")
        return routes

    def ipv4_networks(self, interface: str) -> Tuple[str, ...]:
        if not self.command_exists("ip"):
            raise ApplyError("Missing 'ip' command; cannot probe interface networks")
        result = self.run(["ip", "-j", "-4", "addr", "show", "dev", interface], check=False)
        values: Dict[str, None] = {}
        for entry in ipv4_addr_info(result.stdout):
            try:
                network = IPv4Interface(ipv4_interface_text(entry)).network
            except ValueError:
                continue
            values.setdefault(f"{network.network_address}/{network.prefixlen}")
        return tuple(values)

    def nft_apply(self, ruleset: str, *, check_only: bool = False) -> None:
        if not self.command_exists("nft"):
            raise ApplyError("Missing 'nft' command")
        command = ["nft", "-f", "-"]
        if check_only:
            command = ["nft", "-c", "-f", "-"]
        result = self.run(command, input_text=ruleset, check=False, timeout_seconds=NFT_APPLY_TIMEOUT_SECONDS)
        if result.returncode != 0:
            stderr = result.stderr.strip() or result.stdout.strip() or "nft apply failed"
            raise ApplyError(stderr)

    def read_text(self, path: Path) -> str:
        return path.read_text(encoding="utf-8")

    def path_exists(self, path: Path) -> bool:
        return path.exists()

    def is_directory(self, path: Path) -> bool:
        return path.is_dir()

    def observe_optional_text(self, path: Path) -> Tuple[str, str, bool]:
        try:
            path_stat = path.lstat()
        except FileNotFoundError:
            return "", "", True
        except OSError as exc:
            return "", f"{type(exc).__name__}: {exc}", False
        if not stat.S_ISREG(path_stat.st_mode):
            return "", f"refusing non-regular file: {path}", False
        try:
            text, opened_identity = self.read_text_stable_with_identity(path, max_chars=SYSTEM_FILE_MAX_CHARS)
            initial_identity = (path_stat.st_dev, path_stat.st_ino)
            if opened_identity != initial_identity:
                raise OSError(f"file changed during read: {path}")
            final_stat = path.lstat()
            if (
                (final_stat.st_dev, final_stat.st_ino) != initial_identity
                or final_stat.st_size != path_stat.st_size
                or final_stat.st_mtime_ns != path_stat.st_mtime_ns
                or final_stat.st_ctime_ns != path_stat.st_ctime_ns
            ):
                raise OSError(f"file changed during read: {path}")
            if not text.strip():
                return "", "", True
            return text, "", False
        # The read raises OSError for anything wrong with the file itself, and
        # a file that is not UTF-8 fails to decode; both make it unreadable.  Any
        # other exception is a bug and must not be reported as a file problem.
        except (OSError, UnicodeDecodeError) as exc:
            return "", f"{type(exc).__name__}: {exc}", False

    def subdirectory_names(self, path: Path) -> Tuple[str, ...]:
        return tuple(entry.name for entry in path.iterdir() if entry.is_dir() and not entry.is_symlink())

    def expand_config_locations(self, locations: Sequence[Path]) -> Tuple[Path, ...]:
        found: List[Path] = []
        seen_dirs = set()
        for location in locations:
            try:
                if location.is_dir():
                    real = os.path.realpath(location)
                    if real in seen_dirs:
                        continue
                    seen_dirs.add(real)
                    found.extend(sorted(location.glob("*.conf")))
                else:
                    found.append(location)
            except OSError:
                continue
        return tuple(found)

    def scan_listeners(self) -> Optional[Set[Tuple[str, int, str]]]:
        """Each (proto, port, IPv4 address) a local socket receives on; None when ss cannot be read.

        The address is LISTEN_ANY for a socket that receives on every IPv4
        address. See listener_ipv4 for the sockets left out.
        """
        if not self.command_exists("ss"):
            return None
        # Ports only: -p would read every process's descriptors for nothing used here.
        try:
            result = self.run(["ss", "-Hlntu"], check=False, timeout_seconds=STATUS_OBSERVATION_TIMEOUT_SECONDS)
        except CommandTimeoutError:
            return None
        if result.returncode != 0:
            return None
        listeners: Set[Tuple[str, int, str]] = set()
        for line in result.stdout.splitlines():
            parts = line.split()
            if len(parts) < 5:
                continue
            address_text, colon, port_text = parts[4].rpartition(":")
            address = listener_ipv4(address_text)
            if colon and address is not None and is_ascii_digits(port_text):
                listeners.add((parts[0].lower(), int(port_text, 10), address))
        return listeners
