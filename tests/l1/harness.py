"""L1 harness: per-test network namespaces on a real kernel, run as root.

`scripts/run_tests.sh --l1` runs this file. It is not a package, so the default
L0 discovery never enters tests/l1. Every name a test creates carries RUN_ID, so
an interrupted run can remove what it created; the leftover check after the run
reports objects from any L1 run, so leftovers of an earlier run are not missed.
"""

import itertools
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import unittest

RUN_ID = secrets.token_hex(3)
NETNS_ANY = "loha-l1-"
NETNS_PREFIX = f"{NETNS_ANY}{RUN_ID}-"
# Interface names are limited to 15 bytes: "l1" + 6 hex + a sequence number of at
# least 2 digits + side ("a", "b", or "br" for a bridge).
IF_PREFIX = f"l1{RUN_ID}"
IF_ANY = re.compile(r"l1[0-9a-f]{6}[0-9]{2,}(?:a|b|br)\Z")
WAIT = 5.0
_counter = itertools.count()
_servers: set[subprocess.Popen] = set()

SERVER = """\
import socket, sys
port, wait, address = int(sys.argv[1]), float(sys.argv[2]), sys.argv[3]
s = socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((address, port))
s.listen(1)
print("ready", flush=True)
s.settimeout(wait)
try:
    conn, peer = s.accept()
except TimeoutError:
    print("none", flush=True)
    sys.exit(0)
with conn:
    conn.settimeout(wait)
    while data := conn.recv(64):
        conn.sendall(b"echo:" + data)
print(peer[0], flush=True)
"""

CLIENT = """\
import socket, sys
source = (sys.argv[4], 0) if len(sys.argv) > 4 else None
with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=float(sys.argv[3]), source_address=source) as c:
    c.sendall(b"ping")
    print(c.recv(64).decode())
"""

UDP_SINK = """\
import socket, sys
port, wait, address = int(sys.argv[1]), float(sys.argv[2]), sys.argv[3]
s = socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_DGRAM)
s.bind((address, port))
print("ready", flush=True)
s.settimeout(wait)
count = 0
try:
    while True:
        s.recvfrom(64)
        count += 1
except TimeoutError:
    pass
print(count, flush=True)
"""

UDP_SOURCE = """\
import socket, sys, time
s = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(int(sys.argv[3])):
    s.sendto(b"x", (sys.argv[1], int(sys.argv[2])))
    time.sleep(0.05)
"""

INVALID_TCP = """\
import socket, struct, sys
source, destination, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
# SYN and FIN together: conntrack refuses the flag combination and marks the packet invalid.
header = struct.pack("!HHIIHHHH", 40000, port, 1, 0, (5 << 12) | 0x03, 1024, 0, 0)
pseudo = socket.inet_aton(source) + socket.inet_aton(destination) + struct.pack("!BBH", 0, socket.IPPROTO_TCP, 20)
total = sum(struct.unpack("!16H", pseudo + header))
while total >> 16:
    total = (total & 0xFFFF) + (total >> 16)
header = header[:16] + struct.pack("!H", ~total & 0xFFFF) + header[18:]
socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP).sendto(header, (destination, 0))
"""

SYN_MSS = """\
import socket, struct, sys
port, wait = int(sys.argv[1]), float(sys.argv[2])
# A raw TCP socket gets a copy of every TCP segment the namespace receives, the SYN as it arrived.
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
print("ready", flush=True)
s.settimeout(wait)
try:
    while True:
        packet = s.recv(65535)
        tcp = packet[(packet[0] & 0x0F) * 4:]
        dport, offset_flags = struct.unpack("!2xH8xH", tcp[:14])
        if dport == port and offset_flags & 0x12 == 0x02:
            break
except TimeoutError:
    print("none", flush=True)
    sys.exit(0)
options, mss = tcp[20:(offset_flags >> 12) * 4], "no MSS option"
while options and options[0] != 0:
    if options[0] == 1:
        options = options[1:]
    elif len(options) < 2 or options[1] < 2:
        break
    elif options[0] == 2:
        mss = str(struct.unpack("!H", options[2:4])[0])
        break
    else:
        options = options[options[1]:]
print(mss, flush=True)
"""

PACKET_TOO_BIG_WATCH = """\
import socket, struct, sys
wait = float(sys.argv[1])
# A raw ICMPv6 socket gets a copy of every ICMPv6 message the namespace receives.
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
print("ready", flush=True)
s.settimeout(wait)
try:
    while (message := s.recv(65535))[0] != 2:
        pass
except TimeoutError:
    print("none", flush=True)
    sys.exit(0)
print(struct.unpack("!I", message[4:8])[0], flush=True)
"""

PACKET_TOO_BIG = """\
import socket, struct, sys
destination, source, sport, peer, dport, mtu = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], int(sys.argv[5]), int(sys.argv[6])
# The message quotes the start of a TCP segment that source sent to peer and that did not fit
# the next link: its IPv6 header, then the TCP header.
tcp = struct.pack("!HHIIHHHH", sport, dport, 1, 1, (5 << 12) | 0x10, 1024, 0, 0)
quoted = (struct.pack("!IHBB", 6 << 28, mtu, socket.IPPROTO_TCP, 64)
          + socket.inet_pton(socket.AF_INET6, source) + socket.inet_pton(socket.AF_INET6, peer) + tcp)
# Type 2, code 0; the kernel fills in the checksum of a raw ICMPv6 socket's messages.
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
s.sendto(struct.pack("!BBHI", 2, 0, 0, mtu) + quoted, (destination, 0))
"""

SESSION = """\
import socket, sys
with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=float(sys.argv[3])) as c:
    for line in sys.stdin:
        c.sendall(line.strip().encode())
        print(c.recv(64).decode(), flush=True)
"""

# A server that talks first: after accepting it sends a line every 0.2 seconds
# and never reads. Once nothing gets through, the send buffer fills and sendall
# blocks; the cleanups kill it.
PUSHER = """\
import socket, sys, time
port, wait = int(sys.argv[1]), float(sys.argv[2])
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", port))
s.listen(1)
print("ready", flush=True)
s.settimeout(wait)
conn, _ = s.accept()
try:
    while True:
        conn.sendall(b"tick\\n")
        time.sleep(0.2)
except OSError:
    pass
"""

# A client that only reads. For each line on stdin it drops what arrives in
# the first half second, segments already on their way included, then waits:
# "data" when more arrives, "silent" when nothing does, "closed" on end or reset.
PUSH_READER = """\
import socket, sys, time
wait = float(sys.argv[3])
with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=wait) as c:
    for _ in sys.stdin:
        try:
            c.settimeout(0.1)
            settle = time.monotonic() + 0.5
            while time.monotonic() < settle:
                try:
                    if not c.recv(4096):
                        raise ConnectionError
                except TimeoutError:
                    pass
            c.settimeout(wait)
            print("data" if c.recv(4096) else "closed", flush=True)
        except TimeoutError:
            print("silent", flush=True)
        except OSError:
            print("closed", flush=True)
            break
"""


class Interrupted(KeyboardInterrupt):
    """A signal stopped the run.

    unittest re-raises only KeyboardInterrupt (any other exception becomes a test
    error and the run goes on), and skips the test's cleanups for it; main() then
    removes what this run created.
    """


def require_l1() -> None:
    """Skip, with the reason, where L1 cannot run; under --l1 a skip fails the run."""
    if os.geteuid() != 0:
        raise unittest.SkipTest("L1 needs root")
    missing = [tool for tool in ("ip", "nft") if shutil.which(tool) is None]
    if missing:
        raise unittest.SkipTest(f"L1 needs {', '.join(missing)}")


class CommandFailed(Exception):
    """A setup command failed; the message carries its stderr so the test output shows why."""


def _run(argv: list[str], stdin: str | None = None) -> subprocess.CompletedProcess:
    completed = subprocess.run(argv, input=stdin, capture_output=True, text=True)
    if completed.returncode:
        raise CommandFailed(f"{' '.join(argv)}: exit {completed.returncode}: {completed.stderr.strip()}")
    return completed


class Topology:
    """Namespaces and veth links owned by one test, removed by its cleanups."""

    def __init__(self, test: unittest.TestCase) -> None:
        require_l1()
        self.test = test

    def netns(self, role: str) -> str:
        name = f"{NETNS_PREFIX}{next(_counter):02d}-{role}"
        try:
            _run(["ip", "netns", "add", name])
        except CommandFailed as exc:
            raise unittest.SkipTest(f"cannot create a network namespace: {exc}") from exc
        self.test.addCleanup(_run, ["ip", "netns", "del", name])
        self.ip(name, "link", "set", "lo", "up")
        return name

    def ip(self, netns: str, *args: str) -> None:
        _run(["ip", "-n", netns, *args])

    def link(self, netns_a: str, cidr_a: str | None, netns_b: str, cidr_b: str | None) -> tuple[str, str]:
        """One veth pair created directly inside both namespaces, never in the host.

        An end without an address is meant to be enslaved to a bridge."""
        base = f"{IF_PREFIX}{next(_counter):02d}"
        a, b = base + "a", base + "b"
        _run(["ip", "link", "add", a, "netns", netns_a, "type", "veth", "peer", "name", b, "netns", netns_b])
        for netns, name, cidr in ((netns_a, a, cidr_a), (netns_b, b, cidr_b)):
            if cidr is not None:
                self.ip(netns, "addr", "add", cidr, "dev", name)
            self.ip(netns, "link", "set", name, "up")
        return a, b

    def bridge(self, netns: str, cidr: str) -> str:
        """A bridge with an address; ports join it with `ip link set <port> master <bridge>`."""
        name = f"{IF_PREFIX}{next(_counter):02d}br"
        self.ip(netns, "link", "add", name, "type", "bridge")
        self.ip(netns, "addr", "add", cidr, "dev", name)
        self.ip(netns, "link", "set", name, "up")
        return name

    def load_ruleset(self, netns: str, ruleset: str) -> None:
        """Replace the namespace's whole nft ruleset; the host's is never touched."""
        _run(["ip", "netns", "exec", netns, "nft", "-f", "-"], stdin="flush ruleset\n" + ruleset)

    def apply_ruleset(self, netns: str, ruleset: str) -> None:
        """Apply one nft transaction as the loader does, without flushing anything else."""
        _run(["ip", "netns", "exec", netns, "nft", "-f", "-"], stdin=ruleset)

    def list_table(self, netns: str, table: str) -> str:
        """The live table as `nft --json list table` prints it."""
        return _run(["ip", "netns", "exec", netns, "nft", "--json", "list", "table", "ip", table]).stdout

    def make_router(self, netns: str) -> None:
        """Forwarding on, ICMP redirects off; call before adding the namespace's links.

        /proc/sys/net is per namespace, so the host is left alone. A router that forwards
        back out of the interface a packet came in on (hairpin through a bridge) would
        otherwise redirect LAN hosts to each other, a failure no LOHA rule causes."""
        self.sysctl(netns, {"ip_forward": "1", "conf/all/send_redirects": "0", "conf/default/send_redirects": "0"})

    def sysctl(self, netns: str, values: dict[str, str], family: str = "ipv4") -> None:
        """Write keys under the namespace's own /proc/sys/net/<family>; the host's stay as they are."""
        script = ("import sys\n"
                  "for key, value in zip(sys.argv[2::2], sys.argv[3::2]):\n"
                  "    with open(f'/proc/sys/net/{sys.argv[1]}/' + key, 'w') as f: f.write(value)")
        pairs = [part for item in values.items() for part in item]
        _run(["ip", "netns", "exec", netns, sys.executable, "-I", "-c", script, family, *pairs])

    def serve(self, netns: str, port: int, address: str = "0.0.0.0") -> subprocess.Popen:
        """Accept at most one TCP connection; collect() then gives the peer address or "none".

        Pass address "::" for IPv6 clients."""
        process = subprocess.Popen(
            ["ip", "netns", "exec", netns, sys.executable, "-I", "-c", SERVER, str(port), str(WAIT), address],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True,
        )
        _servers.add(process)
        self.test.addCleanup(_stop, process)
        self.test.assertEqual(process.stdout.readline().strip(), "ready")
        return process

    def connect(self, netns: str, address: str, port: int, source: str | None = None) -> str:
        """The reply the client got, or "failed: <reason>" so an assertion shows why."""
        bind = [] if source is None else [source]
        completed = subprocess.run(
            ["ip", "netns", "exec", netns, sys.executable, "-I", "-c", CLIENT, address, str(port), str(WAIT), *bind],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=WAIT + 10,
        )
        if completed.returncode == 0:
            return completed.stdout.strip()
        reason = completed.stderr.strip().splitlines()[-1:] or [f"exit {completed.returncode}"]
        return "failed: " + reason[0]

    def udp_sink(self, netns: str, port: int, address: str = "0.0.0.0") -> subprocess.Popen:
        """Count datagrams until none arrives for WAIT seconds; collect() gives the count.

        Pass address "::" for IPv6 senders."""
        process = subprocess.Popen(
            ["ip", "netns", "exec", netns, sys.executable, "-I", "-c", UDP_SINK, str(port), str(WAIT), address],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True,
        )
        _servers.add(process)
        self.test.addCleanup(_stop, process)
        self.test.assertEqual(process.stdout.readline().strip(), "ready")
        return process

    def udp_send(self, netns: str, address: str, port: int, count: int) -> None:
        """Send datagrams one way; nothing ever answers them."""
        _run(["ip", "netns", "exec", netns, sys.executable, "-I", "-c", UDP_SOURCE, address, str(port), str(count)])

    def send_invalid_tcp(self, netns: str, source: str, destination: str, port: int) -> None:
        """One TCP segment that conntrack on the way marks invalid."""
        _run(["ip", "netns", "exec", netns, sys.executable, "-I", "-c", INVALID_TCP, source, destination, str(port)])

    def syn_mss(self, netns: str, port: int) -> subprocess.Popen:
        """Watch for the first SYN to port; collect() gives the MSS option it carried, or "none"."""
        process = subprocess.Popen(
            ["ip", "netns", "exec", netns, sys.executable, "-I", "-c", SYN_MSS, str(port), str(WAIT)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True,
        )
        _servers.add(process)
        self.test.addCleanup(_stop, process)
        self.test.assertEqual(process.stdout.readline().strip(), "ready")
        return process

    def watch_packet_too_big(self, netns: str) -> subprocess.Popen:
        """Watch for the first ICMPv6 Packet Too Big; collect() gives the MTU it carried, or "none"."""
        process = subprocess.Popen(
            ["ip", "netns", "exec", netns, sys.executable, "-I", "-c", PACKET_TOO_BIG_WATCH, str(WAIT)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True,
        )
        _servers.add(process)
        self.test.addCleanup(_stop, process)
        self.test.assertEqual(process.stdout.readline().strip(), "ready")
        return process

    def send_packet_too_big(self, netns: str, destination: str, sport: int, peer: str, dport: int, mtu: int) -> None:
        """An ICMPv6 Packet Too Big to destination about its TCP segment from sport to peer:dport."""
        _run(["ip", "netns", "exec", netns, sys.executable, "-I", "-c", PACKET_TOO_BIG,
              destination, destination, str(sport), peer, str(dport), str(mtu)])

    def outcome(self, source: str, address: str, port: int, host: str) -> str:
        """"connects" or "dropped", for one new TCP connection from source to a server on host."""
        server = self.serve(host, port, "::" if ":" in address else "0.0.0.0")
        result = self.connect(source, address, port)
        collect(server)
        return "connects" if result == "echo:ping" else "dropped"

    def load_module(self, name: str) -> None:
        """Load a kernel module for this test; the cleanups unload it if this test loaded it.

        A module is loaded for the whole kernel, every namespace, so leaving it would change
        what the later tests of the run see; a failed unload fails the test."""
        if os.path.exists(f"/sys/module/{name}"):
            return
        _run(["modprobe", name])
        self.test.addCleanup(_run, ["modprobe", "-r", name])

    def neighbor(self, netns: str, link: str, address: str, lladdr: str | None) -> None:
        """Fix the link-layer address of a neighbor, or with lladdr None remove the fixed entry."""
        if lladdr is None:
            self.ip(netns, "neigh", "del", address, "dev", link)
        else:
            self.ip(netns, "neigh", "replace", address, "lladdr", lladdr, "dev", link, "nud", "permanent")

    def lladdr(self, netns: str, link: str) -> str:
        """The MAC address of a link."""
        return json.loads(_run(["ip", "-n", netns, "-j", "link", "show", "dev", link]).stdout)[0]["address"]

    def spawn(self, argv: list[str]) -> subprocess.Popen:
        """A helper process the test drives over pipes, killed by the cleanups or an interruption."""
        process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        _servers.add(process)
        self.test.addCleanup(_stop, process)
        return process

    def push_session(self, server_netns: str, server_port: int, netns: str, address: str, port: int) -> "Session":
        """A connection whose server talks first and alone; each send() gives "data", "silent" or "closed"."""
        server = self.spawn(["ip", "netns", "exec", server_netns, sys.executable, "-I", "-c", PUSHER,
                             str(server_port), str(WAIT)])
        self.test.assertEqual(server.stdout.readline().strip(), "ready")
        return Session(self.spawn(["ip", "netns", "exec", netns, sys.executable, "-I", "-c", PUSH_READER,
                                   address, str(port), str(WAIT)]))

    def session(self, netns: str, address: str, port: int) -> "Session":
        """One TCP connection kept open across several exchanges."""
        process = subprocess.Popen(
            ["ip", "netns", "exec", netns, sys.executable, "-I", "-c", SESSION, address, str(port), str(WAIT)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        )
        _servers.add(process)
        self.test.addCleanup(_stop, process)
        return Session(process)


class Session:
    def __init__(self, process: subprocess.Popen) -> None:
        self.process = process

    def send(self, text: str) -> str:
        """The reply, or "" once the connection is gone."""
        self.process.stdin.write(text + "\n")
        self.process.stdin.flush()
        return self.process.stdout.readline().strip()

    def close(self) -> None:
        self.process.communicate(timeout=WAIT + 10)


def collect(process: subprocess.Popen) -> str:
    out, _ = process.communicate(timeout=WAIT + 10)
    return out.strip()


def _stop(process: subprocess.Popen) -> None:
    if process.poll() is None:
        process.kill()
    process.communicate()
    _servers.discard(process)


def _host_tables() -> set[str] | None:
    if os.geteuid() != 0 or shutil.which("nft") is None:
        return None
    return set(_run(["nft", "list", "tables"]).stdout.splitlines())


def _netns_names() -> list[str]:
    return [line.split()[0] for line in _run(["ip", "netns", "list"]).stdout.splitlines()]


def _remove_own_objects() -> None:
    """After an interruption: the test's own cleanups never ran."""
    for process in list(_servers):
        _stop(process)
    for name in _netns_names():
        if name.startswith(NETNS_PREFIX):
            subprocess.run(["ip", "netns", "del", name], capture_output=True)


def _leftovers(tables_before: set[str] | None) -> list[str]:
    found = []
    if shutil.which("ip") is not None:
        found += ["netns " + name for name in _netns_names() if name.startswith(NETNS_ANY)]
        for line in _run(["ip", "-o", "link", "show"]).stdout.splitlines():
            name = line.split(": ", 2)[1].split("@")[0]
            if IF_ANY.match(name):
                found.append("host interface " + name)
    tables_after = _host_tables()
    if tables_before is not None and tables_after is not None:
        found += ["host nft table added: " + t for t in sorted(tables_after - tables_before)]
        found += ["host nft table removed: " + t for t in sorted(tables_before - tables_after)]
    return found


_interrupted = False


def _interrupt(signum: int, frame) -> None:
    # Only the first signal interrupts; later ones must not cut the cleanup short. They are blocked,
    # which the cleanup's ip and nft children inherit; switching to SIG_IGN here raced the TERM
    # run_tests.sh forwards, and Python printed a traceback for it.
    global _interrupted
    if not _interrupted:
        _interrupted = True
        signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGHUP})
        raise Interrupted(signum)


def main(argv: list[str]) -> int:
    """Run tests/l1; pass only if tests ran, none skipped or failed, nothing left over."""
    if len(argv) != 2:
        print("usage: harness.py START_DIR RAN_FILE", file=sys.stderr)
        return 2
    start_dir, ran_file = argv
    for each in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(each, _interrupt)
    tables_before = _host_tables()
    problems = []
    try:
        suite = unittest.TestLoader().discover(start_dir, pattern="test_*.py", top_level_dir=start_dir)
        result = unittest.TextTestRunner(stream=sys.stderr, verbosity=2).run(suite)
    except Interrupted as exc:
        problems.append(f"interrupted by signal {exc.args[0]}")
        if shutil.which("ip") is not None:
            _remove_own_objects()
    else:
        if result.testsRun == 0:
            problems.append("no tests collected")
        if result.skipped:
            problems.append(f"{len(result.skipped)} tests skipped")
        if not result.wasSuccessful():
            problems.append("tests failed")
    problems.extend("leftover " + item for item in _leftovers(tables_before))
    for problem in problems:
        print(f"run_tests.sh: l1: {problem}", file=sys.stderr)
    if problems:
        return 1
    with open(ran_file, "w", encoding="utf-8") as handle:
        handle.write(f"{result.testsRun}\n")
    return 0


if __name__ == "__main__":
    # Tests import this module as "harness"; run that module, not a second copy
    # named __main__, so both see the same RUN_ID.
    import harness

    sys.exit(harness.main(sys.argv[1:]))
