"""Drop the connections a reload stops authorizing, over one ctnetlink socket.

Probe ctnetlink before nft commits; afterwards
dump the IPv4 conntrack table, find the entries the old table authorized and
the new one does not, and delete them by echoing the dumped original tuple,
zone and ID.  Standard library only; no conntrack-tools.

The loader does all of it in the reconcile that holds the control lock, so
no other reload can change the table between the two listings.  systemd
passes no arguments to a reload, so ``loha reload --drop-connections`` asks
for it through a request file that exactly one reconcile claims (the end of
this module).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, replace
import errno
import json
import os
import secrets
import socket
import struct
import sys
from pathlib import Path
from typing import Any, Dict, FrozenSet, Iterator, List, Mapping, Optional, Tuple

from .constants import LOHA_NFT_TABLE_NAME
from .exceptions import ApplyError, ConnectionsError, ControlLockError
from .locks import ControlLock
from .nft_semantics import NftTableSnapshot, parse_nft_table_document, text_sha256
from .nft_transaction import DNAT_MAP, DNAT_MAP_BY_IP, HAIRPIN_EXCLUDE_SET, LISTEN_IPS_SET
from .secure_fs import ensure_private_directory, read_private_bytes, remove_path, write_private_text_atomic

NETLINK_NETFILTER = 12
SOL_NETLINK, NETLINK_CAP_ACK = 270, 10
SO_RCVBUFFORCE = 33
NLM_F_REQUEST, NLM_F_ACK, NLM_F_DUMP = 0x1, 0x4, 0x300
NLMSG_ERROR, NLMSG_DONE = 2, 3
SUBSYS_CTNETLINK = 1
CT_GET, CT_DELETE, CT_GET_STATS = 1, 2, 5
CTA_TUPLE_ORIG, CTA_TUPLE_REPLY, CTA_STATUS, CTA_ID, CTA_ZONE = 1, 2, 3, 12, 18
IPS_DST_NAT = 0x20
CTA_TUPLE_IP, CTA_TUPLE_PROTO = 1, 2
CTA_IP_V4_SRC, CTA_IP_V4_DST = 1, 2
CTA_PROTO_NUM, CTA_PROTO_SRC_PORT, CTA_PROTO_DST_PORT = 1, 2, 3
NLA_TYPE_MASK = 0x3FFF
# The kernel treats a delete without a tuple as a flush (filtered at most by
# family, mark, status or zone), so a delete carries exactly these, tuple first.
DELETE_ATTRS = (CTA_TUPLE_ORIG, CTA_ZONE, CTA_ID)
PROTO_NUMBERS = {"tcp": 6, "udp": 17}
PROTO_NAMES = {number: name for name, number in PROTO_NUMBERS.items()}
ROUNDS = 3
BATCH = 128
RECEIVE_BUFFER = 4 << 20
# Each receive waits this long; a dump of a large table can keep the kernel
# busy for seconds between replies, so the limit is generous, but a lost reply
# fails the reload instead of hanging it.
RECEIVE_TIMEOUT_SECONDS = 30.0
_HEADER = struct.Struct("=IHHII")
_ATTR = struct.Struct("=HH")
_PORT = struct.Struct("!H")
_STATUS = struct.Struct("!I")

# (listen address, protocol, listen port, backend address, backend port);
# no listen address (None) when the mapping is on any address, as in the
# dynamic listen mode.
Mapping5 = Tuple[Optional[str], str, int, str, int]


def expanded_mappings(snapshot: NftTableSnapshot) -> FrozenSet[Mapping5]:
    """Every mapping a LOHA table authorizes: general rules on each listen address, or on any in the dynamic mode."""
    objects = {item.get("name"): item for item in json.loads(snapshot.canonical_json)["objects"]}

    def elements(name: str) -> List[Any]:
        return list(objects.get(name, {}).get("elem", ()))

    # Only the dynamic listen mode declares this set.
    listen_ips: List[Optional[str]] = (
        [None]
        if HAIRPIN_EXCLUDE_SET in objects
        else [address for address in elements(LISTEN_IPS_SET) if isinstance(address, str)]
    )
    mappings: set[Mapping5] = set()
    for key, value in elements(DNAT_MAP):
        proto, port = key["concat"]
        mappings.update((address, proto, port, *value["concat"]) for address in listen_ips)
    for key, value in elements(DNAT_MAP_BY_IP):
        mappings.add((*key["concat"], *value["concat"]))
    return frozenset(mappings)


def _authorizer(mappings: FrozenSet[Mapping5], entry: Mapping5, dnat: bool) -> Optional[Mapping5]:
    """The mapping that authorizes a connection, if any.

    A mapping authorizes only a translated connection, as the table's own
    check does (ct status dnat): a connection nothing translated, such as one
    made straight to the backend's address and port, is not one of its
    connections even when its addresses and ports happen to match.
    """
    if not dnat:
        return None
    if entry in mappings:
        return entry
    wildcard = (None, *entry[1:])
    return wildcard if wildcard in mappings else None


def _align(length: int) -> int:
    return (length + 3) & ~3


def _attrs(buf: bytearray, start: int, end: int) -> Iterator[Tuple[int, int, int]]:
    """(type without flags, start, end) of each attribute in buf[start:end]."""
    while start + _ATTR.size <= end:
        length, kind = _ATTR.unpack_from(buf, start)
        if length < _ATTR.size:
            return
        yield kind & NLA_TYPE_MASK, start, start + length
        start += _align(length)


def _tuple_of(buf: bytearray, start: int, end: int) -> Tuple[Optional[str], Optional[str], Optional[int], Optional[int], Optional[int]]:
    """(source, destination, protocol, source port, destination port) of a CTA_TUPLE_* attribute."""
    src = dst = proto = sport = dport = None
    for kind, a, b in _attrs(buf, start + _ATTR.size, end):
        for inner, x, _ in _attrs(buf, a + _ATTR.size, b):
            if kind == CTA_TUPLE_IP and inner == CTA_IP_V4_SRC:
                src = socket.inet_ntoa(bytes(buf[x + 4:x + 8]))
            elif kind == CTA_TUPLE_IP and inner == CTA_IP_V4_DST:
                dst = socket.inet_ntoa(bytes(buf[x + 4:x + 8]))
            elif kind == CTA_TUPLE_PROTO and inner == CTA_PROTO_NUM:
                proto = buf[x + 4]
            elif kind == CTA_TUPLE_PROTO and inner == CTA_PROTO_SRC_PORT:
                sport = _PORT.unpack_from(buf, x + 4)[0]
            elif kind == CTA_TUPLE_PROTO and inner == CTA_PROTO_DST_PORT:
                dport = _PORT.unpack_from(buf, x + 4)[0]
    return src, dst, proto, sport, dport


def _message(seq: int, msg: int, flags: int, family: int, payload: bytes = b"") -> bytes:
    body = struct.pack("=BBH", family, 0, 0) + payload
    return _HEADER.pack(_HEADER.size + len(body), (SUBSYS_CTNETLINK << 8) | msg, flags, seq, 0) + body


def delete_message(seq: int, attributes: Mapping[int, bytes]) -> bytes:
    """A delete for exactly one dumped entry; anything that could flush the table is refused."""
    tuple_attr = attributes.get(CTA_TUPLE_ORIG)
    if (
        not tuple_attr
        or len(tuple_attr) < 2 * _ATTR.size
        or _ATTR.unpack_from(tuple_attr)[1] & NLA_TYPE_MASK != CTA_TUPLE_ORIG
    ):
        raise ValueError("a conntrack delete without an original tuple would flush the table")
    extra = set(attributes) - set(DELETE_ATTRS)
    if extra:
        raise ValueError(f"a conntrack delete may carry only its tuple, zone and ID, not {sorted(extra)}")
    payload = b"".join(
        attributes[kind] + b"\0" * (_align(len(attributes[kind])) - len(attributes[kind]))
        for kind in DELETE_ATTRS
        if kind in attributes
    )
    return _message(seq, CT_DELETE, NLM_F_REQUEST | NLM_F_ACK, socket.AF_INET, payload)


@dataclass
class RevokeResult:
    matched: int = 0
    deleted: int = 0
    # Mappings with entries still present after the last round, and how many
    # (None: unknown, the table could not be read).
    remaining: Dict[Mapping5, Optional[int]] = field(default_factory=dict)
    errors: Dict[str, int] = field(default_factory=dict)

    @property
    def complete(self) -> bool:
        return not self.remaining and not (set(self.errors) - {"ENOENT"})

    def details(self, *, committed: bool) -> Dict[str, object]:
        return {
            "committed": committed,
            "matched": self.matched,
            "deleted": self.deleted,
            "remaining": [
                # null for a mapping on any address
                {"listen_ip": m[0], "proto": m[1], "listen_port": m[2], "destination_ip": m[3], "destination_port": m[4], "count": count}
                for m, count in sorted(self.remaining.items())
            ],
            "errors": dict(sorted(self.errors.items())),
        }


class Ctnetlink:
    """One ctnetlink socket, kept from the probe before the commit to the last delete."""

    def __init__(self, sock: Optional[socket.socket] = None) -> None:
        try:
            if sock is None:
                sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
                sock.bind((0, 0))
                sock.setsockopt(SOL_NETLINK, NETLINK_CAP_ACK, 1)
                try:
                    sock.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, RECEIVE_BUFFER)
                except OSError:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, RECEIVE_BUFFER)
            sock.settimeout(RECEIVE_TIMEOUT_SECONDS)
        except OSError as exc:
            raise _unavailable(exc.errno) from exc
        self.sock = sock
        self.seq = 0
        self.buf = bytearray(1 << 20)

    def close(self) -> None:
        self.sock.close()

    def _next_seq(self) -> int:
        self.seq += 1
        return self.seq

    def _receive(self) -> Iterator[Tuple[int, int, int, int]]:
        """(type, seq, start, end) of each message of one recv; valid until the next recv.

        Only the kernel (port ID 0) answers; a datagram from any other sender
        is dropped whole.
        """
        received, (sender, _groups) = self.sock.recvfrom_into(self.buf)
        if sender != 0:
            return
        pos = 0
        while pos + _HEADER.size <= received:
            length, kind, _flags, seq, _ = _HEADER.unpack_from(self.buf, pos)
            if length < _HEADER.size:
                return
            yield kind, seq, pos, pos + length
            pos += _align(length)

    def _error(self, start: int) -> int:
        code: int = struct.unpack_from("=i", self.buf, start + _HEADER.size)[0]
        return -code

    def probe(self) -> None:
        """A real request: an open socket alone proves nothing, nfnetlink is loaded for nft anyway."""
        seq = self._next_seq()
        try:
            self.sock.send(_message(seq, CT_GET_STATS, NLM_F_REQUEST | NLM_F_ACK, socket.AF_UNSPEC))
            while True:
                for kind, s, start, _ in self._receive():
                    if kind == NLMSG_ERROR and s == seq:
                        code = self._error(start)
                        if code:
                            raise _unavailable(code)
                        return
        except OSError as exc:
            raise _unavailable(exc.errno) from exc

    def dump(
        self, revoked: FrozenSet[Mapping5], kept: FrozenSet[Mapping5] = frozenset()
    ) -> List[Tuple[Mapping5, Dict[int, bytes]]]:
        """The IPv4 entries a revoked mapping authorizes and no kept one does, with the attributes a delete echoes.

        Each match is paired with the revoked mapping it belongs to.  Entries are
        filtered by protocol and port before their reply tuple is parsed: with
        mappings on any address the destination filters out nothing.
        """
        seq = self._next_seq()
        self.sock.send(_message(seq, CT_GET, NLM_F_REQUEST | NLM_F_DUMP, socket.AF_INET))
        ports = {(mapping[1], mapping[2]) for mapping in revoked}
        matched: List[Tuple[Mapping5, Dict[int, bytes]]] = []
        seen = set()
        while True:
            for kind, s, start, end in self._receive():
                if s != seq:
                    continue
                if kind == NLMSG_DONE:
                    return matched
                if kind == NLMSG_ERROR:
                    code = self._error(start)
                    if code:
                        raise OSError(code, f"conntrack dump failed: {errno.errorcode.get(code, code)}")
                    continue
                spans = {
                    k: (a, b)
                    for k, a, b in _attrs(self.buf, start + _HEADER.size + 4, end)
                    if k in (CTA_TUPLE_ORIG, CTA_TUPLE_REPLY, CTA_STATUS, CTA_ID, CTA_ZONE)
                }
                if CTA_TUPLE_ORIG not in spans or CTA_TUPLE_REPLY not in spans:
                    continue
                _src, dst, proto, _sport, dport = _tuple_of(self.buf, *spans[CTA_TUPLE_ORIG])
                if proto not in PROTO_NAMES or (PROTO_NAMES[proto], dport) not in ports:
                    continue
                reply_src, _, _, reply_sport, _ = _tuple_of(self.buf, *spans[CTA_TUPLE_REPLY])
                if dst is None or dport is None or reply_src is None or reply_sport is None:
                    continue
                entry: Mapping5 = (dst, PROTO_NAMES[proto], dport, reply_src, reply_sport)
                status = spans.get(CTA_STATUS)
                dnat = status is not None and bool(_STATUS.unpack_from(self.buf, status[0] + _ATTR.size)[0] & IPS_DST_NAT)
                mapping = _authorizer(revoked, entry, dnat)
                if mapping is None or _authorizer(kept, entry, dnat) is not None:
                    continue
                attributes = {
                    k: bytes(self.buf[a:b]) for k, (a, b) in spans.items() if k not in (CTA_TUPLE_REPLY, CTA_STATUS)
                }
                identity = tuple(attributes.get(k) for k in DELETE_ATTRS)
                if identity not in seen:
                    seen.add(identity)
                    matched.append((mapping, attributes))

    def delete(self, entries: List[Dict[int, bytes]]) -> Dict[str, int]:
        """Delete batch by batch, reading every ACK before the next batch (no ENOBUFS)."""
        codes: Dict[str, int] = {}
        for first in range(0, len(entries), BATCH):
            batch = {self._next_seq(): attributes for attributes in entries[first:first + BATCH]}
            self.sock.send(b"".join(delete_message(seq, attributes) for seq, attributes in batch.items()))
            waiting = set(batch)
            while waiting:
                for kind, s, start, _ in self._receive():
                    if kind == NLMSG_ERROR and s in waiting:
                        code = self._error(start)
                        name = errno.errorcode.get(code, str(code)) if code else "0"
                        codes[name] = codes.get(name, 0) + 1
                        waiting.discard(s)
        return codes


def revoke(ct: Ctnetlink, revoked: FrozenSet[Mapping5], kept: FrozenSet[Mapping5] = frozenset()) -> RevokeResult:
    """Dump, match and delete until a dump matches nothing, at most ROUNDS times.

    The connections dropped are those of revoked mappings that no kept mapping
    authorizes; kept matters only when a mapping on any address is revoked
    while the new table still authorizes some of its addresses.

    Several rounds catch flows DNATed by the old rules but entered after a dump.
    Whether everything is gone is decided by the last dump, not by ENOENT replies.
    """
    result = RevokeResult()
    if not revoked:
        return result
    try:
        for round_number in range(ROUNDS + 1):
            matched = ct.dump(revoked, kept)
            if round_number == 0:
                result.matched = len(matched)
            if not matched:
                return result
            if round_number == ROUNDS:
                for mapping, _ in matched:
                    result.remaining[mapping] = (result.remaining.get(mapping) or 0) + 1
                return result
            for name, count in ct.delete([attributes for _, attributes in matched]).items():
                if name == "0":
                    result.deleted += count
                else:
                    result.errors[name] = result.errors.get(name, 0) + count
    except OSError as exc:
        # A timeout carries no errno; name it by its type rather than "None".
        name = type(exc).__name__ if exc.errno is None else errno.errorcode.get(exc.errno, str(exc.errno))
        result.errors[name] = result.errors.get(name, 0) + 1
        # What is left is unknown: every revoked mapping may still have entries.
        result.remaining = {mapping: None for mapping in revoked}
    return result


def probed_ctnetlink() -> Ctnetlink:
    """A ctnetlink socket that answered a request, before anything is committed; conntrack_unavailable otherwise."""
    ct = Ctnetlink()
    try:
        ct.probe()
    except BaseException:
        ct.close()
        raise
    return ct


def drop_between(ct: Ctnetlink, before: Optional[str], after: Optional[str]) -> Dict[str, int]:
    """Drop the connections the table listed as ``before`` authorized and the one listed as ``after`` does not.

    ``before`` is read before the commit and ``after`` once it is verified, on
    the socket probed before the commit; deleting first could let new
    packets rebuild connections under the old rules.  A failure keeps the new
    rules and is raised as connections_not_dropped.
    """
    old, new = _live_mappings(before), _live_mappings(after)
    # A mapping stays when the new table authorizes all its connections:
    # the same mapping, or the same one on any address.
    revoked = frozenset(mapping for mapping in old if _authorizer(new, mapping, dnat=True) is None)
    outcome = revoke(ct, revoked, new)
    if not outcome.complete:
        left = [
            f"{m[0] or '*'} {m[1]}/{m[2]} -> {m[3]}:{m[4]} ({'unknown' if count is None else count} left)"
            for m, count in sorted(outcome.remaining.items())
        ]
        errors = [f"{name} x{count}" for name, count in sorted(outcome.errors.items())]
        raise ConnectionsError(
            "the new rules are in effect, but connections of removed mappings were not dropped: "
            + "; ".join(left + errors),
            code="connections_not_dropped",
            details=outcome.details(committed=True),
        )
    return {"revoked_mappings": len(revoked), "matched": outcome.matched, "deleted": outcome.deleted}


def _live_mappings(listing: Optional[str]) -> FrozenSet[Mapping5]:
    if listing is None:
        return frozenset()
    return expanded_mappings(parse_nft_table_document(listing, "ip", LOHA_NFT_TABLE_NAME))


def _unavailable(code: Optional[int]) -> ConnectionsError:
    name = errno.errorcode.get(code, str(code)) if code else "unknown"
    return ConnectionsError(
        f"conntrack netlink is unavailable ({name}); nothing was changed",
        code="conntrack_unavailable",
        details={"committed": False, "errors": {name: 1}},
    )


# The request of `loha reload --drop-connections`, and its outcome.
#
# One file holds at most one request, so at most one command waits for a drop
# at a time, and the first reconcile that takes the control lock after it is
# written claims it, so exactly one runs it: the command's own reload or one
# that another command started first, which reads the same saved pair.  The
# request records the saved pair it was made for; a reconcile that finds
# another one saved meanwhile drops nothing, because the change was not the
# requester's to drop connections for.  The requester's PID and start time
# tell a request whose command is gone, which nothing would ever collect.

REQUESTED, CLAIMED, DONE = "requested", "claimed", "done"
SUPERSEDED = "superseded"
_REQUEST_FIELDS = frozenset(
    {"schema_version", "id", "requester_pid", "requester_start", "saved_sha256", "state", "claimant_pid", "outcome"}
)


@dataclass(frozen=True)
class DropRequest:
    id: str
    requester_pid: int
    requester_start: str
    saved_sha256: str
    state: str = REQUESTED
    claimant_pid: Optional[int] = None
    # {"code": None, "connections": {...}}, {"code": "superseded"}, or the
    # code, message and details of the ConnectionsError.
    outcome: Optional[Dict[str, Any]] = None


def process_start_time(pid: int) -> Optional[str]:
    """When process ``pid`` started, in clock ticks since boot; None when there is no such process.

    With the PID it names one process: a later process given the same PID
    has another start time.  The command name in /proc/PID/stat may hold
    spaces and parentheses, so the fields are counted after its last ")".
    """
    try:
        text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    fields = text.rpartition(")")[2].split()
    # Field 22 of the file is the 20th after the name.
    return fields[19] if len(fields) > 19 else None


def saved_pair_sha256(config_text: str, rules_text: str) -> str:
    return text_sha256(json.dumps([config_text, rules_text]))


def _requester_running(request: DropRequest) -> bool:
    return process_start_time(request.requester_pid) == request.requester_start


def _read_request(lock: ControlLock) -> Optional[DropRequest]:
    """The request on disk, None when there is none; ValueError when it is not one this version wrote."""
    data = read_private_bytes(lock.paths.drop_request_file)
    if not data:
        return None
    try:
        fields = json.loads(data.decode("utf-8"))
        if not isinstance(fields, dict) or set(fields) != _REQUEST_FIELDS:
            raise ValueError("not a connection-drop request")
        version = fields.pop("schema_version")
        # json reads true as a bool, which compares equal to 1.
        if type(version) is not int or version != 1:
            raise ValueError("not a connection-drop request")
        request = DropRequest(**fields)
    except (UnicodeDecodeError, TypeError) as exc:
        raise ValueError(str(exc)) from exc
    valid = (
        isinstance(request.id, str)
        and type(request.requester_pid) is int
        and isinstance(request.requester_start, str)
        and isinstance(request.saved_sha256, str)
        and request.state in (REQUESTED, CLAIMED, DONE)
        and (request.claimant_pid is None or type(request.claimant_pid) is int)
        and (request.outcome is None if request.state != DONE else _valid_outcome(request.outcome))
    )
    if not valid:
        raise ValueError("not a connection-drop request")
    return request


_COUNTS = frozenset({"revoked_mappings", "matched", "deleted"})


def _valid_outcome(outcome: object) -> bool:
    """Whether ``outcome`` has exactly the fields its code needs, of the right types; a bool is not a count."""
    if not isinstance(outcome, dict):
        return False
    code = outcome.get("code")
    if code is None:
        connections = outcome.get("connections")
        return (
            set(outcome) == {"code", "connections"}
            and isinstance(connections, dict)
            and set(connections) == _COUNTS
            and all(type(value) is int for value in connections.values())
        )
    if code == SUPERSEDED:
        return set(outcome) == {"code"}
    details = outcome.get("details")
    return (
        code in ("conntrack_unavailable", "connections_not_dropped")
        and set(outcome) == {"code", "message", "details"}
        and isinstance(outcome["message"], str)
        and isinstance(details, dict)
        and type(details.get("committed")) is bool
    )


def _write_request(lock: ControlLock, request: DropRequest) -> None:
    paths = lock.paths
    ensure_private_directory(paths.run_dir, owner=paths.owner_uid)
    text = json.dumps({"schema_version": 1, **asdict(request)}, sort_keys=True)
    write_private_text_atomic(paths.drop_request_file, text + "\n", owner=paths.owner_uid)


def _remove_request(lock: ControlLock) -> None:
    remove_path(lock.paths.drop_request_file, owner=lock.paths.owner_uid)


def request_drop(lock: ControlLock, saved: Tuple[str, str]) -> str:
    """Leave this command's request for the next reconcile, for the saved pair ``saved``; return its ID.

    Refused while another command's request is pending; one whose command is
    gone, or that cannot be read, is replaced.
    """
    try:
        current = _read_request(lock)
    except ValueError:
        current = None
    if current is not None and _requester_running(current):
        raise ControlLockError(
            f"another 'loha reload --drop-connections' (process {current.requester_pid}) is in progress"
        )
    pid = os.getpid()
    start = process_start_time(pid)
    if start is None:
        raise ApplyError("cannot read this process's start time from /proc")
    request = DropRequest(
        id=secrets.token_hex(16), requester_pid=pid, requester_start=start, saved_sha256=saved_pair_sha256(*saved)
    )
    _write_request(lock, request)
    return request.id


def take_drop_request(lock: ControlLock, request_id: str) -> Optional[DropRequest]:
    """This command's request as the reconcile left it, removed from disk; None when it is not there.

    While this command's request is pending no other command writes the
    file, so one that cannot be read is what became of it, and is removed too.
    """
    try:
        current = _read_request(lock)
    except ValueError:
        _remove_request(lock)
        return None
    if current is None or current.id != request_id:
        return None
    _remove_request(lock)
    return current


def claim_drop_request(lock: ControlLock, saved: Tuple[str, str]) -> Optional[DropRequest]:
    """The request this reconcile is to run, marked as claimed by it; None when there is none to run.

    ``saved`` is the pair this reconcile loads.  A request whose command is
    gone is discarded, and one made for another pair is answered as
    superseded without dropping anything; both are said on stderr, for the
    journal.
    """
    try:
        current = _read_request(lock)
    except ValueError:
        _remove_request(lock)
        print("WARNING: removed an unreadable connection-drop request", file=sys.stderr)
        return None
    if current is None:
        return None
    if not _requester_running(current):
        _remove_request(lock)
        if current.state == REQUESTED:
            print(
                f"WARNING: discarded the connection-drop request of process {current.requester_pid}, "
                "which is no longer running; no connections are dropped",
                file=sys.stderr,
            )
        return None
    if current.state != REQUESTED:
        # Claimed by an earlier reconcile; its outcome is for the requester.
        return None
    claimant = os.getpid()
    if current.saved_sha256 != saved_pair_sha256(*saved):
        _write_request(lock, replace(current, state=DONE, claimant_pid=claimant, outcome={"code": SUPERSEDED}))
        print(
            f"WARNING: the configuration changed after process {current.requester_pid} asked to drop "
            "connections; no connections are dropped",
            file=sys.stderr,
        )
        return None
    claimed = replace(current, state=CLAIMED, claimant_pid=claimant)
    _write_request(lock, claimed)
    return claimed


def finish_drop_request(lock: ControlLock, request: DropRequest, outcome: Dict[str, Any]) -> None:
    _write_request(lock, replace(request, state=DONE, outcome=outcome))


def outcome_of(error: ConnectionsError) -> Dict[str, Any]:
    return {"code": error.code, "message": str(error), "details": error.details}
