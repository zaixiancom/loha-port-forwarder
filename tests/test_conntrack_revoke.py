import errno
import json
import socket
import struct
import unittest
from pathlib import Path
from unittest.mock import patch

from loha import conntrack_revoke
from loha.conntrack_revoke import (
    CT_DELETE,
    CT_GET,
    CT_GET_STATS,
    CTA_ID,
    CTA_TUPLE_ORIG,
    CTA_TUPLE_REPLY,
    CTA_ZONE,
    Ctnetlink,
    delete_message,
    drop_between,
    expanded_mappings,
    probed_ctnetlink,
    revoke,
)
from loha.exceptions import ConnectionsError
from loha.models import RenderContext
from loha.nft_semantics import parse_nft_table_document
from loha.render import render_ruleset
from loha.rules import parse_rules_text
from test_render import base_config

FIXTURE = json.loads((Path(__file__).parent / "fixtures" / "ctnetlink-ipv4-dump-6.12.json").read_text(encoding="utf-8"))
RECORDED = {name: bytes.fromhex(text) for name, text in FIXTURE["entries"].items()}
HEADER = struct.Struct("=IHHII")
ATTR = struct.Struct("=HH")
REMOVED_8080 = ("198.51.100.1", "tcp", 8080, "192.0.2.2", 80)
REMOVED_8081 = ("198.51.100.6", "tcp", 8081, "192.0.2.2", 81)


def attributes(message: bytes) -> dict:
    """Top-level attributes of a ctnetlink message, as raw bytes, padding excluded."""
    found, pos = {}, HEADER.size + 4
    while pos + ATTR.size <= len(message):
        length, kind = ATTR.unpack_from(message, pos)
        found[kind & 0x3FFF] = message[pos:pos + length]
        pos += (length + 3) & ~3
    return found


def messages(data: bytes):
    pos = 0
    while pos < len(data):
        length = HEADER.unpack_from(data, pos)[0]
        yield data[pos:pos + length]
        pos += (length + 3) & ~3


def _derived(message: bytes, *, port: int, destination: str = "", dnat: bool = True) -> bytes:
    """A recorded entry with another original destination port (and address), DNAT status bit as given."""
    data = bytearray(message)
    pos = HEADER.size + 4
    while pos + ATTR.size <= len(data):
        length, kind = ATTR.unpack_from(data, pos)
        if kind & 0x3FFF == CTA_TUPLE_ORIG:
            original = conntrack_revoke._tuple_of(data, pos, pos + length)
            segment = bytes(data[pos:pos + length]).replace(struct.pack("!H", original[4]), struct.pack("!H", port))
            if destination:
                segment = segment.replace(socket.inet_aton(original[1]), socket.inet_aton(destination))
            data[pos:pos + length] = segment
        elif kind & 0x3FFF == 3:  # CTA_STATUS
            status = struct.unpack_from("!I", data, pos + ATTR.size)[0]
            struct.pack_into("!I", data, pos + ATTR.size, status | 0x20 if dnat else status & ~0x20)
        pos += (length + 3) & ~3
    return bytes(data)


class FakeKernel:
    """A ctnetlink socket over the recorded table: dumps it, deletes by tuple, zone and ID."""

    def __init__(self, table, *, stats_error=0, delete_error=0):
        self.table = list(table)
        self.stats_error, self.delete_error = stats_error, delete_error
        self.sent, self.replies = [], []
        self.timeout = None
        # Replies another process sends ahead of the kernel's, as (port ID, message).
        self.forged = []

    def _reply(self, kind, seq, body=b""):
        self.replies.append(HEADER.pack(HEADER.size + len(body), kind, 0, seq, 0) + body)

    def settimeout(self, value):
        self.timeout = value

    def _ack(self, seq, code):
        self._reply(2, seq, struct.pack("=i", -code) + b"\0" * HEADER.size)

    def send(self, data):
        for message in messages(data):
            self.sent.append(message)
            _, kind, _, seq, _ = HEADER.unpack_from(message)
            for sender, forged in self.forged:
                self.replies.append((sender, forged(seq)))
            self.forged = []
            if kind & 0xFF == CT_GET_STATS:
                self._ack(seq, self.stats_error)
            elif kind & 0xFF == CT_GET:
                for entry in self.table:
                    self.replies.append(entry[:8] + struct.pack("=I", seq) + entry[12:])
                self._reply(3, seq, b"\0\0\0\0")
            elif kind & 0xFF == CT_DELETE:
                wanted = attributes(message)
                hits = [e for e in self.table if {k: attributes(e).get(k) for k in wanted} == wanted]
                if self.delete_error:
                    self._ack(seq, self.delete_error)
                elif hits:
                    self.table = [e for e in self.table if e not in hits]
                    self._ack(seq, 0)
                else:
                    self._ack(seq, errno.ENOENT)

    def recvfrom_into(self, buf):
        reply = self.replies.pop(0)
        sender, data = reply if isinstance(reply, tuple) else (0, reply)
        buf[:len(data)] = data
        return len(data), (sender, 0)

    def close(self):
        pass


def mappings(rules_text, **config):
    rendered = render_ruleset(RenderContext(base_config(DEFAULT_SNAT_IP="198.51.100.1", **config), parse_rules_text(rules_text)))
    return expanded_mappings(parse_nft_table_document(rendered.expected_nft_structure, "ip", "loha_port_forwarder"))


class ConntrackRevokeTests(unittest.TestCase):
    def test_the_revoked_mappings_are_the_difference_of_both_expansions(self):
        rules = "BACKEND\tWEB\t192.0.2.2\nPORT\ttcp\t8080-8081\tWEB\t80-81\nPORT\tudp\t198.51.100.6:53\tWEB\t53\n"
        old = mappings(rules, LISTEN_IPS="198.51.100.1,198.51.100.6")
        self.assertEqual(
            {
                ("198.51.100.1", "tcp", 8080, "192.0.2.2", 80), ("198.51.100.1", "tcp", 8081, "192.0.2.2", 81),
                ("198.51.100.6", "tcp", 8080, "192.0.2.2", 80), ("198.51.100.6", "tcp", 8081, "192.0.2.2", 81),
                ("198.51.100.6", "udp", 53, "192.0.2.2", 53),
            },
            old,
        )
        # Only LISTEN_IPS shrinks: no map or binding element changes, yet the general
        # rules on the address that went are revoked.
        new = mappings(rules.replace("198.51.100.6:53", "198.51.100.1:53"), LISTEN_IPS="198.51.100.1")
        self.assertEqual(
            {
                ("198.51.100.6", "tcp", 8080, "192.0.2.2", 80), ("198.51.100.6", "tcp", 8081, "192.0.2.2", 81),
                ("198.51.100.6", "udp", 53, "192.0.2.2", 53),
            },
            old - new,
        )

    def test_a_delete_echoes_the_dumped_tuple_zone_and_id(self):
        kernel = FakeKernel(RECORDED.values())
        matched = Ctnetlink(kernel).dump(frozenset({REMOVED_8080, REMOVED_8081}))
        self.assertEqual({REMOVED_8080, REMOVED_8081}, {mapping for mapping, _ in matched})
        for name in ("loha_listen_8080", "loha_zone1_second_listen_8081"):
            recorded = attributes(RECORDED[name])
            sent = attributes(delete_message(1, next(a for m, a in matched if a[CTA_TUPLE_ORIG] == recorded[CTA_TUPLE_ORIG])))
            with self.subTest(name):
                self.assertEqual({k: recorded[k] for k in (CTA_TUPLE_ORIG, CTA_ZONE, CTA_ID) if k in recorded}, sent)
        self.assertIn(CTA_ZONE, attributes(RECORDED["loha_zone1_second_listen_8081"]))
        self.assertNotIn(CTA_ZONE, attributes(RECORDED["loha_listen_8080"]))

    def test_a_delete_that_could_flush_the_table_is_refused(self):
        tuple_attr = attributes(RECORDED["loha_listen_8080"])[CTA_TUPLE_ORIG]
        reply_attr = attributes(RECORDED["loha_listen_8080"])[CTA_TUPLE_REPLY]
        for name, attrs in (
            ("empty", {}),
            ("ID only", {CTA_ID: ATTR.pack(8, CTA_ID) + b"\0\0\0\1"}),
            ("zone only", {CTA_ZONE: ATTR.pack(6, CTA_ZONE) + b"\0\1"}),
            ("reply tuple in the original's place", {CTA_TUPLE_ORIG: reply_attr}),
            ("another attribute", {CTA_TUPLE_ORIG: tuple_attr, 25: ATTR.pack(4, 25)}),
        ):
            with self.subTest(name), self.assertRaises(ValueError):
                delete_message(1, attrs)

    def test_revoke_deletes_only_the_revoked_entries_and_checks_with_a_new_dump(self):
        kernel = FakeKernel(RECORDED.values())
        outcome = revoke(Ctnetlink(kernel), frozenset({REMOVED_8080, REMOVED_8081}))
        self.assertEqual((2, 2, {}, {}), (outcome.matched, outcome.deleted, outcome.remaining, outcome.errors))
        self.assertTrue(outcome.complete)
        # Another software's DNAT on the same listen address and port stays.
        self.assertEqual([RECORDED[n] for n in ("igmp", "third_party_zone1_listen_8080", "loha_kept_listen_9090")], kernel.table)
        dumps = [m for m in kernel.sent if HEADER.unpack_from(m)[1] & 0xFF == CT_GET]
        self.assertEqual(2, len(dumps))

    def test_entries_left_after_three_rounds_fail_with_the_details(self):
        kernel = FakeKernel(RECORDED.values(), delete_error=errno.EBUSY)
        with self.assertRaises(ConnectionsError) as ctx:
            drop_between(
                Ctnetlink(kernel), self._listing("198.51.100.1,198.51.100.6"), self._listing("198.51.100.1", rules="")
            )
        self.assertEqual("connections_not_dropped", ctx.exception.code)
        self.assertEqual(
            {
                "committed": True,
                "matched": 2,
                "deleted": 0,
                "remaining": [
                    {"listen_ip": "198.51.100.1", "proto": "tcp", "listen_port": 8080, "destination_ip": "192.0.2.2", "destination_port": 80, "count": 1},
                    {"listen_ip": "198.51.100.6", "proto": "tcp", "listen_port": 8081, "destination_ip": "192.0.2.2", "destination_port": 81, "count": 1},
                ],
                "errors": {"EBUSY": 6},
            },
            ctx.exception.details,
        )
        self.assertIn("198.51.100.1 tcp/8080 -> 192.0.2.2:80 (1 left)", str(ctx.exception))

    def test_a_socket_error_while_revoking_is_named_and_leaves_the_rest_unknown(self):
        # A timeout has no errno; it is named by its type, not as "None".
        for error, name in ((OSError(errno.EIO, "I/O error"), "EIO"), (TimeoutError("timed out"), "TimeoutError")):
            with self.subTest(name):
                kernel = FakeKernel(RECORDED.values())
                kernel.recvfrom_into = lambda buf, error=error: (_ for _ in ()).throw(error)
                outcome = revoke(Ctnetlink(kernel), frozenset({REMOVED_8080}))
                self.assertEqual(({name: 1}, {REMOVED_8080: None}), (outcome.errors, outcome.remaining))
                self.assertFalse(outcome.complete)

    def test_the_socket_waits_at_least_ten_seconds_but_not_forever(self):
        kernel = FakeKernel(RECORDED.values())
        Ctnetlink(kernel)
        self.assertIsNotNone(kernel.timeout)
        self.assertGreaterEqual(kernel.timeout, 10)

    def test_replies_from_anything_but_the_kernel_are_ignored(self):
        def forged_ack(seq):
            return HEADER.pack(HEADER.size + 4 + HEADER.size, 2, 0, seq, 0) + struct.pack("=i", 0) + b"\0" * HEADER.size

        kernel = FakeKernel(RECORDED.values(), stats_error=errno.EPERM)
        kernel.forged = [(4242, forged_ack)]
        with self.assertRaises(ConnectionsError) as ctx:
            Ctnetlink(kernel).probe()
        self.assertEqual({"EPERM": 1}, ctx.exception.details["errors"])

    def test_a_failed_probe_is_conntrack_unavailable(self):
        kernel = FakeKernel(RECORDED.values(), stats_error=errno.EPERM)
        with patch.object(conntrack_revoke, "Ctnetlink", lambda: Ctnetlink(kernel)), self.assertRaises(ConnectionsError) as ctx:
            probed_ctnetlink()
        self.assertEqual(("conntrack_unavailable", {"committed": False, "errors": {"EPERM": 1}}), (ctx.exception.code, ctx.exception.details))

    def test_a_dynamic_table_maps_on_any_address(self):
        self.assertEqual(
            {(None, "tcp", 8080, "192.0.2.2", 80), (None, "tcp", 8081, "192.0.2.2", 81)},
            mappings("PORT\ttcp\t8080-8081\t192.0.2.2\t80-81\n", LISTEN_IPS="dynamic"),
        )

    def test_the_connections_dropped_across_listen_modes_are_those_only_the_old_table_authorized(self):
        everything = list(RECORDED)
        for name, old, new, counts, dropped in (
            # Four keys: every address loses the removed mappings, other backends stay.
            ("dynamic to dynamic", self._listing("dynamic"), self._listing("dynamic", rules=""), (2, 2, 2),
             {"loha_listen_8080", "loha_zone1_second_listen_8081"}),
            # The same mappings on any address authorize what they did on each listen address.
            ("fixed to dynamic", self._listing("198.51.100.1,198.51.100.6"), self._listing("dynamic"), (0, 0, 0), set()),
            # Only the connections to an address left out of LISTEN_IPS go.
            ("dynamic to fixed", self._listing("dynamic"), self._listing("198.51.100.1"), (2, 1, 1),
             {"loha_zone1_second_listen_8081"}),
        ):
            with self.subTest(name):
                kernel = FakeKernel(RECORDED.values())
                connections = drop_between(Ctnetlink(kernel), old, new)
                self.assertEqual(dict(zip(("revoked_mappings", "matched", "deleted"), counts)), connections)
                self.assertEqual([RECORDED[n] for n in everything if n not in dropped], kernel.table)

    def test_entries_are_filtered_by_protocol_and_port_before_their_reply_tuple_is_read(self):
        reply_tuples = []
        tuple_of = conntrack_revoke._tuple_of

        def recording(buf, start, end):
            if ATTR.unpack_from(buf, start)[1] & 0x3FFF == CTA_TUPLE_REPLY:
                reply_tuples.append(tuple_of(buf, start, end))
            return tuple_of(buf, start, end)

        with patch.object(conntrack_revoke, "_tuple_of", recording):
            matched = Ctnetlink(FakeKernel(RECORDED.values())).dump(frozenset({(None, "tcp", 8080, "192.0.2.2", 80)}))
        self.assertEqual([(None, "tcp", 8080, "192.0.2.2", 80)], [mapping for mapping, _ in matched])
        # The igmp entry, port 8081 and port 9090 are skipped on their original tuple alone.
        self.assertEqual({("192.0.2.2", "198.51.100.2"), ("192.0.2.3", "198.51.100.3")}, {t[:2] for t in reply_tuples})

    def test_a_mapping_on_any_address_drops_only_translated_connections(self):
        # Derived from the recorded port 8080 entry: the same connection to
        # port 80, and a direct one to the backend's address and port, which
        # nothing translated (its reply tuple is the recorded one as it is).
        translated = _derived(RECORDED["loha_listen_8080"], port=80)
        direct = _derived(RECORDED["loha_listen_8080"], port=80, destination="192.0.2.2", dnat=False)
        kernel = FakeKernel([translated, direct])
        outcome = revoke(Ctnetlink(kernel), frozenset({(None, "tcp", 80, "192.0.2.2", 80)}))
        self.assertEqual((1, 1), (outcome.matched, outcome.deleted))
        self.assertEqual([direct], kernel.table)

    def test_a_mapping_on_a_listen_address_drops_only_translated_connections(self):
        # The recorded port 8080 entry, and the same addresses and ports with
        # the DNAT status bit cleared: nothing translated that one.
        translated = RECORDED["loha_listen_8080"]
        untranslated = _derived(translated, port=8080, dnat=False)
        for entry, expected in ((translated, [REMOVED_8080]), (untranslated, [])):
            with self.subTest(dnat=entry is translated):
                matched = Ctnetlink(FakeKernel([entry])).dump(frozenset({REMOVED_8080}))
                self.assertEqual(expected, [mapping for mapping, _ in matched])

    def test_a_mapping_on_any_address_is_reported_without_a_listen_address(self):
        kernel = FakeKernel(RECORDED.values(), delete_error=errno.EBUSY)
        with self.assertRaises(ConnectionsError) as ctx:
            drop_between(Ctnetlink(kernel), self._listing("dynamic"), self._listing("dynamic", rules=""))
        self.assertEqual(
            [
                {"listen_ip": None, "proto": "tcp", "listen_port": 8080, "destination_ip": "192.0.2.2", "destination_port": 80, "count": 1},
                {"listen_ip": None, "proto": "tcp", "listen_port": 8081, "destination_ip": "192.0.2.2", "destination_port": 81, "count": 1},
            ],
            ctx.exception.details["remaining"],
        )
        self.assertIn("* tcp/8080 -> 192.0.2.2:80 (1 left)", str(ctx.exception))

    @staticmethod
    def _listing(listen_ips, rules="PORT\ttcp\t8080-8081\t192.0.2.2\t80-81\n"):
        rendered = render_ruleset(RenderContext(base_config(LISTEN_IPS=listen_ips, DEFAULT_SNAT_IP="198.51.100.1"), parse_rules_text(rules)))
        return rendered.expected_nft_structure


if __name__ == "__main__":
    unittest.main()
