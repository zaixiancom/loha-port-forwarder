import copy
import json
from pathlib import Path
import unittest

from loha.nft_semantics import (
    NftDriftRecord,
    NftSemanticError,
    load_nft_drift_record,
    parse_nft_table_document,
    serialize_nft_drift_record,
    judge_nft_sync,
    nft_drift_hash,
    verify_nft_apply_evidence,
)
from nft_fixtures import foreign_forward_accept_rule, with_rule_expressions


FAMILY = "ip"
TABLE = "loha_port_forwarder"
HASH = "0" * 64


SYNCED_STATE = ("synced", "")
MISMATCH = ("unsynced", "nft_semantic_mismatch")


def _state(expected, live_document, applied_nft_hash=None):
    verdict = judge_nft_sync(expected, live_document, applied_nft_hash=applied_nft_hash)
    return verdict.status, verdict.reason


def _meta(version="1.1.3"):
    return {
        "metainfo": {
            "version": version,
            "release_name": "test nft",
            "json_schema_version": 1,
        }
    }


def _table_record(handle):
    return {"table": {"family": FAMILY, "name": TABLE, "handle": handle}}


def _chain_record(handle):
    return {
        "chain": {
            "family": FAMILY,
            "table": TABLE,
            "name": "forward",
            "handle": handle,
            "type": "filter",
            "hook": "forward",
            "prio": -5,
            "policy": "accept",
        }
    }


def _map_record(handle):
    return {
        "map": {
            "family": FAMILY,
            "table": TABLE,
            "name": "dnat_rules",
            "handle": handle,
            "type": ["inet_proto", "inet_service"],
            "map": ["ipv4_addr", "inet_service"],
            "elem": [],
        }
    }


def _set_record(handle):
    return {
        "set": {
            "family": FAMILY,
            "table": TABLE,
            "name": "listen_ips",
            "handle": handle,
            "type": "ipv4_addr",
            "elem": ["198.51.100.2"],
        }
    }


def _rule_record(handle, packets, bytes_count):
    return {
        "rule": {
            "family": FAMILY,
            "table": TABLE,
            "chain": "forward",
            "handle": handle,
            "expr": [
                {
                    "match": {
                        "op": "==",
                        "left": {"meta": {"key": "iifname"}},
                        "right": "eth1",
                    }
                },
                {"counter": {"packets": packets, "bytes": bytes_count}},
                {"drop": None},
            ],
        }
    }


class NftSemanticComparisonTests(unittest.TestCase):
    def test_full_table_comparison_ignores_handles_and_counter_values_only(self):
        apply_evidence = {
            "nftables": [
                _meta(),
                {"add": _table_record(10)},
                {"add": _chain_record(11)},
                {"add": _map_record(12)},
                {"add": _set_record(13)},
                {"add": _rule_record(14, 0, 0)},
            ]
        }
        live_listing = {
            "nftables": [
                _meta("1.1.3"),
                _table_record(90),
                _chain_record(91),
                _map_record(92),
                _set_record(93),
                _rule_record(94, 572, 43120),
            ]
        }

        expected = parse_nft_table_document(apply_evidence, FAMILY, TABLE)
        observed = parse_nft_table_document(live_listing, FAMILY, TABLE)

        self.assertEqual(expected, observed)
        self.assertEqual(SYNCED_STATE, _state(expected, live_listing))

        drifted_listing = copy.deepcopy(live_listing)
        drifted_listing["nftables"].append(
            {
                "rule": {
                    "family": FAMILY,
                    "table": TABLE,
                    "chain": "forward",
                    "handle": 95,
                    "expr": [{"drop": None}],
                }
            }
        )
        drifted = parse_nft_table_document(drifted_listing, FAMILY, TABLE)
        self.assertNotEqual(expected, drifted)
        self.assertEqual(MISMATCH, _state(expected, drifted_listing))

        without_counter = copy.deepcopy(live_listing)
        without_counter["nftables"][-1]["rule"]["expr"].pop(1)
        self.assertNotEqual(
            expected,
            parse_nft_table_document(without_counter, FAMILY, TABLE),
        )

    def test_snapshot_verification_requires_present_matching_live_table(self):
        live = {
            "nftables": [
                _meta(),
                _table_record(1),
                _chain_record(2),
                _rule_record(3, 0, 0),
            ]
        }
        expected = parse_nft_table_document(live, FAMILY, TABLE)

        self.assertEqual(SYNCED_STATE, _state(expected, live))
        self.assertEqual(("unsynced", "nft_table_missing"), _state(expected, None))

        drifted = copy.deepcopy(live)
        drifted["nftables"][2]["chain"]["policy"] = "drop"
        self.assertEqual(MISMATCH, _state(expected, drifted))

    def test_real_nftables_0_9_4_listing_preserves_owned_semantics(self):
        fixture = Path(__file__).parent / "fixtures" / "nftables-0.9.4-list.json"
        document = json.loads(fixture.read_text(encoding="utf-8"))

        self.assertEqual("0.9.4", document["nftables"][0]["metainfo"]["version"])
        snapshot = parse_nft_table_document(document, FAMILY, TABLE)
        semantics = json.loads(snapshot.canonical_json)
        self.assertEqual({"family": FAMILY, "name": TABLE}, semantics["table"])
        self.assertEqual(["forward"], [chain["name"] for chain in semantics["chains"]])

        objects = {item["name"]: item for item in semantics["objects"]}
        self.assertEqual(
            [[{"concat": ["tcp", 80]}, {"concat": ["198.51.100.2", 8080]}]],
            objects["dnat_rules"]["elem"],
        )
        self.assertEqual(["198.51.100.2"], objects["listen_ips"]["elem"])

        rule = semantics["rules"][0]["items"][0]
        self.assertEqual({"counter": {}}, rule["expr"][1])
        self.assertIn("drop", rule["expr"][2])

    def test_native_echo_and_exact_live_list_are_both_required(self):
        fixture = Path(__file__).parent / "fixtures" / "nftables-0.9.4-list.json"
        live = fixture.read_text(encoding="utf-8")
        expected = parse_nft_table_document(live, FAMILY, TABLE)
        native_echo = "add table ip loha_port_forwarder\nadd chain ip loha_port_forwarder forward\n"

        verified = verify_nft_apply_evidence(expected, native_echo, live)

        self.assertEqual(expected, verified.expected)
        self.assertEqual(expected, verified.observed)
        self.assertEqual(native_echo, verified.echo_text)
        with self.assertRaisesRegex(NftSemanticError, "no command echo"):
            verify_nft_apply_evidence(expected, "", live)
        with self.assertRaisesRegex(NftSemanticError, "missing"):
            verify_nft_apply_evidence(expected, native_echo, None)

        drifted = json.loads(live)
        drifted["nftables"].append(foreign_forward_accept_rule(handle=99))
        with self.assertRaisesRegex(NftSemanticError, "does not match"):
            verify_nft_apply_evidence(expected, native_echo, drifted)

    def test_unknown_schema_version_fails_closed(self):
        unsupported = {"nftables": [_meta(), _table_record(1), _chain_record(2)]}
        unsupported["nftables"][0]["metainfo"]["json_schema_version"] = 2

        with self.assertRaisesRegex(NftSemanticError, "schema version"):
            parse_nft_table_document(unsupported, FAMILY, TABLE)

    def test_the_drift_record_round_trips_and_refuses_any_other_format(self):
        for local_check in (True, False):
            record = NftDriftRecord(ruleset_sha256="1" * 64, nft_sha256=HASH, listen_local_check=local_check)
            stored = serialize_nft_drift_record(record)
            self.assertEqual(record, load_nft_drift_record(stored.encode("utf-8")))
        with self.assertRaisesRegex(NftSemanticError, "hash"):
            serialize_nft_drift_record(NftDriftRecord(ruleset_sha256="abc", nft_sha256=HASH, listen_local_check=True))
        payload = json.loads(stored)
        without_local_check = {key: value for key, value in payload.items() if key != "listen_local_check"}
        with self.assertRaisesRegex(NftSemanticError, "unsupported format"):
            load_nft_drift_record(json.dumps(without_local_check).encode("utf-8"))
        for change in (
            {"nft_sha256": "G" * 64},
            {"schema_version": 2},
            {"schema_version": True},
            {"desired_revision": 7},
            {"listen_local_check": None},
            {"listen_local_check": 1},
            {"listen_local_check": "true"},
        ):
            with self.subTest(change=change):
                with self.assertRaisesRegex(NftSemanticError, "unsupported format"):
                    load_nft_drift_record(json.dumps(dict(payload, **change)).encode("utf-8"))
        for document in (b"", b"not json", b"\xff" + stored.encode("utf-8")):
            with self.subTest(document=document):
                with self.assertRaises(NftSemanticError):
                    load_nft_drift_record(document)

    def test_map_elements_are_order_independent_and_value_sensitive(self):
        elements = [
            {"val": {"concat": ["tcp", 8080]}, "data": {"concat": ["198.51.100.10", 80]}},
            {"val": {"concat": ["udp", 5353]}, "data": {"concat": ["198.51.100.11", 5353]}},
        ]
        apply_evidence = {
            "nftables": [
                _meta(),
                {"add": _table_record(1)},
                {"add": _chain_record(2)},
                {"add": _map_record(3)},
                {
                    "add": {
                        "element": {
                            "family": FAMILY,
                            "table": TABLE,
                            "name": "dnat_rules",
                            "elem": list(reversed(elements)),
                        }
                    }
                },
            ]
        }
        live_map = _map_record(90)
        live_map["map"]["elem"] = [
            [
                {"concat": ["tcp", 8080]},
                {"concat": ["198.51.100.10", 80]},
            ],
            [
                {"concat": ["udp", 5353]},
                {"concat": ["198.51.100.11", 5353]},
            ],
        ]
        live_listing = {
            "nftables": [_meta(), _table_record(91), _chain_record(92), live_map]
        }

        expected = parse_nft_table_document(apply_evidence, FAMILY, TABLE)
        observed = parse_nft_table_document(live_listing, FAMILY, TABLE)
        self.assertEqual(expected, observed)

        drifted_listing = copy.deepcopy(live_listing)
        drifted_listing["nftables"][-1]["map"]["elem"][0][1]["concat"][0] = "198.51.100.99"
        self.assertNotEqual(
            expected,
            parse_nft_table_document(drifted_listing, FAMILY, TABLE),
        )


class AddressIntervalSetCoverageTests(unittest.TestCase):
    """Address interval sets compare by the addresses they cover.

    nft lists these sets as loaded, so the live listings here are the
    rendered document with the set contents rewritten the way nft rewrites
    anonymous interval sets: merged prefixes and host ranges. Coverage keeps
    such a listing equal, and nothing else.
    """

    BASE = {
        "EXTERNAL_IFS": "eth0",
        "LISTEN_IPS": "203.0.113.10,203.0.113.11",
        "DEFAULT_SNAT_IP": "203.0.113.10",
        "LAN_IFS": "br0",
        "LAN_NETS": "192.168.0.0/25,192.168.0.128/25,10.0.0.1/32,10.0.0.2/32",
        "PROTECTION_MODE": "both",
        "PROTECTED_NETS": "",
        "ENABLE_EGRESS_SNAT": "off",
        "EGRESS_NETS": "",
        "ENABLE_HAIRPIN": "on",
        "ENABLE_WAN_TO_WAN": "on",
        "ENABLE_TCPMSS_CLAMP": "off",
        "COUNTER_MODE": "minimal",
        "INTERNAL_IFS": "eth2",
        "ENABLE_STRICT_LAN_VALIDATION": "on",
        "TRUSTED_INTERNAL_NETS": "10.9.0.0/25,10.9.0.128/25",
    }

    def setUp(self):
        from loha.config import effective_config, normalize_mapping
        from loha.models import RenderContext
        from loha.render import render_ruleset
        from loha.rules import parse_rules_text

        config = effective_config(normalize_mapping(dict(self.BASE)))
        self.document = json.loads(
            render_ruleset(RenderContext(config=config, rules=parse_rules_text(""))).expected_nft_structure
        )
        self.expected = parse_nft_table_document(copy.deepcopy(self.document), FAMILY, TABLE)

    def _live(self, **elements):
        """The rendered document as nft would list it, with some set contents replaced."""
        live = copy.deepcopy(self.document)
        for record in live["nftables"]:
            for kind in ("set", "map"):
                if kind in record:
                    record[kind]["handle"] = 7
                    if record[kind].get("flags") == ["interval"]:
                        record[kind]["flags"] = "interval"
            element = record.get("element")
            if element and element["name"] in elements:
                element["elem"] = elements[element["name"]]
        return live

    def _assert_mismatch(self, live):
        self.assertEqual(MISMATCH, _state(self.expected, live))

    def test_the_listing_as_loaded_matches(self):
        self.assertEqual(SYNCED_STATE, _state(self.expected, self._live()))

    def test_merged_prefixes_and_host_ranges_still_match(self):
        merged = {
            "lan_nets": [{"prefix": {"addr": "192.168.0.0", "len": 24}}, {"range": ["10.0.0.1", "10.0.0.2"]}],
            "protected_nets": [{"range": ["10.0.0.1", "10.0.0.2"]}, {"prefix": {"addr": "192.168.0.0", "len": 24}}],
            "trusted_internal_nets": [{"prefix": {"addr": "10.9.0.0", "len": 24}}],
        }
        self.assertEqual(SYNCED_STATE, _state(self.expected, self._live(**merged)))

    def test_a_different_covered_range_still_mismatches(self):
        self._assert_mismatch(self._live(trusted_internal_nets=[{"prefix": {"addr": "10.9.0.0", "len": 23}}]))

    def test_a_missing_part_of_the_coverage_still_mismatches(self):
        lan = [{"prefix": {"addr": "192.168.0.0", "len": 24}}, "10.0.0.1"]
        self._assert_mismatch(self._live(lan_nets=lan))

    def test_an_element_coverage_cannot_read_keeps_the_set_as_listed(self):
        # Covering only the readable elements would hide the unreadable one.
        lan = [{"prefix": {"addr": "192.168.0.0", "len": 24}}, {"range": ["10.0.0.1", "10.0.0.2"]}, "not-an-address"]
        self._assert_mismatch(self._live(lan_nets=lan))

    def test_coverage_is_not_applied_to_sets_without_the_interval_flag(self):
        # listen_ips holds two adjacent hosts; a range is not what was loaded.
        self._assert_mismatch(self._live(listen_ips=[{"range": ["203.0.113.10", "203.0.113.11"]}]))

    def test_set_flags_compare_as_a_set_of_names(self):
        live = self._live()
        for record in live["nftables"]:
            if record.get("set", {}).get("name") == "lan_nets":
                record["set"]["flags"] = ["interval", "constant"]
        self._assert_mismatch(live)


class SyncedOrUnsyncedVerdictTests(unittest.TestCase):
    """The nft judgement shared by apply and status."""

    PROTECTION_MODE = "both"
    INVALID_DROP = [
        {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "eth0"}},
        {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "invalid"}},
        {"counter": None},
        {"drop": None},
    ]

    def setUp(self):
        from loha.config import normalize_mapping
        from loha.models import RenderContext
        from loha.render import render_ruleset
        from loha.rules import parse_rules_text

        config = normalize_mapping(dict(AddressIntervalSetCoverageTests.BASE, PROTECTION_MODE=self.PROTECTION_MODE))
        rules = parse_rules_text("BACKEND\tVM\t192.168.0.20\nPORT\ttcp\t8080\tVM\t80\n")
        rendered = render_ruleset(RenderContext(config=config, rules=rules)).expected_nft_structure
        self.expected = parse_nft_table_document(rendered, FAMILY, TABLE)
        # As nft lists the first forward rule; the rendered document has no expressions.
        self.document = with_rule_expressions(rendered, self.INVALID_DROP)

    def _listing(self, document=None, *, packets=0, version="1.0.6", handle_base=1, comments=False):
        """A listing nft could print for the document: handles, rule indices, counter values,
        optional comments and a metainfo added."""
        live = json.loads(document or self.document)
        live["nftables"][0] = _meta(version)
        positions = {}
        for offset, record in enumerate(live["nftables"][1:]):
            payload = next(iter(record.values()))
            if "element" not in record:
                payload["handle"] = handle_base + offset
            if "rule" in record:
                payload["index"] = positions.setdefault(payload["chain"], 0)
                positions[payload["chain"]] += 1
                if comments:
                    payload["comment"] = f"note {offset}"
            if "counter" in record:
                payload.update(packets=packets, bytes=packets * 60)
            for expression in payload.get("expr", []):
                # A named counter reference stays its name; only anonymous counters carry values.
                if "counter" in expression and expression["counter"] is None:
                    expression["counter"] = {"packets": packets, "bytes": packets * 60}
        return json.dumps(live)

    def _judge(self, live, applied_nft_hash=None):
        return judge_nft_sync(self.expected, live, applied_nft_hash=applied_nft_hash)

    def test_matching_structure_is_synced_while_the_hash_holds(self):
        verdict = self._judge(self._listing())
        self.assertEqual(("synced", ""), (verdict.status, verdict.reason))
        held = self._judge(self._listing(packets=7), applied_nft_hash=verdict.observed_hash)
        self.assertEqual(("synced", ""), (held.status, held.reason))

    def test_the_drift_hash_ignores_counters_handles_indices_comments_and_metainfo(self):
        # The five things normalization drops, each varied on its own.
        quiet = self._judge(self._listing()).observed_hash
        self.assertEqual(64, len(quiet))
        for name, listing in (
            ("counters", self._listing(packets=12345)),
            ("handles", self._listing(handle_base=500)),
            ("comments", self._listing(comments=True)),
            ("metainfo", self._listing(version="1.1.7")),
        ):
            with self.subTest(varied=name):
                self.assertEqual(quiet, self._judge(listing).observed_hash)
        # Rule indices are dropped too, so only the rule order they describe counts.
        reindexed = json.loads(self._listing())
        for record in reindexed["nftables"]:
            if "rule" in record:
                record["rule"]["index"] += 100
        self.assertEqual(quiet, self._judge(json.dumps(reindexed)).observed_hash)

    def test_a_changed_rule_expression_is_drift_once_a_hash_is_recorded(self):
        applied = self._judge(self._listing())
        changed = self._listing(with_rule_expressions(self.document, [*self.INVALID_DROP[:2], {"accept": None}]))
        # The structure still matches, so an apply would accept it and record its hash.
        self.assertEqual("synced", self._judge(changed).status)
        verdict = self._judge(changed, applied_nft_hash=applied.observed_hash)
        self.assertEqual(("unsynced", "nft_drift"), (verdict.status, verdict.reason))
        self.assertNotEqual(applied.observed_hash, verdict.observed_hash)

    def test_structural_differences_are_unsynced_even_with_the_applied_hash(self):
        def changed(edit):
            live = json.loads(self._listing())
            edit(live["nftables"])
            return json.dumps(live)

        def extra_rule(records):
            records.append(foreign_forward_accept_rule(handle=99))

        def chain_policy(records):
            next(r for r in records if r.get("chain", {}).get("name") == "forward")["chain"]["policy"] = "drop"

        def set_flags(records):
            next(r for r in records if r.get("set", {}).get("name") == "lan_nets")["set"]["flags"] = []

        def set_element(records):
            next(r for r in records if r.get("element", {}).get("name") == "listen_ips")["element"]["elem"] = ["203.0.113.12"]

        def missing_object(records):
            records.remove(next(r for r in records if r.get("set", {}).get("name") == "protected_backend_hosts"))
            records.remove(next(r for r in records if r.get("element", {}).get("name") == "protected_backend_hosts"))

        for edit in (extra_rule, chain_policy, set_flags, set_element, missing_object):
            with self.subTest(edit=edit.__name__):
                live = changed(edit)
                verdict = self._judge(live, applied_nft_hash=self._judge(live).observed_hash)
                self.assertEqual(("unsynced", "nft_semantic_mismatch"), (verdict.status, verdict.reason))

    def test_a_missing_table_is_unsynced(self):
        verdict = self._judge(None, applied_nft_hash=HASH)
        self.assertEqual(("unsynced", "nft_table_missing"), (verdict.status, verdict.reason))

    def test_apply_evidence_requires_a_matching_structure(self):
        live = self._listing()
        evidence = verify_nft_apply_evidence(self.expected, "echo\n", live)
        self.assertEqual("synced", evidence.verdict.status)
        self.assertEqual(nft_drift_hash(evidence.observed), evidence.verdict.observed_hash)
        extra = json.loads(live)
        extra["nftables"].append(foreign_forward_accept_rule(handle=99))
        with self.assertRaisesRegex(NftSemanticError, "does not match"):
            verify_nft_apply_evidence(self.expected, "echo\n", json.dumps(extra))


class StrictModeSyncedOrUnsyncedVerdictTests(SyncedOrUnsyncedVerdictTests):
    """The same judgement holds for strict mode's table."""

    PROTECTION_MODE = "all"

    def test_a_missing_strict_drop_or_the_default_table_is_unsynced(self):
        from loha.config import normalize_mapping
        from loha.models import RenderContext
        from loha.render import render_ruleset
        from loha.rules import parse_rules_text

        without_drop = json.loads(self._listing())
        # The strict drop is the last rule of the forward chain.
        last = max(i for i, record in enumerate(without_drop["nftables"]) if record.get("rule", {}).get("chain") == "forward")
        del without_drop["nftables"][last]
        default = render_ruleset(RenderContext(
            config=normalize_mapping(dict(AddressIntervalSetCoverageTests.BASE)),
            rules=parse_rules_text("BACKEND\tVM\t192.168.0.20\nPORT\ttcp\t8080\tVM\t80\n"),
        )).expected_nft_structure
        for live in (json.dumps(without_drop), self._listing(default)):
            verdict = self._judge(live, applied_nft_hash=self._judge(live).observed_hash)
            self.assertEqual(("unsynced", "nft_semantic_mismatch"), (verdict.status, verdict.reason))


if __name__ == "__main__":
    unittest.main()
