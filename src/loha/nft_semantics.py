"""Canonical nft table semantics shared by apply verification and status reads."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import ipaddress
import json
from typing import Any, Iterable, Mapping, Sequence

from .models import SYNCED, UNSYNCED


class NftSemanticError(ValueError):
    """A malformed, missing, unsupported, or semantically mismatching nft observation."""


@dataclass(frozen=True)
class NftTableSnapshot:
    family: str
    table: str
    canonical_json: str


@dataclass(frozen=True)
class NftSyncVerdict:
    """The nft part of the sync judgement.

    ``observed_hash`` is the drift hash of the listing that was judged.
    """

    status: str
    reason: str = ""
    observed_hash: str = ""


@dataclass(frozen=True)
class VerifiedNftApplyEvidence:
    """A non-empty native echo and a live listing judged synced."""

    expected: NftTableSnapshot
    observed: NftTableSnapshot
    echo_text: str
    verdict: NftSyncVerdict


@dataclass(frozen=True)
class NftDriftRecord:
    """The one runtime record LOHA keeps, written when a reconcile completes.

    ``ruleset_sha256`` names the native ruleset that reconcile loaded, so a
    saved change the table does not reflect yet reads as not applied even when
    it leaves the table's structure alone. ``nft_sha256`` is the drift hash of
    the live listing right after that reconcile. ``listen_local_check`` is
    whether that ruleset was rendered with the fixed listen mode's
    local-address check, as the loader's C9 probe found; the status query
    renders the saved state the same way to compare.
    """

    ruleset_sha256: str
    nft_sha256: str
    listen_local_check: bool


_OBJECT_TYPES = frozenset(
    {
        "table",
        "chain",
        "rule",
        "set",
        "map",
        "flowtable",
        "counter",
        "quota",
        "ct helper",
        "limit",
        "ct timeout",
        "ct expectation",
    }
)
_COMMANDS = frozenset({"add", "create", "insert", "replace"})


def _load_document(document: str | Mapping[str, Any]) -> Mapping[str, Any]:
    if isinstance(document, str):
        try:
            document = json.loads(document)
        except (TypeError, ValueError, json.JSONDecodeError) as exc:
            raise NftSemanticError("nft output is not valid JSON") from exc
    if not isinstance(document, Mapping) or set(document) != {"nftables"}:
        raise NftSemanticError("nft JSON output has an unsupported envelope")
    records = document["nftables"]
    if not isinstance(records, list) or not records:
        raise NftSemanticError("nft JSON output has no records")
    first = records[0]
    if not isinstance(first, Mapping) or set(first) != {"metainfo"}:
        raise NftSemanticError("nft JSON output is missing leading metainfo")
    metainfo = first["metainfo"]
    if not isinstance(metainfo, Mapping):
        raise NftSemanticError("nft JSON metainfo is malformed")
    schema_version = metainfo.get("json_schema_version")
    if type(schema_version) is not int or schema_version != 1:
        raise NftSemanticError("nft JSON schema version is unsupported")
    if any(not isinstance(record, Mapping) for record in records[1:]):
        raise NftSemanticError("nft JSON contains a malformed record")
    return document


def _canonical_members(members: Iterable[Any]) -> list[Any]:
    by_encoded_value: dict[str, Any] = {}
    for member in members:
        by_encoded_value[json.dumps(member, sort_keys=True, separators=(",", ":"))] = member
    return [by_encoded_value[encoded] for encoded in sorted(by_encoded_value)]


def _normalized_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        if set(value) == {"set"} and isinstance(value["set"], list):
            # An anonymous set is unordered: nft lists interval members in
            # address order regardless of the rendered order.  Membership
            # stays exact; only order and duplicates are not semantic.
            return {"set": _canonical_members(_normalized_value(item) for item in value["set"])}
        if set(value) == {"counter"}:
            counter = value["counter"]
            if counter is None or (
                isinstance(counter, Mapping) and set(counter) <= {"packets", "bytes"}
            ):
                # Presence is semantic; omitted and live packet/byte values are not.
                return {"counter": {}}
        return {key: _normalized_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_normalized_value(item) for item in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise NftSemanticError("nft JSON contains an unsupported value")


def _normalized_map_value_type(value: Any) -> str:
    if isinstance(value, list) and value and all(
        isinstance(member, str) and member for member in value
    ):
        return " . ".join(value)
    if isinstance(value, str) and value:
        return value
    raise NftSemanticError("nft map value type is malformed")


def _is_scalar(value: Any) -> bool:
    return isinstance(value, (str, int)) and not isinstance(value, bool)


def _flat_member(value: Any) -> Any:
    """One set element or map side, compared flat.

    A scalar or a concatenation of scalars, which is every element of the
    large binding sets and DNAT maps, is taken as is instead of walked
    recursively; anything else goes through the general normalization.
    """
    if _is_scalar(value):
        return value
    if isinstance(value, Mapping) and set(value) == {"concat"}:
        members = value["concat"]
        if isinstance(members, list) and all(_is_scalar(member) for member in members):
            return {"concat": list(members)}
    return _normalized_value(value)


def _normalized_map_element(value: Any) -> list[Any]:
    if isinstance(value, Mapping) and set(value) == {"val", "data"}:
        return [_flat_member(value["val"]), _flat_member(value["data"])]
    if isinstance(value, list) and len(value) == 2:
        return [_flat_member(value[0]), _flat_member(value[1])]
    raise NftSemanticError("nft map element is malformed")


def _canonicalize_elements(kind: str, elements: Sequence[Any]) -> list[Any]:
    normalizer = _normalized_map_element if kind == "map" else _flat_member
    return _canonical_members(normalizer(element) for element in elements)


def _normalized_flags(value: Any) -> list[str]:
    # nft may list a single set flag as a bare string.
    flags = [value] if isinstance(value, str) else value
    if not isinstance(flags, list) or not all(isinstance(flag, str) and flag for flag in flags):
        raise NftSemanticError("nft set flags are malformed")
    return sorted(set(flags))


def _normalized_record(kind: str, record: Mapping[str, Any]) -> dict[str, Any]:
    result = dict(record)
    result.pop("handle", None)
    if kind == "rule":
        result.pop("index", None)
        result.pop("comment", None)
    if kind == "counter":
        result.pop("packets", None)
        result.pop("bytes", None)
    if kind == "map" and "map" in result:
        result["map"] = _normalized_map_value_type(result["map"])
    for key, value in tuple(result.items()):
        if key == "elem" and kind in {"set", "map"}:
            elements = value if isinstance(value, list) else [value]
            result[key] = _canonicalize_elements(kind, elements)
        elif key == "flags" and kind in {"set", "map"}:
            result[key] = _normalized_flags(value)
        else:
            result[key] = _normalized_value(value)
    if kind in {"set", "map"}:
        result.setdefault("elem", [])
    return result


def _record_identity(kind: str, record: Mapping[str, Any], family: str, table: str) -> None:
    table_matches = record.get("name") == table if kind == "table" else record.get("table") == table
    if record.get("family") != family or not table_matches:
        raise NftSemanticError("nft output contains an object outside the requested table")


def _merge_elements(
    objects: dict[tuple[str, str], dict[str, Any]],
    record: Mapping[str, Any],
) -> None:
    name = record.get("name")
    if not isinstance(name, str):
        raise NftSemanticError("nft element record has no set/map name")
    target_entry = next(
        (
            (kind, value)
            for (kind, object_name), value in objects.items()
            if kind in {"set", "map"} and object_name == name
        ),
        None,
    )
    if target_entry is None:
        raise NftSemanticError("nft element record refers to an unlisted set or map")
    kind, target = target_entry
    elements = target.setdefault("elem", [])
    if not isinstance(elements, list):
        elements = [elements]
    new_elements = record.get("elem")
    if isinstance(new_elements, list):
        elements.extend(new_elements)
    elif new_elements is not None:
        elements.append(new_elements)
    target["elem"] = _canonicalize_elements(kind, elements)


def parse_nft_table_document(
    document: str | Mapping[str, Any],
    family: str,
    table: str,
) -> NftTableSnapshot:
    """Parse nft JSON into complete, order-stable LOHA table meaning.

    Rule expressions are kept as listed: the drift hash and doctor's checks of
    the live table read them; the sync judgement compares only rule counts.
    JSON schema v1 is the only supported format. Object handles, rule indices,
    comments, and counter values are excluded; counter statement presence,
    rule order, object definitions, and set/map elements remain significant.
    """

    if not family or not table:
        raise ValueError("nft family and table name are required")
    decoded = _load_document(document)
    raw_records = decoded["nftables"][1:]
    table_record: dict[str, Any] | None = None
    chains: dict[str, dict[str, Any]] = {}
    objects: dict[tuple[str, str], dict[str, Any]] = {}
    rules: dict[str, list[dict[str, Any]]] = {}

    for item in raw_records:
        if not isinstance(item, Mapping) or len(item) != 1:
            raise NftSemanticError("nft JSON contains an unsupported object record")
        kind, payload = next(iter(item.items()))
        if kind in _COMMANDS:
            if not isinstance(payload, Mapping) or len(payload) != 1:
                raise NftSemanticError("nft echo command record is malformed")
            kind, payload = next(iter(payload.items()))
        if kind not in _OBJECT_TYPES and kind != "element":
            raise NftSemanticError(f"nft JSON object type is unsupported: {kind}")
        if not isinstance(payload, Mapping):
            raise NftSemanticError(f"nft JSON {kind} record is malformed")
        _record_identity(kind, payload, family, table)

        if kind == "element":
            _merge_elements(objects, payload)
            continue
        if kind == "table":
            if table_record is not None:
                raise NftSemanticError("nft output contains duplicate table records")
            table_record = _normalized_record(kind, payload)
            continue
        if kind == "rule":
            chain = payload.get("chain")
            if not isinstance(chain, str):
                raise NftSemanticError("nft rule record has no chain name")
            rules.setdefault(chain, []).append(_normalized_record(kind, payload))
            continue
        name = payload.get("name")
        if not isinstance(name, str):
            raise NftSemanticError(f"nft {kind} record has no object name")
        if kind == "chain":
            if name in chains:
                raise NftSemanticError("nft output contains duplicate chain records")
            chains[name] = _normalized_record(kind, payload)
        else:
            identity = (kind, name)
            if identity in objects:
                raise NftSemanticError("nft output contains duplicate named objects")
            objects[identity] = _normalized_record(kind, payload)

    if table_record is None:
        raise NftSemanticError("nft output does not contain the requested table")
    if any(chain not in chains for chain in rules):
        raise NftSemanticError("nft output contains rules for an unlisted chain")

    canonical = {
        "family": family,
        "table": table_record,
        "chains": [chains[name] for name in sorted(chains)],
        "rules": [
            {"chain": name, "items": rules[name]}
            for name in sorted(rules)
        ],
        "objects": [
            objects[identity]
            for identity in sorted(objects)
        ],
    }
    return NftTableSnapshot(
        family=family,
        table=table,
        canonical_json=json.dumps(canonical, sort_keys=True, separators=(",", ":")),
    )


def verify_nft_apply_evidence(
    expected: NftTableSnapshot,
    echo_text: str,
    live_document: str | Mapping[str, Any] | None,
) -> VerifiedNftApplyEvidence:
    """Require a native apply echo and a live table judged synced.

    nftables 0.9.4's native ``--echo`` output is text, not JSON. The echo
    confirms that the apply command produced a result; only the bounded JSON
    table listing establishes the state, and the apply records its drift hash.
    """

    if not isinstance(echo_text, str) or not echo_text.strip():
        raise NftSemanticError("nft apply returned no command echo")
    if live_document is None:
        raise NftSemanticError("live nft table is missing")
    observed, verdict = _judge(expected, live_document, applied_nft_hash=None)
    if verdict.status != SYNCED:
        # With no applied hash yet, a listed table is unsynced only on a semantic mismatch.
        raise NftSemanticError("live nft table semantic state does not match expected snapshot")
    return VerifiedNftApplyEvidence(
        expected=expected,
        observed=observed,
        echo_text=echo_text,
        verdict=verdict,
    )


_DRIFT_RECORD_SCHEMA_VERSION = 1
_HASH_LENGTH = 64


def text_sha256(text: str) -> str:
    """Hex SHA-256 of ``text`` as UTF-8: the saved files' hashes and the drift record's ruleset hash."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def serialize_nft_drift_record(record: NftDriftRecord) -> str:
    if not _is_hash(record.ruleset_sha256) or not _is_hash(record.nft_sha256):
        raise NftSemanticError("nft drift record hash is invalid")
    return json.dumps(
        {
            "schema_version": _DRIFT_RECORD_SCHEMA_VERSION,
            "ruleset_sha256": record.ruleset_sha256,
            "nft_sha256": record.nft_sha256,
            "listen_local_check": record.listen_local_check,
        },
        sort_keys=True,
        indent=2,
    ) + "\n"


def _is_hash(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == _HASH_LENGTH
        and all(char in "0123456789abcdef" for char in value)
    )


def load_nft_drift_record(document: bytes) -> NftDriftRecord:
    """Parse a saved drift record; anything but this exact format, valid UTF-8 included, is refused."""
    try:
        payload = json.loads(document.decode("utf-8"))
    except (TypeError, ValueError) as exc:
        raise NftSemanticError("saved nft drift record is invalid JSON") from exc
    if (
        not isinstance(payload, Mapping)
        or set(payload) != {"schema_version", "ruleset_sha256", "nft_sha256", "listen_local_check"}
        or type(payload["schema_version"]) is not int
        or payload["schema_version"] != _DRIFT_RECORD_SCHEMA_VERSION
        or not _is_hash(payload["ruleset_sha256"])
        or not _is_hash(payload["nft_sha256"])
        or type(payload["listen_local_check"]) is not bool
    ):
        raise NftSemanticError("saved nft drift record has an unsupported format")
    return NftDriftRecord(payload["ruleset_sha256"], payload["nft_sha256"], payload["listen_local_check"])


def _ipv4_interval(member: Any) -> tuple[int, int] | None:
    try:
        if isinstance(member, str):
            address = int(ipaddress.IPv4Address(member))
            return address, address
        if isinstance(member, Mapping) and set(member) == {"prefix"}:
            prefix = member["prefix"]
            network = ipaddress.IPv4Network(f"{prefix['addr']}/{prefix['len']}", strict=True)
            return int(network.network_address), int(network.broadcast_address)
        if isinstance(member, Mapping) and set(member) == {"range"}:
            low, high = member["range"]
            interval = int(ipaddress.IPv4Address(low)), int(ipaddress.IPv4Address(high))
            return interval if interval[0] <= interval[1] else None
    except (KeyError, TypeError, ValueError):
        return None
    return None


def _address_coverage(members: list[Any]) -> list[Any]:
    """Merged IPv4 intervals covered by the elements of an address interval set.

    LOHA loads these sets without auto-merge, and nft lists them as loaded;
    covered addresses stay the semantics, so a merged or range listing of the same addresses would
    still match. Elements that are not all IPv4 addresses, prefixes and
    ranges are kept as they are.
    """

    intervals = [interval for interval in map(_ipv4_interval, members) if interval is not None]
    if not intervals or len(intervals) < len(members):
        return members
    merged: list[list[int]] = []
    for low, high in sorted(intervals):
        if merged and low <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], high)
        else:
            merged.append([low, high])
    # "ipv4_coverage" is an internal comparison marker, never an nft key.
    return [
        {
            "ipv4_coverage": [
                [str(ipaddress.IPv4Address(low)), str(ipaddress.IPv4Address(high))]
                for low, high in merged
            ]
        }
    ]


def _live_comparable(snapshot: NftTableSnapshot) -> Any:
    """Project address interval sets onto their coverage for live comparison only."""

    semantics = json.loads(snapshot.canonical_json)
    for obj in semantics.get("objects", []):
        if (
            "map" not in obj
            and obj.get("type") == "ipv4_addr"
            and "interval" in obj.get("flags", [])
            and isinstance(obj.get("elem"), list)
        ):
            obj["elem"] = _address_coverage(obj["elem"])
    return semantics


def _structure(semantics: Mapping[str, Any]) -> dict[str, Any]:
    """What the sync judgement compares: everything but rule expressions."""
    return {
        "table": semantics.get("table"),
        "chains": semantics.get("chains"),
        "objects": semantics.get("objects"),
        "rule_counts": {
            chain.get("chain"): len(chain.get("items", []))
            for chain in semantics.get("rules", [])
        },
    }


def nft_drift_hash(observed: NftTableSnapshot) -> str:
    """SHA-256 of a parsed live listing.

    Parsing already drops counter values, handles, rule indices, comments and
    metainfo, so the hash changes only when what nft lists changes.
    """
    return hashlib.sha256(observed.canonical_json.encode("utf-8")).hexdigest()


def _judge(
    expected: NftTableSnapshot,
    live_document: str | Mapping[str, Any],
    *,
    applied_nft_hash: str | None,
) -> tuple[NftTableSnapshot, NftSyncVerdict]:
    observed = parse_nft_table_document(live_document, expected.family, expected.table)
    observed_hash = nft_drift_hash(observed)
    if _structure(_live_comparable(expected)) != _structure(_live_comparable(observed)):
        return observed, NftSyncVerdict(UNSYNCED, "nft_semantic_mismatch", observed_hash)
    if applied_nft_hash is not None and observed_hash != applied_nft_hash:
        return observed, NftSyncVerdict(UNSYNCED, "nft_drift", observed_hash)
    return observed, NftSyncVerdict(SYNCED, observed_hash=observed_hash)


def judge_nft_sync(
    expected: NftTableSnapshot,
    live_document: str | Mapping[str, Any] | None,
    *,
    applied_nft_hash: str | None,
) -> NftSyncVerdict:
    """Judge one live listing against the expected table.

    A missing table, or any difference in the table, its chains, sets, maps,
    their elements or the number of rules in a chain, is ``unsynced`` with
    ``nft_semantic_mismatch``. Rule expressions are not compared with the
    renderer: a listing whose structure matches but that no longer hashes to
    ``applied_nft_hash`` is ``unsynced`` with ``nft_drift``; anything else is
    ``synced``. ``applied_nft_hash`` is None only while an apply is
    establishing the hash. The apply path and the status query both judge
    here.
    """

    if live_document is None:
        return NftSyncVerdict(UNSYNCED, "nft_table_missing")
    return _judge(expected, live_document, applied_nft_hash=applied_nft_hash)[1]
