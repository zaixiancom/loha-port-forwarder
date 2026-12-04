# LOHA `nft` Renderer Architecture

Updated: 2026-11-24

## Purpose

This document describes how LOHA turns its configuration into one nftables table. It answers three questions:

- how the canonical config and `rules.conf` enter the rendering layer
- which objects the current renderer actually emits
- how every apply replaces the whole table in one transaction

For installing and running LOHA, see the [manual](../MANUAL.md).

## Entry Points and Boundaries

The pipeline spans [loader.py](../src/loha/loader.py), [render.py](../src/loha/render.py), and the structured plan in [nft_transaction.py](../src/loha/nft_transaction.py):

1. the loader reads canonical `loha.conf` and `rules.conf`; reading validates the configuration, including the one external interface and the `LISTEN_IPS` and `DEFAULT_SNAT_IP` binding, and refuses a `rules.conf` that does not fit it
2. in the fixed listen mode the loader tests the fib match (C9) to decide whether the entries carry the local-address check; a listen address not yet on this host is only a warning
3. `render_ruleset()` compiles a structured table plan from `RenderContext`
4. the plan serializes the native `full_ruleset` and the expected table structure
5. full reconciliation applies the native ruleset with `nft --echo -f -` and compares the expected structure with a bounded `nft --json list table` observation
6. the loader records the hash of the native ruleset it loaded and the drift hash of the listing only after all applicable runtime checks pass

Current boundaries:

- configuration validation happens when the saved files are read, and the C9 test in the loader, not inside the renderer
- the structured plan owns nft table, chain, rule, and set/map semantics; its serializers produce native command text and the expected table structure
- `rp_filter`, `conntrack`, and `systemd` are not part of the renderer
- a non-empty native nft echo is an execution receipt; the live list comparison is the structural proof: the table, chains and their attributes, set and map types and elements (compared as unordered), and the number of rules in each chain. Rule expressions are not compared with the renderer; the drift hash of the listing taken at apply covers them, so a later change to the table is detected. The contents of the named address interval sets are compared by the addresses they cover, so a listing that merges adjacent members would still match; all other sets and maps remain member-sensitive

## Input Objects

The current renderer receives `RenderContext` from [models.py](../src/loha/models.py):

- `config: CanonicalConfig`
- `rules: RulesFile`
- `listen_local_check: bool`, whether the fixed listen mode's entries carry the local-address check; the loader sets it from its C9 test

`render.py` is the small public wrapper; its private typed table plan captures policy objects and rules once, then the native and expected-structure serializers consume that plan. There is no separate chain-fragment registry.

## Supported Topology Boundary

The current renderer serves only the mainline product boundary:

- a single external interface
- one or more external IPv4 addresses used for exposure
- one primary external IP / default SNAT IP

Multiple external interfaces are not supported; configuration validation refuses such a configuration when `loha.conf` is read, before rendering.

## Rendering Pipeline

The current rendering flow has five steps:

1. read the canonical config and rules file, which validates `EXTERNAL_IFS`, `LISTEN_IPS`, and `DEFAULT_SNAT_IP`
2. take the fixed listen mode's local-address check from the loader's C9 test
3. normalize port rules, expand ranges, reject conflicting duplicate keys, and derive protected backends
4. build one structured table plan containing definitions, ordered chains, and rules
5. serialize the native `full_ruleset` and the expected table structure

## Output Object

The renderer returns `RenderedRuleset` from [models.py](../src/loha/models.py):

- `full_ruleset`
- `expected_nft_structure`

### 1. `full_ruleset`

The full ruleset starts with a loader-selected table reset command when a reset is required:

```nft
delete table ip loha_port_forwarder
```

On newer `nft` releases this may be emitted as `destroy table ...`; on older releases LOHA first probes parser support, then falls back to `delete table ...` only when the table already exists. On a first full apply where no LOHA table exists yet, the reset block may be empty. Then it rebuilds the entire `ip loha_port_forwarder` table.

DNAT uses separate TCP and UDP rules with explicit `ip addr . port` targets and the protocol/service map. Verified full apply uses native `--echo`; the echo must be non-empty, and only a live listing with the expected structure, as described above, proves the table.

There is no mapping-only update: `start` and `reload` both apply this one transaction, so a change to any mapping, address, or topology setting rebuilds the whole table, and LOHA's counters restart from zero. If nftables rejects the transaction, the previous table stays as it was.

The renderer rejects conflicting duplicate `dnat_rules` or `dnat_rules_by_ip` keys, and per-address rules whose address is not in `LISTEN_IPS`, before the ruleset leaves LOHA.

## Generated Data Objects

The renderer currently generates these core objects.

### `define`

Always or conditionally generated:

- `EXTERNAL_IF`, the one interface in `EXTERNAL_IFS`
- `EXTERNAL_IFS`
- `DEFAULT_SNAT_IP`
- `LAN_IFS`
- `INTERNAL_IFS`

### `map`

- `dnat_rules` (`inet_proto . inet_service : ipv4_addr . inet_service`): general rules, which apply on every listen address
- `dnat_rules_by_ip` (`ipv4_addr . inet_proto . inet_service : ipv4_addr . inet_service`): rules for one listen address, keyed by that address

### `set`

- `listen_ips`
- `protected_backend_hosts`
- `dnat_bindings` (`inet_proto . inet_service . ipv4_addr . inet_service`): each `dnat_rules` element as one key, the mapping plus its target, used only for authorization
- `dnat_bindings_by_ip` (`ipv4_addr . inet_proto . inet_service . ipv4_addr . inet_service`): the same for each `dnat_rules_by_ip` element
- `lan_nets`, `egress_nets`, `trusted_internal_nets`, `protected_nets` (`ipv4_addr`, `flags interval`): the networks from `LAN_NETS`, `EGRESS_NETS`, `TRUSTED_INTERNAL_NETS` and the effective `PROTECTED_NETS`; each is declared only when a rule matches it, and rules refer to it by name instead of an inline set
- `hairpin_exclude_nets` (`ipv4_addr`, `flags interval`): the networks from `HAIRPIN_EXCLUDE_NETS`, declared only in the dynamic listen mode, even when empty (see [Dynamic Listen Mode](#dynamic-listen-mode))

### `counter`

- `foreign_dnat`: counts flows that another program DNATed into the protected range and that the protection drops. It is always declared, whatever `COUNTER_MODE` says, and a rebuild of the table resets it; `loha doctor` warns when it is not zero.
- `strict_drop`: declared only in strict mode (`PROTECTION_MODE="all"`); counts the other new flows from the external interface that strict mode drops. Like `foreign_dnat` it does not depend on `COUNTER_MODE`, a rebuild resets it, and `loha doctor` warns when it is not zero.

Notes:

- changes in object count are still represented mainly through `set` and `map`, not by cloning more rule skeletons
- port ranges are expanded into map and binding elements rather than driving a new topology variant
- general rules are not expanded per listen address, so their objects do not change when only `LISTEN_IPS` does
- all four objects and `protected_backend_hosts` are derived from one normalized list of mappings, so they cannot disagree; all four are always declared, even when empty
- the network sets carry no `auto-merge`, so nft lists them exactly as loaded; nft refuses overlapping members of such a set, so the renderer refuses them first, including in a derived `PROTECTED_NETS`

## Chain Responsibilities

The current `full_ruleset` always contains these chains, except `output` in the dynamic listen mode (see below):

- `port_forwarding`
- `prerouting`
- `output`
- `postrouting`
- `forward`

### `port_forwarding`

Performs the protocol/service-map DNAT lookup through protocol-specific TCP/UDP rules. It writes no connection metadata; a miss simply falls through to later nat chains.

The structured plan is the shared source for the native full output and the expected table structure.

### `prerouting`

Responsible for:

- jumping into `port_forwarding` only when the destination address matches `@listen_ips` and is a local address of this host (`fib daddr type local`), so a listed address that is not on this host is routed to its real owner. The set is matched first, so only packets to a listen address pay for the lookup. Without the nftables fib match the loader renders the entry without the local-address check; that choice is an input of the plan, recorded with the drift record so the status query renders the same text
- explicit numeric nat priority `-128` instead of relying on symbolic `dstnat`: ahead of the usual `-100` nat chains, so a contested entry resolves the same way whichever table loads last

### `output`

Responsible for:

- loopback cases where the local machine accesses external IPs used for exposure, with the same entry as `prerouting`
- the same explicit numeric nat priority `-128` as `prerouting`

### `postrouting`

Responsible for:

- default egress SNAT
- Hairpin NAT
- return-path NAT for WAN-to-WAN
- explicit numeric nat priority `99`, just ahead of the usual `100` srcnat chains

### `forward`

Responsible for:

- dropping invalid packets that arrive from the external interface or would leave through it (they skip NAT and would carry internal source addresses outward), counted when `COUNTER_MODE` is `minimal` or `all`; forwarding between other interfaces is left alone
- dropping TCP packets that would leave through the external interface and open a new conntrack entry without a SYN, counted like the invalid drops: with loose tracking they are connections picked up in the middle, and egress NAT could join one on a revoked mapping back to its client
- fast path for established connections
- DHCP special cases
- anti-spoofing on WAN ingress
- optional strict internal source validation
- allowing authorized DNAT traffic
- allowing LAN-initiated egress
- counting, through `foreign_dnat`, the DNAT flows of other programs that the protection drops, just ahead of the protection drops
- enforcing protection-scope blocking; in strict mode one drop of every other flow from the external interface, counted through `strict_drop`, replaces the protection drops, and the `foreign_dnat` drop ahead of it matches every destination
- explicit numeric filter priority `-5`

## Dynamic Listen Mode

With `LISTEN_IPS="dynamic"` the table follows the external interface's addresses without a reload; it is still built from the config and rules alone. The plan differs only in these places:

- `prerouting` enters `port_forwarding` for packets from `EXTERNAL_IFS` whose destination is a local address of that interface (`fib daddr . iif type local`), and for packets from `LAN_IFS` whose destination is any local address outside `127.0.0.0/8`, `lan_nets` and `hairpin_exclude_nets`. That set holds `HAIRPIN_EXCLUDE_NETS` and is declared only in this mode, even when empty.
- There is no `output` chain: the output hook cannot tell which interface a local destination belongs to, so an entry there would also take the addresses of other uplinks or VPNs. This host's own connections to its addresses reach the host itself.
- Egress SNAT and WAN-to-WAN use `masquerade`, and `DEFAULT_SNAT_IP` is not defined.
- `listen_ips` is declared without elements, and the authorization leaves out the original destination address: the other four fields are looked up in `dnat_bindings`. Rules for one listen address are refused in this mode, so `dnat_rules_by_ip` and `dnat_bindings_by_ip` stay empty.

## Current Authorization Abstraction

One function in the structured plan defines the authorization predicate, and every use point takes its rules from it: the `forward` accept, Hairpin NAT, and WAN-to-WAN SNAT. A new flow is authorized when conntrack recorded a DNAT for it and either its original destination address is in `listen_ips` and its original protocol and destination port together with its reply source address and port are an element of `dnat_bindings`, or its original destination address, protocol and port with its reply source address and port are an element of `dnat_bindings_by_ip`. nftables cannot OR two lookups, so each use point gets one rule per kind, general first; a kind with no mappings gets no rule, and with no mappings at all no authorization rule is emitted. The same holds for the DNAT rules in `port_forwarding`: a lookup that misses falls through to the next rule.

The rules parser refuses a general rule and a per-address rule that share a port of the same protocol, whichever address the latter names. This keeps the two lookups equivalent to one over the general rules expanded per listen address: a general binding never authorizes a flow that a per-address rule decides.

Each rule starts with `ct status dnat`, then the protocol guard `meta l4proto { tcp, udp }` that nftables 1.0.6 needs to type the conntrack concatenation, then the use point's own conditions, then the lookups. `ct state established,related accept` stays ahead of it in `forward`, so the check runs once per new flow.

The renderer neither reads nor writes `ct mark` or `ct label`. A third party that translates a flow to exactly a LOHA mapping's target is indistinguishable from LOHA and is authorized; a translation to any other target inside the protected range is dropped. Reload and stop do not globally flush conntrack. `loha reload --drop-connections` (`conntrack_revoke.py`) deletes only the entries of mappings the reload revokes: it expands the live table before and after the commit into five-field mappings (general rules on each listen address; in the dynamic listen mode on any address, which counts only entries with DNAT status), probes ctnetlink before the commit, and afterwards deletes the IPv4 entries the old table authorized and the new one does not by the original-direction addresses and ports, zone, and ID they were dumped with, up to three rounds.

Public `loha reload` delegates to `systemctl reload` and requires an active service; `loha start` brings up a stopped one. The generated unit's `ExecStart` and `ExecReload` both enter `reconcile`, which rebuilds the full table and verifies its live structure along with applicable sysctls before it writes the drift record, `/run/loha/nft_drift.json`. The unit's `ExecStop` enters `stop`, which deletes that record and then the table.

Read-only `sync_status` renders the saved configuration and rules again, with or without the fixed mode's local-address check as the drift record says the loader rendered them, requires the recorded ruleset hash to match that rendering, and then uses the same expected structure, drift hash and judgement as reconciliation, after bounded service and managed-sysctl observations. It requires a live adapter; missing, malformed, unsupported, timed-out, or mismatching observations report `unsynced` with a `sync_reason`. Status checks do not apply or repair runtime state.

## Non-Goals

The current renderer does not handle:

- config transactions
- history or rollback
- `systemctl` operations
- applying sysctl settings
- `modprobe`
- `rp_filter` or `conntrack` file rendering

Those capabilities belong to the loader, history, or system-feature layers.

## Current Conclusion

The renderer is an implemented single-mainline structured plan:

- input is `CanonicalConfig + RulesFile`, plus the fixed listen mode's local-address check
- one plan serializes the native `full_ruleset` and the expected table structure
- topology support is fixed to the current single-external mainline
- full runtime reconciliation requires a non-empty native nft echo and a bounded live listing with the expected structure
- the installer's capability probe loads the same plan under a temporary table name, so it checks exactly the rules LOHA would load

Future changes to chain responsibilities, generated objects, or authorization semantics must update this structured plan and its serializers; the native text is pinned by golden files in the tests.
