# LOHA Port Forwarder Manual

English | [简体中文](./MANUAL_zh_CN.md)

This manual is for people who want to understand LOHA properly. The [README](./README.md) helps you decide whether the project fits, get it installed, and get a first forward working; the manual tells the whole story: how LOHA works, what each step of an install or upgrade actually does, how to maintain it day to day, which features are advanced, where the current boundaries are, and where to look first when something goes wrong.

The examples all use one environment; substitute your own when you follow along: external interface `eth0`, external addresses `203.0.113.10` and `203.0.113.11`, internal interface `vmbr1`, internal network `192.168.10.0/24`, and backend `WEB` (`192.168.10.20`).

## Contents

- [Terminology](#terminology)
- [1 Introduction](#1-introduction)
- [2 What LOHA Is](#2-what-loha-is)
- [3 Which Host Setups Fit LOHA Best](#3-which-host-setups-fit-loha-best)
- [4 How LOHA Works](#4-how-loha-works)
  - [The Two Core Files](#the-two-core-files) · [How Forwarding Is Authorized](#how-forwarding-is-authorized) · [What Is Protected by Default](#what-is-protected-by-default) · [Strict Mode](#strict-mode) · [How Rules Reach the Kernel](#how-rules-reach-the-kernel) · [Why There Is No Long-Running User-Space Forwarder](#why-there-is-no-long-running-user-space-forwarder) · [Applying Changes](#applying-changes)
- [5 Runtime Requirements and Current Boundary](#5-runtime-requirements-and-current-boundary)
- [6 Install Uninstall Upgrade](#6-install-uninstall-upgrade)
  - [How Releases Are Verified](#how-releases-are-verified) · [Install From the Debian Package](#install-from-the-debian-package) · [Upgrade and Remove the Debian Package](#upgrade-and-remove-the-debian-package) · [Switching Between the Debian Package and a Source Install](#switching-between-the-debian-package-and-a-source-install) · [Interactive Install](#interactive-install) · [Non-Interactive Install and Dry Runs](#non-interactive-install-and-dry-runs) · [Reconfigure With loha setup](#reconfigure-with-loha-setup) · [Configuration Files and Installed Layout](#configuration-files-and-installed-layout) · [Control-Plane Consistency and Concurrent Changes](#control-plane-consistency-and-concurrent-changes) · [Uninstall and Upgrade](#uninstall-and-upgrade) · [Update Checks](#update-checks)
- [7 Daily Use](#7-daily-use)
  - [Start With This Minimal Workflow](#start-with-this-minimal-workflow) · [When to Use the Interactive Menu](#when-to-use-the-interactive-menu) · [When to Use the CLI](#when-to-use-the-cli) · [Things to Remember When Changing Core Configuration](#things-to-remember-when-changing-core-configuration)
- [8 Rules File](#8-rules-file)
  - [Editing rules.conf From the Menu](#editing-rulesconf-from-the-menu) · [Removing Rules in Bulk](#removing-rules-in-bulk) · [Per-Address Rules and Conflicts](#per-address-rules-and-conflicts) · [Scale Limits](#scale-limits)
- [9 Advanced Features](#9-advanced-features)
  - [Advanced NAT](#advanced-nat) · [Dynamic Listen Mode](#dynamic-listen-mode) · [conntrack Tuning](#conntrack-tuning) · [Configuration History and Rollback](#configuration-history-and-rollback) · [Other Advanced Gateway Settings](#other-advanced-gateway-settings) · [Maintaining the Rules Without LOHA](#maintaining-the-rules-without-loha)
- [10 Working Alongside Existing Firewalls](#10-working-alongside-existing-firewalls)
  - [Only One Protector per Protection Scope](#only-one-protector-per-protection-scope) · [Host Firewall Fallback When LOHA Is Stopped](#host-firewall-fallback-when-loha-is-stopped) · [Protecting Forwarded IPv6 With the Host Firewall](#protecting-forwarded-ipv6-with-the-host-firewall)
- [11 Troubleshooting](#11-troubleshooting)
  - [Start With the Summary, Diagnostics, and the Rules Table](#start-with-the-summary-diagnostics-and-the-rules-table) · [When External Access Fails](#when-external-access-fails) · [Sorting Out a Failed reload](#sorting-out-a-failed-reload) · [When the Runtime State Is Unsynced](#when-the-runtime-state-is-unsynced) · [High Concurrency or table full](#high-concurrency-or-table-full)
- [12 FAQ](#12-faq)
- [13 Command Reference](#13-command-reference)
  - [Common Commands at a Glance](#common-commands-at-a-glance) · [Backends and Port Rules](#backends-and-port-rules) · [Render, Reload, and Diagnose](#render-reload-and-diagnose) · [Configuration and Rollback](#configuration-and-rollback) · [rp_filter and conntrack](#rp_filter-and-conntrack) · [Update Check Commands](#update-check-commands) · [Automation-Friendly Capabilities](#automation-friendly-capabilities) · [Exit Status](#exit-status)
- [14 Docs Testing Translation](#14-docs-testing-translation)

## Terminology

- **External**: from LOHA's point of view, the side outside the protected internal networks, represented by the external interface, `EXTERNAL_IFS`. It is not necessarily the globally routable public Internet.
- **Internal**: the protected interfaces and internal networks, that is, `LAN_IFS` and `LAN_NETS`.
- **Listen address**: an external IPv4 address that clients connect to when they use a mapped port, that is, an entry in `LISTEN_IPS`. The interface also calls these "External IPv4 addresses used for exposure".
- **Backend**: the host a forward goes to. It can be given a name (such as `WEB`) or written directly as an IPv4 address.
- **Mapping**: one "protocol + listen port → backend address + port" pairing. A port-range rule expands into many mappings.
- **Authorization**: the check LOHA makes when a connection is set up: the connection must have been translated according to one of LOHA's own mappings. It is a forwarding check, not login authentication.
- **Full rebuild**: replacing LOHA's entire nftables table, rules and mappings together, in one atomic transaction. Every `reload` and every `start` is a full rebuild; there is no path that updates only part of the table.
- **Desired state and runtime state**: the configuration and rules saved in `/etc/loha` are the desired state; the table and parameters actually loaded in the kernel are the runtime state. When the two agree, the state is called synchronized (`synced`).

## 1 Introduction

If this is your first serious read, this order works well:

1. Read chapters 2 to 5 to build a mental model.
2. Then read chapters 6 to 9 for installation, daily use, and the advanced features.
3. Chapter 10 answers the most common concern: how LOHA gets along with a firewall the host already has.
4. Turn to chapter 13 when you need the exact form of a command.

The command listing is at the back on purpose. The body of the manual puts these questions first: what LOHA really is; how it turns configuration into forwarding rules in the kernel, and on what grounds it decides a connection may be forwarded; and which parts of routine maintenance are the normal path and which are heavier changes.

If you already know LOHA and are back to look up a command, a troubleshooting path, or an advanced setting, jump straight there from the contents.

## 2 What LOHA Is

LOHA is an `nftables`-based port-forwarding and NAT control layer for Linux. It is built for a very common reality: public traffic lands on a Linux host first and is then forwarded to a VM, a container, or an internal host. LOHA does not dress the host up as another firewall appliance. It takes this host-native path and turns it into a workflow that is clear, reviewable, and reversible.

You can think of it as three things working together:

- `loha.conf` holds the core network semantics: which side is external, which side is internal, and what is protected.
- `rules.conf` holds the backend names and the port mappings.
- The loader renders these two files into one `nftables` table with a fixed structure, hands it to the kernel in a single transaction, and reads it back to verify it.

What the four letters of the name stand for (lightweight, observable, host-native, authorization-driven) is explained in the [README](./README.md#about-the-name-loha). The last one needs the most unpacking: LOHA is not a stack of bare `DNAT` rules; a new connection is forwarded only when the address translation the kernel recorded for it matches one of the mappings exactly. That is the focus of chapter 4.

## 3 Which Host Setups Fit LOHA Best

In many self-hosted environments the real question is not "should there be a firewall" but "the public edge is already on this host, so how do I turn its forwarding into something maintainable for the long run". There are two traditional answers. Both work; they just move the cost to different places.

**Hand-written `nftables` or `iptables`.** The trouble usually does not show up on day one but months later: the rule set keeps growing and changes get harder to review; rule order, shadowing, and leftovers get harder to judge by eye; and rolling back depends on manual edits, shell history, or memory.

**A firewall VM such as pfSense or OPNsense in front.** You gain a stronger control point, and one more appliance: it consumes host resources and adds operational surface and a failure domain. For some setups that cost is worth paying; for others it is overbuilding just to manage a few port forwards.

LOHA fits the hosts that sit between the two:

- The public edge is already on the Linux host, not on a separate firewall appliance.
- A small to moderate number of external ports need to be forwarded reliably to VMs, containers, or internal hosts.
- You want to keep the transparency of the host's native network stack without hand-writing and maintaining an ever-growing rule set.
- You want configuration in plain text that can be backed up, scripted, and reviewed, with one set of tools that suits manual maintenance as well as scripts, Ansible, or an agent.

Proxmox VE hosts, self-built Linux gateways, and homelab edge nodes mostly belong here. Conversely, if what you mainly need is multi-WAN, policy routing, or centralized multi-node policy, LOHA should not be the centerpiece; see the boundaries in [chapter 5](#5-runtime-requirements-and-current-boundary).

## 4 How LOHA Works

### The Two Core Files

Day-to-day management revolves around two files:

- `/etc/loha/loha.conf` holds the core configuration: the external interface, the listen addresses, the internal interfaces and networks, the protection scope, default egress NAT, and kernel tuning. It determines the overall topology and the protection behavior.
- `/etc/loha/rules.conf` holds the backend names and the port mappings, in other words "which protocol and port goes to which backend".

This is why "changing a few ports" and "changing the protection scope" carry different weight in LOHA: the former touches only `rules.conf`, while the latter changes what the whole table means. The two files are always validated and saved as a pair, and LOHA will not let you save a pair that cannot be loaded. Their formats are described under [Configuration Files and Installed Layout](#configuration-files-and-installed-layout) and in [chapter 8](#8-rules-file).

### How Forwarding Is Authorized

DNAT alone is not enough for port forwarding. DNAT only says "send packets for this port to the backend instead"; it does not stop anyone from going around it. If an upstream can route internal addresses to your host, outsiders can reach any port on a backend directly, and DNAT added by other software on the host can also deliver traffic into your internal network. So the forwarding path needs a decision point: which new connections am I willing to forward?

The common answer is marking: set a ct mark or ct label on the connection as it is DNATed, and accept in the forward chain when the mark is present. That has two weaknesses. Mark bits are shared by the whole host, and the PVE firewall, Docker, WireGuard, and policy routing may use them too; once two users collide on a bit, they either let each other's traffic through by mistake or break each other's. And a mark only says "some rule marked this connection"; it does not say where the connection was actually sent.

LOHA does not mark. It checks the translation recorded in the kernel's conntrack (connection tracking) directly. For each new connection, the forward chain checks:

1. `ct status dnat`: the kernel really did perform destination NAT on this connection.
2. Five values recorded by conntrack: the listen address, protocol, and port the client connected to (the destination in the original direction), and the backend address and port the connection was translated to (the source in the reply direction).
3. These values, concatenated into one key and looked up in an authorization set. General rules are looked up in `dnat_bindings`, with the listen address also required to be in the `listen_ips` set; per-address rules are looked up in `dnat_bindings_by_ip`.

A hit means the connection's translation matches one mapping exactly, and it is accepted. A miss means it carries on down to the protection rules. Replies and later packets of an accepted connection take the established-connection fast path and are not checked again. The two rendered accept rules look like this (fixed listen mode):

```
ct status dnat meta l4proto { tcp, udp } ct original ip daddr @listen_ips ct original protocol . ct original proto-dst . ct reply ip saddr . ct reply proto-src @dnat_bindings accept
ct status dnat meta l4proto { tcp, udp } ct original ip daddr . ct original protocol . ct original proto-dst . ct reply ip saddr . ct reply proto-src @dnat_bindings_by_ip accept
```

An example: the mapping is `tcp 80 -> 192.168.10.20:80`, and client `198.51.100.7` connects to `203.0.113.10:80`. Conntrack records `203.0.113.10`, `tcp`, `80` as the destination in the original direction and `192.168.10.20`, `80` as the source in the reply direction. `203.0.113.10` is in `listen_ips`, and `tcp . 80 . 192.168.10.20 . 80` is in `dnat_bindings`, so the connection is accepted.

This approach has several benefits:

- **The evidence comes from the kernel.** The translation record in conntrack is written by the kernel as it performs NAT, and rules cannot alter it. LOHA neither reads nor writes `ct mark` or `ct label`; other software that uses them can neither authorize a connection on LOHA's behalf nor revoke LOHA's authorization.
- **What counts is the translation, not who did it.** DNAT done by other software or another table is dropped whenever it lands inside the protection scope without being a LOHA mapping (say, on a different port of a protected backend, or on another host in the internal network), and it is counted in a separate counter, `foreign_dnat`, which `loha doctor` reports. Conversely, if another table produces a translation identical to a LOHA mapping, the connection is accepted just as if LOHA had translated it. Translations to destinations outside the protection scope are not LOHA's to drop.
- **No mark bits are used.** There is no mark conflict when LOHA coexists with the PVE firewall, Docker, WireGuard, or policy routing, and no need to coordinate who uses which bit.
- **Mappings and authorization load in one transaction.** The DNAT maps and the authorization sets are generated from the same set of mappings and committed with the whole table in one nftables transaction, so there is never an in-between state of "already forwarding but not yet authorized" or "authorized but not forwarding".

The source rewriting for hairpin NAT and WAN-to-WAN uses the same test and applies only to connections that LOHA's own mappings produced.

With `LISTEN_IPS="dynamic"` there is no address list to compare against, so the listen address takes no part in the check and only the other four values are compared; see [Dynamic Listen Mode](#dynamic-listen-mode).

### What Is Protected by Default

"Protection" means this: a new connection that comes in on the external interface, is destined for something inside the protection scope, and was not authorized as described in the previous section is dropped. The protection scope is set by `PROTECTION_MODE`:

| `PROTECTION_MODE` | Destinations protected |
| --- | --- |
| `backends` | The backend addresses used by any port rule |
| `nets` | The protected networks |
| `both` (default) | Both of the above |
| `all` | Every destination; see [Strict Mode](#strict-mode) |

With the default configuration (`both`, `PROTECTED_NETS` left empty):

- **The protected networks are the parts of `LAN_NETS` that fall within the private ranges.** The private ranges are `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, and `169.254.0.0/16`. LOHA computes this every time it loads the configuration and does not write it into `loha.conf`, so networks added to `LAN_NETS` later are protected automatically.
- **Networks in `LAN_NETS` outside those ranges are not protected** and can be reached by routing directly from the external side. The configuration summary, `loha config show`, and `loha doctor` list them, and they also warn when one network contains both private and public addresses (usually a typo, such as `172.0.0.0/8` for `172.16.0.0/12`).
- **When there is no private network at all**, only the exposed backends are protected, with a warning; the same configuration is rejected in `nets` mode, because there would be nothing to protect.
- **A value written explicitly into `PROTECTED_NETS` is used as given.** The `backends` and `all` modes do not use it, and it is saved empty.

If your deployment depends on reaching internal private networks directly from the external side (for example, an upstream router has a static route for an internal network pointing at this host), set `PROTECTED_NETS` to the networks you want protected, leaving out the ones that must stay reachable, or switch to `backends` mode.

Keep the limits of the protection clearly in mind:

- **It covers only forwarded traffic that comes in on the external interface.** Traffic arriving on other interfaces (WireGuard or Tailscale tunnels, or a second network interface) is out of scope.
- **It does not protect services on the host itself.** LOHA's table has no input chain; whether host services such as SSH or a web management interface can be reached is up to the host's own firewall. The thing to watch is the opposite direction: packets for a mapped port are redirected to the backend in prerouting, so if the host listens on the same port, that host service cannot be reached through the listen address. `loha port add` and `loha doctor` check for this conflict.
- **It does not protect IPv6.** The table's address family is `ip`, so it handles IPv4 only. When the host forwards IPv6 and an internal interface has IPv6 addresses or routes that are reachable from outside, the "IPv6 check" in `loha doctor` lists each one and warns. The remedy is to turn IPv6 forwarding off, or to configure the host firewall as described under [Protecting Forwarded IPv6 With the Host Firewall](#protecting-forwarded-ipv6-with-the-host-firewall).
- **A protection scope can have only one protector.** Forwarding into the protected networks by other software is dropped unless it matches a LOHA mapping exactly; see [chapter 10](#only-one-protector-per-protection-scope).

Three more kinds of packets are always dropped, whatever the protection scope: new connections that come in on the external interface with a source address belonging to `LAN_NETS` (spoofed internal sources); packets that conntrack classifies as invalid, but only those that come in on the external interface or are about to leave through it, because invalid packets bypass NAT and letting them through would send them to the external side with an internal source address; and TCP packets about to leave through the external interface that open a new conntrack entry without being a SYN. The last kind are connections picked up in the middle: with the kernel default `net.netfilter.nf_conntrack_tcp_loose = 1`, a TCP connection that no longer has a conntrack entry gets a new one from whichever of its packets arrives next, and egress NAT then rewrites that packet to this host's address, which can join a connection on a mapping that `reload --drop-connections` has just deleted back to its client. As a result, TCP connections that leave through the external interface via this host do not resume after the conntrack table is flushed or the host restarts; the two ends have to open them again. Forwarding between interfaces that LOHA has not been told about (Docker or VPN networks, for example) is unaffected by these rules.

> [!IMPORTANT]
> The forward chain's default policy is accept: LOHA looks after the scope it declares it protects and is not a complete firewall.

### Strict Mode

Strict mode (`PROTECTION_MODE="all"`, off by default) protects every destination. With it on, LOHA lets only two kinds of traffic in from the external interface: replies and later packets of connections already accepted, and new connections whose translation matches a LOHA mapping. Every other new connection is dropped, wherever it is headed.

What it does **not** change:

- Traffic to the host itself. Local services such as SSH do not go through the forward path, and whether they can be reached is still up to the host firewall; open and close those ports there. Do not try to reach a local service through a mapping whose backend is `127.0.0.1`: forwarding to the loopback address requires `route_localnet`, which would expose every service bound only to localhost along with it. In every mode, LOHA refuses loopback addresses (`127.0.0.0/8`) as backends.
- LOHA's mappings and their replies, hairpin NAT, and connections from the internal networks to the outside and their replies.

What it **does** drop; go through each item before turning it on:

- **Forwarding that other software on the host sets up from the external interface**: ports published by Docker, VPN traffic that is routed onward, a public network routed to a segment behind this host. Convert each such forward into a LOHA mapping first, with the container or target address as the backend. Strict mode has no exception list.
- **Virtual machines bridged on the external bridge.** When the external interface is a bridge that also bridges virtual machines, and the `br_netfilter` module is loaded with `net.bridge.bridge-nf-call-iptables` set to 1, bridged IPv4 traffic passes through the forward hook with the bridge itself reported as the input interface, so every new connection to or from those virtual machines counts as "coming in on the external interface" and is dropped. Without the module, or with the value at 0, bridged traffic never enters LOHA's table. Before turning strict mode on, check with `sysctl net.bridge.bridge-nf-call-iptables`; if the key does not exist, `br_netfilter` is not loaded. With strict mode on, the "Bridge check" of `loha doctor` warns about this. The default mode only drops new connections to protected destinations, so under the same settings bridged virtual machines whose addresses are not protected destinations are unaffected.

Strict-mode drops are recorded in two counters: port forwarding by other software in `foreign_dnat`, and everything else in `strict_drop`. They are not controlled by `COUNTER_MODE` and are reset on every reload:

```bash
sudo nft list counter ip loha_port_forwarder strict_drop
```

The configuration summary, `loha config show`, and `loha doctor` state that strict mode is on; when either counter is non-zero, `loha doctor` warns and suggests what to do.

### How Rules Reach the Kernel

The main path comes down to four steps:

1. Read `loha.conf` and `rules.conf`, parse them, and check that they fit together.
2. Organize the port mappings into `nftables` maps, sets, and a fixed chain structure.
3. Submit the whole table to the kernel in one transaction.
4. Read the table back from the kernel to verify it, and record this load.

All of the rules live in one separate table, `ip loha_port_forwarder`, which neither reads nor modifies any other table:

| Chain | Type, hook, priority | Role |
| --- | --- | --- |
| `prerouting` | nat, prerouting, -128 | Packets for a listen address jump to `port_forwarding` |
| `output` | nat, output, -128 | The same jump when this host itself connects to a listen address (fixed listen mode only) |
| `port_forwarding` | regular chain | Looks up the map by protocol and port and performs DNAT |
| `postrouting` | nat, postrouting, 99 | Default egress SNAT, hairpin NAT, and source rewriting for WAN-to-WAN |
| `forward` | filter, forward, -5 | Accepts authorized connections and drops unauthorized ones entering the protection scope |

Two points are worth remembering here.

First, LOHA does not organize mappings as a long chain of "one NAT rule per port". It collects them into lookup structures: general rules in `dnat_rules` (keyed by "protocol . port"), per-address rules in `dnat_rules_by_ip` (keyed by "listen address . protocol . port"), with port ranges expanded into per-port entries at render time. The number of rules therefore does not grow with the number of mappings: a thousand mappings and ten mappings go through the same few rules.

Second, LOHA is more than a layer of bare DNAT. "Which traffic may continue along the forwarding path" is in the same table and the same data: forwarding, authorization, and the protection scope are generated together and loaded together.

To see what LOHA would load, use `sudo loha rules render`; to see what is in the kernel right now, use `sudo nft list table ip loha_port_forwarder`.

### Why There Is No Long-Running User-Space Forwarder

LOHA's long-lived data plane is in the kernel, not in a user-space daemon. `loha.service` is a oneshot unit: on start, reload, and stop it runs the loader once to generate, validate, and load the rules (or delete the table), and then the process exits. Once the rules are in the kernel, what does the long-term work is the `nftables` rules themselves. The host still uses Linux's native forwarding path, and LOHA's standing overhead is the rules alone, with no extra user-space traffic proxy.

The unit file is identical on every host that uses the same installation method (`/etc/systemd/system/loha.service` for a source install, `/usr/lib/systemd/system/loha.service` for the Debian package). The host-specific start ordering, after whichever firewall service was detected, goes in the drop-in `/etc/systemd/system/loha.service.d/host.conf`, which the installer and `loha setup` write and uninstall removes.

Having no resident process means a few decisions have to be left to the kernel rules themselves. The following three points are all direct consequences of that design.

**A listen address is mapped only while it belongs to this host.** In fixed listen mode the entry rule is `ip daddr @listen_ips fib daddr type local`: a packet for a listen address is also looked up in the kernel's local routing table, which contains the addresses on every interface. As a result:

- Traffic to a listen address that is not on this host (an old address the provider has taken back, say, or a mistyped one) is routed on as usual, as though LOHA were not there, and is not redirected to the backend.
- An address that the provider routes to this host but that is not configured on any interface is not forwarded either. Add it to the host, for example `sudo ip addr add 203.0.113.11/32 dev lo`; for a whole routed block you can use `sudo ip route add local 203.0.113.0/28 dev lo`. Remember to put it in the host's network configuration so that it persists. No reload is needed.
- This check relies on the nftables `fib` match, which doctor output calls capability C9. On a system without it (a kernel built without `nft_fib_ipv4`, or some unprivileged containers), fixed mode still works, but the entry rule is loaded without the check: listed addresses are mapped whether or not they are on this host, and traffic from internal clients and from this host itself to mapped ports on such an address is redirected to the backends. The install prechecks, `reload`, `start`, and `loha doctor` all warn about this explicitly and say how to turn the check on: run `sudo modprobe nft_fib_ipv4` and then `sudo loha reload` (the loader tests again every time, so no configuration change is needed); to load the module at boot, put the line `nft_fib_ipv4` in `/etc/modules-load.d/nft_fib_ipv4.conf`; if `modprobe` cannot find the module, this kernel was built without it; in a container, load it on the host.

**Boot does not wait for the listen addresses.** A listen address may be added a little later by DHCP or another network service. The loader does not wait for it: it loads the whole table as usual (protection rules included), and the service becomes active; as soon as the address appears on the host, its mappings start forwarding, with no reload. Until then, `journalctl -u loha`, `loha reload`, and `loha start` all warn "LISTEN_IPS not on this host yet", JSON output lists the addresses in `missing_listen_ips`, and the sync status is not affected. If an address never appears (`LISTEN_IPS` was mistyped, for example), these warnings are all you get, and the configuration should be corrected. When default egress SNAT is enabled and `DEFAULT_SNAT_IP` is not yet on an interface, traffic from the internal networks to the outside gets no replies until it appears. A failed start is not retried automatically; once the cause is fixed, run `sudo loha start`.

**IPv4 forwarding is turned on only after the rules are verified.** LOHA never writes `net.ipv4.ip_forward` to a sysctl file; if it did, forwarding would come on at the next boot before the rules were loaded, leaving a window with no protection. Only after the whole table has been loaded and read back as expected does the loader run `sysctl -w net.ipv4.ip_forward=1` on the running kernel. After a failed start, forwarding is left as it was. On a host where nothing else enables forwarding, LOHA is therefore the gate for all IPv4 forwarding: even routing between internal networks does not work until LOHA has started. Forwarding that other software enables for itself (Docker, a VPN, `IPForward=` in systemd-networkd) is outside LOHA's control.

> [!CAUTION]
> In the other direction, `loha stop` deletes the table but does **not** turn forwarding off: other software on the host may depend on it, and LOHA cannot know. That leaves a risk you have to handle yourself: after a stop (and equally after an uninstall), forwarding is still on while LOHA's protection is gone. See [Host Firewall Fallback When LOHA Is Stopped](#host-firewall-fallback-when-loha-is-stopped).

### Applying Changes

Every modifying command only writes files under `/etc/loha`. What makes the changes take effect is:

```bash
sudo loha reload
```

Its semantics are:

- It requires `loha.service` to be active already; `reload` will not start the service for you. When the service is stopped or failed to start, use `sudo loha start` instead.
- It goes through `systemctl reload`, and the loader performs one full reconciliation of the saved desired state. The CLI itself never touches the kernel.

One reconciliation does the following, in order:

1. Reads the two files, parses them, and checks that they fit together.
2. Syncs the kernel tuning LOHA manages (rp_filter, conntrack) and reads it back to verify. Only what has changed is loaded, so other software's sysctl settings are not re-applied; the global `sysctl -e --system` runs only when LOHA deletes one of its own sysctl files, see [Advanced NAT](#advanced-nat).
3. Renders the whole table and commits it in the same nftables transaction as "delete the old table". If nftables rejects the new table, the old one stays exactly as it was and forwarding carries on.
4. Reads the table back from the kernel and compares its structure with what was expected: the table, each chain and its attributes, the type and elements of every set and map, and the number of rules in each chain.
5. Turns on `net.ipv4.ip_forward` and reads back the kernel parameters LOHA manages.
6. Records a digest of what was loaded in `/run/loha`.

Only when all of this passes is the runtime state `synced` and the command successful. If any step fails, the saved configuration is still the desired state, the runtime state is `unsynced`, and the command fails with exit status 5; fix the cause and try again. From then on, if another program modifies or deletes LOHA's table, a status query notices that it is no longer the one that was recorded, and the runtime state becomes `unsynced` until the next reload rebuilds the whole table. Apart from this record, LOHA keeps no "last known good" cache: every status query judges afresh from the saved files and the live system. What each reason means is covered under [When the Runtime State Is Unsynced](#when-the-runtime-state-is-unsynced).

Two consequences to remember:

- **Every reload resets the counters on LOHA's rules**, because the whole table is rebuilt.
- **Established connections keep being forwarded after a reload**, including connections set up through a mapping that was just removed. Neither reload nor stop flushes the kernel's conntrack table, and removing a mapping does not immediately revoke existing connections.

**Dropping connections as part of a reload**

```bash
sudo loha reload --drop-connections
```

This deletes the existing connections that the old rules forwarded and the new rules no longer do: connections on every mapping this reload removes or changes, and connections to addresses taken out of `LISTEN_IPS`. A connection is deleted only when its listen address, protocol, port, and backend address and port all belong to such a mapping, so connections on mappings that stay are unaffected, and the conntrack table as a whole is not flushed. It uses the kernel's conntrack netlink interface directly; the `conntrack` command-line tool does not need to be installed.

For TCP the deletion holds in both directions: packets the backend sends afterwards are not joined back to the client as an outbound connection (see the last kind of packet that is always dropped, in [What Is Protected by Default](#what-is-protected-by-default)). UDP has a limitation, described below.

The order of operations, and what happens on failure:

- Before applying any change, it confirms that conntrack netlink is available. If it is not, the command fails with exit status 8 (error code `conntrack_unavailable`) and the rules are unchanged.
- Once the new rules are in effect, it deletes the matching connections and reads again to confirm, repeating for at most three rounds. If some remain or the kernel refuses a deletion, the new rules stay in effect and the command fails with exit status 8 (error code `connections_not_dropped`), listing what is left.
- On success it prints how many connections were deleted. What was deleted is also written to `journalctl -u loha`.
- Only one `--drop-connections` can run at a time; a second one exits with status 4. If another command saves the configuration or rules after this command starts and before the reload runs, nothing is deleted, and the command likewise exits with status 4 and asks you to run it again.

In dynamic listen mode, mappings are not tied to an address, and the behavior differs accordingly: removing or changing a mapping while staying on `dynamic` deletes its connections on every address; switching from fixed addresses to `dynamic` with the mappings unchanged deletes nothing; switching from `dynamic` to fixed addresses deletes connections to addresses that are not in the new `LISTEN_IPS`.

The option is especially worth using when you change or remove a mapping that carries **one-way UDP** traffic. A sender that never gets replies keeps the old conntrack entry from expiring for as long as it keeps sending, and its packets go on being handled under the old translation until the entry is deleted.

**A limitation for UDP**: if the backend keeps sending to the client after the deletion, and this host does egress NAT for internal clients (default egress SNAT, `ENABLE_EGRESS_SNAT=on`, or masquerade or SNAT set up by other software), those packets set up a new conntrack entry as a new outbound flow. When the egress NAT address is the listen address and the backend port equals the external port, that flow matches the client's original one exactly, and the client's later packets are translated back to the backend. UDP that only the client sends is unaffected. To cut such a two-way UDP flow, first make the backend stop sending to that client (by stopping the service, for example), then remove the mapping with `reload --drop-connections`. An entry that has already been set up again can be deleted with the `conntrack` command-line tool: `sudo conntrack -D -p udp -s <backend address> --sport <backend port>`.

**Stopping temporarily**

```bash
sudo loha stop
```

This removes LOHA's table from the kernel and leaves the configuration and rules on disk untouched. Stopping removes the protection while forwarding stays on, and `loha stop` prints a warning to that effect. Repeating it after a clean stop is harmless; when the unit does not exist, the stop fails, or the service is already inactive but a LOHA table is still left behind, the command reports the error explicitly instead of pretending to succeed. After a stop the runtime state is `unsynced` (reason `apply_unrecorded`); a reboot clears `/run` and has the same effect.

**Starting again**

```bash
sudo loha start
```

This loads the saved desired state again. It is an ordinary `systemctl start`: when the service is already active it changes nothing, and in that case a rebuild calls for `reload`.

## 5 Runtime Requirements and Current Boundary

**Lowest verified versions**

| Component | Version | Notes |
| --- | --- | --- |
| Linux kernel | 6.1+ | |
| systemd | 252+ | |
| Python | 3.11+ | Standard library only (it relies on `tomllib`); no third-party dependencies |
| nftables | 1.0.6+ | 1.0.7+ recommended: where nft supports `destroy table`, LOHA uses it to replace the old table; otherwise it takes the compatible path, `delete table` |

These are the lowest versions LOHA has actually been verified on. The signed Debian package targets Debian 12 and 13 (Proxmox VE 8 and 9 included). The acceptance environments the project has on record from before the 0.8.0 release are listed below. Acceptance covers installing from the source archive, installing again over it, configuration, starting and stopping the service, `loha doctor`, uninstalling and checking for leftovers, and reinstalling. Where the table says so, it also covers the Debian package: installing it, upgrading from one package version to another, removing, reinstalling, and purging it, and refusing one kind of install while the other is present:

| Acceptance covers | Distribution | Kernel | nftables | Python | systemd |
| --- | --- | --- | --- | --- | --- |
| Source archive and Debian package | Proxmox VE 9.2 (Debian 13 base) | 7.0.14-30-pve | 1.1.3 | 3.13.5 | 257 |
| Source archive and Debian package | Debian 12 | 6.1.0-56-cloud-amd64 | 1.0.6 | 3.11.2 | 252 |
| Source archive | Debian 13 | 6.12.57+deb13-amd64 | 1.1.3 | 3.13.5 | 257 |
| Source archive | Debian 12 | 6.1.0-54-cloud-amd64 | 1.0.6 | 3.11.2 | 252 |

This list records facts only: an entry is there because it was actually tested. Distributions and versions outside the table (Ubuntu, for example) have no package; they can install from source and are supported by capability: if the capability probe below passes, LOHA runs.

**Capabilities, not version numbers.** Whether a system can run LOHA depends on what the kernel and `nft` can actually do. Before writing any file, the installer (and `loha setup`) loads the complete LOHA table under a temporary name (beginning with `loha_probe_`), reads it back, and deletes it; the table's hooks can never reach any of its rules, so it does not affect traffic, and it never touches a LOHA table that is in use. If the probe fails, the install is refused and the missing capabilities are named (the codes are explained under [Capability Codes](#capability-codes)). If the probe passes but a version is below the table above, the install proceeds with an "unverified" notice, and `loha doctor` also reports components below the verified versions. The `fib` match (C9) is the one exception: fixed listen mode only warns when it is missing and does not refuse, while dynamic listen mode cannot do without it and probes for it when that mode is chosen.

**Runtime dependencies**: `python3`, `nft`, `ip`, `sysctl`, and `systemctl`; the local listener conflict check also uses `ss` (part of iproute2). The Debian package declares dependencies on `python3 (>= 3.11)`, `nftables`, `iproute2`, `procps`, and `systemd`.

The installer, the installed entry scripts, and the privileged install step all set `PATH` to `/usr/sbin:/usr/bin:/sbin:/bin`, and LOHA looks for these tools only in those directories. A `python3` or `nft` installed only under `/usr/local` is not used: otherwise, if `/usr/local` ever became writable by some group, members of that group could run code as root.

**The management plane is root-only.** Every management operation of `loha`, `loha-install`, and `loha-loader` requires root and refuses non-root users before reading any management state; help output and `loha version` are the only exceptions.

> [!CAUTION]
> Do not delegate these entry points to day-to-day accounts through a broad sudo rule: the editing function in the menu launches an editor as root, so being able to run `sudo loha` is the same as having root.

**Currently supported boundary**

- IPv4 only, and only TCP and UDP are forwarded.
- A `systemd` workflow is assumed.
- One external interface, with one or more listen addresses on it; `DEFAULT_SNAT_IP` is an explicit primary value rather than an implicit guess at "the first item in the list". In short, "one external interface, multiple listen addresses"; this is not a full multi-external-interface model.
- A backend must be an IPv4 address; it cannot be a domain name or a loopback address.
- Port ranges may expand to no more than 65,535 mappings in total.
- The configuration is always in `/etc/loha`.

**Not currently promised**

- A full firewall distribution, or a complete replacement for the host's existing firewalling.
- A centralized multi-node policy system.
- Multiple external interfaces, symmetric return paths ("out through the WAN it came in on"), multi-WAN high availability, or load balancing.
- Complex policy-routing orchestration.
- Workflows on hosts without `systemd`.

If these capabilities are the core of your use case, LOHA should not be treated as the centerpiece.

## 6 Install Uninstall Upgrade

LOHA can be installed in two ways, and a host uses only one of them: on Debian 12 and 13 (Proxmox VE 8 and 9 included), install the signed Debian package; on other systems, or when you want to install from source, install from a signed Git tag. Either way, the configuration is finished by the same set of steps, `loha setup`.

### How Releases Are Verified

Every LOHA release is published in two independent places: the official website, `https://loha.zaixian.com/verify/`, and the official platform that hosts the repository and the releases. GitHub is currently the only official platform. Either the website or the platform could be compromised, but both at once is unlikely, so everything you run or install has to be the same in both places: the downloader, the latest version number, the release key, the revocation list, and the package's SHA-256. If only one place has been tampered with, the two disagree and nothing runs. The website is not "the one trusted source"; it is the second channel that the platform is checked against.

- **Check the two addresses.** Before running the entry commands, make sure the first address is the official website and the second is the platform you name with `--platform`. If a copied command has both addresses pointing at an attacker, the comparison cannot catch it; this is the one change the comparison itself cannot stop.
- **Download and verify only.** The downloader, [`release/verify/get.txt`](release/verify/get.txt), runs as an ordinary user, refuses to run as root, installs nothing, and never calls `sudo`; you install the verified package yourself with `sudo apt install`. Between verification and installation the package sits in a directory your account can write to, and a program running as your account could replace it. LOHA accepts this gap: a program that can do that can usually also capture your `sudo` password or change your `PATH`.
- **Installed keys.** The Debian package installs the release keys in `/usr/share/loha-port-forwarder/keys`; a source install puts them in `/usr/local/share/loha/keys`. Upgrades are verified against these installed keys, so every administrator of the same host gets the same result. The downloader and the tag verification block trust them only when root alone controls their path: every level from `/` down is not a symbolic link, is owned by root, and is not writable by group or others; only a sticky directory such as `/tmp` may be passed through.
- **A new key.** When the installed keys do not include the identity that signed a version, the downloader takes one copy of the new key from the website and one from the platform's tag of that version, requires the two to agree, then prints the key's identity and fingerprint and exits with a non-zero status. Check that fingerprint against the one the website publishes, then run the downloader again with `--accept-key FINGERPRINT`.
- **Revocation.** The downloader reads three revocation lists: the one installed with LOHA, the website's current `keys/revoked.txt`, and `release/keys/revoked` on the platform's default branch. If any of them lists the signing identity, it refuses. It reads the default branch rather than the tag because an old tag cannot list a key that was revoked after it.
- **The digest does not depend on the key.** The package's SHA-256 must equal the value listed in the website's `SHA256SUMS.txt` for that version. A stolen key can sign a malicious package, but the website's list does not contain its digest, so the downloader still refuses it.

In order, the downloader: settles the version (the latest version number on the website and on the platform must be the same); settles the release key and checks its fingerprint; consults the revocation lists; downloads the `.deb` and `.deb.sig` from the platform's release page, verifies the signature, and confirms that the file really is `loha-port-forwarder` at that version; and compares it with the website's digest. The package and the tag are signed with the same release key, but the package signature is in a dedicated namespace, `loha-release-deb`, so a tag signature cannot pass for a package signature, or the other way round.

What counts as an official release, how key rotation and revocation are handled, and the full trust model are covered in [Release Trust and Source Builds](./docs/release-trust.md); its [Key rotation and incident handling](./docs/release-trust.md#key-rotation-and-incident-handling) section explains what happens when the key is replaced or leaks.

### Install From the Debian Package

Run this as an **ordinary user**. It fetches one copy of the downloader from the website and one from the platform, and runs it only when the two are the same:

```bash
curl -fsSL --proto '=https' https://loha.zaixian.com/verify/get.txt -o site.txt
curl -fsSL --proto '=https' https://raw.githubusercontent.com/zaixiancom/loha-port-forwarder/main/release/verify/get.txt -o repo.txt
if cmp site.txt repo.txt >/dev/null; then sh site.txt --platform github; else echo "ERROR: site.txt and repo.txt differ or cannot be compared; run neither, and try again later" >&2; false; fi
```

If the two copies differ, or either is missing or unreadable, the third line prints `ERROR: site.txt and repo.txt differ or cannot be compared; run neither, and try again later` (after `cmp`'s own message when a file cannot be read) and exits with status 1 without running either copy: do not continue, and try again later. On success it prints the verified files, followed by the two commands that install and configure:

```bash
sudo apt install ./loha-port-forwarder-<version>/loha-port-forwarder_<version>_all.deb
sudo loha setup
```

The downloader's options:

| Option | Meaning |
| --- | --- |
| `--platform NAME` | Required: the platform to download from. Currently only `github` |
| `--version X.Y.Z` | Choose a version other than the latest |
| `--dir DIRECTORY` | The download directory; the default is `loha-port-forwarder-<version>` under the current directory. The downloader stops when the default directory already exists; use this option to name another |
| `--accept-key FINGERPRINT` | Confirm a release key this host does not have yet; see the previous section |

A few situations you may run into:

- **Missing tools.** The downloader needs `curl`, OpenSSH's `ssh-keygen` (8.1 or newer), `dpkg-deb`, `sha256sum`, and `cmp`. It checks for each one before downloading anything; if one is missing, it prints the command that installs it and exits. It never elevates on its own.
- **The two version numbers differ.** This happens in the few minutes between a new release reaching the platform and reaching the website; the downloader says `a new release may be being published: retry in about 10 minutes, or name a version with --version`. Any other disagreement stops it as a failed check.
- **A notice from apt.** When a directory on the path to the package is closed to other users (a home directory with mode 0700, for example), apt prints `Download is performed unsandboxed as root ...`. It is harmless: apt then reads the local file as root, and the package has already been verified.
- **Dependencies.** apt installs any that are missing along with the package: `python3` (3.11 or newer), `nftables`, `iproute2`, `procps`, and `systemd`.

Installing the package never asks a question and never configures, enables, or starts the service. When the service is not running, it prints:

```text
LOHA is not running. Run 'sudo loha setup' to configure and start it, or 'sudo systemctl start loha' if it is already configured.
```

Next, run `sudo loha setup` (see [Reconfigure With loha setup](#reconfigure-with-loha-setup)); it writes `/etc/loha`, the drop-in, and the tuning files, and enables and starts the service.

If the host already has a source install, the package refuses to install before unpacking a single file, leaving the host as it was, with the message `LOHA is already installed from source (PATH exists)`; what to do is described under [Switching Between the Debian Package and a Source Install](#switching-between-the-debian-package-and-a-source-install). A stray `/etc/systemd/system/loha.service` on its own (a copy made by `systemctl edit --full loha.service`, for example) would shadow the package's unit and is refused as well: delete it, and make local changes with `systemctl edit loha.service` instead, which creates a drop-in. A unit masked with `systemctl mask` is not refused, and it stays masked.

> [!CAUTION]
> **When security requirements are low.** If you are only trying LOHA out in a lab or another non-sensitive environment, and are willing to trust the account security of the platform entirely, you can download the package from the platform's release page and run `sudo apt install ./loha-port-forwarder_<version>_all.deb` directly. The package's maintainer scripts and LOHA itself run as root; with verification skipped, nothing stands between you and a stolen platform account. On production hosts and hosts at the public edge, use the downloader above. The source path has no such shortcut.

### Upgrade and Remove the Debian Package

**Upgrade or reinstall**: run the downloader again with the same entry commands, then install the package it verified. An upgrade leaves `/etc/loha`, the lock directory, the kernel tuning files, the drop-in, and the nftables table alone. When the service is running, the upgrade then runs `systemctl reload loha.service` once, applying the new program to the saved configuration in one nftables transaction, with no interruption to forwarding. If that reload fails, the rules loaded before stay in effect, the upgrade completes as usual, and a warning tells you to run `sudo loha doctor` to find the cause. When the service is not running, it stays stopped. To go back to an older version, verify that version's package with `--version` and install it the same way.

**Remove the package but keep the configuration**:

```bash
sudo apt remove loha-port-forwarder
```

Before dpkg deletes any file, LOHA's own uninstall runs first (the same as `loha-install --uninstall --non-interactive` on a source install): it stops and disables the service, deletes the nftables table, the kernel tuning files, the drop-in, and `/run/loha`, keeps `loha.conf`, `rules.conf`, and `history/`, and prints an uninstall summary. dpkg then deletes the program files and the unit. Installing the package again reuses `/etc/loha`; run `sudo loha setup` to start.

**Remove the package together with the configuration, rules, history, and lock directory**:

```bash
sudo apt purge loha-port-forwarder
```

A purge does everything a removal does and then deletes `/etc/loha` and `/etc/.loha-locks`, leaving nothing of LOHA on the host (except when a source install is present; see the next section).

**When removal fails**: if LOHA's uninstall fails, apt reports the uninstall's error, followed by `the LOHA uninstall failed, so the package stays installed.`, and every file of the package stays in place. Fix the reported problem as described under [Uninstall and Upgrade](#uninstall-and-upgrade), then run the same `apt` command again. If the uninstall itself cannot run (because program files are damaged, for example), reinstall the package the downloader verified with `sudo apt install --reinstall` to restore the package's files, and then remove it. In an environment that is not running systemd (a container without systemd, for example), the uninstall cannot confirm that the service has stopped, so `apt remove` and `apt purge` are refused there as well.

### Switching Between the Debian Package and a Source Install

Each kind of install has its own `loha.service`, and the one in `/etc/systemd/system` would shadow the other, so the two cannot coexist. Both the installer and the package check for this and refuse. To switch, uninstall the old one first, keeping the data, and then install the new one.

**From a source install to the Debian package**: run `sudo loha-install --uninstall --non-interactive`, without `--purge`, so that `/etc/loha` is kept. Then install the package and run `sudo loha setup`, which starts from the saved `loha.conf` and `rules.conf`. If the package still refuses to install because of a file the source install left behind, make sure LOHA's service is stopped and its table is gone, and then delete that file by hand. The paths the package checks are `/usr/local/lib/loha-port-forwarder`, `/usr/local/bin/loha-install`, `/usr/local/bin/loha`, `/usr/local/libexec/loha/loader.sh`, and `/etc/systemd/system/loha.service`; symbolic links count too.

**From the Debian package to a source install**: run `sudo apt remove loha-port-forwarder` (not `purge`), then install from the signed tag as described under [Interactive Install](#interactive-install); the installer reuses `/etc/loha`. As long as the package's unit, `/usr/lib/systemd/system/loha.service`, or its program directory, `/usr/lib/loha-port-forwarder`, is still there, the source installer's precheck fails with "Another LOHA install is present" and changes nothing.

If you later run `apt purge` on that package while the source install's files are still present, `/etc/loha` and `/etc/.loha-locks` are kept, because the source install is still using them; the purge itself still succeeds. To delete the configuration and the lock directory along with the source install, run `sudo loha-install --uninstall --purge`; see [Uninstall](#uninstall).

### Interactive Install

This is the second path: installing from a signed Git tag, for systems other than Debian 12 and 13, or for installing from source. There is no wheel and no release on a package index, and this path has no shortcut that skips verification.

It has two stages. First, as an ordinary account, you verify the tag and export its source archive; then root copies the archive into a root-owned stage, rechecks the digest, and installs from there. Root never clones: git has to receive and parse attacker-controlled data before it can verify any signature, and there have been vulnerabilities that executed code during a clone (CVE-2024-32002 and CVE-2018-11235, for example). Run as an ordinary user, such a vulnerability stops at that account, and root only ever touches bytes that have already been matched to the signature.

#### Stage 1: Verify the Tag as an Ordinary User

1. Clone the public repository. If you already have a clone, run `git -C "$SOURCE_REPO" fetch --tags origin` instead:

   ```bash
   git clone https://github.com/zaixiancom/loha-port-forwarder.git
   ```

2. The verification block is a file in the clone, [`release/verify/verify-tag.txt`](release/verify/verify-tag.txt). The official website publishes the same file for every version: `https://loha.zaixian.com/verify/v<version>/verify-tag.txt`. Compare the two byte for byte before running anything (for example, save the website's copy to a file and run `cmp` or `diff`); if they differ, stop and run neither. Someone who has compromised the platform can change the manual and the file in the clone along with the release, but cannot change the copy on the website at the same time.

   Save the website's `v<version>/root-install.txt` at the same time; stage 2 compares it with [`release/verify/root-install.txt`](release/verify/root-install.txt) in the clone in the same way. Save both copies in a directory that only your account can write, for example the one you run the commands from:

   ```bash
   curl -fsSL --proto '=https' https://loha.zaixian.com/verify/v<version>/verify-tag.txt -o verify-tag.site.txt
   curl -fsSL --proto '=https' https://loha.zaixian.com/verify/v<version>/root-install.txt -o root-install.site.txt
   ```

3. Set the variables at the top of the block. Paths may be relative to the directory you are in when you paste it.

   | Variable | What to set |
   | --- | --- |
   | `SOURCE_REPO` | The absolute path of the clone. Use a clone that your own account owns |
   | `ALLOWED_SIGNERS`, `FINGERPRINT` | Left empty, they come from the release key installed with LOHA, the same one the downloader reads. On a host that does not have LOHA yet, save `loha-release-2026.allowed_signers.txt` and `loha-release-2026.fingerprint.txt` from the website's `keys/` directory, confirm that they are byte-for-byte identical to `release/keys/loha-release-2026.allowed_signers` and `release/keys/loha-release-2026.fingerprint` in the clone, and set the two variables to those two files. `FINGERPRINT` may also be the fingerprint itself |
   | `REVOKED` (required) | The website's current `keys/revoked.txt`, saved as a file. Write `installed` to use the list installed with LOHA instead, but that one is only as recent as the installed version and misses keys revoked since. Either way, the block also reads `release/keys/revoked` on `origin/main` of the clone |
   | `SHA256SUMS` (required) | The website's `v<version>/SHA256SUMS.txt`, saved as a file. The archive's SHA-256 must equal its `loha-port-forwarder-<version>.tar` line |

   The version variable at the top, `LOHA_VERSION`, is fixed by the release; do not change it.

4. Paste the whole block into this ordinary account's shell and run it, then carry on with stage 2 **in the same shell**. The block reads only local files and the clone, never calls `sudo`, and leaves no file behind except the archive, which is deleted when the shell exits. It sets no signal trap in your shell, so Ctrl-C only aborts the check that is running and does not close the shell.

The block performs six checks in order, in a separate `sh -eu`, and stops at the first failure; only when all of them pass does it print the archive's SHA-256. The numbered comments in the file correspond to the following:

1. It refuses to run as root. Git runs with replacement refs (`refs/replace/`) disabled and without reading system or global configuration, so neither fetched refs nor settings such as `tar.umask` can change what is read and archived.
2. The `allowed_signers` file is exactly one line, giving the release identity `loha-release-2026` and one Ed25519 key; neither `REVOKED` nor the list on `origin/main` names that identity; and the key's fingerprint equals `FINGERPRINT`.
3. `refs/tags/v<version>` is an annotated tag whose object is plain ASCII text and ends with exactly one SSH signature block.
4. `ssh-keygen -Y verify` confirms, against that one key and in the `git` namespace, that the signature covers every byte before the signature block.
5. The first line of the signed header is a full commit ID, the second is `type commit`, and the third is this version's tag name, so a validly signed tag for another version cannot stand in for the version you pinned. The commit is taken from these verified bytes, not from a ref.
6. The commit's tree contains no `.gitattributes` file (attributes such as `export-subst` would write the names of local refs into the archive). It then writes the archive with `git archive`, checks its SHA-256 against `SHA256SUMS`, and prints that digest.

On success, `ARCHIVE_PATH` is the path of the archive and `EXPECTED_SHA256` is its digest. For one more layer of checking, you can at this point recompute the source-tree digest recorded in the tag message, as described under [Optional: check the source-tree digest](./docs/release-trust.md#optional-check-the-source-tree-digest). If any check fails, the block prints `ERROR:` and the reason, writes no archive, and leaves `EXPECTED_SHA256` empty; you must stop there. If it reports `the SHA-256 of the source archive is not the one the official website lists`, first make sure the clone has not been modified and that settings in the clone (such as `tar.umask` or `.git/info/attributes`) are not changing what `git archive` writes; if it still does not match, do not install: use the downloader to install the Debian package instead, or report the problem. Do not skip this comparison.

#### Stage 2: Privileged Install

After a successful verification, install through the explicit privilege boundary in the clone's [`release/verify/root-install.txt`](release/verify/root-install.txt). It first confirms that the archive path is a regular file and not a symbolic link, then copies at most 64 MiB of it into a root-owned temporary directory, without following links and without waiting on a pipe, so a path swapped after the check can neither keep root waiting forever nor fill `/tmp`. It then rechecks the copied bytes against the digest obtained before elevation, extracts them, and runs the installer inside the temporary directory; whether it succeeds, fails, or receives a signal, it deletes that directory. Without a digest it refuses to start, so it stops even if the shell carried on after the previous stage failed.

First, in the same shell, set `ROOT_INSTALL_SITE` to the website's copy you saved in stage 1; the following loads the clone's copy into `ROOT_INSTALL` only when the two are identical. If it prints `ERROR:`, stop and run neither copy.

```bash
ROOT_INSTALL_SITE=root-install.site.txt
ROOT_INSTALL='echo "ERROR: root-install.txt differs from the website copy or cannot be read; run neither" >&2; exit 1'
if ROOT_INSTALL_CLONE=$(cat -- "${SOURCE_REPO-}/release/verify/root-install.txt") && [ -n "$ROOT_INSTALL_CLONE" ] &&
  ROOT_INSTALL_COPY=$(cat -- "${ROOT_INSTALL_SITE-}") && [ "$ROOT_INSTALL_CLONE" = "$ROOT_INSTALL_COPY" ]; then
  ROOT_INSTALL=$ROOT_INSTALL_CLONE
else
  echo "ERROR: root-install.txt differs from the website copy or cannot be read; run neither" >&2
fi
```

Then run the loaded text as root:

```bash
sudo sh -eu -c "${ROOT_INSTALL:?not loaded; compare root-install.txt with the website copy first}" loha-root-install "$ARCHIVE_PATH" "$EXPECTED_SHA256"
```

Root runs the text held in `ROOT_INSTALL`, handed to it on the command line, and never opens the file itself. The clone and the saved copy stay writable by your account, so a process running as that account could replace either file between the comparison and the run; the text already in the shell cannot change, and it is the text that was compared, each file having been read once. When the comparison failed or a copy could not be read, `ROOT_INSTALL` holds only a command that prints the error above and exits with status 1; when the block above was never run, the command line stops with `ROOT_INSTALL: not loaded` before `sudo` starts. Either way root installs nothing, even if the shell carried on. The comparison ignores trailing newlines, which do not change what the shell runs.

This procedure needs `git`, OpenSSH's `ssh-keygen` (8.1 or newer, for verifying SSH signatures), `sha256sum`, `dd` from GNU coreutils, GNU `tar`, and Python 3.11+. The offline signature on the tag is the release authorization; the digest recheck after elevation guards against a file at the same path being swapped and slipping across the privilege boundary unnoticed. A checksum alone does not prove where something came from. Neither stage contacts the network after the clone or fetch.

> [!CAUTION]
> Do not run `./install.sh` or `src/loha/startup.py` as root directly in your clone. Between verification and installation the clone stays writable by your account, so the bytes root actually executes are not necessarily the ones you verified. The installer also refuses outright when it finds files or directories in the install source that other users can change: it prints "Refusing to install from ..." and states that nothing was changed. `install.sh` is for development, and for use inside a root-owned temporary directory.

Until the privileged step has finished, leave `ARCHIVE_PATH`, `EXPECTED_SHA256`, and `ROOT_INSTALL` in the same shell, and do not switch to another tag between verification and installation.

#### What the Installer Does

The installer first checks the install source and the host, and then asks every question before changing anything, so cancelling at any step leaves the host as it was. Only then does it install the program files under the control lock, and apply the configuration through the same set of steps as `loha setup`.

1. Language selection.
2. Prechecks: root, the Python version, the required commands, whether the source files to be copied are all present, the capability probe, and systemd. Any failure aborts the install.
3. Starting configuration: when `/etc/loha/loha.conf` already exists, you can choose to reuse it or to start from the recommended defaults.
4. Network topology: the external interface; whether its addresses are fixed or dynamic; the listen addresses and the primary external IP (fixed mode only); the internal interfaces; the internal networks; and, in dynamic mode, the networks to exclude from hairpin.
5. Exposure and protection: the protection scope, and hairpin NAT.
6. Default egress NAT.
7. Advanced settings: use the recommended values, or adjust WAN-to-WAN, TCP MSS, rule counters, strict internal source validation, `RP_FILTER_MODE`, and `CONNTRACK_MODE` manually.
8. Install summary: nothing is written until you confirm.

Once the install has finished, it is a good idea to run the basic verification right away:

```bash
sudo loha config show
sudo loha doctor
sudo loha list
sudo nft list table ip loha_port_forwarder
```

### Non-Interactive Install and Dry Runs

Use the same verified tag and the same privileged command as above, with `ROOT_INSTALL` loaded and compared in the same way, and append the installer's arguments after `"$EXPECTED_SHA256"`.

When you already have a configuration file prepared:

```bash
sudo sh -eu -c "${ROOT_INSTALL:?not loaded; compare root-install.txt with the website copy first}" loha-root-install "$ARCHIVE_PATH" "$EXPECTED_SHA256" --non-interactive --config /root/loha.conf
```

To see the plan without changing the system:

```bash
sudo sh -eu -c "${ROOT_INSTALL:?not loaded; compare root-install.txt with the website copy first}" loha-root-install "$ARCHIVE_PATH" "$EXPECTED_SHA256" --non-interactive --dry-run
```

| Option | Meaning |
| --- | --- |
| `-y`, `--non-interactive` | Ask no questions. Required when there is no interactive terminal |
| `--config PATH` | Use this `loha.conf` as the starting configuration |
| `--dry-run` | Print the full plan (every directory to create, file to write, and command to run) without changing the host |
| `--uninstall`, `--purge` | Uninstall; see [Uninstall and Upgrade](#uninstall-and-upgrade) |

A non-interactive install picks exactly one starting configuration, in this order, with no field-level merging: the file named with `--config`; `/etc/loha/loha.conf`; what detection finds in the current environment.

**Requirements for the `--config` file.** Root installs according to what this file says, so no other user may have a way to modify or replace it: it must be a regular file owned by root, not writable by group or others, and not a symbolic link; and every level from `/` down to its directory must be owned by root and not writable by group or others, which means it cannot sit directly in a sticky directory such as `/tmp`. Otherwise the installer refuses it before changing anything. The installer does not read a `loha.conf` from the current directory either.

**When no internal interface can be detected.** In a fresh non-interactive install, only an interface that is not the external interface and has an IPv4 address is recognized as internal automatically. When none is found, the installer stops before writing any file; in that case, state them explicitly in the configuration file:

```ini
LAN_IFS="eth1"
LAN_NETS="192.168.10.0/24"
```

These two values must describe the internal topology you actually need; do not add a temporary address to an interface just to satisfy the installer.

A sound non-interactive procedure:

1. Write the values you have settled on to a file, then copy it to a root-owned location, for example `sudo install -o root -g root -m 600 loha.conf /root/loha.conf`.
2. Run `--dry-run` once with `--config /root/loha.conf`.
3. Install for real once the plan looks right.
4. Run `loha doctor` when the install has finished.

> [!TIP]
> Before a first install or a reinstall, do a `--dry-run` first: it changes nothing, yet brings many environment-level problems to light early.

### Reconfigure With loha setup

`loha setup` configures and starts LOHA on a host where it is already installed. It is the set of steps the installer runs after putting the program files in place, and it is also the first thing to run after installing the Debian package. Later, whenever you want to change the core configuration and apply it in one go, or apply a prepared file, run it again; no release archive is needed:

```bash
sudo loha setup
sudo loha setup --non-interactive --config /root/loha.conf
sudo loha setup --non-interactive --dry-run
```

The options mean the same as for the installer. `--dry-run` asks its questions as usual, prints the plan, and does not change the host; it does not even create the lock file. `loha setup` has no JSON form.

A run goes through these steps in order:

1. Language selection.
2. Host prechecks: root, Python, the required commands, the capability probe (skipped with `--dry-run`), and systemd.
3. The starting configuration and the wizard, followed by the setup summary, which lists every setting, the ports each listen address will open, and any warnings that need attention. You can confirm and apply, go back to any section to change it, or cancel.
4. Detection of the host's firewall service, which decides the start ordering; see [chapter 10](#10-working-alongside-existing-firewalls).
5. Under the control lock: when configuration history is on and the new configuration differs from the saved one, a snapshot of the saved pair is taken first; then the new pair, the kernel tuning files, and the drop-in are written.
6. Outside the lock: `systemctl daemon-reload`, `enable`, and `reload-or-restart`.
7. Under the lock again, a final check: no other command modified the configuration or uninstalled LOHA in the meantime, the unit is enabled, and the runtime state matches the saved configuration.

Nothing is written before step 5; stopping at a question, a precheck, or detection leaves the host as it was, and cancelling exits with status 130. On success it prints "LOHA is configured and running." When step 5, 6, or 7 fails, it prints the error and "Setup did not complete. Run `loha setup` again to finish it." and exits with status 1; running it again writes toward the target state and skips whatever already matches.

A few things worth knowing:

- **When the existing rules do not fit the newly chosen listen addresses** (for example, switching to dynamic mode while there are still per-address rules), setup reports the error before the summary. On a terminal it goes back to the network topology section and asks again; non-interactively it exits with status 1 and writes nothing.
- **It reloads a running service and starts a stopped one; it never restarts it.** When `loha.service` is active, `reload-or-restart` runs its `ExecReload`, which replaces the table in one nftables transaction: forwarding is not interrupted and LOHA's protection stays in place. When the service is inactive or failed, it is started. A restart would delete the table first and leave forwarding on without the protection until the new table is loaded. If the reload fails, the service stays active with a whole table loaded, the earlier one or the new one, and the runtime state is `unsynced`; setup prints ``Starting the service failed during `systemctl reload-or-restart loha.service`: <systemd's message>`` and exits with status 1. Run `sudo loha doctor` to see why, then run `loha setup` again.
- **It asks the same questions as `loha config wizard`.** When you only want to save changes to `loha.conf` and `reload` later, use `config wizard`; when you want to configure and apply everything in one go, use `setup`. Setup also rewrites the kernel tuning files and the drop-in, so it picks up changes to the host firewall.
- When LOHA is not installed (the unit file does not exist), it writes no configuration and reports "LOHA is not installed".

### Configuration Files and Installed Layout

#### The loha.conf Format

`/etc/loha/loha.conf` is a list of parameters that LOHA reads and writes, not a script for a shell to execute. One key per line:

```ini
EXTERNAL_IFS="eth0"
LISTEN_IPS="203.0.113.10,203.0.113.11"
DEFAULT_SNAT_IP="203.0.113.10"
LAN_IFS="vmbr1"
LAN_NETS="192.168.10.0/24"
PROTECTION_MODE="both"
PROTECTED_NETS=""
```

The format is strict, so that there is only one way to read the file:

- Every line must be `KEY="VALUE"`, with the key in upper case and the value in double quotes. No spaces are allowed at the start or end of a line, and shell-style forms such as `export KEY=...` or `KEY = "VALUE"` are not accepted.
- The only escapes allowed in a value are `\"` and `\\`. Unknown keys and duplicate keys are errors, not something to be quietly ignored.
- List values are comma-separated. A network list may not contain overlapping networks; adjacent networks are fine. Switch values are `on` or `off`.
- Every time LOHA saves, it rewrites the whole file in a fixed order with every setting present. Comments and the original layout of an older file are not preserved.

A few shorthands are accepted as input: `EXTERNAL_IFS=auto` (the interface of the default route; with more than one default route it cannot be resolved and must be filled in by hand) and `LISTEN_IPS=auto` (the external interface's current global IPv4 addresses). They never reach the disk as written: before saving, LOHA turns them into explicit final values. `LISTEN_IPS=dynamic` is not an input shorthand: it selects dynamic listen mode and is saved as written.

The ways to change the configuration, from lightest to heaviest: `sudo loha config set <KEY> <VALUE>` changes one setting; `sudo loha config wizard` takes you through everything in the wizard; `sudo loha setup` reconfigures everything and reloads the service, or starts it when it is not running. You can also edit the file by hand, but a manual edit takes no snapshot, is not protected by the lock, and a mistake is not discovered until reload. After editing, it is a good idea to run `sudo loha config normalize`, which validates the file completely, expands input shorthands, and rewrites it in canonical form.

#### Configuration Keys

**Network topology**

| Key | Default | Description |
| --- | --- | --- |
| `EXTERNAL_IFS` | required | The external interface; only one |
| `LISTEN_IPS` | required | The listen addresses: comma-separated IPv4 addresses, or `dynamic` |
| `DEFAULT_SNAT_IP` | the listen address, when there is only one | The primary external IP, used for default egress SNAT and WAN-to-WAN; it must be in `LISTEN_IPS`, and is required when there are several listen addresses. Empty in dynamic mode |
| `LAN_IFS` | required | The internal interfaces; may be several |
| `LAN_NETS` | required | The internal networks, as IPv4 CIDRs; may be several |
| `HAIRPIN_EXCLUDE_NETS` | empty | Networks left out of hairpin in dynamic mode; see [Dynamic Listen Mode](#dynamic-listen-mode) |

An interface name is at most 15 characters long, starts with a letter or digit, and may continue with letters, digits, and `_`, `.`, `:`, `-`; `all` and `default` cannot be used as interface names.

**Protection**

| Key | Default | Description |
| --- | --- | --- |
| `PROTECTION_MODE` | `both` | The protection mode: `backends`, `nets`, `both`, or `all`; see [What Is Protected by Default](#what-is-protected-by-default) |
| `PROTECTED_NETS` | empty | The protected networks. Left empty, the private parts of `LAN_NETS` are used |

**NAT and forwarding**

| Key | Default | Description |
| --- | --- | --- |
| `ENABLE_HAIRPIN` | `on` | Hairpin NAT |
| `ENABLE_EGRESS_SNAT` | `off` | Default egress SNAT |
| `EGRESS_NETS` | empty | The networks that get egress SNAT. When enabled and left empty, `LAN_NETS` is used; cleared when disabled |
| `ENABLE_WAN_TO_WAN` | `off` | WAN-to-WAN forwarding |
| `ENABLE_TCPMSS_CLAMP` | `off` | TCP MSS clamp |
| `ENABLE_STRICT_LAN_VALIDATION` | `off` | Strict internal source validation |
| `INTERNAL_IFS` | empty | The interfaces to validate. When enabled and left empty, `LAN_IFS` is used; cleared when disabled |
| `TRUSTED_INTERNAL_NETS` | empty | The trusted source networks. When enabled and left empty, `LAN_NETS` is used; cleared when disabled |
| `COUNTER_MODE` | `minimal` | Rule counters: `off`, `minimal`, or `all` |

**Kernel tuning**

| Key | Default | Description |
| --- | --- | --- |
| `RP_FILTER_MODE` | `system` | `system` or `loose_scoped` |
| `CONNTRACK_MODE` | `system` | `system`, `conservative`, `standard`, `high`, or `custom` |
| `CONNTRACK_TARGET_MAX` | empty | The connection limit in `custom` mode, from 1 to 1,048,576; cleared in other modes |

**Other**

| Key | Default | Description |
| --- | --- | --- |
| `ENABLE_CONFIG_HISTORY` | `on` | Take a snapshot automatically before each change |
| `ENABLE_UPDATE_CHECK` | `off` | Check for a new version automatically when the menu is opened |
| `UPDATE_FALLBACK_URL` | empty | A fallback address for update metadata; it must start with `https://` |
| `LOCALE` | `en_US` | The interface language; `en_US` and `zh_CN` are currently available. When it is not set, the environment variables `LOHA_LANG`, `LC_ALL`, `LC_MESSAGES`, and `LANG` are consulted in that order |

Key names are case-insensitive for `loha config get` and `loha config set`.

#### File Locations

| What | Debian package | Source install |
| --- | --- | --- |
| The `loha` command | `/usr/bin/loha` | `/usr/local/bin/loha` |
| The `loha-install` command | none; dpkg handles installation and removal | `/usr/local/bin/loha-install` |
| The loader | `/usr/libexec/loha/loader.sh` | `/usr/local/libexec/loha/loader.sh` |
| The program | `/usr/lib/loha-port-forwarder/loha/` | `/usr/local/lib/loha-port-forwarder/loha/` |
| Locale files | `/usr/share/loha/locales/*.toml` | `/usr/local/share/loha/locales/*.toml` |
| Release keys | `/usr/share/loha-port-forwarder/keys/` | `/usr/local/share/loha/keys/` |
| The service unit | `/usr/lib/systemd/system/loha.service` | `/etc/systemd/system/loha.service` |

Shared by both kinds of install:

| Path | Contents |
| --- | --- |
| `/etc/loha/loha.conf`, `/etc/loha/rules.conf` | The configuration and the rules |
| `/etc/loha/history/` | Configuration snapshots |
| `/etc/loha/update_state.json` | The cached result of the update check |
| `/etc/.loha-locks/` | Lock files |
| `/run/loha/` | Runtime metadata, cleared on reboot |
| `/etc/systemd/system/loha.service.d/host.conf` | This host's start-ordering drop-in |
| `/etc/sysctl.d/90-loha-forwarding.conf` | rp_filter tuning (`loose_scoped` mode only) |
| `/etc/sysctl.d/90-loha-conntrack.conf`, `/etc/modprobe.d/loha-conntrack.conf` | conntrack tuning (modes other than `system`) |

Each command chooses its layout from where its own program directory is, never from an option or an environment variable. The files under `/run/loha/` are metadata that LOHA maintains for itself: the record of the last full reconciliation, `loha_debug.nft` (a copy of the rules most recently loaded successfully), and the copy the menu uses when editing `rules.conf`. They are not a second configuration entry point for you to maintain; do not edit them by hand.

#### Two Rules LOHA Follows for Files and Directories

**The marker line.** Every file LOHA writes into a directory it shares with the host carries a marker line: the command wrappers, the loader, and the unit file of a source install, and the drop-in and kernel tuning files of both kinds of install. The Debian package's own files belong to dpkg, and LOHA never touches them. The line is:

```text
# Managed by LOHA Port Forwarder: LOHA replaces and removes this file. Delete this line to keep LOHA from touching it.
```

LOHA replaces or deletes a file only when one of its first two lines is exactly this line, so it never overwrites or deletes a file it did not write. To keep a version you have modified yourself, delete the line; from then on LOHA refuses to replace or delete the file, and the commands involved fail and ask you to move the file aside.

**The path rule.** LOHA applies one rule to the install source and to every directory it writes to or deletes from: starting at `/`, every directory along the path must be owned by root and not writable by group or others. A sticky directory such as `/tmp` may only be passed through, and the directory immediately below it must already exist and satisfy the rule. When the rule is not met, the operation is refused with "refusing unsafe path ...", naming the directory level and the reason. Steps that have already run are not undone: if an install is refused partway through, fix that directory and run the same install command again.

### Control-Plane Consistency and Concurrent Changes

One of LOHA's design goals is that control-plane writes should not depend on "nothing happened to collide". Several administrators and several scripts can call it at the same time, and the outcome is either consistent or an explicitly reported conflict.

- **The two files are treated as a pair.** `loha.conf` and `rules.conf` are one desired state and are always validated together. On save, LOHA first checks that the new pair fits together and then renames the two files into place, one after the other.
- **One lock serializes every write.** `config set`, changes to backends and port rules, editing `rules.conf` from the menu, rollback, install, uninstall, and reload all go through the same exclusive lock. When another change is already in progress, a later command waits at most 10 seconds and then reports a lock conflict explicitly with status 4, rather than letting two writes quietly interleave.
- **Read-then-write operations check whether the files have changed.** The configuration wizard, menu editing, `config normalize`, `setup`, and the installer all read first, let you decide, and then write. If the files are no longer what was read by the time of the write, the write is refused, the other party's change is kept, and you are asked to run the command again: the configuration wizard and `config normalize` exit with status 4, like a lock conflict; menu editing reports `ERROR [lock_conflict]`, keeps the edited copy, and returns to the menu; `setup` and the installer exit with status 1.
- **The lock is released when the process exits.** A killed command or a power loss never blocks the next command.
- **Every external command has a time limit.** For `nft`, `sysctl`, `ip`, `ss`, and `systemctl` queries the limit is 30 seconds, and for each observation in a status query it is 10 seconds. A command still running at its limit is killed and treated as a failure, reported as `<command> timed out after 30 seconds and was killed`. LOHA never takes a timeout as a result: a capability probe that times out, for example, makes the command fail rather than report "missing capability". The step that waits for systemd to run the loader (start, stop, reload, and setup's reload-or-restart) is limited by the service unit itself: 30 minutes for start and reload, 90 seconds for stop. Normally it takes a few seconds.
- **The nftables table is never half loaded.** When a load is interrupted or times out, the kernel holds either the old rules or the new ones; until a reconciliation has completed in full, the runtime state is `unsynced`.
- **A change saved during a reload** is applied by that reload or by the next one; a status query reports truthfully whether what is saved and what is loaded agree.

Two places where your cooperation is needed:

- **A power loss between the two renames.** This leaves a new `loha.conf` with an old `rules.conf`, and LOHA does not repair it on its own. If the two still fit together, the next load applies them as usual; if they do not (for example, a rule uses an address that is no longer in `LISTEN_IPS`), the load stops with an error that explains why. Confirm what the snapshot contains with `loha config history show`, then restore the pair saved before that change with `loha config rollback`; when there is no snapshot, the two files have to be corrected by hand.
- **Do not run other LOHA commands while the installer, `loha setup`, or an uninstall is running.** They take the lock several times, and another command can get in between; LOHA notices, stops with status 1, and reports that it did not complete rather than writing on, but you then have to run it again as instructed.

For operations and automation, the main thing to remember is this: when you need to know whether the runtime state matches the saved configuration, look at `loha --json config show` and `loha doctor`, and look for the loader's own errors in `journalctl -u loha`; when you get a lock conflict, treat it as a real concurrency signal and handle it with an explicit retry policy, rather than assuming the write partly took effect.

### Uninstall and Upgrade

This section is about source installs. The Debian package is upgraded and removed with apt, see [Upgrade and Remove the Debian Package](#upgrade-and-remove-the-debian-package); removing it runs the same uninstall.

#### Uninstall

```bash
sudo loha-install --uninstall                              # asks whether to delete user data; keeps it by default
sudo loha-install --uninstall --non-interactive            # asks nothing; keeps user data
sudo loha-install --uninstall --purge                      # also permanently deletes /etc/loha and the lock directory
sudo loha-install --uninstall --non-interactive --purge
```

Before changing anything, the uninstall lists its plan; `--dry-run` shows only the plan:

- Stop and disable the service, and delete LOHA's nftables table. Port forwarding and LOHA's protection stop immediately.
- Delete the program files, the unit, and its drop-in.
- Delete every LOHA kernel tuning file that exists. These files are all generated from `loha.conf`, and no uninstall keeps them. When there is a sysctl file among them, a global `sysctl -e --system` is run once afterwards, and runtime parameters that LOHA does not manage may change with it; if that command fails, the uninstall only warns and continues.
- State whether the user data in `/etc/loha` is kept or deleted. An ordinary uninstall keeps `loha.conf`, `rules.conf`, and `history/`, which a reinstall reuses, and every rollback rescue directory (`/etc/loha/loha-rollback-*`, see [Configuration History and Rollback](#configuration-history-and-rollback)), which it lists; other files in `/etc/loha` that LOHA generated are cleaned up. Deleting the user data, with `--purge` or by answering `y` at the prompt, deletes all of `/etc/loha`, the rescue directories included.

**Kernel values are not restored.** Deleting the tuning files does not reset values that are already in effect: `net.ipv4.ip_forward`, rp_filter, and `nf_conntrack_max` keep their current values until reboot, and the conntrack hash table size stays until the `nf_conntrack` module is reloaded or the host reboots. LOHA does not record the values from before installation and does not restore them. The summary printed after a successful uninstall lists what is no longer on the system, what is still there, and the current state, including the last value read for `net.ipv4.ip_forward`. When it is still 1, the summary gives three reminders: after a reboot the value is decided by whatever configuration remains on the system, and rebooting is the safe course if you are unsure what this parameter does; you can turn it off right away with `sudo sysctl -w net.ipv4.ip_forward=0`, but first make sure nothing depends on forwarding (Docker, a VPN, virtualization); and if the host is still connected to more than one network and has no other firewall, act soon, because LOHA's protection was deleted along with the table.

**The uninstall can be rerun.** If any step fails, the uninstall reports the error and says it did not complete; fix the reported problem and run the same command again. Each step deletes only what still exists at fixed paths and skips what is already gone. The last steps delete, in order, `/run/loha`, `loha-install` itself, and the two directories it needs in order to run; if the failure comes after `loha-install` has been deleted, the uninstall lists the directories that are left. Delete them by hand, or run the uninstall from a signature-verified archive: verify the tag and load `ROOT_INSTALL` as described under [Interactive Install](#interactive-install), then run:

```bash
sudo sh -eu -c "${ROOT_INSTALL:?not loaded; compare root-install.txt with the website copy first}" loha-root-install "$ARCHIVE_PATH" "$EXPECTED_SHA256" --uninstall
```

**The lock directory goes with the user data.** The private directory `/etc/.loha-locks/` holds only empty lock files. An uninstall that keeps the user data keeps it too. An uninstall that deletes the user data deletes it last, after it has released its own lock and only if no other process still holds a lock in it: deleting a lock file while a process holds it would let a second writer get around the mutual exclusion. If one does, the directory is kept, the uninstall prints `WARNING: the lock directory /etc/.loha-locks was not deleted: another process holds a lock in it.` on standard error and lists the directory under "Still on this system", and still exits with status 0, because LOHA itself is gone. Delete it with `sudo rm -r /etc/.loha-locks` once no LOHA process is left. If the deletion itself fails, the warning reads `WARNING: the lock directory /etc/.loha-locks could not be deleted:` followed by the error, and the exit status is still 0; fix the reported problem, then delete the directory with the same command.

When auditing for leftovers, check these locations: `/etc/loha`, `/etc/.loha-locks`, `/run/loha`, `/usr/local/lib/loha-port-forwarder`, `/usr/local/share/loha`, `/usr/local/bin/loha*`, `/usr/local/libexec/loha`, `/etc/systemd/system/loha.service`, and `/etc/systemd/system/loha.service.d`.

#### Upgrade

A normal upgrade does not require uninstalling first; running the installer again is the intended path:

1. Back up `/etc/loha/` somewhere outside the paths LOHA manages.
2. Fetch the tags, pin the target version, and go through the non-root tag verification again. The host already has the release key at this point, so leave `ALLOWED_SIGNERS` and `FINGERPRINT` empty.
3. With that verified archive, first run the privileged command with `--non-interactive --dry-run`.
4. Then upgrade for real with the same archive.
5. Confirm the result with `loha doctor` and `loha list`.

> [!IMPORTANT]
> Run the installer from the verified archive, not the installed `/usr/local/bin/loha-install`: installing from that copy would replace the very files it is running from, so it stops before changing anything and tells you to use the archive instead. The installed copy is for `--uninstall`.

The installer can be run repeatedly. Each step writes toward the target state and skips whatever already matches, and nothing is rolled back when a step fails, with one exception: the program directory `/usr/local/lib/loha-port-forwarder/loha` and the message catalogs and release keys in `/usr/local/share/loha`. Each of the three is copied beside the installed one first, as `.loha-new-<name>`, and the installed ones are swapped out only after all three copies are complete; if a copy or a swap fails, all three installed directories are put back and the error ends with `The installed program files are unchanged.` If one cannot be put back, the error names the move that failed, and the previous directory may be left as `.loha-old-<name>`. The next install, before it copies anything, moves such a directory back when its target is missing and removes the other leftovers; an uninstall removes them with the directories that hold them. An installer killed while it swaps the directories can leave `loha` and the installed `loha-install` unable to run until the install is run again from the archive. When an install fails, the installer names the failed step and offers two ways out: run the same install command again to finish the install, or run `sudo loha-install --uninstall`. A failed install does not delete or truncate an existing `loha.conf`, `rules.conf`, or `history/`; and because forwarding is turned on only after the rules are verified, a failed activation never leaves the host with forwarding on and the rules absent.

To roll back a software upgrade that succeeded, pin the previous version and verify and install the older version's archive by exactly the same procedure. Run `sudo loha config rollback --apply` as well only when the saved configuration also needs to go back to a history snapshot. Rolling back the software and rolling back the configuration are two separate things.

### Update Checks

LOHA has one entry point whose only job is to tell you whether there is a new version:

- `loha update status` reads only the locally cached result and does not contact the network.
- `loha update check` checks immediately and refreshes the cache.
- `loha update auto status|enable|disable` controls whether a check happens automatically when the interactive menu is opened.

Automatic checks are off by default; `sudo loha update auto enable` turns them on. The design puts the menu's responsiveness ahead of how fresh the update information is: the menu's first screen reads only local state, the automatic check is triggered in the background only after the menu has been displayed, and no check is made within 24 hours of the last one. However slow GitHub is, the menu does not get slower because of it. When a new version is found, an extra line appears under the menu title.

The check runs as root, so its network access is restricted:

- What it checks is the repository on GitHub and its latest release. Only when `UPDATE_FALLBACK_URL` is configured explicitly, and the repository on GitHub has been archived or deleted, does it read JSON metadata (`version` and `published_at` are required) from the fallback address instead; that address must start with `https://`.
- At most 64 KiB is read from each response; beyond that, the check is recorded as failed and the content is not parsed.
- Redirects are never followed.
- Each request must complete within 15 seconds, counted from the start of the TCP connection; each network read and write also has a 5-second timeout. Name resolution happens before those 15 seconds begin and is limited only by the system resolver itself.
- Control characters in response fields and error text are removed before they are stored or displayed.
- The background check triggered from the menu carries a single environment variable, `PATH`, and so does not use proxy variables and the like; a manually run `loha update check` uses the proxy settings in the process environment (when it runs through `sudo`, make sure the proxy variables really are passed to it).

This entry point is **for checking only**: update metadata is informational and is not a basis for trusting an installation, and the update code never downloads or runs any installer. When a new version is found, the Debian package is upgraded with the downloader from [Install From the Debian Package](#install-from-the-debian-package), and a source install is upgraded from the signed tag as described under [Interactive Install](#interactive-install).

The corresponding configuration keys:

```ini
ENABLE_UPDATE_CHECK="off"
UPDATE_FALLBACK_URL=""
```

## 7 Daily Use

> [!IMPORTANT]
> Apart from help output and `loha version`, every command has to run as root. Every modifying command only writes files under `/etc/loha`, and the change **takes effect only after `reload`**; the dedicated `rpfilter` and `conntrack` commands are the exception and apply immediately.

Each modifying command says what it saved and what to do next. It prints `Saved.`, or `No change: the saved files already hold this.` (`config wizard`, `config normalize`, `config history`, and `config rollback` keep their own result lines), then one of:

- ``Run `sudo loha reload` to apply it.``: the service is running, or systemd cannot say whether it is, and the saved configuration and rules are not the ones the live table was loaded from. This is the check that `loha doctor` reports as not applied, so the line can also follow a command that changed nothing while an earlier change is still waiting for a reload.
- `The LOHA service is not running; the change takes effect when it next starts.`: the service is stopped and the change alters the table it loads. Run `sudo loha start`.
- Nothing: what is saved is already loaded. Settings that only LOHA itself reads (`ENABLE_CONFIG_HISTORY`, `ENABLE_UPDATE_CHECK`, `UPDATE_FALLBACK_URL`, `LOCALE`), and the rp_filter and conntrack settings, which the command applies itself, need no reload.

### Start With This Minimal Workflow

The safest order for adding a forward is: name the backend, add the port rule, `reload`, and then verify.

```bash
sudo loha backend add WEB 192.168.10.20
sudo loha port add tcp 80 WEB
sudo loha port add tcp 443 WEB
sudo loha port add tcp 8080 WEB 80
sudo loha reload
sudo loha list
sudo loha doctor
```

A backend name starts with a letter, contains only letters, digits, and underscores, is case-insensitive, and is saved in upper case. Running `backend add` again for an existing name changes its address, and the rules that refer to it all point at the new address after the next reload. The command reports the old address, for example `Backend WEB changed from 192.168.10.20 to 192.168.10.30.`, and the menu asks before it changes one. When the backend port is omitted, it is the same as the listen port.

Mapping a whole port range:

```bash
sudo loha port add tcp 5001-5100 WEB
```

When the external range and the backend range start at different ports and have the same length:

```bash
sudo loha port add tcp 8080+9 WEB 18080+9
```

This exposes `8080-8089` and forwards to `18080-18089`. `start+offset` is shorthand for the command line and the menu; it is saved as an ordinary range.

All of the above are **general rules**: the port is open on every address in `LISTEN_IPS`. To open a port on one listen address only, put the address in front of the port:

```bash
sudo loha port add tcp 203.0.113.11:8443 WEB 443
sudo loha port add udp 203.0.113.11:20000-21000 WEB 20000-21000
```

Writing a per-address rule for an address does not take that address out of the general rules: if a port should be open on only some addresses, write one rule for each of them. Which combinations are accepted is covered under [Per-Address Rules and Conflicts](#per-address-rules-and-conflicts).

By default, `port add` checks whether a process on this host is listening on the same protocol and port on an address the rule maps, and refuses if so, because once the mapping is in effect, connecting to that port on that address reaches the backend and not that local service. A per-address rule maps its own address; a general rule maps `LISTEN_IPS`, or in the dynamic listen mode the addresses of the external interface plus every other address of this host that hairpin reaches, that is, outside `127.0.0.0/8`, `LAN_NETS`, and `HAIRPIN_EXCLUDE_NETS`, whatever `ENABLE_HAIRPIN` is. A service listening on every IPv4 address (`0.0.0.0`, or `::` without `IPV6_V6ONLY`) always conflicts; one on loopback, on an address the rule does not map, or on IPv6 only does not. When the addresses cannot be known, as when the external interface has no address in the dynamic listen mode or `LISTEN_IPS` is still empty before setup, the check compares protocol and port only. The check is only a hint: when you are sure the port should be handed over to forwarding, add `--force`.

To remove a rule, write the protocol and listen port the way they were written when it was added, and include the address for a rule that has one:

```bash
sudo loha port rm tcp 8080
sudo loha port rm tcp 203.0.113.11:8443
```

### When to Use the Interactive Menu

For getting started, for occasional maintenance, or when you want to see the current state while you change the configuration, this is the recommended way in:

```bash
sudo loha
```

```
LOHA Port Forwarder v<version>
 1. List current status and rules
 2. Manage backends
 3. Add port forwarding rule
 4. Delete port forwarding rule
 5. Apply rules (reload)
 6. Edit rules.conf
 7. Preview rendered nft rules (current config)
 8. Advanced settings
 9. Change Language
 0. Exit
```

Each menu item does exactly what the corresponding command does, only as questions and answers:

| Item | Equivalent to | Notes |
| --- | --- | --- |
| 1 | `loha list` | |
| 2 | `loha backend add`, `rm` | Asks for the name and the address in turn; asks before changing the address of an existing name |
| 3 | `loha port add` | First choose TCP or UDP, then it asks for the listen port, the backend, and the backend port; when it finds a local listener conflict, it asks whether to continue anyway |
| 4 | `loha port rm` | |
| 5 | `loha reload` | The menu has no `--drop-connections`; use the command line when you need it |
| 6 | no equivalent command | An advanced operation that asks for confirmation before it starts; see [Editing rules.conf From the Menu](#editing-rulesconf-from-the-menu) |
| 7 | `loha rules render` | |
| 8 | see the next table | |
| 9 | `loha config set LOCALE ...` | Takes effect immediately |

In a submenu, pressing Enter on its own goes back up a level; you can abort at any time with Ctrl-C or Ctrl-D, and whatever has already been saved is unaffected. As on the command line, changes made under 2, 3, 4, and 6 are only saved; choose 5 to apply them.

"Advanced settings" first shows the current status (automatic snapshots, automatic update checks, interface binding, and the runtime status of rp_filter and conntrack). Each item in it can be adjusted on its own, without rerunning the whole wizard every time:

| Item | Equivalent to | Takes effect |
| --- | --- | --- |
| 1. Configuration Wizard | `loha config wizard` | After reload |
| 2. Configuration History / Rollback | `loha config history`, `loha config rollback` | A rollback asks whether to reload immediately |
| 3. Version Updates | `loha update status`, `check`, `auto` | Immediately |
| 4. Advanced NAT Support (rp_filter) | `loha rpfilter set` | Immediately |
| 5. Connection Capacity Tuning (conntrack) | `loha conntrack profile`, `set`, `system` | Immediately |
| 6. WAN-to-WAN Forwarding | `loha config set ENABLE_WAN_TO_WAN` | After reload |
| 7. Automatic TCP MSS Adjustment | `loha config set ENABLE_TCPMSS_CLAMP` | After reload |
| 8. nftables Rule Counters | `loha config set COUNTER_MODE` | After reload |
| 9. Strict Internal Source Validation | `loha config set ENABLE_STRICT_LAN_VALIDATION` and related keys | After reload |

### When to Use the CLI

The CLI is the better fit for scripted maintenance, adding and removing rules in bulk, integration with Ansible or an agent, and making one precise change without going into the menu. The entry points used most from day to day:

| What you want to see | Command |
| --- | --- |
| A summary of the saved configuration, the backends, the rules, and which ports each listen address has open | `sudo loha list` |
| The value of every setting, and the runtime status of the interface binding, rp_filter, and conntrack | `sudo loha config show` |
| The complete rules LOHA would load | `sudo loha rules render` |
| The rules and counters actually loaded in the kernel | `sudo nft list table ip loha_port_forwarder` |
| An overall self-check | `sudo loha doctor` |

The output of `loha list` looks roughly like this:

```
LOHA summary
  External interface: eth0
  External IPv4 addresses used for exposure: 203.0.113.10,203.0.113.11
  Internal networks: 192.168.10.0/24
Backends
  WEB -> 192.168.10.20
Ports
  tcp 80 -> WEB:80
  tcp 8080-8089 -> WEB:18080-18089
  tcp 203.0.113.11:8443 -> WEB:443
Open ports by listen address
  203.0.113.10: tcp 80, tcp 8080-8089
  203.0.113.11: tcp 80, tcp 8080-8089, tcp 8443
  General rules apply on all 2 listen addresses
```

The last part is worth getting into the habit of glancing at: it lists, per listen address, the ports that are actually open to the outside, with general rules counted on every address.

Keep the roles of these commands apart: `loha list` and `loha rules render` show what is **saved**; they are a management-plane summary and do not mean anything has been loaded. `loha doctor` is the one that brings systemd, the table in the kernel, the runtime binding, and the system features into the check; whether what is saved matches what is running is answered by its "Control-plane runtime check".

### Things to Remember When Changing Core Configuration

When what you are changing is not a port mapping but core network behavior:

- Going through everything with `loha config wizard` is the safest; when you know exactly which key to change, use `loha config set`. Both only save, and a `reload` is needed afterwards.
- The rp_filter and conntrack settings in `loha config wizard` are only written to `loha.conf` and are applied at reload. To apply them right away, use the dedicated commands, `loha rpfilter set` and `loha conntrack ...`, or the matching entries in the advanced menu.
- `loha setup` asks the same questions and then applies everything, including the tuning files, the start ordering, and a reload of the running service (a start when it is not running); see [Reconfigure With loha setup](#reconfigure-with-loha-setup).
- Keys that do not involve the kernel, such as `LOCALE`, `ENABLE_CONFIG_HISTORY`, and `ENABLE_UPDATE_CHECK`, take effect as soon as they are saved.
- When `LISTEN_IPS` is changed, LOHA checks that it still fits the existing rules: an address that rules still use cannot be removed, and you cannot switch to dynamic mode while there are per-address rules.

On the automation path, make good use of `--check` (validate first, write nothing) and `--json`; see [Automation-Friendly Capabilities](#automation-friendly-capabilities).

## 8 Rules File

The rules file is `/etc/loha/rules.conf`. It holds only two kinds of record, one per line, with columns separated by whitespace:

```text
# BACKEND  <name>  <IPv4 address>
BACKEND   WEB     192.168.10.20
BACKEND   DB      192.168.10.21

# PORT   <proto> <listen port>       <backend> <backend port>
PORT    tcp     8080                WEB     80
PORT    tcp     3306                DB      3306
PORT    tcp     5001-5100           WEB     5001-5100
PORT    tcp     203.0.113.11:8443   WEB     443
PORT    udp     51820               192.168.10.30   51820
```

The second-to-last rule applies only to traffic for `203.0.113.11`; the others apply on every address in `LISTEN_IPS`.

The details of the format:

- `BACKEND` and `PORT` must be upper case. Blank lines and lines starting with `#` are ignored. The file must be UTF-8.
- A backend name used on a `PORT` line must have been defined on a line **before** it; the backend can also be written directly as an IPv4 address. Anything made up only of digits and dots is always parsed as an address.
- The listen port accepts only the canonical forms: a single port or a `start-end` range, optionally preceded by a listen address. Command-line shorthand such as `5001+99` cannot be used in the file.
- The backend port cannot be omitted. When the listen port is a range, the backend port must be a range of the same length.
- Ports and other numbers may be written only with the digits 0-9.
- Listen addresses are IPv4 only for now; the bracketed form (such as `[2001:db8::1]:8443`) is rejected with "IPv6 listen addresses are not supported yet".
- A backend address cannot be a loopback address (`127.0.0.0/8`); the reason is given under [Strict Mode](#strict-mode).

When LOHA writes this file itself it uses the canonical format: tabs between columns, backend lines first and port rules after them, and the rules re-sorted when one is added.

> [!WARNING]
> **Comments and your own arrangement are not preserved**: as soon as any command that changes the rules or the configuration rewrites the file, they are gone.

### Editing rules.conf From the Menu

For adding or removing a mapping or two day to day, `loha backend`, `loha port`, or the matching menu items are the better tools. When you need to change many rules at once, prefer a text-editor workflow, or want to review a batch of changes as a whole, use item 6 of the main menu, "Edit rules.conf". Typical cases: stripping the address prefix from every rule in one go before switching to dynamic listen mode, or moving a batch of rules to another backend. It is also the way to repair a saved `loha.conf` and `rules.conf` that do not fit together.

Editing `/etc/loha/rules.conf` directly as root is not recommended. That way the change is on disk the moment you save, and you only find out whether it is right at reload; if you get it wrong and then forget to reload, the service fails to start at the next boot; and there is no snapshot and no lock protection. Editing from the menu adds several layers of protection:

- **You edit a temporary copy.** The editor opens a copy under `/run/loha`, and the real file is not touched until validation passes.
- **Full validation before saving.** The copy is first parsed against every constraint of the rules file (syntax, backend references, port conflicts, the scale limit); then it is checked against the saved `loha.conf` to see that the two fit together (for example, that the addresses in per-address rules are all in `LISTEN_IPS`); finally the whole table is rendered and handed to `nft -c` for a dry check, without changing the running rules.
- **Concurrency protection.** The commit happens under the control lock and checks that the real file is still what it was when you started editing. If another command changed the configuration or the rules while you were editing, the commit is refused rather than overwriting the other change.
- **A snapshot before committing.** With configuration history on (the default), a bad edit can be rolled back.

The steps:

1. Run `sudo loha` and enter `6`.
2. LOHA tells you that this is the raw editor, intended for advanced users, warns that comments in `rules.conf` are not kept once another LOHA command rewrites the file (see [above](#8-rules-file)), and asks whether to continue. Enter `y`; pressing Enter on its own cancels.
3. The editor opens the copy of the rules file. Make your changes, save, and quit the editor.
4. LOHA shows "Validating edited rules.conf...". When validation passes it shows "Ruleset check succeeded; no runtime changes were made." and "rules.conf validation passed."; if the content changed, it has been written to `/etc/loha/rules.conf` by this point.
5. Go back to the main menu and enter `5`, or quit and run `sudo loha reload`. **Without a reload, the changes do not take effect.**

The possible outcomes:

- **Validation fails**: it shows "rules.conf validation failed." and the specific reason, with a line number for errors in the rules file, and the real file is unchanged. It then asks "Edit the same copy again? Answer n to discard your edits [Y/n]". Enter or `y` reopens the editor on the same copy, with your edits still in it, and validates again when the editor exits. `n` shows "Edits discarded; rules.conf is unchanged." and deletes the copy.
- **Ctrl-C or end of input (Ctrl-D)**: the edit is cancelled and nothing is saved. If the copy holds edits that were not saved, it is kept and LOHA shows "rules.conf is unchanged; your edits are kept in {path} until the next reboot." with the path under `/run/loha`; otherwise the copy is deleted.
- **The commit is refused** (another command changed the configuration or the rules, or the lock was busy): the error is shown, and the validated copy is kept with the same message, so you can reapply your edits.
- **The editor exits with a non-zero status**: this counts as abandoning the edit; nothing is validated and nothing is saved. To give up partway, have the editor quit without saving and with an error status, such as `:cq` in vim.
- **The content did not change**: it is validated as usual, no file is written, and no snapshot is created.
- **`/etc/loha/loha.conf` does not exist**: the editor is not opened, and you are told to run `sudo loha setup` first.

The editor is taken from the `EDITOR` environment variable, and is `nano` when that is not set. The menu does not run it through a shell, so a few restrictions apply:

- `EDITOR` must be a single program name or a single path, with no arguments and no spaces; `EDITOR="vim -f"` is rejected. It must point to an executable regular file.
- A bare program name is looked up only in `/usr/sbin`, `/usr/bin`, `/sbin`, and `/bin`. For an editor installed elsewhere, give the full path.
- By default `sudo` does not pass your shell's environment variables to the root process, so `export EDITOR=vim` in your own shell often has no effect. Put the variable directly on the command:

  ```bash
  sudo EDITOR=vim loha
  ```

Comments written into the file here are saved as they are; but, as noted above, they are stripped the next time any command rewrites the file.

### Removing Rules in Bulk

To delete several rules at once without going into an editor, use `port prune`:

```bash
sudo loha port prune --dest WEB
sudo loha port prune --proto tcp --range 5001-5100
```

At least one filter is required, and a rule is deleted only when it satisfies all of the filters; when no rule matches, the command ends with status 3. `--dest` matches the backend name or address as written in the rule. `--range` compares listen ports and ignores the listen address, so it deletes matching rules on every address. You can add `--check` first to see whether anything would change.

The meaning of `--range` is "delete a rule only when its entire listen range lies within the filter range"; a rule that overlaps only partly is left as it is, and LOHA does not split it for you. For example, given:

```text
PORT    tcp     5001-5100   WEB         5001-5100
PORT    tcp     5120-5150   WEB         5120-5150
```

running `sudo loha port prune --proto tcp --range 5001-5130` deletes the first rule; the second overlaps the range, but `5131-5150` lies outside it, so the whole rule stays. A rule is either deleted whole or left alone.

### Per-Address Rules and Conflicts

Two rules for the same protocol conflict whenever their listen ports overlap (a partial overlap counts) and they could receive traffic on the same address:

- two general rules always conflict, because both apply on every listen address;
- a general rule conflicts with a per-address rule whichever address the latter names, since the general rule already covers that address;
- two per-address rules conflict only when they name the same address.

TCP and UDP do not affect each other. So the same port can go to different backends on different listen addresses, as long as each rule states its own address:

```text
PORT    tcp     203.0.113.10:443   WEB   443
PORT    tcp     203.0.113.11:443   API   443
```

Adding a general `PORT tcp 443 ...` on top of these, however, is rejected, and the error says which rule (which line of the file) it overlaps. Overlaps are rejected during rule validation and are never handed to nftables as competing mappings.

Per-address rules are subject to these checks as well:

- The address must be one of `LISTEN_IPS`. That way a rule can only act on this host's own external addresses and cannot capture traffic from internal clients to some other host (`8.8.8.8:53`, say). Removing an address from `LISTEN_IPS` while a rule still uses it is refused.
- With `LISTEN_IPS="dynamic"`, no rule may carry an address, and this is refused in both directions: adding such a rule in dynamic mode, and switching to `dynamic` while such a rule exists.
- `port rm` matches the listen column exactly as written: `sudo loha port rm tcp 203.0.113.11:8443` deletes the per-address rule and leaves a general rule on the same port, if there is one, untouched.

### Scale Limits

LOHA counts mappings after ranges are expanded: `PORT tcp 5001-5100 ...` counts as 100. General rules and per-address rules are added together, and a general rule counts once however many addresses `LISTEN_IPS` has. Two limits apply to that count, the same on every host:

- Above 65,535 mappings the rules are rejected, with an error giving the count and the limit. This layer only catches rules that are obviously a mistake, such as the full port range written out on several addresses.
- Above 20,002 mappings, the configuration summary and `loha doctor` note that `reload` and status queries may be slow on low-end machines; saving and starting are not blocked.

Both figures were measured with LOHA itself: with 65,535 mappings, one complete status read on a host with 4 vCPUs and 8 GB takes no more than half of the read-back timeout; with 20,002 mappings, one complete status read on a low-end host takes under two seconds.

## 9 Advanced Features

### Advanced NAT

**Hairpin NAT.** Hairpin means a connection from a client in `LAN_NETS` to a mapped port on an **external address**, forwarded to a backend in `LAN_NETS`. `ENABLE_HAIRPIN` (default `on`) only decides whether LOHA rewrites the source address of such connections to this host's address (masquerade); it does not decide whether they are forwarded: they are DNATed to the backend either way. The difference is in the return path:

- `on`: the backend sends its replies to this host, so clients in the backend's own network get the replies too. The price is that the client address the backend sees becomes this host's internal address.
- `off`: a client in the backend's own network receives the backend's reply directly, from a source address that is not the one it connected to, and the connection fails; clients that reach the backend through this host from another network can still connect.

**Default egress SNAT.** With `ENABLE_EGRESS_SNAT="on"`, LOHA also takes on source NAT for the internal networks' access to the outside: connections whose source address is in `EGRESS_NETS` (or `LAN_NETS`, when that is empty) and that leave through the external interface have their source address changed to `DEFAULT_SNAT_IP`. It is off by default, and you do not need it when other rules on the host already do this. The advantage of letting LOHA handle it is that it lives in the same table as the port mappings, takes effect just as atomically, and can be rolled back the same way.

**WAN-to-WAN.** Backends are normally in the internal network. Forwarding a port on a listen address to another host **on the external interface's side** requires `ENABLE_WAN_TO_WAN="on"`: for authorized connections that come in on the external interface and leave through it again, LOHA changes the source address to `DEFAULT_SNAT_IP`, so that the target host sends its replies back to this host. Without it the DNAT still happens, but the target host answers the client directly, the client receives replies from an address it never contacted, and the connection cannot be established. The vast majority of deployments never need it.

In dynamic listen mode, the last two use masquerade instead, taking whatever address the external interface has at the time as the source.

**rp_filter.** If you need hairpin or WAN-to-WAN, you need to know about `rp_filter`. It is the kernel switch that checks whether the path a packet arrived on agrees with the route back: 0 is off, 1 is strict, and 2 is loose; for each interface the kernel takes the larger of `net.ipv4.conf.all.rp_filter` and the interface's own value. Strict filtering can drop the asymmetric paths that hairpin and WAN-to-WAN use; loose filtering does not. LOHA offers two modes:

| `RP_FILTER_MODE` | Meaning |
| --- | --- |
| `system` (default) | LOHA does not manage `rp_filter` and writes no tuning file for it. Use this when the host's own settings already allow these paths |
| `loose_scoped` | LOHA sets `rp_filter` to 2 on the managed interfaces (the external interface and each internal interface) and never writes `all` or `default`. Use this when the host sets `rp_filter` to 1, as a hardened host might: because the larger value wins, the 2 on the interface always takes effect |

```bash
sudo loha rpfilter status
sudo loha rpfilter set loose-scoped
sudo loha rpfilter set system
```

> [!NOTE]
> The second mode is spelled differently in different places: the command line, `loha rpfilter set loose-scoped`, uses a hyphen; `loha.conf` and `loha config set RP_FILTER_MODE loose_scoped` use an underscore.

According to the project's measurements, on Debian 12 `rp_filter` is 0 for `all`, `default`, and every interface; on Debian 13 `all` is 0, and `default` and every interface are 2. On both versions, `system` mode allows hairpin and WAN-to-WAN. On other systems, check the values currently in effect with `sudo loha rpfilter status`.

The dedicated commands and the advanced-menu entry rewrite LOHA's managed file, `/etc/sysctl.d/90-loha-forwarding.conf`, immediately and apply it. When the mode goes back to `system`, LOHA deletes its own file and runs `sysctl -e --system` once, handing those keys back to the host's own sysctl configuration. That reload is global, and runtime parameters that LOHA does not manage may change with it. **One thing to watch in particular**: if some other sysctl file on the host sets `net.ipv4.ip_forward` to a value other than 1, this reload turns forwarding off; `loha doctor` warns in advance when it finds such a file. So after this reload, the command (`loha rpfilter set system`, `loha conntrack system`, `loha config set` of `RP_FILTER_MODE` or `CONNTRACK_MODE` to `system`, or the matching menu entry) acts on `loha.service`:

- **Running**: once it has released the control lock, it reloads the service as `sudo loha reload` does, and the loader turns forwarding back on after it has verified the rules. The reload loads the whole saved state, so changes saved earlier without a reload, such as a `loha port add`, take effect too. The command prints `Full ruleset initialized successfully.`. If the reload fails, the command exits with status 5 and the reload's error; the new mode stays saved, and forwarding may stay off until a `sudo loha reload` succeeds.
- **Not running**: forwarding is left as the reload set it, the command exits with 0, and it warns on standard error: `` WARNING: `sysctl -e --system` reloaded the host's sysctl configuration, which can turn net.ipv4.ip_forward off; loha.service is not running, so forwarding was left as it is. Run `sudo loha start` to load the rules and turn forwarding back on. ``
- **State unknown** (systemd gives no answer, or `systemctl` is missing): the same, with a warning that ends `` whether loha.service is running could not be determined, so it was not reloaded. Run `sudo loha reload` to turn forwarding back on. ``

LOHA never turns forwarding on from the command itself: only the loader does, after the rules are in place.

### Dynamic Listen Mode

Use this when the external address changes, for example when it is assigned by DHCP or obtained over PPPoE. With `LISTEN_IPS="dynamic"`, the mapped ports are open on whatever addresses the external interface has at the time, and an address change needs neither a configuration change nor a reload. Fixed mode (a list of addresses in `LISTEN_IPS`) remains the default.

To turn it on, choose "Dynamic" at the external-address step of the installer, `loha setup`, or `loha config wizard`, or run:

```bash
sudo loha config set LISTEN_IPS dynamic
sudo loha reload
```

The choice is checked against the kernel and `nft`: before saving, LOHA loads this mode's table under a temporary name, just as the capability probe does at install time. When the system does not support it, the choice is refused and `loha.conf` is left unchanged, instead of failing later at reload. `--dry-run` and `config set --check` load nothing and do not perform this check.

How it differs from fixed mode:

1. **Authorization ignores the address.** A connection is accepted when its protocol, port, backend address, and backend port match a mapping. If another program translates the same protocol and port on **any** address to the backend address and port of some mapping, LOHA forwards that too; in fixed mode such a connection is dropped.
2. **Every address on the external interface is open**, secondary addresses included. Rules give only a port, and per-address rules are rejected.
3. **Only clients on `LAN_IFS` can hairpin.** An internal client that connects to an external address reaches the backend. A client on another interface (a Docker bridge, a VPN, a second uplink) that connects to an external address is not forwarded; in fixed mode it would be. Do not add `docker0` to `LAN_IFS` for this purpose.
4. **This host cannot reach the mappings.** A local process that connects to a mapped port on one of this host's addresses reaches this host itself, not the backend; in fixed mode it reaches the backend. The reason is that the output hook cannot tell which interface a destination address belongs to, so mapping there would also capture services on the host's other uplinks or VPN addresses. On this host, connect to the backend's own address directly.
5. **This host's other addresses belong in `HAIRPIN_EXCLUDE_NETS`.** The hairpin entry takes connections from internal clients to any address of this host, excluding only `127.0.0.0/8`, `LAN_NETS`, and `HAIRPIN_EXCLUDE_NETS`. So when an internal client connects to a mapped port on this host's Docker bridge address, management-interface address, or VPN address, it is forwarded to the backend unless those networks have been excluded. The wizard asks whether to add such addresses when it finds them; the "Hairpin check" in `loha doctor` lists the addresses not yet excluded and gives a `loha config set HAIRPIN_EXCLUDE_NETS ...` command you can run as is. The list comes from the configuration, not from the host: when such addresses change, update it and reload.
6. **`LAN_NETS` and `HAIRPIN_EXCLUDE_NETS` must not cover an external address.** When one does, an internal client that connects to that address reaches this host and not the backend. The external address is not known at configuration time, so only `loha doctor` can warn about this, naming the setting that covers it.
7. **Egress uses masquerade.** The source address for default egress SNAT and WAN-to-WAN is chosen by the kernel from whatever address the external interface has at the time. `DEFAULT_SNAT_IP` has no meaning in this mode and is cleared on save; setting it on its own is refused.
8. **The kernel must support the `fib` match** (capability C9).
9. **It keeps working when the interface is re-created**, as PPPoE does on every redial: the rules match on the interface name, and forwarding starts as soon as the new interface has an address, with no reload.
10. **Docker's own forwarding rules** may drop traffic to containers on ports that are not published. LOHA's accept cannot override a drop in another table; `loha doctor` lists other forward chains that drop by default.

In fixed mode `HAIRPIN_EXCLUDE_NETS` has no effect, but its value is kept, so it is not lost when you switch back and forth.

In this mode, doctor's address check and its two hairpin checks can only pass or warn, never fail: they look at the addresses the host has right now, which a DHCP renewal, a redial, or a newly created bridge can change, and none of these widens what the outside can reach.

#### Switching From Fixed Mode

The switch is refused while `rules.conf` still has per-address rules:

```
ERROR: rule tcp 203.0.113.11:8443 names a listen address, and with LISTEN_IPS=dynamic a rule gives only the port; first run loha port rm tcp 203.0.113.11:8443 and add the rule again with only the port, or edit rules.conf from the loha menu, then set LISTEN_IPS again
```

The order to follow is rules first, then configuration:

1. Turn every per-address rule into a general rule, or delete it. With only a few, handle them one at a time:

   ```bash
   sudo loha port rm tcp 203.0.113.11:8443
   sudo loha port add tcp 8443 WEB 443
   ```

   With many, use [the menu's rules.conf editing](#editing-rulesconf-from-the-menu) and strip every address prefix in the editor in one go. If removing the prefixes leaves two rules with the same protocol and port, you have to decide which one to keep. General rules are just as valid in fixed mode, so this step can be completed first.
2. `sudo loha config set LISTEN_IPS dynamic`.
3. `sudo loha reload`. When the mappings are unchanged, no connection is dropped even with `--drop-connections`.
4. Run `sudo loha doctor` and see whether the "Hairpin check" lists addresses that should be added to `HAIRPIN_EXCLUDE_NETS`.

#### Switching Back to Fixed Mode

To go back to a single fixed address, run `sudo loha config set LISTEN_IPS 203.0.113.10` and reload; `DEFAULT_SNAT_IP` takes that address along with it. `sudo loha config set LISTEN_IPS auto` switches to the external interface's current addresses (all of them, when there are several), and `DEFAULT_SNAT_IP` takes the first.

Apart from `auto`, `config set` changes one key at a time, so it cannot write a list of several addresses directly: in dynamic mode `DEFAULT_SNAT_IP` is empty, while with several addresses it is required, and the command fails with status 3. Use `sudo loha config wizard`, or write both keys in `/etc/loha/loha.conf` at the same time and then run `sudo loha reload`.

### conntrack Tuning

When a host has to carry a large number of NAT connections, `conntrack` easily becomes the real capacity limit. Check it first when you see any of these: new connections failing at peak times; `nf_conntrack: table full` in the kernel log; a host that has to carry many short-lived connections or highly concurrent forwarding.

| `CONNTRACK_MODE` | `nf_conntrack_max` | Hash buckets |
| --- | --- | --- |
| `system` (default) | not managed | not managed |
| `conservative` | 65,536 | 16,384 |
| `standard` | 262,144 | 65,536 |
| `high` | 1,048,576 | 262,144 |
| `custom` | the value of `CONNTRACK_TARGET_MAX` | at least one bucket per 4 connections, rounded up to a power of 2, with a minimum of 1,024 |

```bash
sudo loha conntrack status
sudo loha conntrack profile standard
sudo loha conntrack set 500000       # a custom limit
sudo loha conntrack system           # hand it back to the system
```

As with `rp_filter`, these dedicated commands apply as soon as they have saved, whereas the settings in `loha config wizard` only write the desired values. LOHA writes two files: `/etc/sysctl.d/90-loha-conntrack.conf` (the two sysctl values) and `/etc/modprobe.d/loha-conntrack.conf` (so that the hash table size takes effect when the module is loaded).

Things to keep in mind:

- **Capacity is not a throughput guarantee.** Hash buckets take additional memory. After applying, check `loha conntrack status` and validate under a representative load.
- **Shrinking is guarded.** When the number of currently active connections exceeds the new limit, LOHA refuses to shrink rather than let the kernel start dropping connections.
- **`conntrack system` does not restore the original values.** It deletes LOHA's files and runs `sysctl -e --system` (with the same effects as described in [Advanced NAT](#advanced-nat), including the service reload that follows it), but it does not claim to restore the values from before LOHA started managing them.
- **A failure can be retried.** When writing or applying the tuning files fails, the command returns non-zero and the desired configuration may already have been saved. Fix the cause and repeat the same command; a reload also rewrites tuning files that do not match the configuration. A successful sysctl command does not mean no other service will override these values later; `loha doctor` reports any mismatch.

### Configuration History and Rollback

With configuration history on (`ENABLE_CONFIG_HISTORY`, default `on`), every time `loha.conf` or `rules.conf` is about to be changed through LOHA, the current pair of files is first saved as a snapshot in `/etc/loha/history/`.

- Every change has its own snapshot, holding the state **before** that change; a snapshot is never rewritten once written.
- When the current state is identical to the newest snapshot, it is not saved again.
- The regular history keeps the latest 20 snapshots, and older ones are deleted.
- Editing the files directly by hand creates no snapshot.

```bash
sudo loha config history            # list the snapshots; number 1 is the newest
sudo loha config history status
sudo loha config history disable    # turn automatic snapshots off; existing snapshots are kept and can still be rolled back to
sudo loha config history enable
```

In the list, each snapshot has its creation time, its source (`cli`, `setup`, `rollback`), its reason (for example `port-add`, `config-set-listen_ips`, `raw-rules-edit`), and the hashes of the two files. Rolling back to entry N restores the state from before the N-th most recent change.

```bash
sudo loha config rollback              # restore the latest rollback target; files only
sudo loha config rollback --apply      # restore and apply immediately
sudo loha config rollback 3 --apply    # restore the snapshot numbered 3 in the list
```

A rollback always restores both files together. Without `--apply` it only restores the files, and you reload afterwards yourself; with `--apply` it reloads immediately after restoring, which requires the service to be running.

This makes two kinds of work safer: frequent fine-tuning of rules, and undoing the most recent mistaken change. A few more behaviors are worth knowing:

- **A rollback can be undone.** The pair of files from before the rollback is saved as a separate "Rollback checkpoint", which does not count toward the 20. While there is a checkpoint, `rollback` (that is, `latest`) restores the checkpoint, taking you back to before the rollback; any ordinary change after that discards the checkpoint. A rollback is itself a change and leaves a snapshot in the regular history like any other.
- **A failed apply is recovered automatically.** With `--apply`, if the reload fails, LOHA puts the pre-rollback files back and applies them again, and then reports with status 6. If even that recovery is not possible, or the configuration was changed by another command in the meantime, the pre-rollback files are kept in a rescue directory under `/etc/loha` whose name begins with `loha-rollback-`, and its path is printed. An uninstall that keeps the user data keeps the rescue directories too.
- **A snapshot is validated before it is restored.** If the two files in a snapshot do not pass the current version's validation, the rollback is refused before anything is changed.

### Other Advanced Gateway Settings

Each of these switches can be adjusted on its own in the advanced menu, or with `loha config set`; they take effect after a save and a reload.

**TCP MSS clamp.** With `ENABLE_TCPMSS_CLAMP="on"`, LOHA adjusts the MSS in TCP SYN packets whose source address is in `LAN_NETS` and that leave through the external interface to what the MTU of the egress route allows. It is for external links with a smaller MTU (PPPoE, for example) where path MTU discovery is unreliable, and keeps some connections from stalling.

**Rule counters.** `COUNTER_MODE` decides which rules carry counters: `off`, none; `minimal` (the default), only the rules that drop; `all`, also the rules that accept authorized connections. The two named counters, `foreign_dnat` and `strict_drop`, are not affected by it. View them with `sudo nft list table ip loha_port_forwarder`; they are reset on every reload.

**Strict internal source validation.** With `ENABLE_STRICT_LAN_VALIDATION="on"`, a new connection that comes in on one of `INTERNAL_IFS` is dropped when its source address is not in `TRUSTED_INTERNAL_NETS`; left empty, the two values default to `LAN_IFS` and `LAN_NETS` respectively. It stops sources that should not appear on the internal interfaces, and is suitable only when you know which networks belong on those interfaces: if other routed networks sit behind an internal interface and are not listed, their traffic is dropped.

**Language.** Menu item 9, or `sudo loha config set LOCALE zh_CN`; takes effect immediately.

### Maintaining the Rules Without LOHA

Some people only want LOHA to generate a rule set with authorization-based protection, and then have their own nftables configuration load and maintain it. Full support for this way of working is planned for a later release. This section covers only what can already be done today.

**Exporting the rules**

```bash
sudo loha rules render > loha.nft
```

What is exported is a complete nft script: `define` lines at the top giving the interfaces and addresses, followed by the whole `ip loha_port_forwarder` table. It is rendered from the saved `loha.conf` and `rules.conf` and does not read the table in the kernel. Two things to watch before exporting:

- If LOHA's table is running at export time, the script starts with an extra line, `destroy table ip loha_port_forwarder` (or `delete table ...` where nft does not support `destroy`). That line is there for replacing a running table. `delete table` raises an error when the table does not exist and makes the whole script fail, so before putting the script into a configuration that is loaded at boot, make sure the line suits the way you load it, and delete it if you do not need it. If you run `sudo loha stop` before exporting, the line is not there.
- In fixed listen mode, when you export with no completed load on record (after a stop, for example), LOHA prints this on standard error: "Note: no completed load is recorded, so these rules are rendered as if this system has C9, the nftables fib match, for the local-address check; the loader's probe decides what is loaded". The note does not end up in the exported file.

**Handing over to nftables.service**

Merge the exported content into `/etc/nftables.conf` (or a file it includes), which `nftables.service` loads, and enable it once `sudo nft -c -f <file>` passes.

> [!IMPORTANT]
> LOHA and your own configuration must not manage this table at the same time. At the handover, first stop and disable LOHA's service (`sudo loha stop`, then `sudo systemctl disable loha.service`), or simply uninstall. If you uninstall without purge, the configuration and rules in `/etc/loha` are kept, and you can generate the rules with LOHA again later.

**What becomes your responsibility from then on**

- **IPv4 forwarding.** LOHA turns `net.ipv4.ip_forward` on only after the rules have been verified, and does not persist it. Without LOHA, turning it on is up to you. If you put it in `/etc/sysctl.d`, be aware that forwarding then comes on at boot before the rules do; avoiding exactly that window is why LOHA does not do it that way.
- **Kernel tuning.** The rp_filter and conntrack tuning files are deleted on uninstall. If you still need them, write your own.
- **Start ordering.** LOHA's service unit was ordered to start after the detected host firewall. Once you load the table yourself, the load order, and whether another firewall wipes this table when it starts, are yours to arrange.
- **Keeping forwarding and protection consistent.** This is the easiest place to go wrong. Every mapping appears in three places in the table: its "listen port to backend" entry in the map `dnat_rules` (or `dnat_rules_by_ip`), its matching entry in the authorization set `dnat_bindings` (or `dnat_bindings_by_ip`), and the backend address in `protected_backend_hosts`. When you add or remove a mapping by hand, all three have to change. Add to the map but miss the authorization set, and the connection is DNATed but fails authorization: if the backend is inside the protection scope, it is dropped as another program's forwarding; if not, it is forwarded with no protection. Remove from the map but leave the authorization set, and a surplus authorization stays behind.
- **No more verification, snapshots, or rollback.** The sync status check, `loha doctor`, and configuration history all rest on LOHA managing this table.

> [!TIP]
> A less laborious compromise is to let LOHA keep holding the configuration: when something needs to change, change it with `loha` commands, export again with `loha rules render`, and use the exported result as the input to your own configuration. That way LOHA still guarantees that the three places agree.

## 10 Working Alongside Existing Firewalls

LOHA is not meant to take over all of the host's firewall duties; its job is to gather port forwarding into one clear control layer. For most hosts that use LOHA, as long as the host faces the public Internet, the system firewall should still be enabled and configured with care. Using LOHA does not mean you can stop managing the host's firewall: traffic to the host's own services, and IPv6, are not LOHA's business.

So it commonly coexists with these components: the Proxmox VE firewall, UFW, firewalld, `nftables.service`, `netfilter-persistent`, and the traditional `iptables` or `ip6tables` services. In day-to-day operations, start by remembering two things:

- LOHA is responsible for its own forwarding path; that does not mean a cloud security group, provider filtering, or the backend host's firewall will open up to match.
- When external access fails, do not look only at LOHA; also look at the host's other firewall layers and at the state of the backend host itself.

**LOHA touches only its own table.** A reload replaces only `ip loha_port_forwarder`, a stop deletes only that table, and no other table is read or changed. LOHA uses no ct mark, ct label, or packet mark, so there is no competing with other software for mark bits.

**Start ordering stays loosely coupled.** The only base dependency of `loha.service` is `network.target`. When the installer and `loha setup` can identify the service that is really responsible for writing the host's rules, they add just one `After=`, in the drop-in `host.conf`; they do not add `Requires=` or `PartOf=` to the other service. Detection goes in this order: on Proxmox VE, follow the current firewall backend (`proxmox-firewall.service` or `pve-firewall.service`); on other hosts, take the first of `firewalld`, `ufw`, `nftables`, `netfilter-persistent`, `iptables`, and `ip6tables` that is running or enabled; when none is found, depend on `network.target` alone. The aim is not to turn LOHA into another firewall manager, but to keep its rules from being overwritten by a firewall that starts later, as far as possible.

`After=` only establishes start order; it does not propagate reloads, and it does not guarantee that the rules are still there forever. Two things to keep an eye on yourself:

- **A later reload of another firewall may delete LOHA's table**, for example when it flushes the whole ruleset (`nft flush ruleset`). The runtime state then becomes `unsynced`, and `loha doctor` reports a failure: "the live LOHA nft table was changed or deleted after LOHA loaded it". Run `sudo loha reload` to rebuild it; if it keeps happening, find out who is flushing the ruleset.
- **LOHA's `accept` cannot override a `drop` in another chain.** Every base chain on the forward hook judges the same packet in turn; an `accept` only ends the chain it is in, while a `drop` in any chain is final. If another firewall on the host drops by default on forward, it must itself let through the traffic LOHA forwards: at the very least `ct state established,related accept` for established connections and `ct status dnat accept` for connections that have been address-translated; and if default egress SNAT has also been handed to LOHA, new connections from the internal networks to the outside as well. `loha doctor` lists other forward chains that drop by default.

When several tables are attached to the same hook, the kernel runs them in order of priority, lowest first. LOHA's priorities are fixed: -128 for its nat chains (ahead of the usual -100), 99 for postrouting (ahead of the usual 100), and -5 for forward (ahead of the usual 0). So if another table also port-forwards the same listen address and port, LOHA's mapping is the one that takes effect and the other does not, regardless of which table was loaded first.

### Only One Protector per Protection Scope

LOHA drops all forwarded traffic that enters the protection scope from outside without having been authorized by LOHA. If other software on the same host also port-forwards into that scope (the Proxmox firewall, say, or another forwarding tool mapping a port to a virtual machine in the internal network), those connections are dropped as well. A protection scope can have only one protector, and that protector has to know every legitimate mapping within it.

There are two ways out: move that address range out of `PROTECTED_NETS` so that the other software's forwarding gets through, or have LOHA do the mapping instead. In [strict mode](#strict-mode) the protection scope is every destination, so only the second remains. Forwarding that lands outside the protection scope is none of LOHA's concern and passes as usual.

`loha doctor` makes conflicts of this kind visible, each of them as a warning only:

- Connections that other software translated into the protection scope, and that were therefore dropped, are counted separately in the `foreign_dnat` counter (`sudo nft list counter ip loha_port_forwarder foreign_dnat`). It is not controlled by `COUNTER_MODE` and is reset on every reload, so a non-zero value means such drops have happened since the last reload.
- When another nft table port-forwards LOHA's listen addresses and ports, doctor names the table and chain.
- Other forward base chains whose default policy is drop are listed.
- The "Bridge check" warns when the external interface is a bridge, `net.bridge.bridge-nf-call-iptables` is 1, and strict mode is on or a forward chain of another table has a rule that drops what comes in on the external interface (`iifname`), as the last rule of the [fallback table](#host-firewall-fallback-when-loha-is-stopped) does: either one drops every new IPv4 connection to or from the virtual machines bridged on it. When the interface, the key, or the ruleset cannot be read, it warns instead of passing.

> [!NOTE]
> Doctor reads only the nft ruleset; it cannot see rules loaded through legacy `iptables` (as opposed to `iptables-nft`).

### Host Firewall Fallback When LOHA Is Stopped

`loha stop` deletes LOHA's whole table (protection rules included) and leaves `net.ipv4.ip_forward` as it is; its output warns about this. It does not turn forwarding off, because other software on the host (Docker, a VPN, virtual machines) may depend on it and LOHA cannot know. So once LOHA is stopped, forwarding is still on but LOHA's filtering is gone: a neighbor on the external interface's network, or an upstream router, only has to route packets destined for internal addresses to this host in order to reach every port of every internal host. The same holds after an uninstall.

If the internal networks must stay protected while LOHA is stopped, have the host firewall drop forwarded traffic that comes in on the external interface and has not been port-forwarded:

```
table inet host_firewall {
    chain forward {
        type filter hook forward priority filter; policy accept;
        ct state established,related accept
        ct status dnat accept
        iifname "eth0" drop
    }
}
```

Replace `eth0` with the external interface (`EXTERNAL_IFS`), and load this table together with the host firewall, for example by putting it in `/etc/nftables.conf`. It belongs to the host firewall and is not managed by LOHA.

The three rules are evaluated from top to bottom, and the first rule that reaches a verdict decides:

1. `ct state established,related accept`: established connections and packets related to them are accepted. When an internal host connects to the outside, the replies come in on the external interface and get through on this rule.
2. `ct status dnat accept`: connections that have undergone destination NAT are accepted. LOHA's mappings are such connections; their first packet comes in on the external interface and gets through on this rule. Which translations may enter the protection scope has already been decided by LOHA at an earlier priority.
3. `iifname "eth0" drop`: everything else that comes in on the external interface is dropped.

The chain's default policy is accept, so forwarding that comes in on the internal interfaces (the internal networks reaching the outside) is not restricted.

**Why the order matters.** The third rule has to come last. Put it earlier, and both the replies from outside to internal hosts and the connections of LOHA's mappings are dropped by it first: internal hosts lose their Internet access and all port forwarding stops. The order of the first two does not change the result; established connections come first because the vast majority of packets take that rule.

**Why not write it as "drop traffic to the internal networks".** That looks more direct, but it would drop the traffic LOHA forwards along with the rest: an `accept` in LOHA's table cannot override a `drop` in this table, and the destination of the connections LOHA forwards is precisely the internal networks. Telling traffic apart by whether it has been address-translated is what lets LOHA's mappings through.

While LOHA is running, this table does not get in its way: mappings are accepted by the second rule, replies belong to established connections, and connections from the internal networks to the outside do not come in on the external interface. Once LOHA is stopped, nothing translates new connections coming in from outside any more, and the third rule drops them all. Before using it, note the following:

- The second rule accepts **every** connection that has been DNATed, not only LOHA's. While LOHA is stopped, port forwarding by other programs on the host is still let through by it.
- This table's family is `inet`, so it applies to IPv6 as well, which LOHA itself does not filter. To open IPv6 ports through it, see the next section.
- **When the external interface is a bridge that also bridges virtual machines** (a `vmbr0` with virtual machines bridged on it, for example), first find out whether bridged IPv4 enters the IP hooks. With `br_netfilter` loaded and `net.bridge.bridge-nf-call-iptables` set to 1, bridged IPv4 traffic passes through the forward hook with the bridge itself reported as the input interface, so the last rule drops every new IPv4 connection to or from those virtual machines (ARP does not go through the IP hooks, so their addresses still resolve). Without the module, or with the value at 0, bridged traffic never enters this table. Check with `sysctl net.bridge.bridge-nf-call-iptables`; if the key does not exist, `br_netfilter` is not loaded. Do not copy this table as it stands onto such a host: the rules have to be adapted to the bridge layout, and this manual does not cover that. The "Bridge check" of `loha doctor` warns when it finds such a rule on such a host.

### Protecting Forwarded IPv6 With the Host Firewall

LOHA does not filter IPv6: its table handles IPv4 only. When the host forwards IPv6 (`net.ipv6.conf.all.forwarding=1`) and internal hosts hold globally routable IPv6 addresses (a prefix the hosting provider routes to this host, for example), every port on those addresses can be reached from outside unless the host firewall filters it, whether LOHA is running or not. If the host does not need to route IPv6, turn IPv6 forwarding off; otherwise have the host firewall drop new IPv6 connections coming in on the external interface, and then allow the services you want exposed one by one, by address, protocol, and port. If the host already has the fallback table from the previous section, put the allow rules in its chain, ahead of the drop rule:

```
table inet host_firewall {
    chain forward {
        type filter hook forward priority filter; policy accept;
        ct state established,related accept
        ct status dnat accept
        iifname "eth0" ip6 daddr 2001:db8:1::10 tcp dport 443 accept
        iifname "eth0" ip6 daddr 2001:db8:1::10 udp dport 51820 accept
        iifname "eth0" drop
    }
}
```

Replace `eth0` with the external interface and the addresses and ports with those of the services you want to open, one rule for each combination of address, protocol, and port. Whether this table works depends on the order of the rules:

1. `ct state established,related accept` comes first. It accepts replies to connections that internal hosts initiate, later packets of connections that came in through the allow rules, and ICMPv6 error messages related to either kind of connection.
2. `ct status dnat accept` lets LOHA's IPv4 mappings through, just as in the previous section. LOHA does no IPv6 port forwarding, so no IPv6 connection can get through on this rule.
3. Next come the allow rules, each accepting new connections to one address, protocol, and port.
4. `iifname "eth0" drop` comes last and drops everything else that comes in on the external interface: IPv6, and, as with the fallback table, IPv4 that has not been port-forwarded. Rules written after it are never matched.

A few points to watch:

- **Do not block ICMPv6 error messages.** IPv6 routers do not fragment, and hosts learn of a smaller path MTU through Packet Too Big. ICMPv6 errors related to a tracked connection are `related` and are accepted by the first rule; do not remove `related`, and do not add a rule that drops ICMPv6 ahead of the first rule, or connections will stall as soon as a packet exceeds the path MTU. Other ICMPv6 from outside (an echo request to an internal host, for example) is new traffic and is dropped by the last rule.
- **Put the allow rules in this chain, not in another table.** An `accept` in another table cannot override this table's `drop`.
- **This table filters forwarded traffic only.** Neighbor discovery and other traffic addressed to the host itself go through the input hook; this table neither interrupts them nor protects the host's own services.
- **Virtual machines bridged to the external bridge are not routed by the host.** By default (`br_netfilter` not loaded, or `net.bridge.bridge-nf-call-ip6tables` at 0), their traffic is switched at layer 2 and does not pass through the host's forward hook, so this table has no hold on them; filter inside the virtual machines, or use a firewall that acts on bridged traffic. With `br_netfilter` loaded and the value at 1, bridged IPv6 also passes through the forward hook with the bridge itself reported as the input interface: if that bridge is the external interface, the last rule drops the bridged virtual machines' neighbor discovery and every new connection to or from them, so those virtual machines lose IPv6 connectivity, and writing allow rules for their addresses does not help. Check with `sysctl net.bridge.bridge-nf-call-ip6tables`. Do not copy the example above onto such a host.

> [!NOTE]
> Once this is set up, the "IPv6 check" in `loha doctor` still warns: it looks only at the forwarding switch and at the addresses and routes on the internal interfaces, and does not judge whether another table already filters them. Once you have confirmed that the host firewall takes care of it, the warning can be ignored.

## 11 Troubleshooting

### Dry Run Before Installing

When preparing a first install or a reinstall, first run the verified install command once with `--dry-run` appended; on a host where LOHA is already installed, use `sudo loha setup --dry-run`. It changes nothing on the system, yet brings many environment-level problems to light early.

### Start With the Summary, Diagnostics, and the Rules Table

For most problems, these three are enough to narrow things down:

```bash
sudo loha list
sudo loha doctor
sudo nft list table ip loha_port_forwarder
```

They answer three separate questions: what LOHA itself has saved; where LOHA thinks the system is abnormal; and whether the kernel actually has a `loha_port_forwarder` table right now, and what is in it.

Doctor is read-only and changes nothing. Each check prints one line, starting with its level; some checks have indented detail and a suggestion underneath. An excerpt:

```
[PASS] Config check: loha.conf is valid
[WARN] Control-plane runtime check: runtime synchronization is not proven
  sync reason: apply_unrecorded
[FAIL] nft runtime check: loha service is active but live loha_port_forwarder table is absent
  Error: No such file or directory
  Run `loha reload` or inspect `systemctl status loha` to restore the live table.
Doctor summary: 1 fail, 3 warn
```

**FAIL** means LOHA cannot work properly right now, or what is running is not the configuration you saved, and something needs to be done; the exit status is 1 when any check fails. **WARN** means there is something for you to judge; it is not necessarily a problem, and it does not affect the exit status.

| Check | What it covers |
| --- | --- |
| Dependency check | Whether `python3`, `nft`, and `ip` are available |
| Control-plane runtime check | Whether what is running is the saved configuration |
| Capability check | Whether the most recent load was refused because the kernel or nft lacks a capability; whether a component is below the lowest verified version |
| Config check, Rules check | Whether the two files parse and are valid. When `loha.conf` is invalid, the later checks are not run |
| Systemd check | Whether the service unit exists, is enabled, and is running |
| Runtime sysctl check | Whether `ip_forward` is 1; whether any sysctl file would turn it off. Such a file takes effect when a tuning mode returns to `system`; the command then reloads a running service and only warns about a stopped one, see [Advanced NAT](#advanced-nat) |
| nft runtime check | Whether LOHA's table and maps are in the kernel |
| Coexistence check | How much forwarding by other software the protection has dropped; whether another table forwards the same listen address and port; whether another forward chain drops by default |
| Bridge check | When the external interface is a bridge and `net.bridge.bridge-nf-call-iptables` is 1, whether strict mode or another table's drop rule for that interface cuts off the virtual machines bridged on it |
| Listener conflict check | Whether a process on this host is listening on a mapped port on an address the mapping takes, as `port add` checks |
| Exposure check | Which ports each listen address has open |
| Protection check | The current protection scope, and the internal networks that are not protected |
| Scale check | Whether the number of mappings exceeds the recommended value (shown only when it does) |
| Runtime binding check | The configuration of the external interface and the listen addresses; whether the listen addresses are on this host; whether the local-address check is available |
| Address check | Whether the external interface's addresses are dynamic |
| Hairpin check | In dynamic listen mode, which of this host's addresses hairpin maps |
| IPv6 check | Whether IPv6 forwarding leaves internal hosts exposed to the outside |
| Renderer check | Whether the saved configuration can be rendered into rules |
| rp_filter and Conntrack checks | Whether the tuning files and the values actually in the kernel match the configuration |

Two of the warnings point at situations LOHA does not cover, and deserve a word of their own:

- **IPv6 forwarding is on, and an internal interface has IPv6 that is reachable from outside.** "Internal interface" here means every interface other than `lo` and the external interface; "reachable from outside" means outside `fc00::/7` (unique local addresses) and `fe80::/10` (link-local): a global address on the interface, or a non-default route in the main routing table that goes out through an internal interface, such as a prefix routed to a downstream router. The warning lists each one. When forwarding is on but there is no such address or route (Docker turned forwarding on, say, and the inside has only unique local addresses), the check passes; when the addresses or routes cannot be read, it warns rather than passing. The remedy is under [Protecting Forwarded IPv6 With the Host Firewall](#protecting-forwarded-ipv6-with-the-host-firewall).
- **The external interface's address is dynamic, while `LISTEN_IPS` lists fixed addresses.** When the address changes, the new address is not in `LISTEN_IPS` and the existing mappings stop working. Switch to [dynamic listen mode](#dynamic-listen-mode), or give the external interface a static address or a DHCP reservation.

### When External Access Fails

Work from near to far:

1. **Is the rule saved, and has it been applied?** Use `sudo loha list` to see whether the rule is there and whether the port appears under the listen address. Then look at the "Control-plane runtime check" in `sudo loha doctor`: the reason `config_not_applied` means a change was made without a reload.
2. **Is the service running?** See doctor's Systemd check and nft runtime check. If the service is not running, `sudo loha start`.
3. **Is the client connecting to a listen address?** In fixed mode, the destination address has to be in `LISTEN_IPS` and on this host (the "Runtime binding check"). A per-address rule works only for the address it names.
4. **Do the packets reach the host?** Confirm with a packet capture on the external interface. If the packets never arrive, the problem is upstream: a cloud security group, an upstream router, or an address that is not routed to this host.
5. **Is LOHA dropping it?** Use `sudo nft list table ip loha_port_forwarder` to see whether the counters on the drop rules in the forward chain are going up. Set `COUNTER_MODE` to `all` and reload, and the rules that accept authorized connections count too, so you can confirm whether LOHA accepted the connection.
6. **Is another firewall dropping it?** When doctor's "Coexistence check" reports that another forward chain drops by default, or that another table forwards the same address and port, see [chapter 10](#10-working-alongside-existing-firewalls).
7. **Can the backend's replies get back?** LOHA does not change the source address of mapped connections from outside, so the backend sees the client's real address. The backend's replies therefore have to return through this host: check the backend's default gateway, or the relevant return route.
8. **Is the backend itself listening?** Check the backend host's listening state and its own firewall.
9. **Is this host listening on the port too?** When the "Listener conflict check" warns, connecting to that port on a listen address reaches the backend, not the service on the same port on this host.

When the problem appears only with hairpin or WAN-to-WAN, also check whether `ENABLE_HAIRPIN` is on, the "Hairpin check" in dynamic mode, and the current `rp_filter`:

```bash
sudo loha rpfilter status
sudo sysctl net.ipv4.conf.all.rp_filter net.ipv4.conf.default.rp_filter
```

### Sorting Out a Failed reload

Reload errors can be sorted by the layer at which the failure happened, and the exit status already gives the first clue.

**Status 4: another operation is in progress.** Try again shortly.

**Status 2 or 3: something is wrong with the saved files.** Reload parses the two files before it starts, and reports syntax errors (2) and invalid content (3) directly, with a line number for errors in `rules.conf`. Common causes are a syntax mistake, a reference to a backend name that was never declared, or an `auto` written into `loha.conf` by hand that was never expanded by `config normalize`. Correct the file, or go back to the previous snapshot with `sudo loha config rollback`. When it reports `loha.conf and rules.conf do not fit together` (status 5), each file is valid on its own but the two do not fit together, most often because a per-address rule does not match `LISTEN_IPS`; the error message tells you whether to roll back or correct them by hand. `loha.conf is missing; run 'sudo loha setup' first` (status 9) means LOHA has not been configured yet; run `sudo loha setup`.

To confirm separately, without touching the kernel, that the saved files render and pass nft's check, you can have the loader check them directly (the Debian package's path is `/usr/libexec/loha/loader.sh`):

```bash
sudo /usr/local/libexec/loha/loader.sh check
```

**Status 5, `loha.service is not active`.** The service is not running; use `sudo loha start`.

**Status 5, systemd reports that the reload failed.** The files parsed, and the loader failed while applying them. Look at the service status and the log:

```bash
sudo systemctl status loha --no-pager
sudo journalctl -u loha -b --no-pager
```

Common causes:

- **nft rejected the rules.** The transaction is rejected as a whole, the old table in the kernel is unchanged, and forwarding carries on. When the log shows `capability_missing: C...`, the kernel or nft lacks a capability, and the "Capability check" in `loha doctor` gives nft's original error.
- **Kernel tuning was not applied.** For example, shrinking conntrack capacity was refused, or a sysctl value read back differently after being written (possibly overridden by other configuration).
- **A command timed out.** The log contains `timed out after ... seconds and was killed`.

An address in `LISTEN_IPS` that is not on this host does **not** make a reload fail: the reload succeeds as usual and gives a warning.

**Status 5, `runtime synchronization is not verified`.** The loader finished, but the check afterwards did not pass; the reason is in parentheses, see the next section.

**Status 8.** Only with `--drop-connections`; see [Applying Changes](#applying-changes).

Whatever the failure, `sudo loha rules render` shows what LOHA intends to load, and `/run/loha/loha_debug.nft` is a copy of the rules most recently loaded **successfully**; comparing the two shows what this change altered. After a failed load, `loha doctor` keeps reporting `apply_unrecorded` until the next successful reload. That is deliberate: a load that did not complete does not count.

#### Capability Codes

| Code | Capability |
| --- | --- |
| C1 | The four base chains and their hooks |
| C2 | The conntrack matches used by the authorization check |
| C3 | Concatenating conntrack values into a key and looking it up in a set |
| C4 | DNAT through a map |
| C5 | Sets of networks |
| C6 | SNAT and masquerade |
| C7 | TCP MSS clamp (needed only when that feature is enabled) |
| C8 | The loaded table can be read back and parsed |
| C9 | The `fib` local-address match (required for dynamic listen mode; optional for fixed mode) |

### When the Runtime State Is Unsynced

When `sync_status` is `unsynced`, `sync_reason` says why. It appears on the "sync reason" line of `loha doctor` and in `control_plane` in `--json` output. Status queries are read-only and repair nothing.

| Reason | Meaning | What to do |
| --- | --- | --- |
| `apply_unrecorded` | No completed load is on record: nothing has ever been loaded, the last load failed or was interrupted, the service has been stopped, or the host has just booted and the service has not started yet | `sudo loha reload`; if the service is not running, `sudo loha start` |
| `config_not_applied` | The saved configuration or rules are not the ones the current table was loaded from; also the reason when the saved files cannot be parsed | `sudo loha reload` |
| `service_inactive` | The service is not running | `sudo loha start` |
| `sysctl_unverified` | A kernel parameter LOHA manages does not match the configuration or cannot be read, for example `ip_forward` was changed to 0 | `sudo loha reload`, and find out who changed it |
| `nft_table_missing` | LOHA's table no longer exists | `sudo loha reload`; see [chapter 10](#10-working-alongside-existing-firewalls) |
| `nft_semantic_mismatch` | The table's structure is not what was expected: chains, sets, maps, elements, or rule counts were changed | As above |
| `nft_drift` | The structure matches, but the table's content has changed since it was loaded | As above |
| `service_state_unknown`, `nft_observation_unknown`, `observation_timeout` | The service state or the table in the kernel could not be read, or the query timed out | Retry the status query first |
| `state_changed_during_observation` | Another command changed the configuration during the query | Retry |

The three reasons `nft_table_missing`, `nft_semantic_mismatch`, and `nft_drift` mean the table was changed or deleted after it was loaded; doctor reports them as failures and notes that another program may be responsible. The other reasons are reported as warnings only. The three reasons in the second-to-last row mean "not proven to be synced", not "the rules are wrong": automation should retry the query first rather than reload straight away.

### High Concurrency or table full

When you suspect the problem is capacity rather than syntax, look here first:

```bash
sudo loha conntrack status
```

When `table full` appears, the first things to consider are raising `nf_conntrack_max`, adjusting the number of hash buckets to match, and reassessing the host's memory and connection model; see [conntrack Tuning](#conntrack-tuning).

## 12 FAQ

### FAQ 1 Is Checking Every New Connection Expensive

Usually not. The check is made once, when a new connection is set up, and is a hash lookup in a set; packets of established connections are not checked again.

A connection that never gets a reply (a one-way UDP flow, for example) counts as new on every packet, and every packet is checked. According to the project's measurements on a low-end gateway, this is the only case that costs noticeably more than marking: a single flow at 100,000 packets per second used about 11% more of one CPU core. Throughput and connection setup rate show no difference.

### FAQ 2 How Do Traefik and Similar Forwarding Software Work With LOHA

Tools such as Traefik, Pangolin, and Nginx Proxy Manager lean toward application ingress and proxy orchestration. Taking Pangolin as the example: if you currently run it directly on the PVE host and also have it carry a lot of basic forwarding, a cleaner division of labor is:

1. Install LOHA on the host.
2. Move Pangolin into a VM of its own.
3. Use LOHA to forward `80/tcp`, `443/tcp`, and its tunnel ports (such as `51820/udp` and `21820/udp`) to the Pangolin VM.
4. Let Pangolin keep doing what it is good at: web reverse proxying, authentication, policy, and tunneling.
5. Have LOHA forward service ports that need no application-layer features straight to their backends.

The reason for dividing things this way is straightforward: LOHA suits layer 3 and layer 4 forwarding control on the host, while tools like Pangolin suit application-layer ingress, proxying, and access policy. The gain is not only performance: the host handles the public edge, basic NAT, and port forwarding, and the application-ingress VM handles sites, certificates, authentication, and access policy. With the responsibilities separated, the boundaries are clearer and the whole thing is easier to maintain.

### FAQ 3 What If the Upstream Firewall Backend Changes

On Proxmox VE, for example, once a node enables `nftables: 1`, the host firewall backend changes from `pve-firewall.service` to `proxmox-firewall.service`, and LOHA's start ordering should follow. There are three ways to handle it:

1. Run `sudo loha setup` and accept the saved answers, or run `sudo loha setup --non-interactive`. This works for both the Debian package and a source install.
2. With a source install, you can also run the verified install command again.
3. Add a drop-in of your own, for example `/etc/systemd/system/loha.service.d/override.conf` containing `[Unit]` and `After=proxmox-firewall.service`, and then run `systemctl daemon-reload`.

The first two detect the upstream firewall again and rewrite `host.conf`. Do not edit `host.conf` directly: it is managed by LOHA and is rewritten at the next setup; put your own settings in a separate drop-in file. When the directory contains files of your own, an uninstall keeps the `loha.service.d` directory and tells you so.

### FAQ 4 What Usually Causes rules.conf Write Failures

In most cases it is a permission problem, not a rule-syntax problem. Every management command, including adding a backend, changing a port rule, `reload`, `doctor`, and reading runtime state, must be run as root. Only `loha version` and help output are exceptions; there is no management command that an ordinary account can run, not even a read-only one.

### FAQ 5 Does the Current Version Require systemd

Yes. LOHA's data plane is `nftables` rules in the kernel, not a resident user-space process; but installation, service management, `reload`, and `doctor` are all designed around `systemd`.

### FAQ 6 I Changed a Rule; Why Is It Not Taking Effect

Every change is only saved; it is applied by `sudo loha reload`. The "Control-plane runtime check" in `loha doctor` tells you whether what is saved matches what is running.

### FAQ 7 Does reload Drop Existing Connections

No. Even connections on a mapping that was removed carry on until they end by themselves. To drop them immediately, use `reload --drop-connections` (UDP has one limitation; see [Applying Changes](#applying-changes)). Also, every reload rebuilds the whole table, so the counters start again from zero.

### FAQ 8 The Comments I Wrote in a Configuration File Are Gone

When LOHA rewrites `rules.conf` or `loha.conf` it uses the canonical format, which keeps neither comments nor the original arrangement.

### FAQ 9 Ports Published by Docker Stopped Working

Most likely the container addresses fall inside the protection scope, or strict mode is on. Look at doctor's "Coexistence check"; the remedy is under [Only One Protector per Protection Scope](#only-one-protector-per-protection-scope).

### FAQ 10 After loha stop, Internal Hosts Can Still Be Reached Directly From Outside

Stop does not turn forwarding off; see [Host Firewall Fallback When LOHA Is Stopped](#host-firewall-fallback-when-loha-is-stopped).

### FAQ 11 Do I Need to Do Anything by Hand After a Reboot

No. `loha.service` loads the saved rules automatically at boot and turns forwarding on only after verifying them; it does not matter if a listen address shows up a little later, see [Why There Is No Long-Running User-Space Forwarder](#why-there-is-no-long-running-user-space-forwarder).

## 13 Command Reference

Every management command needs root privileges; only help output and `loha version` can be run by a non-root user. Each command's `--help` is the final authority.

### How to Read the Command Forms

- `<...>` marks a required argument and `[...]` an optional one.
- Command names, options, configuration keys, and paths are shown as they are actually written.
- Where an argument name is not self-explanatory, a line of explanation follows the command.

### Common Commands at a Glance

```bash
sudo loha
sudo loha list
sudo loha config show
sudo loha doctor

sudo loha backend add WEB 192.168.10.20
sudo loha port add tcp 8080 WEB 80
sudo loha rules render
sudo loha start
sudo loha stop
sudo loha reload
```

Running `loha` with no command opens the interactive menu.

### Backends and Port Rules

```bash
sudo loha backend add <name> <ip>
sudo loha backend rm <name>

sudo loha port add [--force] <tcp|udp> <orig_port_spec> <dest_addr> [dest_port_spec]
sudo loha port rm <tcp|udp> <orig_port_spec>
sudo loha port prune [--dest <name|ip>] [--proto <tcp|udp>] [--range <orig_port_spec>]
```

- `name`: the backend name; it starts with a letter, contains only letters, digits, and `_`, and is saved in upper case. For an existing name, `backend add` changes the address; `backend rm` can delete only a backend that no rule refers to.
- `orig_port_spec`: the listen port, as a single port, a `start-end` range, or `start+offset`; it may be preceded by a listen address, as in `203.0.113.11:8443`. `port rm` uses the same form.
- `dest_addr`: a backend name or an IPv4 address.
- `dest_port_spec`: the backend port; when omitted, it is the same as the listen port.
- `--force`: skip the local listener conflict check.
- `port prune` needs at least one filter; see [Removing Rules in Bulk](#removing-rules-in-bulk).

All of these commands support `--check`.

### Render, Reload, and Diagnose

```bash
sudo loha rules render
sudo loha list
sudo loha start
sudo loha stop
sudo loha reload [--drop-connections]
sudo loha doctor
loha version
```

- `rules render` prints the complete nft rules rendered from the current `loha.conf` and `rules.conf`; it applies nothing, loads nothing, and does not read the table in the kernel. The fixed-mode entry rule is rendered the way the last completed load had it (with or without the local-address check); when no load is on record, it is rendered with the check, and a note on standard error says so.
- `list` shows a summary of the saved configuration and mappings; it is not a full runtime diagnosis.
- The semantics of `reload`, `start`, and `stop` are described under [Applying Changes](#applying-changes). `start` is an ordinary `systemctl start`, not a shortcut for forcing a rebuild when the service is already active.
- `doctor` checks systemd, the table in the kernel, listener conflicts, the runtime binding, and the system features together; see [Start With the Summary, Diagnostics, and the Rules Table](#start-with-the-summary-diagnostics-and-the-rules-table).

### Configuration and Rollback

```bash
sudo loha config show
sudo loha config get <KEY>
sudo loha config set <KEY> <VALUE>
sudo loha config normalize
sudo loha config history [show|status|enable|disable]
sudo loha config rollback [latest|<1-20>] [--apply]
sudo loha config wizard
sudo loha setup [--non-interactive] [--config PATH] [--dry-run]
```

- `config show` displays the core configuration together with the runtime binding and the state of the system features.
- `config set` validates and saves one setting; lists are comma-separated. It supports `--check`.
- `config normalize` rewrites `loha.conf` in canonical form and expands input shorthands such as `auto`. It supports `--check`.
- `config history` with no argument is the same as `show`.
- For `config rollback`, `latest` (the default) means the most recent available rollback target, and `<1-20>` selects by the number in the `config history` list; `--apply` means apply immediately after restoring the files, and without it only the files are restored.
- `config wizard` changes the core configuration interactively and only saves.
- `setup` asks the same questions, then saves the configuration, rewrites the tuning files and the drop-in, and reloads the service, or starts it when it is not running; it does not support `--json`.

### rp_filter and conntrack

```bash
sudo loha rpfilter status
sudo loha rpfilter set <system|loose-scoped>

sudo loha conntrack status
sudo loha conntrack profile <conservative|standard|high>
sudo loha conntrack set <max>
sudo loha conntrack system
```

- These commands maintain the kernel tuning on its own and apply as soon as they have saved, with no need to go back to the full configuration wizard. `set`, `profile`, and `system` all support `--check`.
- `conntrack set <max>`: a target value for `nf_conntrack_max` between 1 and 1,048,576.
- `conntrack system`: deletes LOHA's tuning files and hands further management back to the system; it does not restore the values from before LOHA started managing them.
- `CONNTRACK_MODE` takes `system`, `conservative`, `standard`, `high`, or `custom`; a configuration with any other value is rejected, and the error lists these modes.

### Update Check Commands

```bash
sudo loha update status
sudo loha update check
sudo loha update auto [status|enable|disable]
```

- `update status` shows the cached result and does not contact the network.
- `update check` checks immediately and refreshes the cache; it exits with status 5 when the check fails, and with status 4 when another check is in progress.
- `update auto` shows (`status`, the default) or changes whether the menu checks automatically.
- None of them downloads or installs anything; see [Update Checks](#update-checks).

### Automation-Friendly Capabilities

From the start, LOHA has treated scripts, orchestration tools, and agents as users on an equal footing with people, rather than bolting on a machine interface afterwards. Everything the menu can do has a corresponding command; every command can be previewed before it is run; results and failure reasons come in stable categories, with no need to parse text meant for people; and when two callers make changes at the same time, the outcome is either consistent or an explicit report that they collided. Specifically:

- **`--json`**: written as `loha --json <command>`, or after the command (`loha list --json`). Each command prints exactly one JSON document, on errors too, argument errors included. It applies to every command except `setup`.
- **`--check` (also spelled `--dry-run`)**: for commands that modify `loha.conf`, `rules.conf`, or the tuning files. It performs all of the validation and previews the result, but writes no file, takes no snapshot, and runs no sysctl.
- **Stable categories**: every response carries `schema_version` (currently 2), a result category or an error category, and an `exit_code` that matches the process exit status.
- **Explicit lock conflicts**: when another command holds the control lock, the command returns status 4 instead of letting two writes quietly interleave; see [Control-Plane Consistency and Concurrent Changes](#control-plane-consistency-and-concurrent-changes).
- **Queryable runtime state**: `sync_status` answers at any time whether what is running is what was saved.

A successful response:

```json
{
  "ok": true,
  "result": {
    "category": "version",
    "code": "result"
  },
  "schema_version": 2,
  "version": "0.8.0"
}
```

A failed response:

```json
{
  "error": {
    "category": "permission",
    "code": "permission_denied",
    "details": {},
    "exit_code": 7,
    "message": "LOHA management commands require root privileges.",
    "type": "PrivilegeError"
  },
  "ok": false,
  "schema_version": 2
}
```

`error.message` is the original English text and does not change with `LOCALE`; programs should decide on `error.category`, `error.code`, and `exit_code`.

For consuming LOHA's state from automation, these are the most useful entry points and fields:

- `loha --json config show`: `control_plane` contains `sync_status`, `sync_reason`, `exposed_ports` (the ports each listen address has open according to the saved rules, for example `{"203.0.113.10": ["tcp 443"]}`; in dynamic mode there is a single key, `dynamic`), `missing_listen_ips`, and `listen_local_check`.
- `loha --json list`: every port rule carries `listen_ip`, which is the address for a per-address rule and `null` for a general rule; `summary` contains `listen_mode` (`static` or `dynamic`), `listen_ips`, and `hairpin_exclude_nets`. It reflects the saved configuration only.
- `loha --json reload`, `start`, `stop`: return `sync_status` and `sync_reason`; reload and start also return `missing_listen_ips` and `listen_local_check`; with `--drop-connections` there is also `connections` (`revoked_mappings`, `matched`, `deleted`), and on failure `error.details` contains `committed`, `matched`, `deleted`, `remaining`, and `errors`.
- `--check` together with `--json`: `would_change` says whether anything would change, and `artifacts` lists every file that would be written or deleted, with its new content.
- Modifying commands without `--check` (`backend`, `port`, `config set`, `normalize`, `wizard`, `rollback`, `config history enable` and `disable`, `rpfilter set`, `conntrack`, `update auto enable` and `disable`): `reload_required` is `true` when the text output asks for `sudo loha reload`, as described in [7 Daily Use](#7-daily-use); it is `false` when the service is stopped, since the next start loads what is saved. It is `null` when the status could not be read after the save, for example because another command held the control lock past the 10-second wait: the change is saved all the same and the command still exits 0, and the text output asks for a reload; run `sudo loha doctor` to find out whether one is needed. `loha --json config rollback` then gives `sync_status` and `sync_reason` as `null` as well. `--check` output does not have it, because nothing was saved; its `control_plane` gives the current state.
- `loha --json rpfilter set`, `conntrack`, and `config set` of a tuning key: when the change deleted one of LOHA's sysctl files, `actions` has `sysctl_system: true` and `service_reload`, which is `true` when the running service was reloaded afterwards, as described in [Advanced NAT](#advanced-nat). When it is `false`, `warnings` lists the warning the text output prints, with `message_key` (`mutation.sysctl_reload_service_stopped` or `mutation.sysctl_reload_service_unknown`) and `rendered`.
- `loha --json backend add`: `previous` is the address the name had before, or `null` for a new name; `--check` gives it too.
- `loha --json doctor`: each check has a `level` (`pass`, `warn`, `fail`), a `summary`, `detail`, and `hint`, and a `summary_key` suited to program logic; `ok` is `false` whenever any check fails.
- `loha --json config history status` and `loha --json config rollback`: give the snapshot state and the source of a restore directly, with no need to parse output meant for people.

What a few of the fields mean:

- `sync_status` is `synced` or `unsynced` (`null` only in the `config rollback` case above); `sync_reason` has a value only when it is `unsynced`, and the reasons are listed under [When the Runtime State Is Unsynced](#when-the-runtime-state-is-unsynced).
- `missing_listen_ips` lists the `LISTEN_IPS` addresses that are not on this host at the moment; it is `[]` when all of them are, and `null` when that cannot be read. It does not affect `sync_status`.
- `listen_local_check`: `true` when the last completed load included the local-address check (always the case in dynamic mode); `false` when the system lacks C9; `null` when no completed load is on record.

The conventions for automation: on status 4, retry according to an explicit retry policy; `unsynced` with the reason `observation_timeout`, `service_state_unknown`, or `nft_observation_unknown` means "not proven to be synced", so retry the status query first rather than reload straight away.

### Exit Status

The three programs use the exit statuses below, the same ones `--help` lists. A cancellation always exits with 130: Ctrl-C or Ctrl-D at any question, choosing cancel in a summary, and answering no at the uninstall confirmation. Warnings do not change the exit status: when a listen address is not on this host yet, or the system lacks C9, the command still exits with 0.

`loha`:

| Status | Meaning | JSON `error.category` |
| --- | --- | --- |
| 0 | Success | — |
| 1 | An error not listed below, for example an unsafe path that LOHA refuses, a failed precheck, or a failed step of `loha setup`; `loha doctor` with a failed check | `internal` |
| 2 | Invalid arguments, or a syntax error in `loha.conf` or `rules.conf`, for example a line that is not of the form `KEY="VALUE"`, or a record with the wrong number of fields | `syntax` |
| 3 | A value that failed validation: a configuration value, a port or address in a rule, a rule conflict, a backend that does not exist | `validation` |
| 4 | Another LOHA command holds the control lock, or another update check is in progress; another command saved `loha.conf` or `rules.conf` after this one read them (the configuration wizard, `config normalize`), so nothing was saved; for `reload --drop-connections`, another one is in progress, or the configuration was changed after the request. Run the command again | `lock` |
| 5 | Applying the change failed, for example nft or sysctl refused, a command timed out, or the service is not running; the configuration may already have been saved. A failed manual update check is also 5 | `apply` |
| 6 | A configuration history or rollback failure | `history` |
| 7 | Root privileges are required | `permission` |
| 8 | `reload --drop-connections` could not drop the connections | `connections` |
| 9 | `loha.conf` is missing or empty: LOHA has not been configured yet; run `sudo loha setup` | `not_configured` |
| 130 | Cancelled | `cancelled` |

`loha-install` (source installs only):

| Status | Meaning |
| --- | --- |
| 0 | Success |
| 1 | The install, the uninstall, or the `--config` file was refused, failed, or did not complete |
| 2 | Invalid arguments |
| 7 | Root privileges are required |
| 130 | Cancelled |

`loha-loader` (run by `loha.service`; operate through the `loha` command, and do not use it directly to load or delete rules):

| Status | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Failure |
| 2 | Invalid arguments |
| 7 | Root privileges are required |

## 14 Docs Testing Translation

To go deeper, start from these:

- Quick orientation and project overview: [README.md](./README.md)
- The Chinese edition of this manual: [MANUAL_zh_CN.md](./MANUAL_zh_CN.md)
- Release notes for each version: [CHANGELOG.md](./CHANGELOG.md)
- Release signing and verification: [docs/release-trust.md](./docs/release-trust.md)
- How the nftables rules are generated: [docs/nft-renderer-architecture.md](./docs/nft-renderer-architecture.md)
- Terminology and the translation baseline: [docs/translation-baseline.md](./docs/translation-baseline.md)
- Contributing: [CONTRIBUTING.md](./CONTRIBUTING.md)

The repository's verification entry points are mainly two scripts:

- `scripts/run_tests.sh`
- `scripts/run_smoke.sh`

The translation-related files:

- In the repository: `locales/*.toml`
- After installation: `/usr/local/share/loha/locales/*.toml` for a source install, `/usr/share/loha/locales/*.toml` for the Debian package

LOHA is ready for multiple languages. Whether you want to fix wording, add a new language, or improve the README and the manual, contributions of this kind are welcome.
