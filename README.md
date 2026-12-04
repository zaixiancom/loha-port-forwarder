# LOHA Port Forwarder

English | [简体中文](./README_zh_CN.md)

LOHA Port Forwarder, or LOHA, is an `nftables`-based port-forwarding and NAT control layer for Linux. It does not mark connections with `ct mark` or `ct label` to decide which ones to let through. Instead it checks the address translation the kernel recorded for each connection and forwards only those that match one of its mappings exactly. Once the rules are loaded the program exits; nothing stays running.

In a hurry? Go straight to [Quick Start](#quick-start). The full design, the CLI and TUI reference, and troubleshooting are in [MANUAL.md](./MANUAL.md).

[![LOHA in three minutes: the introduction film on the website, with sound and no narration](./docs/images/film-cover.png)](https://loha.zaixian.com/#film)

## The Problem It Solves

Fewer and fewer people expose ports directly on the public internet, yet port forwarding is still an everyday need. The hand-written `nftables` or `iptables` rules common in online tutorials get harder to review, change, and roll back as they grow, while a dedicated firewall VM brings its own resource overhead, operational complexity, and another failure domain. What is needed is something simple, safe, and easy to manage.

LOHA fits when:

- The ingress edge already lives on the Linux host, and you need to forward it to VMs, containers, or internal hosts while keeping visibility and control on the host.
- You want configuration that can be backed up, scripted, and reviewed, and that works as well for a human operator as for Ansible, orchestration scripts, or an AI agent.
- You need more than a few rules that happen to work: a clear path for installation, configuration, `reload`, and rollback. (You can also [use LOHA only as a rule generator](./MANUAL.md#maintaining-the-rules-without-loha).)

## About the Name LOHA

The name reflects the project's design priorities:

- **L**ightweight: no extra firewall VM and no resident user-space forwarding process; once the rules are loaded, the control script can exit.
- **O**bservable: the saved configuration, the rendered rules, and the current runtime state can all be inspected directly; the program itself is Python source installed on the host, which you can open and review at any time, rather than a black-box binary.
- **H**ost-native: it runs directly on the Linux host and uses the host's own `nftables`, `systemd`, and `sysctl`, with no appliance-style wrapper on top.
- **A**uthorization-driven: a new connection is forwarded to a protected backend only when the address translation the kernel recorded for it matches one of LOHA's mappings exactly. LOHA is not just a stack of bare `DNAT` rules.

## Core Features

- **Authorization-driven forwarding protection**: instead of the usual ct mark / ct label approach, LOHA compares the original destination address, protocol, and port and the reply source address and port that the kernel's conntrack recorded, and lets a connection through to a protected backend only when they match one mapping exactly. DNAT done by other software or other tables is dropped and counted, even when it points at a protected backend. LOHA uses no mark bits at all, so there is nothing to collide with the PVE firewall, Docker, WireGuard, or policy routing.
- **Simple mapping management**: named backends, single-port and port-range mappings, general rules and rules for one listen address, from the command line or an interactive menu.
- **Fixed and dynamic external addresses**: with fixed external IPs you list the listen addresses explicitly; where the address comes from DHCP, PPPoE, or anything else that changes, set `LISTEN_IPS="dynamic"` and the mappings follow whatever addresses the external interface has.
- **Hairpin NAT and optional gateway features**: hairpin NAT is on by default; default egress SNAT, WAN-to-WAN forwarding, TCP MSS clamping, strict internal source validation, and `rp_filter` / `conntrack` kernel tuning can be turned on as needed.
- **Atomic changes that can be rolled back**: every `reload` replaces the whole table in a single `nftables` transaction; configuration changes are snapshotted automatically (the latest 20 are kept) and can be rolled back.
- **Built for automation**: `loha --json <command>` returns stable result and error categories; control-plane writes are serialized, so concurrent changes either produce a consistent result or report a lock conflict explicitly.
- **Self-check**: `loha doctor` checks dependencies, the service, the rules table, port conflicts, coexisting firewalls, and kernel parameters.

## Current Scope and Boundaries

- LOHA is a port-forwarding and NAT control layer, not a full firewall distribution; all of its rules live in one separate table, `ip loha_port_forwarder`.
- **LOHA does not protect services on the host itself.** Its table has no input chain, so whether SSH, a web management interface, or any other host service can be reached is up to the host's own firewall. Strict mode does not change this.
- **IPv6 is not protected.** LOHA handles IPv4 only: the host's own IPv6 services and any IPv6 traffic it forwards are entirely up to the host firewall. `loha doctor` warns when IPv6 forwarding is on and an internal interface has IPv6 that is reachable from outside; turn forwarding off, or protect IPv6 with the host firewall.
- The current scope is IPv4, `systemd`, and the common model of one external interface with one or more exposed external IPv4 addresses. Symmetric return paths across multiple external interfaces, complex routing orchestration, and centralized multi-node policy management are not current goals.

## Runtime Baseline

- Lowest verified versions: Linux kernel 6.1+, `systemd` 252+, `Python` 3.11+ (standard library only), and `nftables` 1.0.6+. Recommended `nftables` version with direct code-level benefit: 1.0.7+. See [Runtime Requirements](./MANUAL.md#5-runtime-requirements-and-current-boundary) in the manual.
- A system below these versions that passes the capability probe before installation still runs LOHA; it counts as an unverified environment, and LOHA says so.

## Quick Start

1. Install a verified, signed release

LOHA is currently published on GitHub only, and a release is trusted only when it matches the copy on the official website, `https://loha.zaixian.com/verify/` (see [How Releases Are Verified](./MANUAL.md#how-releases-are-verified)). On Debian 12 and 13, Proxmox VE 8 and 9 included, run the following as an **ordinary user**. The downloader runs only when both copies of it are identical, and it only downloads and verifies: it installs nothing and never calls `sudo`.

```bash
curl -fsSL --proto '=https' https://loha.zaixian.com/verify/get.txt -o site.txt
curl -fsSL --proto '=https' https://raw.githubusercontent.com/zaixiancom/loha-port-forwarder/main/release/verify/get.txt -o repo.txt
if cmp site.txt repo.txt >/dev/null; then sh site.txt --platform github; else echo "ERROR: site.txt and repo.txt differ or cannot be compared; run neither, and try again later" >&2; false; fi
```

When verification succeeds, run the commands it prints:

```bash
sudo apt install ./loha-port-forwarder-<version>/loha-port-forwarder_<version>_all.deb
sudo loha setup
```

`loha setup` detects your network interfaces, walks you through confirming the configuration, and then starts the service.

For other systems, or to install from source, see [Interactive Install](./MANUAL.md#interactive-install). Do not run `./install.sh` as root from your working tree.

2. Run the basic post-install check

```bash
sudo loha doctor
```

> [!TIP]
> If you would rather not work on the command line, you can run `sudo loha` from here on and do everything below from the interactive menu (TUI).

3. Add one minimal working forwarding rule (replace the addresses and ports in the examples with your own)

```bash
sudo loha backend add WEB 192.168.10.20
sudo loha port add tcp 80 WEB
sudo loha reload
```

Changes are only written to `/etc/loha/`; they take effect after `reload`. Each command says whether it saved anything and whether a reload is needed.

4. Review the current configuration and preview the rendered result

```bash
sudo loha list
sudo loha rules render
```

A port range:

```bash
sudo loha port add tcp 8080+9 WEB 18080+9
```

This exposes `8080-8089` and forwards to `18080-18089`; the two ranges only need to be the same length. To open a port on one listen address only, put the address in front of the port:

```bash
sudo loha port add tcp 203.0.113.11:8443 WEB 443
```

## Daily Use

| Task | Command |
| --- | --- |
| Open the interactive menu | `sudo loha` |
| Apply changes | `sudo loha reload` |
| Apply changes and drop the connections of removed or changed mappings | `sudo loha reload --drop-connections` |
| Stop / start the forwarding service | `sudo loha stop` / `sudo loha start` |
| Show the configuration history / roll back to the previous snapshot | `sudo loha config history` / `sudo loha config rollback --apply` |
| Run the setup wizard again | `sudo loha setup` |
| Show the version (no root needed) | `loha version` |

- The configuration is in `/etc/loha/loha.conf`, and the rules are in `/etc/loha/rules.conf`.
- `reload` requires the service to be running (otherwise use `start`) and resets LOHA's counters. Established connections keep being forwarded; add `--drop-connections` to drop them.
- Management operations run as root only; help output and `loha version` are the only exceptions. Do not give day-to-day accounts a broad sudo rule covering `loha`, `loha-install`, or `loha-loader`.
- `loha update` only checks for a new version; it never downloads or installs anything.

## Uninstall

- **Installed from the Debian package**:
  - Remove the program and keep the configuration and history snapshots in `/etc/loha`: `sudo apt remove loha-port-forwarder`
  - Also delete the configuration, the history, and the lock directory: `sudo apt purge loha-port-forwarder`
- **Installed from source**:
  - Uninstall and keep the configuration: `sudo loha-install --uninstall`
  - Uninstall and delete the configuration and history in `/etc/loha` and the lock directory: `sudo loha-install --uninstall --purge`

Uninstalling stops and disables `loha.service`, deletes the `ip loha_port_forwarder` table, and removes the kernel tuning files LOHA wrote.

## Learn More and Advanced Use

- [MANUAL.md](./MANUAL.md): how LOHA works, installing and uninstalling, the CLI and TUI reference, advanced features, troubleshooting, and FAQ.
- [Release Trust and Source Builds](./docs/release-trust.md): signed release tags, the verification and privilege boundary, the optional source-tree digest check, and the key-rotation rules.
- [CHANGELOG.md](./CHANGELOG.md): release notes for each version.

## Multi-language Support

i18n is a native capability in LOHA. Language requests are welcome, and so are translations: start from `locales/*.toml`.

## Contributing

GitHub is currently the only public repository and the only public pull-request entry. See [CONTRIBUTING.md](CONTRIBUTING.md) and [Release Trust and Source Builds](docs/release-trust.md).

## License

This project is released under the [MIT License](./LICENSE).

nftables and netfilter are names of the netfilter project. LOHA is not affiliated with or endorsed by the netfilter project.
