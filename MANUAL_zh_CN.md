# LOHA Port Forwarder 完整手册

[English](./MANUAL.md) | 简体中文

这份手册面向愿意把 LOHA 真正用明白的用户。[README](./README_zh_CN.md) 帮你判断项目定位、完成安装并跑通第一条转发；手册负责把整件事讲完整：它怎么工作，安装和升级的每一步在做什么，日常如何维护，哪些属于高级能力，哪里是当前边界，出了问题先从哪里查。

文中的示例统一使用这套环境，照做时请换成你自己的：外部接口 `eth0`，外部地址 `203.0.113.10` 和 `203.0.113.11`，内部接口 `vmbr1`，内部网络 `192.168.10.0/24`，后端 `WEB`（`192.168.10.20`）。

## 目录

- [术语说明](#术语说明)
- [1 导言](#1-导言)
- [2 LOHA 是什么](#2-loha-是什么)
- [3 哪些宿主机场景更适合 LOHA](#3-哪些宿主机场景更适合-loha)
- [4 LOHA 的工作方式](#4-loha-的工作方式)
  - [两份核心文件](#两份核心文件) · [转发如何被授权](#转发如何被授权) · [默认保护哪些网络](#默认保护哪些网络) · [严格模式](#严格模式) · [规则如何进入内核](#规则如何进入内核) · [为什么不需要常驻用户态进程](#为什么不需要常驻用户态进程) · [应用变更](#应用变更)
- [5 运行要求与当前边界](#5-运行要求与当前边界)
- [6 安装 卸载 升级](#6-安装-卸载-升级)
  - [发布如何验证](#发布如何验证) · [从 Debian 包安装](#从-debian-包安装) · [升级与删除 Debian 包](#升级与删除-debian-包) · [在 Debian 包与源码安装之间切换](#在-debian-包与源码安装之间切换) · [交互安装](#交互安装) · [非交互安装与演练](#非交互安装与演练) · [用 loha setup 重新配置](#用-loha-setup-重新配置) · [配置文件与安装结果](#配置文件与安装结果) · [控制面一致性与并发修改](#控制面一致性与并发修改) · [卸载与升级](#卸载与升级) · [更新检查](#更新检查)
- [7 日常使用](#7-日常使用)
  - [先掌握这条最小工作流](#先掌握这条最小工作流) · [什么时候用交互菜单](#什么时候用交互菜单) · [什么时候用 CLI](#什么时候用-cli) · [修改核心配置时记住这几点](#修改核心配置时记住这几点)
- [8 规则文件](#8-规则文件)
  - [用菜单编辑 rules.conf](#用菜单编辑-rulesconf) · [批量删除规则](#批量删除规则) · [指定地址的规则与冲突](#指定地址的规则与冲突) · [规模上限](#规模上限)
- [9 高级功能](#9-高级功能)
  - [高级 NAT](#高级-nat) · [动态监听方式](#动态监听方式) · [conntrack 调优](#conntrack-调优) · [配置历史与回退](#配置历史与回退) · [其它高级网关设置](#其它高级网关设置) · [脱离 LOHA 自行维护](#脱离-loha-自行维护)
- [10 与现有防火墙共存](#10-与现有防火墙共存)
  - [同一保护范围只能有一个保护者](#同一保护范围只能有一个保护者) · [停止 LOHA 后由主机防火墙兜底](#停止-loha-后由主机防火墙兜底) · [用主机防火墙保护转发的 IPv6](#用主机防火墙保护转发的-ipv6)
- [11 排错建议](#11-排错建议)
  - [先看摘要 诊断 规则表](#先看摘要-诊断-规则表) · [外部访问不通时这样查](#外部访问不通时这样查) · [reload 失败时这样分层](#reload-失败时这样分层) · [运行态未同步时这样看](#运行态未同步时这样看) · [高并发或 table full](#高并发或-table-full)
- [12 常见问题](#12-常见问题)
- [13 命令参考](#13-命令参考)
  - [常用命令总览](#常用命令总览) · [后端与端口规则](#后端与端口规则) · [渲染、重新加载与诊断](#渲染重新加载与诊断) · [配置与回退](#配置与回退) · [rp_filter 与 conntrack](#rp_filter-与-conntrack) · [更新检查命令](#更新检查命令) · [面向自动化的能力](#面向自动化的能力) · [退出状态](#退出状态)
- [14 文档 测试 翻译](#14-文档-测试-翻译)

## 术语说明

- **外部侧**（external）：LOHA 视角下受保护的内部网络之外的那一侧，由外部接口 `EXTERNAL_IFS` 代表。它不一定等同于真正可全球路由的公网。
- **内部侧**（internal）：受保护的接口和内部网络，即 `LAN_IFS` 与 `LAN_NETS`。
- **监听地址**：客户端访问映射端口时使用的外部 IPv4 地址，即 `LISTEN_IPS`。界面里也叫“对外暴露用外部 IPv4 地址”。
- **后端**：转发的目标主机。可以起一个名字（如 `WEB`），也可以直接写 IPv4 地址。
- **映射**：一条“协议 + 监听端口 → 后端地址 + 端口”的对应关系。一条端口范围规则展开后是多条映射。
- **授权**：LOHA 在连接建立时做的一次检查——这条连接必须是按 LOHA 自己的某条映射转换的。它是转发检查，不是登录认证。
- **完整重建**：在一个原子事务里替换 LOHA 的整张 nftables 表，规则和映射一起换。每次 `reload` 和 `start` 都是完整重建，没有只更新一部分的路径。
- **期望状态与运行态**：保存在 `/etc/loha` 里的配置和规则是期望状态；内核里实际加载的表和参数是运行态。两者一致时称为“已同步”（`synced`）。

## 1 导言

第一次认真读 LOHA，推荐这样的顺序：

1. 先看第 2 到第 5 章，建立心智模型。
2. 再看第 6 到第 9 章，掌握安装、日常使用和高级能力。
3. 第 10 章回答最常见的顾虑：它怎样与主机上已有的防火墙相处。
4. 需要查某条命令的写法时，再去第 13 章。

手册刻意把命令清单放在后面。正文优先回答的是这些问题：LOHA 到底是什么；它怎样把配置变成内核里的转发规则，又凭什么判断一条连接可以转发；日常维护里哪些是常规路径，哪些属于更重的变更。

已经熟悉 LOHA、只是回来查某个命令、排错路径或高级设置的话，直接从目录跳过去即可。

## 2 LOHA 是什么

LOHA 是一个基于 `nftables` 的 Linux 端口转发与 NAT 控制层。它面向一种很常见的现实：公网流量先落到 Linux 宿主机，再转给 VM、容器或内部主机。LOHA 不把宿主机包装成另一台防火墙设备，而是把这条宿主机原生的路径整理成清楚、可审查、可回退的工作流。

可以把它理解为三样东西的组合：

- `loha.conf` 保存核心网络语义：哪边是外部，哪边是内部，保护什么。
- `rules.conf` 保存后端名称和端口映射。
- 加载器把这两份文件渲染成一张固定结构的 `nftables` 表，在一个事务里交给内核，再读回来核对。

名字里四个字母（轻量、可观测、宿主机原生、授权驱动）的含义见 [README](./README_zh_CN.md#关于-loha-这个名字)。其中最需要展开讲的是最后一个：LOHA 不是几条裸 `DNAT` 规则的堆叠，一条新连接只有在内核记录的地址转换与某条映射完全一致时才会被转发。这是第 4 章的重点。

## 3 哪些宿主机场景更适合 LOHA

很多自建环境里，真正的问题不是“要不要有防火墙”，而是“公网入口已经在宿主机上了，怎样把这部分转发管成一个长期可维护的东西”。传统上有两条路，都能工作，只是把成本带到了不同的地方。

**直接手写 `nftables` 或 `iptables`。** 问题通常不在第一天，而在几个月之后：规则越来越多，变更越来越难审查；规则顺序、覆盖关系和历史遗留，越来越难靠肉眼判断；回滚依赖手工编辑、命令历史或临时记忆。

**在前面再套一层 pfSense、OPNsense 之类的防火墙 VM。** 你得到了更强的控制点，也多了一层设备：它占用宿主机资源，增加运维面和故障域。对某些场景这笔成本是值得的；对另一些场景，它只是为了管理少量端口转发而过度建设。

LOHA 适合夹在两者之间的那类宿主机：

- 公网入口已经在 Linux 宿主机上，而不是在独立的防火墙设备上。
- 要把少量到中等规模的外部端口稳定地转给 VM、容器或内部主机。
- 想保留宿主机原生网络栈的透明度，但不想长期手写和维护不断增长的规则集。
- 希望配置是纯文本、可备份、可脚本化、可审查的，同一套工具既适合人工维护，也适合脚本、Ansible 或 Agent 调用。

Proxmox VE 宿主机、自建 Linux 网关和 Homelab 边缘节点，大多属于这一类。反过来，如果你的核心需求是多 WAN、策略路由或集中式多节点策略，LOHA 不该是主角，见[第 5 章](#5-运行要求与当前边界)的边界说明。

## 4 LOHA 的工作方式

### 两份核心文件

日常管理围绕两份文件展开：

- `/etc/loha/loha.conf` 保存核心配置：外部接口、监听地址、内部接口与内部网络、保护范围、默认出口 NAT 和内核调优。它决定整体拓扑和保护行为。
- `/etc/loha/rules.conf` 保存后端名称和端口映射，也就是“把哪个协议、哪个端口转给哪个后端”。

这也是为什么“改几条端口”和“改保护范围”在 LOHA 里是不同分量的变更：前者只动 `rules.conf`，后者改的是整张表的语义。两份文件总是作为一对来校验和保存，LOHA 不会让你存下一对加载不了的文件。格式分别见[配置文件与安装结果](#配置文件与安装结果)和[第 8 章](#8-规则文件)。

### 转发如何被授权

做端口转发，光有 DNAT 不够。DNAT 只负责“把发到这个端口的包改送到后端”，并不阻止别人绕过它：上游只要能把内部地址路由到你的主机，外面的人就可以直接访问后端的任意端口；主机上别的软件加的 DNAT，也可能把流量送进你的内部网络。所以转发路径上必须有一道判断：哪些新连接是我允许转发的。

常见的做法是打标记：DNAT 的同时给连接设置 ct mark 或 ct label，forward 链里看到标记就放行。这有两个弱点。标记位是整台主机共用的，PVE 防火墙、Docker、WireGuard、策略路由这些也可能用到，位一旦撞上，要么互相误放行，要么互相误伤；而且标记只说明“有规则给它打过标记”，并不说明这条连接实际被转到了哪里。

LOHA 不打标记，而是直接核对内核 conntrack（连接跟踪）里记录的转换结果。对每条新连接，forward 链检查：

1. `ct status dnat`：内核确实对这条连接做过目的地址转换。
2. conntrack 记下的五项：客户端连接的监听地址、协议和端口（原始方向的目的），以及连接被转换到的后端地址和端口（回程方向的源）。
3. 把这几项拼成一个键，到授权集合里查。通用规则查 `dnat_bindings`，并要求监听地址在 `listen_ips` 集合里；指定地址的规则查 `dnat_bindings_by_ip`。

查到了，说明这条连接的转换结果与某条映射完全一致，放行。查不到，继续往下走到保护规则。已放行连接的回包和后续数据包走“已建立连接”的快速路径，不再重复检查。渲染出来的两条放行规则是这样的（固定监听方式）：

```
ct status dnat meta l4proto { tcp, udp } ct original ip daddr @listen_ips ct original protocol . ct original proto-dst . ct reply ip saddr . ct reply proto-src @dnat_bindings accept
ct status dnat meta l4proto { tcp, udp } ct original ip daddr . ct original protocol . ct original proto-dst . ct reply ip saddr . ct reply proto-src @dnat_bindings_by_ip accept
```

举个例子：映射是 `tcp 80 -> 192.168.10.20:80`，客户端 `198.51.100.7` 访问 `203.0.113.10:80`。conntrack 记下的原始方向目的是 `203.0.113.10`、`tcp`、`80`，回程方向的源是 `192.168.10.20`、`80`。`203.0.113.10` 在 `listen_ips` 里，`tcp . 80 . 192.168.10.20 . 80` 在 `dnat_bindings` 里，于是放行。

这样做带来几点好处：

- **证据来自内核。** conntrack 里的转换记录是内核在执行 NAT 时写下的，规则改不了它。LOHA 不读写 `ct mark`，也不读写 `ct label`；使用它们的其他软件既不能替 LOHA 授权，也不能撤销 LOHA 的授权。
- **看的是转换结果，不看是谁做的转换。** 其他软件或其他表做的 DNAT，只要落点在保护范围内而又不是 LOHA 的映射（比如转到了受保护后端的另一个端口，或内部网络里的另一台主机），就会被拦截，并记入独立的计数器 `foreign_dnat`，`loha doctor` 会报告。反过来，如果别的表做出的转换与某条 LOHA 映射一模一样，这条连接会像 LOHA 自己转换的一样被放行。转换到保护范围之外的目标，不在 LOHA 的拦截范围内。
- **不占用任何标记位。** 与 PVE 防火墙、Docker、WireGuard、策略路由共存时不存在标记冲突，也不需要协调谁用哪一位。
- **映射与授权同一事务加载。** DNAT 映射表和授权集合由同一批映射生成，随整张表在一个 nftables 事务里提交，不会出现“已经转发但还没授权”或“授权了但不转发”的中间状态。

回流 NAT 和 WAN-to-WAN 的源地址改写用的是同一套判定，只对 LOHA 自己映射出来的连接生效。

`LISTEN_IPS="dynamic"` 时没有地址名单可比，监听地址不参与核对，只比较其余四项，见[动态监听方式](#动态监听方式)。

### 默认保护哪些网络

“保护”的意思是：从外部接口进来的新连接，目标落在保护范围内，却没有按上一节得到授权，就丢弃。保护范围由 `PROTECTION_MODE` 决定：

| `PROTECTION_MODE` | 保护哪些目标 |
| --- | --- |
| `backends` | 所有端口规则用到的后端地址 |
| `nets` | 受保护网络 |
| `both`（默认） | 以上两者 |
| `all` | 全部目标，见[严格模式](#严格模式) |

默认配置（`both`，`PROTECTED_NETS` 留空）下：

- **受保护网络是 `LAN_NETS` 中落在私网范围内的部分。** 私网范围指 `10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`100.64.0.0/10`、`169.254.0.0/16`。LOHA 每次加载配置时计算，不写进 `loha.conf`，所以以后加进 `LAN_NETS` 的网段也会自动受保护。
- **`LAN_NETS` 中不在这些范围内的网段不受保护**，可以从外部侧直接路由访问。配置总览、`loha config show` 和 `loha doctor` 会列出这些网段；某个网段同时包含私网和公网地址时（多半是写错了，例如把 `172.16.0.0/12` 写成 `172.0.0.0/8`）也会告警。
- **没有任何私网网段时**，只保护对外暴露的后端，并给出告警；同样的配置在 `nets` 模式下会被拒绝，因为没有东西可保护。
- **显式写入 `PROTECTED_NETS` 的值按原样使用。** `backends` 和 `all` 模式不使用它，保存时为空。

如果你的部署依赖从外部侧直接访问内部私网（例如上游路由器把某个内部网段静态路由到本机），请把 `PROTECTED_NETS` 设为要保护的网段、不包含需要放行的那些，或者改用 `backends` 模式。

保护的边界要记清楚：

- **只覆盖从外部接口进来的转发流量。** 从其他接口进来的流量（WireGuard、Tailscale 隧道，或第二个网络接口）不在范围内。
- **不保护主机自身的服务。** LOHA 的表没有 input 链，SSH、网页管理界面这些主机服务能否被访问，由主机自己的防火墙决定。需要留意的是反方向：映射端口上的包在 prerouting 就被改送到后端了，主机如果也在监听同一个端口，从监听地址就访问不到主机上的那个服务，`loha port add` 和 `loha doctor` 会检查这种冲突。
- **不保护 IPv6。** 表的地址族是 `ip`，只处理 IPv4。主机转发 IPv6、内部接口上又有可从外网访问的 IPv6 地址或路由时，`loha doctor` 的“IPv6 检查”会逐条列出并告警。处理办法是关掉 IPv6 转发，或者照[用主机防火墙保护转发的 IPv6](#用主机防火墙保护转发的-ipv6)配置主机防火墙。
- **同一保护范围只能有一个保护者。** 其他软件往受保护网络做的转发，除非与某条 LOHA 映射完全一致，否则会被丢弃，见[第 10 章](#同一保护范围只能有一个保护者)。

另外有三类包与保护范围无关，始终丢弃：从外部接口进来、源地址却属于 `LAN_NETS` 的新连接（伪造的内部源地址）；conntrack 判为无效（invalid）的包，但只限从外部接口进来的和将要从外部接口出去的，因为无效包不经过 NAT，放行就会带着内部源地址发到外部侧；以及将要从外部接口出去、在 conntrack 中新建条目却不是 SYN 的 TCP 包。最后一类是被中途接续的连接：内核默认 `net.netfilter.nf_conntrack_tcp_loose = 1`，已经没有 conntrack 条目的 TCP 连接，会按它下一个到达的包新建条目，出口 NAT 再把这个包改写成本机的地址，可能把 `reload --drop-connections` 刚删除的映射上的连接重新接回客户端。因此，经本机从外部接口出去的 TCP 连接，在 conntrack 表被清空或主机重启后不会续上，需要两端重新建立。LOHA 没有指定的接口之间的转发（例如 Docker 或 VPN 网络）不受这些规则影响。

> [!IMPORTANT]
> forward 链的默认策略是 accept：LOHA 只管它声明要保护的范围，不是一套完整的防火墙。

### 严格模式

严格模式（`PROTECTION_MODE="all"`，默认关闭）保护全部目标。开启后，从外部接口进来的流量，LOHA 只放行两种：已放行连接的回包和后续数据包；转换结果与某条 LOHA 映射一致的新连接。其他新连接不论目标是哪里，一律丢弃。

它**不**改变的事情：

- 访问主机本身的流量。SSH 等本机服务不经过 forward 路径，能否访问仍然由主机防火墙决定；这类端口的开放和关闭请在主机防火墙里设置。不要试图用一条后端为 `127.0.0.1` 的映射来访问本机服务：转发到回环地址需要开启 `route_localnet`，那会把只绑定在 localhost 上的服务一并暴露出去。无论哪种模式，LOHA 都拒绝把回环地址（`127.0.0.0/8`）作为后端。
- LOHA 的映射及其回包、回流 NAT、内部网络访问外部的连接及其回包。

它**会**丢弃的事情，开启之前要逐项确认：

- **主机上其他软件从外部接口建立的转发**：Docker 发布的端口、继续路由出去的 VPN 流量、路由到本机后面某个网段的公网段。请先把这类转发逐条改成 LOHA 映射，后端写容器或目标地址。严格模式没有例外名单。
- **外部网桥上桥接的虚拟机。** 外部接口是一个还桥接着虚拟机的网桥时，如果加载了 `br_netfilter` 模块且 `net.bridge.bridge-nf-call-iptables` 为 1，桥接的 IPv4 流量会经过 forward 钩子，入接口报成网桥本身，于是进出这些虚拟机的每个新连接都被算作“从外部接口进来”而丢弃。没有加载这个模块或该值为 0 时，桥接流量根本不会进入 LOHA 的表。开启严格模式之前，先用 `sysctl net.bridge.bridge-nf-call-iptables` 检查；这个键不存在，说明没有加载 `br_netfilter`。开着严格模式时，`loha doctor` 的“网桥检查”会就此告警。默认模式只丢弃发往受保护目标的新连接，所以同样的设置下，地址不属于受保护目标的桥接虚拟机不受影响。

严格模式的丢弃记在两个计数器里：其他软件的端口转发记在 `foreign_dnat`，其余的记在 `strict_drop`。它们不受 `COUNTER_MODE` 控制，每次 reload 清零：

```bash
sudo nft list counter ip loha_port_forwarder strict_drop
```

配置总览、`loha config show` 和 `loha doctor` 会注明严格模式已开启；任一计数器不为零时，`loha doctor` 给出告警和处理建议。

### 规则如何进入内核

主路径可以概括成四步：

1. 读取 `loha.conf` 和 `rules.conf`，解析并检查两者能否配合。
2. 把端口映射整理成 `nftables` 的映射表、集合和固定的链结构。
3. 把整张表放进一个事务提交给内核。
4. 把内核里的表读回来核对，记下这次加载。

全部规则都在一张独立的表 `ip loha_port_forwarder` 里，它不读也不改其他表：

| 链 | 类型、钩子、优先级 | 作用 |
| --- | --- | --- |
| `prerouting` | nat，prerouting，-128 | 发往监听地址的包跳转到 `port_forwarding` |
| `output` | nat，output，-128 | 本机自己访问监听地址时同样跳转（仅固定监听方式） |
| `port_forwarding` | 普通链 | 按协议和端口查映射表，做 DNAT |
| `postrouting` | nat，postrouting，99 | 默认出口 SNAT、回流 NAT、WAN-to-WAN 的源地址改写 |
| `forward` | filter，forward，-5 | 放行授权的连接，丢弃未经授权进入保护范围的连接 |

这里有两个值得记住的理解点。

第一，LOHA 不靠“一个端口一条 NAT 规则”的长链来组织映射，而是把映射收进查表结构：通用规则在 `dnat_rules`（键是“协议 . 端口”），指定地址的规则在 `dnat_rules_by_ip`（键是“监听地址 . 协议 . 端口”），端口范围在渲染时展开成逐个端口的条目。规则条数因此不随映射数量增长，一千条映射和十条映射走的是同样的几条规则。

第二，LOHA 不是只做一层裸 DNAT。“哪些流量可以继续走转发路径”也在同一张表、同一批数据里，转发、授权和保护范围是一起生成、一起加载的。

想看 LOHA 会加载什么，用 `sudo loha rules render`；想看内核里现在是什么，用 `sudo nft list table ip loha_port_forwarder`。

### 为什么不需要常驻用户态进程

LOHA 的长期数据面在内核里，不在用户态 daemon 里。`loha.service` 是一个 oneshot 单元：启动、reload、停止时各运行一次加载器，生成、校验并加载规则（或删除表），然后进程退出。规则一旦进入内核，真正长期工作的就是 `nftables` 规则本身。宿主机仍然走 Linux 原生的转发路径，LOHA 的常驻开销只有规则本身，没有额外的用户态流量代理。

单元文件在相同安装方式的主机上内容相同（源码安装为 `/etc/systemd/system/loha.service`，Debian 包为 `/usr/lib/systemd/system/loha.service`）。与主机有关的启动顺序——排在探测到的防火墙服务之后——写在 drop-in `/etc/systemd/system/loha.service.d/host.conf` 里，由安装器和 `loha setup` 写入，卸载时删除。

没有常驻进程，意味着有几件事必须交给内核规则自己去判断。下面三点都是这个设计的直接后果。

**监听地址只在属于本机时才做映射。** 固定监听方式下，入口规则是 `ip daddr @listen_ips fib daddr type local`：发往监听地址的包还要在内核的本地路由表里查一次，这张表包含所有接口上的地址。所以：

- 发往不在本机上的监听地址的流量（例如已被运营商收回的旧地址，或写错的地址）照常路由出去，就像 LOHA 不存在一样，不会被改送到后端。
- 运营商路由到本机、但没有配到任何接口上的地址，也不会转发。把它加到本机即可，例如 `sudo ip addr add 203.0.113.11/32 dev lo`；整段路由进来的地址可以用 `sudo ip route add local 203.0.113.0/28 dev lo`。记得写进主机的网络配置使其持久。不需要 reload。
- 这项检查依赖 nftables 的 `fib` 匹配，doctor 输出里叫能力项 C9。在没有它的系统上（内核没有编译 `nft_fib_ipv4`，或某些无特权容器），固定方式仍然可以工作，但加载的是不带检查的入口规则：名单里的地址不管在不在本机都会被映射，内部客户端和本机发往这类地址映射端口的流量会被改送到后端。安装前检查、`reload`、`start` 和 `loha doctor` 都会明确告警，并给出启用办法：`sudo modprobe nft_fib_ipv4` 后再 `sudo loha reload`（加载器每次都重新检测，不需要改配置）；要开机自动加载，在 `/etc/modules-load.d/nft_fib_ipv4.conf` 里写一行 `nft_fib_ipv4`；`modprobe` 报找不到模块，说明这个内核编译时没有包含它；在容器里要到宿主机上加载。

**开机时不等监听地址就绪。** 监听地址可能由 DHCP 或别的网络服务稍后才加上。加载器不等它：照常加载整张表（包括保护规则），服务进入 active；地址一出现在本机上，它的映射就开始转发，不需要 reload。在此之前，`journalctl -u loha`、`loha reload`、`loha start` 都会给出“LISTEN_IPS 中的地址尚未出现在本机上”的告警，JSON 输出在 `missing_listen_ips` 里列出这些地址，同步状态不受影响。地址一直不出现（例如 `LISTEN_IPS` 写错了）时只有这些告警，应改正配置。启用了默认出口 SNAT 而 `DEFAULT_SNAT_IP` 还不在接口上时，内部网络发往外部的流量在它出现之前收不到回包。启动失败不会自动重试，排除原因后运行 `sudo loha start`。

**IPv4 转发只在规则核验之后开启。** LOHA 从不把 `net.ipv4.ip_forward` 写进 sysctl 文件；如果写了，下次开机时转发会在规则加载之前就打开，中间有一段没有保护的时间。加载器只在整张表加载完成、读回结果符合预期之后，才在运行中的内核里执行 `sysctl -w net.ipv4.ip_forward=1`。启动失败之后，转发保持原样。因此在没有其他软件开启转发的主机上，LOHA 是全部 IPv4 转发的闸门：连内部网段之间的路由，也要等 LOHA 启动之后才通。其他软件自己开启的转发（Docker、VPN、systemd-networkd 的 `IPForward=`）不受 LOHA 控制。

> [!CAUTION]
> 反过来，`loha stop` 删除规则表，却**不**关闭转发——主机上的其他软件可能依赖它，LOHA 无法知道。这带来一个需要你自己处理的风险：停止之后（卸载之后也一样），转发仍开着，而 LOHA 的保护已经撤掉，见[停止 LOHA 后由主机防火墙兜底](#停止-loha-后由主机防火墙兜底)。

### 应用变更

所有修改命令都只写 `/etc/loha` 下的文件。让它们生效的是：

```bash
sudo loha reload
```

它的语义是：

- 要求 `loha.service` 已经是 active；`reload` 不会替你启动服务。服务已停止或启动失败时，改用 `sudo loha start`。
- 走 `systemctl reload` 的路径，由加载器对已保存的期望状态做一次完整协调。CLI 自己不碰内核。

一次协调依次做这些事：

1. 读取两份文件，解析并检查能否配合。
2. 同步 LOHA 管理的内核调优（rp_filter、conntrack）并回读核验。只加载有变化的部分，不会把其他软件的 sysctl 设置重新应用一遍；只有删除自己的 sysctl 文件时才执行全局的 `sysctl -e --system`，见[高级 NAT](#高级-nat)。
3. 渲染整张表，和“删除旧表”放进同一个 nftables 事务提交。nftables 拒绝新表时，原来的表原样保留，转发照旧。
4. 把内核里的表读回来，与预期比较结构：表、各条链及其属性、每个集合和映射表的类型与元素、每条链的规则条数。
5. 开启 `net.ipv4.ip_forward`，回读由 LOHA 管理的内核参数。
6. 在 `/run/loha` 里记下这次加载的内容摘要。

全部通过，运行态才是 `synced`，命令才返回成功。任何一步失败，已保存的配置仍是期望状态，运行态为 `unsynced`，命令以退出码 5 失败；修好原因后重试即可。此后 LOHA 的表一旦被别的程序改动或删除，状态查询会发现它不再是当时记下的那一份，运行态变为 `unsynced`，直到下一次 reload 重建整张表。除了这份记录，LOHA 不保存任何“上次成功”的缓存：每次状态查询都按已保存的文件和实时系统重新判断。各种原因的含义见[运行态未同步时这样看](#运行态未同步时这样看)。

两个要记住的后果：

- **每次 reload 都清零 LOHA 规则的计数器**，因为整张表是重建的。
- **已建立的连接在 reload 后继续转发**，包括按刚删除的映射建立的连接。reload 和 stop 都不清空内核的 conntrack 表，删除映射不等于立即撤销已有连接。

**在 reload 时一并切断连接**

```bash
sudo loha reload --drop-connections
```

它删除“旧规则转发、新规则不再转发”的已有连接：这次 reload 删除或改写的每条映射上的连接，以及发往从 `LISTEN_IPS` 中去掉的地址的连接。只有监听地址、协议、端口和后端地址、端口都属于这样一条映射的连接才会被删除，所以保留下来的映射上的连接不受影响，也不会清空整张 conntrack 表。它直接使用内核的 conntrack netlink 接口，不需要安装 `conntrack` 命令行工具。

对 TCP，删除在两个方向上都生效：后端之后再发出的包不会被当作出口方向的新连接重新接回客户端（见[默认保护哪些网络](#默认保护哪些网络)中始终丢弃的最后一类包）。UDP 有一项限制，见下文。

执行顺序和失败时的行为：

- 应用任何改动之前，先确认 conntrack netlink 可用。不可用时以退出码 8 失败（错误码 `conntrack_unavailable`），规则不变。
- 新规则生效后删除匹配的连接，再读一遍确认，最多重复三轮。仍有残留或内核拒绝删除时，新规则保持生效，以退出码 8 失败（错误码 `connections_not_dropped`），并列出残留的部分。
- 成功时输出删除了多少条连接。删除了什么也会写入 `journalctl -u loha`。
- 同一时间只能有一个 `--drop-connections`，另一个会以退出码 4 退出。命令开始之后、reload 执行之前，如果另一条命令保存了配置或规则，这次不删除任何连接，同样以退出码 4 提示重新执行。

动态监听方式下映射不绑定地址，行为相应不同：保持 `dynamic` 时删除或改写映射，删除它在所有地址上的连接；映射不变、从固定地址切到 `dynamic`，不删除任何连接；从 `dynamic` 切到固定地址，删除发往不在新 `LISTEN_IPS` 中的地址的连接。

改写或删除**单向 UDP** 流量的映射时尤其建议带上它。收不到回包的发送方只要持续发送，旧的 conntrack 条目就一直不过期，这些包会一直按旧的转换处理，直到条目被删除。

**UDP 的限制**：删除之后，如果后端继续向客户端发包，而本机为内部客户端做出口 NAT（默认出口 SNAT `ENABLE_EGRESS_SNAT=on`，或其他软件设置的 masquerade、SNAT），这些包会作为一条出口方向的新流重新建立 conntrack 条目。出口 NAT 的地址就是监听地址、后端端口又等于外部端口时，这条流正好对上客户端原来的流，客户端之后发来的包又会被转回后端。只由客户端发送的 UDP 不受影响。要断开这类双向 UDP 流，先让后端停止向该客户端发送（例如停掉这项服务），再用 `reload --drop-connections` 删除映射。已经重新建立的条目可以用 `conntrack` 命令行工具删除：`sudo conntrack -D -p udp -s <后端地址> --sport <后端端口>`。

**临时停用**

```bash
sudo loha stop
```

把 LOHA 的表从内核里撤掉，磁盘上的配置和规则原样保留。停止即撤防，而转发仍开着，`loha stop` 会就此打印警告。干净停止之后重复执行是无害的；单元不存在、停止失败，或服务已经 inactive 却仍遗留着 LOHA 的表时，命令会明确报错，而不是伪装成成功。停止之后运行态是 `unsynced`（原因 `apply_unrecorded`）；重启主机清空 `/run`，效果相同。

**恢复运行**

```bash
sudo loha start
```

按保存的期望状态重新加载。它是普通的 `systemctl start`：服务已经 active 时不做任何改变，那种情况下要重建请用 `reload`。

## 5 运行要求与当前边界

**已验证的最低版本**

| 组件 | 版本 | 说明 |
| --- | --- | --- |
| Linux 内核 | 6.1+ | |
| systemd | 252+ | |
| Python | 3.11+ | 只用标准库（依赖其中的 `tomllib`），没有第三方依赖 |
| nftables | 1.0.6+ | 推荐 1.0.7+：nft 支持 `destroy table` 时，LOHA 用它来替换旧表，否则走兼容路径 `delete table` |

这是 LOHA 实际验证过的最低版本。签名发布的 Debian 包面向 Debian 12、13（含 Proxmox VE 8、9）。项目记录的 0.8.0 发布前的验收环境如下。验收内容包括从源码归档安装、重复安装、配置、服务启停、`loha doctor`、卸载并检查残留、重新安装；表中注明的环境还包括 Debian 包的安装、包版本之间的升级、删除、重装与 purge，以及已有一种安装方式时拒绝另一种：

| 验收范围 | 发行版 | 内核 | nftables | Python | systemd |
| --- | --- | --- | --- | --- | --- |
| 源码归档与 Debian 包 | Proxmox VE 9.2（Debian 13 底座） | 7.0.14-30-pve | 1.1.3 | 3.13.5 | 257 |
| 源码归档与 Debian 包 | Debian 12 | 6.1.0-56-cloud-amd64 | 1.0.6 | 3.11.2 | 252 |
| 源码归档 | Debian 13 | 6.12.57+deb13-amd64 | 1.1.3 | 3.13.5 | 257 |
| 源码归档 | Debian 12 | 6.1.0-54-cloud-amd64 | 1.0.6 | 3.11.2 | 252 |

这份清单只记录事实：列入是因为实际测过。表外的发行版和版本（例如 Ubuntu）没有对应的安装包，可以从源码安装，按能力支持：下面的能力探测通过即可运行。

**看能力，不看版本号。** 一个系统能不能运行 LOHA，取决于内核和 `nft` 实际具备的能力。安装器（以及 `loha setup`）在写入任何文件之前，先用一个临时名字（`loha_probe_` 开头）加载完整的 LOHA 规则表，读回后删除；这张表的钩子走不到其中任何规则，不影响流量，也不会碰到正在使用的 LOHA 表。探测失败时拒绝安装，并指出缺少的能力项（代号含义见[能力代号](#能力代号)）。探测通过而版本低于上表时照常安装，并提示“未经验证”；`loha doctor` 也会报告低于已验证版本的组件。只有 `fib` 匹配（C9）例外：固定监听方式缺它只告警不拒绝，动态监听方式离不开它，在选用时探测。

**运行时依赖**：`python3`、`nft`、`ip`、`sysctl`、`systemctl`；本机监听冲突检查还会用到 `ss`（属于 iproute2）。Debian 包声明的依赖是 `python3 (>= 3.11)`、`nftables`、`iproute2`、`procps`、`systemd`。

安装器、安装后的入口脚本和提权安装步骤都把 `PATH` 设为 `/usr/sbin:/usr/bin:/sbin:/bin`，LOHA 只在这些目录里找上述工具。只装在 `/usr/local` 下的 `python3`、`nft` 不会被使用：否则 `/usr/local` 一旦可被某个组写入，该组的成员就能以 root 身份运行代码。

**管理面只允许 root。** `loha`、`loha-install` 和 `loha-loader` 的所有管理操作都要求 root，并在读取任何管理状态之前拒绝非 root 用户；只有帮助输出和 `loha version` 例外。

> [!CAUTION]
> 不要通过宽泛的 sudo 规则把这些入口委派给日常账号——菜单里的编辑功能会以 root 身份启动编辑器，能运行 `sudo loha` 就等于拥有 root。

**当前支持的边界**

- 只处理 IPv4，只转发 TCP 和 UDP。
- 以 `systemd` 工作流为前提。
- 一个外部接口，加上该接口上的一个或多个监听地址；`DEFAULT_SNAT_IP` 是显式的主值，不靠“列表第一项”隐式猜测。可以概括为“单外部接口 + 多监听地址”，它不是完整的多外部接口模型。
- 后端必须是 IPv4 地址，不能是域名，也不能是回环地址。
- 端口范围展开后的映射总数不超过 65,535 条。
- 配置固定放在 `/etc/loha`。

**当前不承诺的能力**

- 完整的防火墙发行版，或完整替代宿主机现有的防火墙体系。
- 多节点集中式策略系统。
- 多外部接口、“从哪个 WAN 进就从哪个 WAN 回”的对称回程、多 WAN 高可用或负载均衡。
- 复杂的策略路由编排。
- 非 `systemd` 主机上的工作流。

如果你的场景核心就是这些能力，LOHA 不应该被当成主角。

## 6 安装 卸载 升级

LOHA 有两种安装方式，一台主机只能用其中一种：在 Debian 12、13（含 Proxmox VE 8、9）上安装签名的 Debian 包；其他系统，或者想从源码安装时，从签名的 Git tag 安装。两条路径最后都由 `loha setup` 的同一组步骤完成配置。

### 发布如何验证

每个 LOHA 发布都在两个相互独立的地方公布：官方网站 `https://loha.zaixian.com/verify/`，以及托管仓库与发布的官方平台。目前官方平台只有 GitHub。官网或平台都可能被攻破，但不大可能同时被攻破，所以你运行或安装的一切都必须在两处一致：下载器、最新版本号、发布密钥、作废清单和包的 SHA-256。只有一处被改时，两处对不上，什么都不会运行。官网不是“唯一可信的来源”，而是用来与平台互相印证的第二个渠道。

- **核对两个地址。** 运行入口命令前，确认第一个地址是官方网站，第二个是你用 `--platform` 指定的平台。复制来的命令如果两个地址都指向攻击者，比对就发现不了；这是比对本身挡不住的改动。
- **只下载与校验。** 下载器 [`release/verify/get.txt`](release/verify/get.txt) 以普通用户运行，拒绝以 root 运行，不安装任何东西，也不调用 `sudo`；已校验的包由你自己用 `sudo apt install` 安装。从校验到安装之间，包放在你的账号可写的目录里，以你的账号运行的程序可以替换它。LOHA 接受这一空档：能做到这一点的程序，通常也能截获你的 `sudo` 密码或改掉你的 `PATH`。
- **已安装的密钥。** Debian 包把发布密钥装到 `/usr/share/loha-port-forwarder/keys`，源码安装放在 `/usr/local/share/loha/keys`。升级时用这些已安装的密钥校验，所以同一台主机上每个管理员得到相同的结果。下载器和 tag 验证命令只在“只有 root 能控制其路径”时才信任它们：从 `/` 往下，每一级都不是符号链接，都归 root 所有且组和其他用户不可写；只有 `/tmp` 这样的粘滞目录可以经过。
- **新密钥。** 已安装的密钥里没有为某个版本签名的那个身份时，下载器从官网和平台上该版本的 tag 各取一份新密钥，两份必须一致，然后打印它的身份和指纹，以非零状态退出。把这个指纹与官网公布的核对，再带 `--accept-key 指纹` 重新运行。
- **作废。** 下载器读三份作废清单：随 LOHA 安装的、官网当前的 `keys/revoked.txt`、平台默认分支上的 `release/keys/revoked`。任何一份列出了签名身份，就拒绝。读默认分支而不是 tag，是因为旧 tag 不可能列出它之后才作废的密钥。
- **摘要不依赖密钥。** 包的 SHA-256 必须等于官网该版本 `SHA256SUMS.txt` 里列出的值。被盗的密钥可以签出一个恶意的包，但官网的清单里没有它的摘要，下载器仍会拒绝。

下载器依次做的事：确定版本（官网与平台的最新版本号必须相同）；确定发布密钥并核对指纹；查作废清单；从平台的发布页下载 `.deb` 和 `.deb.sig`，验证签名，确认它确实是该版本的 `loha-port-forwarder`；与官网的摘要比对。包与 tag 用同一把发布密钥签名，但包的签名在专用的命名空间 `loha-release-deb` 里，tag 的签名不能冒充包的签名，反之亦然。

什么才算正式发布、密钥轮换与作废的处理流程，以及完整的信任模型，见[发布信任与源码构建](./docs/release-trust_zh_CN.md)，其中[密钥轮换与事件处理](./docs/release-trust_zh_CN.md#密钥轮换与事件处理)一节说明换密钥和密钥泄露时会发生什么。

### 从 Debian 包安装

以**普通用户**运行。从官网和平台各取一份下载器，两份相同才运行：

```bash
curl -fsSL --proto '=https' https://loha.zaixian.com/verify/get.txt -o site.txt
curl -fsSL --proto '=https' https://raw.githubusercontent.com/zaixiancom/loha-port-forwarder/main/release/verify/get.txt -o repo.txt
if cmp site.txt repo.txt >/dev/null; then sh site.txt --platform github; else echo "ERROR: site.txt and repo.txt differ or cannot be compared; run neither, and try again later" >&2; false; fi
```

两份不一致，或任一份缺失、不可读时，第三行打印 `ERROR: site.txt and repo.txt differ or cannot be compared; run neither, and try again later`（文件读不了时，前面还有 `cmp` 自己的报错），以状态 1 退出，两份都不运行：不要继续，稍后重试。成功时它打印已校验的文件，然后是安装与配置的两条命令：

```bash
sudo apt install ./loha-port-forwarder-<版本>/loha-port-forwarder_<版本>_all.deb
sudo loha setup
```

下载器的选项：

| 选项 | 含义 |
| --- | --- |
| `--platform NAME` | 必填，从哪个平台下载。目前只有 `github` |
| `--version X.Y.Z` | 选择最新版以外的版本 |
| `--dir DIRECTORY` | 下载目录，默认是当前目录下的 `loha-port-forwarder-<版本>`。默认目录已存在时下载器会停下，这时用它另指定一个 |
| `--accept-key FINGERPRINT` | 确认一把本机还没有的发布密钥，见上一节 |

几个会遇到的情况：

- **缺工具。** 下载器需要 `curl`、OpenSSH 的 `ssh-keygen`（8.1 或更新）、`dpkg-deb`、`sha256sum` 和 `cmp`。下载任何东西之前它逐一检查，缺哪个就打印安装它的命令并退出，从不自行提权。
- **两边版本号不同。** 新版本到达平台与到达官网之间的几分钟里会这样，下载器提示 `a new release may be being published: retry in about 10 minutes, or name a version with --version`。其他任何不一致都按检查失败停下。
- **apt 的一条提示。** 包所在路径上有对其他用户关闭的目录时（例如权限为 0700 的家目录），apt 会提示 `Download is performed unsandboxed as root ...`。它无害：apt 随后以 root 读取这个本地文件，而包已经校验过。
- **依赖。** 缺少的依赖由 apt 一并安装：`python3`（3.11 或更新）、`nftables`、`iproute2`、`procps` 和 `systemd`。

安装包的过程从不提问，也从不配置、启用或启动服务。服务没有运行时它打印：

```text
LOHA is not running. Run 'sudo loha setup' to configure and start it, or 'sudo systemctl start loha' if it is already configured.
```

接下来运行 `sudo loha setup`（见[用 loha setup 重新配置](#用-loha-setup-重新配置)），它写入 `/etc/loha`、drop-in 和调优文件，并启用、启动服务。

主机上已有源码安装时，包在解包任何文件之前就拒绝安装，主机保持原样，提示 `LOHA is already installed from source (PATH exists)`；处理办法见[在 Debian 包与源码安装之间切换](#在-debian-包与源码安装之间切换)。单独存在的 `/etc/systemd/system/loha.service`（例如 `systemctl edit --full loha.service` 生成的副本）会遮住包的单元，也会被拒绝：删掉它，本地修改改用 `systemctl edit loha.service`，那样生成的是 drop-in。用 `systemctl mask` 屏蔽的单元不会被拒绝，并保持屏蔽。

> [!CAUTION]
> **安全要求不高时。** 只在实验或其他非敏感环境里试用，并且愿意完全信任所用平台的账号安全时，可以从平台的发布页下载包，直接 `sudo apt install ./loha-port-forwarder_<版本>_all.deb`。包的安装脚本和 LOHA 本身都以 root 运行，跳过验证，平台账号被盗时就没有任何东西能替你挡住。生产主机和公网入口主机请用上面的下载器。源码路径没有这样的捷径。

### 升级与删除 Debian 包

**升级或重装**：用同样的入口命令再运行一遍下载器，然后安装它校验过的包。升级不动 `/etc/loha`、锁目录、内核调优文件、drop-in 和 nftables 表。服务正在运行时，升级随后执行一次 `systemctl reload loha.service`，在一个 nftables 事务里把新程序应用到已保存的配置上，整个过程转发不中断。这次 reload 失败时，之前加载的规则继续生效，升级照常完成，并打印警告，提示运行 `sudo loha doctor` 查看原因。服务没有运行时它保持停止。要回到旧版本，用 `--version` 校验那个版本的包，再用同样的方式安装。

**删除包但保留配置**：

```bash
sudo apt remove loha-port-forwarder
```

在 dpkg 删除任何文件之前，先运行 LOHA 自己的卸载（与源码安装的 `loha-install --uninstall --non-interactive` 相同）：停止并禁用服务，删除 nftables 表、内核调优文件、drop-in 和 `/run/loha`，保留 `loha.conf`、`rules.conf` 和 `history/`，并打印卸载摘要。然后 dpkg 删除程序文件和单元。再次安装这个包会沿用 `/etc/loha`，运行 `sudo loha setup` 启动。

**删除包，并删除配置、规则、历史和锁目录**：

```bash
sudo apt purge loha-port-forwarder
```

purge 先做删除的全部步骤，再删除 `/etc/loha` 和 `/etc/.loha-locks`，不在主机上留下任何 LOHA 的东西（存在源码安装时例外，见下一节）。

**删除失败时**：LOHA 的卸载失败，apt 会报告卸载的错误，随后是 `the LOHA uninstall failed, so the package stays installed.`，包的所有文件都留在原处。按[卸载与升级](#卸载与升级)里的说明修好报告的问题，再运行同一条 `apt` 命令。卸载本身无法运行时（例如程序文件已损坏），把下载器校验过的包用 `sudo apt install --reinstall` 重新安装一遍，恢复包的文件，然后再删除。没有运行 systemd 的环境里（例如不带 systemd 的容器），卸载无法确认服务已经停止，`apt remove` 和 `apt purge` 同样会被拒绝。

### 在 Debian 包与源码安装之间切换

两种安装各有一份 `loha.service`，`/etc/systemd/system` 里的那份会遮住另一份，所以不能并存。安装器和包都会检查并拒绝。切换时先卸载旧的、保留数据，再安装新的。

**从源码安装换成 Debian 包**：运行 `sudo loha-install --uninstall --non-interactive`，不带 `--purge`，以保留 `/etc/loha`。然后安装包，再运行 `sudo loha setup`，它从已保存的 `loha.conf` 和 `rules.conf` 开始。如果包仍因源码安装留下的某个文件而拒绝安装，确认 LOHA 的服务已停止、规则表已不存在之后，手工删除那个文件。包检查的路径是 `/usr/local/lib/loha-port-forwarder`、`/usr/local/bin/loha-install`、`/usr/local/bin/loha`、`/usr/local/libexec/loha/loader.sh` 和 `/etc/systemd/system/loha.service`，符号链接也算。

**从 Debian 包换成源码安装**：运行 `sudo apt remove loha-port-forwarder`（不是 `purge`），然后按[交互安装](#交互安装)从签名 tag 安装，安装器会沿用 `/etc/loha`。只要包的单元 `/usr/lib/systemd/system/loha.service` 或程序目录 `/usr/lib/loha-port-forwarder` 还在，源码安装器的预检就以“已有另一种方式安装的 LOHA”失败，不做任何改动。

之后再对那个包执行 `apt purge` 时，只要源码安装的文件还在，`/etc/loha` 和 `/etc/.loha-locks` 就会被保留——源码安装还在用它们——purge 本身仍然成功。要连同源码安装一起删除配置和锁目录，运行 `sudo loha-install --uninstall --purge`，见[卸载](#卸载)。

### 交互安装

这是第二条路径：从签名的 Git tag 安装，用于 Debian 12、13 以外的系统，或者从源码安装。没有 wheel，也不在软件包索引上发布；这条路径没有跳过验证的捷径。

它分两段：先以普通账号验证 tag 并导出它的源码归档；再由 root 把归档复制进 root 自有的临时目录，复核摘要后从那里安装。root 从不执行 clone：git 在能够验签之前就要接收并解析攻击者可控的数据，历史上出现过 clone 时执行代码的漏洞（如 CVE-2024-32002、CVE-2018-11235）。以普通用户运行时，这类漏洞的后果止于该账号，root 只接触已经与签名对上的字节。

#### 第一段：以普通用户验证 tag

1. 克隆公开仓库。已有克隆时改为运行 `git -C "$SOURCE_REPO" fetch --tags origin`：

   ```bash
   git clone https://github.com/zaixiancom/loha-port-forwarder.git
   ```

2. 验证命令是克隆里的文件 [`release/verify/verify-tag.txt`](release/verify/verify-tag.txt)。官网为每个版本刊登同一份文件：`https://loha.zaixian.com/verify/v<版本>/verify-tag.txt`。运行前把两份逐字节比对（例如把官网的副本存成文件后运行 `cmp` 或 `diff`），不一致就停下，两份都不要运行。攻破平台的人可以连同发布一起改掉手册和克隆里的文件，却不能同时改掉官网上的那份。

   同时保存官网的 `v<版本>/root-install.txt`；第二段用同样的办法把它与克隆里的 [`release/verify/root-install.txt`](release/verify/root-install.txt) 比对。两份副本都存到只有你的账号能写的目录里，例如运行命令时所在的目录：

   ```bash
   curl -fsSL --proto '=https' https://loha.zaixian.com/verify/v<版本>/verify-tag.txt -o verify-tag.site.txt
   curl -fsSL --proto '=https' https://loha.zaixian.com/verify/v<版本>/root-install.txt -o root-install.site.txt
   ```

3. 设置这段命令开头的变量。路径可以相对于粘贴命令时所在的目录。

   | 变量 | 填什么 |
   | --- | --- |
   | `SOURCE_REPO` | 克隆目录的绝对路径。请用你的账号自己拥有的克隆 |
   | `ALLOWED_SIGNERS`、`FINGERPRINT` | 留空时取自随 LOHA 安装的发布密钥，与下载器读的是同一份。主机上还没有 LOHA 时，从官网的 `keys/` 目录保存 `loha-release-2026.allowed_signers.txt` 和 `loha-release-2026.fingerprint.txt`，确认它们与克隆里的 `release/keys/loha-release-2026.allowed_signers`、`release/keys/loha-release-2026.fingerprint` 逐字节相同，再把这两个变量设为这两个文件。`FINGERPRINT` 也可以直接写指纹本身 |
   | `REVOKED`（必填） | 保存为文件的官网当前 `keys/revoked.txt`。写 `installed` 则改用随 LOHA 安装的清单，但它只与已安装的版本一样新，会漏掉此后作废的密钥。无论哪种，这段命令还会读克隆里 `origin/main` 上的 `release/keys/revoked` |
   | `SHA256SUMS`（必填） | 保存为文件的官网 `v<版本>/SHA256SUMS.txt`。归档的 SHA-256 必须等于其中 `loha-port-forwarder-<版本>.tar` 那一行 |

   开头的版本号变量 `LOHA_VERSION` 随发布写定，不要改。

4. 把整段命令粘贴到这个普通账号的 shell 里运行，并且**在同一个 shell 里**接着做第二段。这段命令只读本地文件和克隆，不调用 `sudo`，除归档外不留下任何文件，归档在 shell 退出时删除。它不在你的 shell 里设置信号 trap，所以 Ctrl-C 只会中止正在运行的检查，不会关掉 shell。

这段命令在单独的 `sh -eu` 里依次做六项检查，遇到第一个失败就停止；全部通过才输出归档的 SHA-256。文件里带编号的注释与下面对应：

1. 拒绝以 root 运行。git 运行时禁用替换引用（`refs/replace/`），不读系统与全局配置，所以取回的 ref 和 `tar.umask` 之类的设置都不能改变读到和归档的内容。
2. `allowed_signers` 文件恰好一行，写的是发布身份 `loha-release-2026` 和一把 Ed25519 密钥；`REVOKED` 和 `origin/main` 上的清单都没有列出这个身份；密钥的指纹与 `FINGERPRINT` 相等。
3. `refs/tags/v<版本>` 是附注 tag，对象是纯 ASCII 文本，并以恰好一个 SSH 签名块结尾。
4. `ssh-keygen -Y verify` 按这一把密钥、在 `git` 命名空间里，验证签名覆盖了签名块之前的全部字节。
5. 已签名的头部第一行是完整的提交 ID，第二行是 `type commit`，第三行是这个版本的 tag 名，所以另一个版本的合法签名 tag 不能顶替你固定的版本。提交取自这些已验证的字节，而不是 ref。
6. 该提交的树里没有 `.gitattributes` 文件（`export-subst` 之类的属性会把本地 ref 的名字写进归档）。随后用 `git archive` 写出归档，按 `SHA256SUMS` 核对它的 SHA-256，再输出这个摘要。

成功后，`ARCHIVE_PATH` 是归档的路径，`EXPECTED_SHA256` 是它的摘要。想再多一层核对，可以在这时按[可选：核对源码树摘要](./docs/release-trust_zh_CN.md#可选核对源码树摘要)复算 tag 消息里记录的源码树摘要。任何一项检查失败，都会输出 `ERROR:` 和原因，不写出归档，`EXPECTED_SHA256` 为空——这时必须停下。报 `the SHA-256 of the source archive is not the one the official website lists` 时，先确认克隆没有被改动、克隆的设置（例如 `tar.umask`、`.git/info/attributes`）没有改变 `git archive` 写出的内容；仍然不符就不要安装，改用下载器安装 Debian 包，或者报告问题。不要跳过这项比对。

#### 第二段：提权安装

验证成功后，通过克隆里 [`release/verify/root-install.txt`](release/verify/root-install.txt) 这个明确的提权边界安装。它先确认归档路径是普通文件而不是符号链接，再把它的至多 64 MiB 复制到 root 自有的临时目录，复制时不跟随链接、不等待管道，所以检查之后被替换掉的路径既不能让 root 一直等待，也不能写满 `/tmp`；然后按提权前得到的摘要复核复制后的字节，解压，在临时目录里运行安装器；无论成功、失败还是收到信号，都会删除这个临时目录。没有摘要时它拒绝开始，所以即使上一段失败后 shell 没有停下，它也会停止。

先在同一个 shell 里把 `ROOT_INSTALL_SITE` 设为第一段保存的官网副本；下面这段只在两份完全相同时，才把克隆里的副本载入 `ROOT_INSTALL`。输出 `ERROR:` 时停下，两份都不要运行。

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

再以 root 运行载入的内容：

```bash
sudo sh -eu -c "${ROOT_INSTALL:?not loaded; compare root-install.txt with the website copy first}" loha-root-install "$ARCHIVE_PATH" "$EXPECTED_SHA256"
```

root 运行的是 `ROOT_INSTALL` 里的文本，经命令行交给它，root 自己从不打开这个文件。克隆和保存的副本一直可以被你的账号改写，以该账号运行的进程可以在比对与运行之间换掉其中任何一个文件；已经载入 shell 的文本不会再变，而且正是比对过的那一份，每个文件只读一次。比对失败或某份副本读不出来时，`ROOT_INSTALL` 里只有一条输出上面的报错并以状态 1 退出的命令；根本没有运行上面那段时，命令行在 `sudo` 启动之前就以 `ROOT_INSTALL: not loaded` 停下。无论哪种情况，即使 shell 没有停下，root 也什么都不安装。比对不区分末尾的换行，它们不改变 shell 运行的内容。

这个流程需要 `git`、OpenSSH 的 `ssh-keygen`（8.1 或更新，用于验证 SSH 签名）、`sha256sum`、GNU coreutils 的 `dd`、GNU `tar` 和 Python 3.11+。tag 上的离线签名就是发布授权；提权后的摘要复核防止的是同一路径下的文件被替换后悄悄越过权限边界——只有校验和并不能证明来源。克隆或 fetch 之后，两段都不再联网。

> [!CAUTION]
> 不要在你的克隆目录里直接以 root 运行 `./install.sh` 或 `src/loha/startup.py`。从验证到安装之间，克隆目录一直可以被你的账号改写，root 实际执行的字节就不一定是你验证过的那一份；安装器发现安装来源里有其他用户能改动的文件或目录时，也会直接拒绝，输出“拒绝从 ... 安装”并说明未做任何更改。`install.sh` 用于开发，以及在 root 自有的临时目录里使用。

在提权步骤完成之前，让 `ARCHIVE_PATH`、`EXPECTED_SHA256` 和 `ROOT_INSTALL` 留在同一个 shell 里，不要在验证与安装之间换用别的 tag。

#### 安装器的过程

安装器先核对安装来源和主机，然后在做任何更改之前问完所有问题，所以在任何一步取消，主机都保持原样。之后它才在控制锁内安装程序文件，再按 `loha setup` 的同一组步骤应用配置。

1. 选择语言。
2. 预检：root、Python 版本、所需命令、要复制的源文件是否齐全、能力探测、systemd。有失败项就中止。
3. 起始配置：`/etc/loha/loha.conf` 已存在时，可以选择沿用它，或者从推荐默认值开始。
4. 网络拓扑：外部接口；它的地址是固定还是动态；监听地址和主外部 IP（仅固定方式）；内部接口；内部网络；动态方式下要排除在回流之外的网段。
5. 对外暴露与保护：保护范围、回流 NAT。
6. 默认出口 NAT。
7. 高级设置：使用推荐值，或手动调整 WAN-to-WAN、TCP MSS、规则计数器、严格内部源地址校验、`RP_FILTER_MODE` 和 `CONNTRACK_MODE`。
8. 安装总览：确认后才开始写入。

安装完成后，建议立刻做最基本的验证：

```bash
sudo loha config show
sudo loha doctor
sudo loha list
sudo nft list table ip loha_port_forwarder
```

### 非交互安装与演练

使用上文同一个已验证的 tag 和同一条提权命令，`ROOT_INSTALL` 也按同样的办法载入并比对，安装器的参数追加在 `"$EXPECTED_SHA256"` 之后。

已经准备好配置文件时：

```bash
sudo sh -eu -c "${ROOT_INSTALL:?not loaded; compare root-install.txt with the website copy first}" loha-root-install "$ARCHIVE_PATH" "$EXPECTED_SHA256" --non-interactive --config /root/loha.conf
```

只想看计划、不改系统：

```bash
sudo sh -eu -c "${ROOT_INSTALL:?not loaded; compare root-install.txt with the website copy first}" loha-root-install "$ARCHIVE_PATH" "$EXPECTED_SHA256" --non-interactive --dry-run
```

| 选项 | 含义 |
| --- | --- |
| `-y`、`--non-interactive` | 不提问。没有可交互终端时必须加 |
| `--config PATH` | 以这份 `loha.conf` 作为起始配置 |
| `--dry-run` | 打印完整的计划：每个要创建的目录、要写的文件、要执行的命令，不改动主机 |
| `--uninstall`、`--purge` | 卸载，见[卸载与升级](#卸载与升级) |

非交互安装时，起始配置按这个顺序只选一份，不做字段级合并：`--config` 指定的文件；`/etc/loha/loha.conf`；当前环境的探测结果。

**`--config` 文件的要求。** root 会按这份文件的内容安装，所以其他用户不能有办法修改或替换它：它必须是属于 root 的普通文件，组和其他用户不可写，不能是符号链接；从 `/` 到它所在目录的每一级都必须属于 root，且组和其他用户不可写，因此不能直接放在 `/tmp` 这类粘滞目录里。否则安装器在做任何更改之前就拒绝它。安装器也不会读取当前目录下的 `loha.conf`。

**内部接口探测不到时。** 全新的非交互安装里，只有“不是外部接口、并且带有 IPv4 地址”的接口才会被自动识别为内部接口。识别不到时安装器在写入任何文件之前停止，这时请在配置文件里明确给出：

```ini
LAN_IFS="eth1"
LAN_NETS="192.168.10.0/24"
```

这两个值必须描述你实际需要的内部拓扑；不要为了满足安装器而给接口临时加地址。

一个稳妥的非交互流程：

1. 把确定的值写进一个文件，再复制到 root 所有的位置，例如 `sudo install -o root -g root -m 600 loha.conf /root/loha.conf`。
2. 带上 `--config /root/loha.conf` 执行一次 `--dry-run`。
3. 确认计划无误后再正式安装。
4. 安装完成后执行 `loha doctor`。

> [!TIP]
> 第一次安装或重装之前先跑一遍 `--dry-run`，不改系统，却能提前暴露很多环境层面的问题。

### 用 loha setup 重新配置

`loha setup` 在已安装 LOHA 的主机上配置并启动 LOHA。安装器装好程序文件之后执行的就是这组步骤；装完 Debian 包之后的第一步也是它。以后想一次性修改核心配置并应用，或者应用一份准备好的文件，再运行它即可，不需要发布归档：

```bash
sudo loha setup
sudo loha setup --non-interactive --config /root/loha.conf
sudo loha setup --non-interactive --dry-run
```

选项的含义与安装器相同。`--dry-run` 照常提问，打印计划，不改动主机，连锁文件也不创建。`loha setup` 没有 JSON 形式。

一次运行依次经过：

1. 语言选择。
2. 主机预检：root、Python、所需命令、能力探测（`--dry-run` 时跳过）和 systemd。
3. 起始配置和向导，然后是配置总览：列出全部设置、各监听地址将开放的端口和需要注意的告警。可以确认应用、返回任意一部分修改，或者取消。
4. 探测主机上的防火墙服务，用来决定启动顺序，见[第 10 章](#10-与现有防火墙共存)。
5. 在控制锁内：配置历史开启且新配置与已保存的不同时，先为已保存的一对文件留快照；然后写入新的一对、内核调优文件和 drop-in。
6. 在锁外：`systemctl daemon-reload`、`enable`、`reload-or-restart`。
7. 再次在锁内核对：期间没有别的命令修改配置或卸载 LOHA，单元已启用，运行态与已保存的配置一致。

第 5 步之前不写任何东西，在提问、预检或探测处停止，主机都保持原样；取消时以状态 130 退出。成功时输出“LOHA 已配置并在运行。”。第 5、6、7 步失败时，输出错误和“配置未完成。再次运行 `loha setup` 即可完成。”，以状态 1 退出；再次运行会按目标状态写入，跳过已经符合的部分。

需要知道的几点：

- **已有的规则与新选的监听地址不相容时**（例如切到动态方式而规则里还有指定地址的规则），setup 在总览之前就报错。在终端上它回到网络拓扑部分重新询问；非交互时以状态 1 退出，什么都不写。
- **服务在运行时它 reload，没有运行时它 start，从不 restart。** `loha.service` 处于 active 时，`reload-or-restart` 执行单元的 `ExecReload`，在一个 nftables 事务里替换整张表：转发不中断，LOHA 的保护一直在。服务 inactive 或 failed 时则启动它。restart 会先删除规则表，新表加载之前转发开着而保护不在。reload 失败时，服务仍是 active，内核里是一整张表（之前的或新的），运行态为 `unsynced`；setup 输出 ``启动服务时执行 `systemctl reload-or-restart loha.service` 失败：<systemd 的消息>`` 并以状态 1 退出。先运行 `sudo loha doctor` 查看原因，再运行一次 `loha setup`。
- **它与 `loha config wizard` 问的是同一组问题。** 只想把修改保存到 `loha.conf`、稍后再 `reload` 时，用 `config wizard`；想一次配置并全部应用时，用 `setup`——它还会重写内核调优文件和 drop-in，因此会跟上主机防火墙的变化。
- LOHA 没有安装时（单元文件不存在），它不写任何配置，报告“LOHA 未安装”。

### 配置文件与安装结果

#### loha.conf 的格式

`/etc/loha/loha.conf` 是由 LOHA 负责读写的一份参数清单，不是给 shell 执行的脚本。每行一个键：

```ini
EXTERNAL_IFS="eth0"
LISTEN_IPS="203.0.113.10,203.0.113.11"
DEFAULT_SNAT_IP="203.0.113.10"
LAN_IFS="vmbr1"
LAN_NETS="192.168.10.0/24"
PROTECTION_MODE="both"
PROTECTED_NETS=""
```

格式要求很严，为的是让这份文件只有一种读法：

- 每行必须是 `KEY="VALUE"`，键大写，值用双引号。行首行尾不能有空格；`export KEY=...`、`KEY = "VALUE"` 这类 shell 风格的写法不被接受。
- 值里只允许 `\"` 和 `\\` 两种转义。不认识的键和重复的键都是错误，不会被悄悄忽略。
- 列表类的值用逗号分隔。网段列表里不能有互相重叠的网段；相邻的网段可以写。开关类的值写 `on` 或 `off`。
- LOHA 每次保存都按固定顺序重写整份文件，包含全部配置项。旧文件里的注释、原有排版都不会保留。

输入时可以用少量省事的写法：`EXTERNAL_IFS=auto`（取默认路由所在的接口；默认路由不止一个时无法解析，需要手工填写）和 `LISTEN_IPS=auto`（取外部接口当前的全局 IPv4 地址）。它们不会原样落盘——保存之前 LOHA 先把它们变成明确的最终值。`LISTEN_IPS=dynamic` 不是输入捷径：它选择动态监听方式，按原样保存。

修改配置的方式，从轻到重是：`sudo loha config set <KEY> <VALUE>` 改一项；`sudo loha config wizard` 按向导整体过一遍；`sudo loha setup` 重新配置全部内容，服务在运行时 reload，没有运行时 start。也可以手工编辑这份文件，但手工编辑不留快照、不受锁保护，写错了要到 reload 时才发现；编辑后建议执行一次 `sudo loha config normalize`，它完整校验、展开输入捷径，并把文件重写成规范格式。

#### 配置项一览

**网络拓扑**

| 键 | 默认值 | 说明 |
| --- | --- | --- |
| `EXTERNAL_IFS` | 必填 | 外部接口，只能有一个 |
| `LISTEN_IPS` | 必填 | 监听地址：逗号分隔的 IPv4 地址，或 `dynamic` |
| `DEFAULT_SNAT_IP` | 只有一个监听地址时取它 | 主外部 IP，用于默认出口 SNAT 和 WAN-to-WAN；必须在 `LISTEN_IPS` 中，有多个监听地址时必填。动态方式下为空 |
| `LAN_IFS` | 必填 | 内部接口，可以多个 |
| `LAN_NETS` | 必填 | 内部网络，IPv4 CIDR，可以多个 |
| `HAIRPIN_EXCLUDE_NETS` | 空 | 动态方式下不参与回流的网段，见[动态监听方式](#动态监听方式) |

接口名最长 15 个字符，以字母或数字开头，其后可以有字母、数字和 `_`、`.`、`:`、`-`；`all` 和 `default` 不能用作接口名。

**保护**

| 键 | 默认值 | 说明 |
| --- | --- | --- |
| `PROTECTION_MODE` | `both` | 保护模式：`backends`、`nets`、`both`、`all`，见[默认保护哪些网络](#默认保护哪些网络) |
| `PROTECTED_NETS` | 空 | 受保护网络。留空时取 `LAN_NETS` 的私网部分 |

**NAT 与转发**

| 键 | 默认值 | 说明 |
| --- | --- | --- |
| `ENABLE_HAIRPIN` | `on` | 回流 NAT |
| `ENABLE_EGRESS_SNAT` | `off` | 默认出口 SNAT |
| `EGRESS_NETS` | 空 | 做出口 SNAT 的网段。启用而留空时取 `LAN_NETS`；关闭时清空 |
| `ENABLE_WAN_TO_WAN` | `off` | WAN-to-WAN 转发 |
| `ENABLE_TCPMSS_CLAMP` | `off` | TCP MSS Clamp |
| `ENABLE_STRICT_LAN_VALIDATION` | `off` | 严格内部源地址校验 |
| `INTERNAL_IFS` | 空 | 执行校验的接口。启用而留空时取 `LAN_IFS`；关闭时清空 |
| `TRUSTED_INTERNAL_NETS` | 空 | 可信的来源网段。启用而留空时取 `LAN_NETS`；关闭时清空 |
| `COUNTER_MODE` | `minimal` | 规则计数器：`off`、`minimal`、`all` |

**内核调优**

| 键 | 默认值 | 说明 |
| --- | --- | --- |
| `RP_FILTER_MODE` | `system` | `system` 或 `loose_scoped` |
| `CONNTRACK_MODE` | `system` | `system`、`conservative`、`standard`、`high`、`custom` |
| `CONNTRACK_TARGET_MAX` | 空 | `custom` 模式下的连接数上限，1 到 1,048,576；其他模式下清空 |

**其他**

| 键 | 默认值 | 说明 |
| --- | --- | --- |
| `ENABLE_CONFIG_HISTORY` | `on` | 修改前自动留快照 |
| `ENABLE_UPDATE_CHECK` | `off` | 打开菜单时自动检查新版本 |
| `UPDATE_FALLBACK_URL` | 空 | 备用的更新元数据地址，必须以 `https://` 开头 |
| `LOCALE` | `en_US` | 界面语言，目前有 `en_US` 和 `zh_CN`。没有设置时依次参考环境变量 `LOHA_LANG`、`LC_ALL`、`LC_MESSAGES`、`LANG` |

`loha config get` 和 `loha config set` 的键名不区分大小写。

#### 文件位置

| 内容 | Debian 包 | 源码安装 |
| --- | --- | --- |
| `loha` 命令 | `/usr/bin/loha` | `/usr/local/bin/loha` |
| `loha-install` 命令 | 没有，安装与删除归 dpkg | `/usr/local/bin/loha-install` |
| 加载器 | `/usr/libexec/loha/loader.sh` | `/usr/local/libexec/loha/loader.sh` |
| 程序 | `/usr/lib/loha-port-forwarder/loha/` | `/usr/local/lib/loha-port-forwarder/loha/` |
| 语言文件 | `/usr/share/loha/locales/*.toml` | `/usr/local/share/loha/locales/*.toml` |
| 发布密钥 | `/usr/share/loha-port-forwarder/keys/` | `/usr/local/share/loha/keys/` |
| 服务单元 | `/usr/lib/systemd/system/loha.service` | `/etc/systemd/system/loha.service` |

两种安装共用的：

| 路径 | 内容 |
| --- | --- |
| `/etc/loha/loha.conf`、`/etc/loha/rules.conf` | 配置和规则 |
| `/etc/loha/history/` | 配置快照 |
| `/etc/loha/update_state.json` | 更新检查的缓存结果 |
| `/etc/.loha-locks/` | 锁文件 |
| `/run/loha/` | 运行时元数据，重启后清空 |
| `/etc/systemd/system/loha.service.d/host.conf` | 本机的启动顺序 drop-in |
| `/etc/sysctl.d/90-loha-forwarding.conf` | rp_filter 调优（仅 `loose_scoped` 模式） |
| `/etc/sysctl.d/90-loha-conntrack.conf`、`/etc/modprobe.d/loha-conntrack.conf` | conntrack 调优（非 `system` 模式） |

每条命令按自己程序目录所在的位置选择布局，从不取自选项或环境变量。`/run/loha/` 下的文件是 LOHA 自己维护的元数据——上次完整协调的记录、最近一次成功加载的规则副本 `loha_debug.nft`、菜单编辑 `rules.conf` 时使用的副本——不是第二套给你手工维护的配置入口，不要手工编辑。

#### LOHA 对文件和目录的两条规矩

**标记行。** LOHA 写到与主机共用的目录里的每个文件都带一行标记：源码安装的命令入口、加载器和单元文件，以及两种安装都有的 drop-in 和内核调优文件。Debian 包自己的文件属于 dpkg，LOHA 从不动它们。这一行是：

```text
# Managed by LOHA Port Forwarder: LOHA replaces and removes this file. Delete this line to keep LOHA from touching it.
```

只有文件的前两行之一与它完全相同时，LOHA 才替换或删除这个文件，所以它不会覆盖或删除不是它写的文件。想保留自己修改的版本，删掉这一行即可，此后 LOHA 拒绝替换或删除它，相关的命令会失败并提示把文件移走。

**路径规则。** 对安装来源、写入或删除的每个目录，LOHA 用同一条规则：从 `/` 起，路径上的每一级目录都必须属于 root，且组和其他用户不可写。`/tmp` 这类粘滞目录只能穿过，它的下一级目录必须已经存在并满足规则。不满足时这一操作被拒绝，输出“拒绝不安全的路径 ...”，指出是哪一级目录以及原因。在此之前已经执行的步骤不会撤回：安装中途被拒时，改好那个目录后重新运行同一条安装命令即可。

### 控制面一致性与并发修改

LOHA 的设计目标之一，是让控制面的写操作不依赖“刚好没撞车”。多个管理员、多个脚本可以同时调用它，结果要么一致，要么明确报告冲突。

- **两份文件当作一对。** `loha.conf` 和 `rules.conf` 是一组期望状态，总是一起校验。保存时先检查新的一对能否配合，再依次把两份文件改名到位。
- **一把锁串行化所有写操作。** `config set`、后端和端口规则的改动、菜单里的 `rules.conf` 编辑、回退、安装、卸载、reload，都走同一把独占锁。已有别的改动在进行时，后来的命令最多等 10 秒，然后以状态 4 明确报告锁冲突，而不是把两次写入悄悄交错在一起。
- **先读后写的操作会核对文件有没有变。** 配置向导、菜单编辑、`config normalize`、`setup`、安装器，都是先读、让你做决定、再写。写入时文件如果已不是当初读到的样子，这次写入被拒绝，保留对方的修改，提示重新运行：配置向导与 `config normalize` 与锁冲突一样以状态 4 退出；菜单编辑报 `错误 [lock_conflict]`，保留编辑过的副本并回到菜单；`setup` 与安装器以状态 1 退出。
- **锁随进程退出而释放。** 命令被杀掉或主机断电，都不会阻塞下一条命令。
- **每个外部命令都有时间上限。** `nft`、`sysctl`、`ip`、`ss` 以及 `systemctl` 的查询，上限是 30 秒，状态查询里的每项观察是 10 秒。到达上限仍在运行的命令会被杀掉，按失败处理，报错为 `<command> timed out after 30 seconds and was killed`；LOHA 不把超时当作结果，例如能力探测超时会让命令失败，而不是报告“缺少能力”。等待 systemd 运行加载器的那一步（start、stop、reload，以及 setup 的 reload-or-restart）由服务单元自己限制：start 和 reload 是 30 分钟，stop 是 90 秒，正常情况下只需要几秒。
- **nftables 表不会只载入一部分。** 加载被中断或超时，内核里要么是旧规则，要么是新规则；在一次协调完整结束之前，运行态是 `unsynced`。
- **reload 期间保存的修改**，由这次 reload 或下一次 reload 应用；状态查询会如实反映保存的与加载的是否一致。

两个需要你配合的地方：

- **两次改名之间断电。** 会留下新的 `loha.conf` 和旧的 `rules.conf`，LOHA 不会自行修复。两者仍能配合时，下次加载照常应用；不能配合时（例如某条规则用到的地址已不在 `LISTEN_IPS` 中），加载停止并报错说明。先用 `loha config history show` 确认快照内容，再用 `loha config rollback` 恢复这次修改之前保存的那一对；没有快照时只能手工修正这两份文件。
- **不要在运行安装器、`loha setup` 或卸载的同时运行其他 LOHA 命令。** 它们分几次取锁，别的命令可以插在中间；LOHA 会发现并以状态 1 停下、报告未完成，而不是继续写入，但你需要按提示重新运行。

对运维和自动化来说，最值得记住的是：需要知道运行态是否与已保存的配置一致时，看 `loha --json config show` 和 `loha doctor`，加载器自身的错误在 `journalctl -u loha` 里；收到锁冲突时，把它当成真实的并发信号，按明确的重试策略处理，不要假定这次写入已经部分生效。

### 卸载与升级

本节针对源码安装。Debian 包用 apt 升级和删除，见[升级与删除 Debian 包](#升级与删除-debian-包)；删除时运行的是同一套卸载。

#### 卸载

```bash
sudo loha-install --uninstall                              # 询问是否删除用户数据，默认保留
sudo loha-install --uninstall --non-interactive            # 不提问，保留用户数据
sudo loha-install --uninstall --purge                      # 同时永久删除 /etc/loha 和锁目录
sudo loha-install --uninstall --non-interactive --purge
```

卸载在做任何改动之前先列出计划，`--dry-run` 只显示计划：

- 停止并禁用服务，删除 LOHA 的 nftables 表。端口转发和 LOHA 的保护立即停止。
- 删除程序文件、单元和它的 drop-in。
- 删除所有现存的 LOHA 内核调优文件。这些文件都由 `loha.conf` 生成，任何卸载都不会保留它们。其中有 sysctl 文件时，随后执行一次全局的 `sysctl -e --system`，LOHA 不管理的运行时参数也可能随之改变；这条命令失败时只给出警告，卸载继续。
- 说明 `/etc/loha` 里的用户数据是保留还是删除。普通卸载保留 `loha.conf`、`rules.conf` 和 `history/`，重装时会沿用；回退救援目录（`/etc/loha/loha-rollback-*`，见[配置历史与回退](#配置历史与回退)）也全部保留，并逐一列出；`/etc/loha` 里其他由 LOHA 生成的文件会被清掉。删除用户数据（`--purge`，或在提示里答 `y`）时删除整个 `/etc/loha`，救援目录也在内。

**内核里的值不会被恢复。** 删除调优文件不会重置已经生效的值：`net.ipv4.ip_forward`、rp_filter 和 `nf_conntrack_max` 保持当前值直到重启，conntrack 哈希表大小保持到 `nf_conntrack` 模块重新加载或重启。LOHA 不记录、也不恢复安装前的值。卸载成功后的总结会列出已不在系统中的内容、仍保留的内容和当前状态，其中包括最后读取的一次 `net.ipv4.ip_forward`。它仍为 1 时，总结会提醒三件事：重启后它由系统里剩余的配置决定，不了解这个参数时重启是稳妥的做法；可以用 `sudo sysctl -w net.ipv4.ip_forward=0` 立即关闭，但要先确认没有依赖转发的软件（Docker、VPN、虚拟化）；主机仍连接多个网络又没有其他防火墙时要尽快处理，因为 LOHA 的保护已经随表一起删除了。

**卸载可以重跑。** 任何一步失败，卸载会报告错误并说明未完成；排除报告的问题后重新运行同一条命令。每一步只删除固定路径上仍然存在的内容，已经不在的跳过。最后几步依次删除 `/run/loha`、`loha-install` 自己、以及它运行所需的两个目录；如果在 `loha-install` 已被删除之后才失败，卸载会列出剩下的目录——手工删除它们，或者从验签过的归档运行卸载：按[交互安装](#交互安装)验证 tag 并载入 `ROOT_INSTALL`，然后运行：

```bash
sudo sh -eu -c "${ROOT_INSTALL:?not loaded; compare root-install.txt with the website copy first}" loha-root-install "$ARCHIVE_PATH" "$EXPECTED_SHA256" --uninstall
```

**锁目录随用户数据一起处理。** 私有目录 `/etc/.loha-locks/` 里只有空的锁文件。保留用户数据的卸载也保留它；删除用户数据的卸载在最后删除它：先释放自己持有的锁，并且只在没有其他进程持有其中的锁时才删——进程仍持锁时删除锁文件，会让第二个写入者绕过互斥。有进程持锁时目录保留，卸载在标准错误输出 `警告：锁目录 /etc/.loha-locks 未删除：另一个进程持有其中的锁。`，在“仍保留在系统中”下列出这个目录，仍以状态 0 退出，因为 LOHA 本身已经卸载。确认没有 LOHA 进程后，用 `sudo rm -r /etc/.loha-locks` 删除。删除本身失败时，警告为 `警告：无法删除锁目录 /etc/.loha-locks：` 加上错误原文，退出状态仍为 0；修正报告的问题后，用同一条命令删除这个目录。

审计残留时检查这些位置：`/etc/loha`、`/etc/.loha-locks`、`/run/loha`、`/usr/local/lib/loha-port-forwarder`、`/usr/local/share/loha`、`/usr/local/bin/loha*`、`/usr/local/libexec/loha`、`/etc/systemd/system/loha.service` 和 `/etc/systemd/system/loha.service.d`。

#### 升级

正常升级不需要先卸载，重新运行安装器才是预期路径：

1. 把 `/etc/loha/` 备份到 LOHA 管理的路径之外。
2. 拉取 tag，固定目标版本，重新走一遍非 root 的 tag 验证。此时本机已有发布密钥，`ALLOWED_SIGNERS` 和 `FINGERPRINT` 留空。
3. 用同一份已验证的归档先执行带 `--non-interactive --dry-run` 的提权命令。
4. 再用同一份归档正式升级。
5. 用 `loha doctor`、`loha list` 确认结果。

> [!IMPORTANT]
> 请从经过验证的归档运行安装器，而不是运行已安装的 `/usr/local/bin/loha-install`：从那份副本安装会替换它自己正在运行的文件，所以它会在做任何更改之前停下，并提示改用归档。已安装的那份用于 `--uninstall`。

安装器可以重复执行。每一步都按目标状态写入，已经符合的直接跳过，某一步失败时也不会回滚，只有一处例外：程序目录 `/usr/local/lib/loha-port-forwarder/loha`，以及 `/usr/local/share/loha` 里的消息目录和发布密钥。这三个目录都先复制到已安装目录的旁边，名为 `.loha-new-<名称>`，三份都复制完整后才把已安装的换下；复制或替换失败时，三个已安装目录都会放回原处，报错以“已安装的程序文件没有改动。”结尾。若有目录无法放回，报错会指出失败的那次移动，原先的目录可能以 `.loha-old-<名称>` 留下。下一次安装在复制任何文件之前，会把目标缺失的这种目录移回原位，并删除其余残留；卸载会连同容纳它们的目录一起删除。安装器若在替换这些目录的过程中被杀，`loha` 和已安装的 `loha-install` 可能无法运行，直到从归档重新运行安装。安装失败时，安装器会指出失败的步骤，并给出两条出路：重新运行同一条安装命令完成安装，或者运行 `sudo loha-install --uninstall`。失败的安装不会删除或截断已有的 `loha.conf`、`rules.conf` 和 `history/`；因为转发只在规则核验之后才开启，激活失败也不会留下“转发已开、规则不在”的状态。

回退一次已经成功的软件升级，做法是固定上一个版本，按完全相同的流程验证并安装旧版本的归档。只有保存的配置也需要回到历史快照时，才另外执行 `sudo loha config rollback --apply`。软件回退和配置回退是两件独立的事。

### 更新检查

LOHA 提供一个只负责“告诉你有没有新版本”的入口：

- `loha update status` 只读取本地缓存的结果，不联网。
- `loha update check` 立即检查一次并刷新缓存。
- `loha update auto status|enable|disable` 控制打开交互菜单时是否自动检查。

自动检查默认关闭，执行 `sudo loha update auto enable` 后开启。它的设计把菜单的响应速度放在更新的新鲜度前面：菜单的首屏只读本地状态，自动检查在菜单显示之后才在后台触发，并且距离上次检查不满 24 小时不会再查；GitHub 再慢，菜单也不会因此变慢。发现新版本时，菜单标题下多出一行提示。

检查以 root 身份运行，所以对网络做了限制：

- 检查的对象是 GitHub 上的仓库和它的最新发布。只有显式配置了 `UPDATE_FALLBACK_URL`、并且 GitHub 上的仓库被归档或已删除时，才改从备用地址读取 JSON 元数据（`version` 和 `published_at` 必填）；这个地址必须以 `https://` 开头。
- 每个响应最多读取 64 KiB，超过时这次检查记为失败，不解析内容。
- 从不跟随重定向。
- 每个请求必须在 15 秒内完成，从建立 TCP 连接算起；每次网络读写另有 5 秒超时。域名解析发生在这 15 秒开始之前，只受系统解析器自身的限制。
- 响应字段和错误文本里的控制字符，在存储和显示之前会被去掉。
- 菜单触发的后台检查只带 `PATH` 一个环境变量，因此不使用代理等变量；手动执行的 `loha update check` 使用进程环境里的代理设置（经 `sudo` 运行时，要确认代理变量确实传给了它）。

这个入口**只用于检查**：更新元数据只提供信息，不构成安装的信任依据，更新代码不会下载或执行任何安装程序。发现新版本后，Debian 包用[从 Debian 包安装](#从-debian-包安装)里的下载器，源码安装按[交互安装](#交互安装)从签名 tag 安装。

对应的配置键：

```ini
ENABLE_UPDATE_CHECK="off"
UPDATE_FALLBACK_URL=""
```

## 7 日常使用

> [!IMPORTANT]
> 除了帮助输出和 `loha version`，所有命令都要以 root 运行。所有修改命令都只写 `/etc/loha` 下的文件，**`reload` 之后才生效**；`rpfilter` 和 `conntrack` 的专用命令是例外，它们立即应用。

每个修改命令都会说明保存了什么、接下来该做什么。它先打印 `已保存。` 或 `没有变化：保存的文件里已经是这个值。`（`config wizard`、`config normalize`、`config history` 和 `config rollback` 保留各自的结果行），再打印下面之一：

- ``运行 `sudo loha reload` 使其生效。``：服务在运行（或 systemd 无法回答它是否在运行），而保存的配置和规则不是实时表加载时所用的那一份。这与 `loha doctor` 报告“未应用”用的是同一项检查，所以先前的改动还在等 reload 时，一条没有改动任何内容的命令后面也会出现这一行。
- `服务未运行，下次启动时生效。`：服务已停止，而这次改动会改变它加载的表。运行 `sudo loha start`。
- 不打印：保存的内容已经加载。只由 LOHA 自己读取的设置（`ENABLE_CONFIG_HISTORY`、`ENABLE_UPDATE_CHECK`、`UPDATE_FALLBACK_URL`、`LOCALE`），以及由命令自己应用的 rp_filter 和 conntrack 设置，都不需要 reload。

### 先掌握这条最小工作流

新增一个转发，最稳妥的顺序是：给后端起一个名字，添加端口规则，`reload`，然后验证。

```bash
sudo loha backend add WEB 192.168.10.20
sudo loha port add tcp 80 WEB
sudo loha port add tcp 443 WEB
sudo loha port add tcp 8080 WEB 80
sudo loha reload
sudo loha list
sudo loha doctor
```

后端名称以字母开头，只含字母、数字和下划线，不区分大小写，保存时统一成大写。对已有的名称再执行一次 `backend add`，是修改它的地址——引用它的规则会在下次 reload 后一起指向新地址。命令会报告旧地址，例如 `后端 WEB 已从 192.168.10.20 改为 192.168.10.30。`；菜单在修改前会先确认。后端端口省略时与监听端口相同。

整段端口映射：

```bash
sudo loha port add tcp 5001-5100 WEB
```

对外的范围和后端的范围起始端口不同、长度相同时：

```bash
sudo loha port add tcp 8080+9 WEB 18080+9
```

这表示对外 `8080-8089`，转发到 `18080-18089`。`起点+偏移` 是命令行和菜单里的简写，保存时写成普通的范围。

上面这些都是**通用规则**：端口在 `LISTEN_IPS` 的每个地址上都开放。只想在某一个监听地址上开放时，在端口前写上地址：

```bash
sudo loha port add tcp 203.0.113.11:8443 WEB 443
sudo loha port add udp 203.0.113.11:20000-21000 WEB 20000-21000
```

给某个地址写了指定地址的规则，并不会让这个地址退出通用规则：一个端口只想在部分地址上开放时，要为每个这样的地址各写一条。哪些组合会被接受，见[指定地址的规则与冲突](#指定地址的规则与冲突)。

`port add` 默认会检查本机有没有进程在这条规则映射的地址上监听同一个协议和端口，有就拒绝，因为映射生效后，从这个地址访问这个端口到达的是后端而不是本机的那个服务。指定地址的规则映射它自己的地址；通用规则映射 `LISTEN_IPS`，动态监听模式下映射外部接口的地址，以及内网回流能到达的本机其他地址，即 `127.0.0.0/8`、`LAN_NETS`、`HAIRPIN_EXCLUDE_NETS` 以外的地址，与 `ENABLE_HAIRPIN` 无关。监听全部 IPv4 地址的服务（`0.0.0.0`，或未设 `IPV6_V6ONLY` 的 `::`）总算冲突；只监听回环地址、规则不映射的地址或只监听 IPv6 的服务不算。无法确定地址时（例如动态监听模式下外部接口没有地址，或完成配置前 `LISTEN_IPS` 仍为空），只比较协议和端口。这项检查只是提示：确认这个端口应该交给转发时加 `--force`。

删除规则时，协议和监听端口的写法要与添加时一致，带地址的规则要带上地址：

```bash
sudo loha port rm tcp 8080
sudo loha port rm tcp 203.0.113.11:8443
```

### 什么时候用交互菜单

第一次上手、偶尔维护，或者想边看当前状态边改配置时，推荐：

```bash
sudo loha
```

```
LOHA Port Forwarder v<版本>
 1. 查看当前状态和规则
 2. 管理后端
 3. 添加端口转发规则
 4. 删除端口转发规则
 5. 应用规则（reload）
 6. 编辑 rules.conf
 7. 预览当前配置渲染的 nft 规则
 8. 高级设置
 9. 切换语言 / Change Language
 0. 退出
```

菜单里每一项做的事都和对应的命令完全一样，只是换成了问答的形式：

| 菜单项 | 相当于 | 说明 |
| --- | --- | --- |
| 1 | `loha list` | |
| 2 | `loha backend add`、`rm` | 依次询问名称和地址；修改已有名称的地址前先确认 |
| 3 | `loha port add` | 先选 TCP 或 UDP，再问监听端口、后端、后端端口；发现本机监听冲突时询问是否仍然继续 |
| 4 | `loha port rm` | |
| 5 | `loha reload` | 菜单里没有 `--drop-connections`，需要时用命令行 |
| 6 | 没有对应命令 | 属于高级操作，进入前会要求确认，见[用菜单编辑 rules.conf](#用菜单编辑-rulesconf) |
| 7 | `loha rules render` | |
| 8 | 见下表 | |
| 9 | `loha config set LOCALE ...` | 立即生效 |

子菜单里直接回车返回上一级；随时可以按 Ctrl-C 或 Ctrl-D 中止，已经保存的内容不受影响。和命令行一样，2、3、4、6 里做的修改都只是保存，要选 5 应用。

“高级设置”进入时先显示当前状态（自动快照、自动更新检查、接口绑定、rp_filter 和 conntrack 的运行状态）。里面的每一项都可以独立调整，不必每次都重跑完整的向导：

| 菜单项 | 相当于 | 何时生效 |
| --- | --- | --- |
| 1. 配置向导 | `loha config wizard` | reload 后 |
| 2. 配置历史 / 回退 | `loha config history`、`loha config rollback` | 回退时询问是否立即 reload |
| 3. 版本更新 | `loha update status`、`check`、`auto` | 立即 |
| 4. 高级 NAT 支持（rp_filter） | `loha rpfilter set` | 立即 |
| 5. 并发连接数调优（conntrack） | `loha conntrack profile`、`set`、`system` | 立即 |
| 6. WAN 到 WAN 转发 | `loha config set ENABLE_WAN_TO_WAN` | reload 后 |
| 7. 自动修正 TCP MSS | `loha config set ENABLE_TCPMSS_CLAMP` | reload 后 |
| 8. nftables 规则计数器 | `loha config set COUNTER_MODE` | reload 后 |
| 9. 严格内部源地址校验 | `loha config set ENABLE_STRICT_LAN_VALIDATION` 等 | reload 后 |

### 什么时候用 CLI

CLI 更适合脚本化维护、批量增删规则、与 Ansible 或 Agent 对接，以及不进菜单做一次精确的变更。日常最常用的几个入口：

| 想看什么 | 命令 |
| --- | --- |
| 保存的配置摘要、后端、规则，以及每个监听地址开放了哪些端口 | `sudo loha list` |
| 全部配置项的值，以及接口绑定、rp_filter、conntrack 的运行状态 | `sudo loha config show` |
| LOHA 会加载的完整规则 | `sudo loha rules render` |
| 内核里实际加载的规则和计数器 | `sudo nft list table ip loha_port_forwarder` |
| 整体自检 | `sudo loha doctor` |

`loha list` 的输出大致是这样：

```
LOHA 摘要
  外部接口: eth0
  对外暴露用外部 IPv4 地址: 203.0.113.10,203.0.113.11
  内部网段: 192.168.10.0/24
后端
  WEB -> 192.168.10.20
端口
  tcp 80 -> WEB:80
  tcp 8080-8089 -> WEB:18080-18089
  tcp 203.0.113.11:8443 -> WEB:443
各监听地址开放的端口
  203.0.113.10: tcp 80, tcp 8080-8089
  203.0.113.11: tcp 80, tcp 8080-8089, tcp 8443
  通用规则在全部 2 个监听地址上生效
```

最后一部分值得养成习惯看一眼：它按监听地址列出实际对外开放的端口，通用规则在每个地址上都算。

要分清两个命令的定位：`loha list` 和 `loha rules render` 显示的是**保存的**内容，是管理面的摘要，不代表已经加载；`loha doctor` 才把 systemd、内核里的表、运行时绑定和系统特性一起纳入检查，保存的与正在运行的是否一致，看它的“控制面运行状态检查”。

### 修改核心配置时记住这几点

改动的不是端口映射，而是核心网络行为时：

- 用 `loha config wizard` 整体过一遍最稳；已经明确知道要改哪个键时，用 `loha config set`。两者都只保存，之后要 `reload`。
- `loha config wizard` 里的 rp_filter 和 conntrack 设置只写入 `loha.conf`，到 reload 时才应用。想立刻应用，用专用命令 `loha rpfilter set`、`loha conntrack ...` 或高级菜单里的对应入口。
- `loha setup` 问的是同一组问题，然后全部应用，包括调优文件、启动顺序，以及 reload 运行中的服务（没有运行时 start），见[用 loha setup 重新配置](#用-loha-setup-重新配置)。
- `LOCALE`、`ENABLE_CONFIG_HISTORY`、`ENABLE_UPDATE_CHECK` 这类不涉及内核的键，保存后立即生效。
- 修改 `LISTEN_IPS` 时，LOHA 会核对它与已有规则是否相容：仍有规则在用的地址不能删掉；有指定地址的规则时不能切到动态方式。

走自动化路径时，多利用 `--check`（先验证、不落盘）和 `--json`，见[面向自动化的能力](#面向自动化的能力)。

## 8 规则文件

规则文件是 `/etc/loha/rules.conf`。它只保存两类记录，一行一条，列之间用空白分隔：

```text
# BACKEND  <名称>  <IPv4 地址>
BACKEND   WEB     192.168.10.20
BACKEND   DB      192.168.10.21

# PORT   <协议>  <监听端口>          <后端>  <后端端口>
PORT    tcp     8080                WEB     80
PORT    tcp     3306                DB      3306
PORT    tcp     5001-5100           WEB     5001-5100
PORT    tcp     203.0.113.11:8443   WEB     443
PORT    udp     51820               192.168.10.30   51820
```

倒数第二条只作用于发往 `203.0.113.11` 的流量，其余几条在 `LISTEN_IPS` 的每个地址上都生效。

格式的细节：

- `BACKEND` 和 `PORT` 必须大写。空行和以 `#` 开头的行被忽略。文件必须是 UTF-8。
- `PORT` 行引用的后端名称，必须在它**前面**的行里定义过；后端也可以直接写 IPv4 地址。只由数字和点组成的写法一律按地址解析。
- 监听端口只接受规范写法：单端口或 `起-止` 范围，前面可以加监听地址。命令行上的 `5001+99` 这种简写在文件里不能用。
- 后端端口不能省略。监听端口是范围时，后端端口必须是长度相同的范围。
- 端口和其他数字只能用 0-9 书写。
- 监听地址目前只支持 IPv4；方括号写法（如 `[2001:db8::1]:8443`）会被拒绝，报“暂不支持 IPv6 监听地址”。
- 后端地址不能是回环地址（`127.0.0.0/8`），原因见[严格模式](#严格模式)。

LOHA 自己写这份文件时使用规范格式：列之间用制表符，后端行在前、端口规则在后，添加时还会重新排序。

> [!WARNING]
> **注释和你原来的排列不会保留**——任何一条修改规则或配置的命令重写了这份文件，它们就没了。

### 用菜单编辑 rules.conf

日常增删一两条映射，用 `loha backend`、`loha port` 或菜单的对应项更合适。要一次改很多条、习惯文本编辑器的工作流，或者想把一批改动作为一个整体审查时，用主菜单第 6 项“编辑 rules.conf”。典型的场景是：切换到动态监听方式之前，一次去掉所有规则里的地址前缀；把一批规则换到另一个后端。保存的 `loha.conf` 和 `rules.conf` 不能配合时，也可以用它来修。

不建议直接以 root 编辑 `/etc/loha/rules.conf`。那样改，保存的那一刻就落盘了，对不对要等到 reload 才知道；写错了又忘了 reload，下次开机服务会启动失败；而且不留快照，不受锁保护。菜单里的编辑多了几层保护：

- **改的是临时副本。** 编辑器打开的是 `/run/loha` 下的一份副本，正式文件在校验通过之前不会被碰。
- **保存前完整校验。** 先按规则文件的全部约束解析（语法、后端引用、端口冲突、规模上限）；再与已保存的 `loha.conf` 核对能否配合（例如指定地址的规则写的地址是否都在 `LISTEN_IPS` 里）；最后把整张表渲染出来交给 `nft -c` 预检，不改动运行中的规则。
- **并发保护。** 提交在控制锁下进行，并且核对正式文件是否还是你开始编辑时的样子。编辑期间别的命令改了配置或规则，这次提交会被拒绝，而不是把对方的修改覆盖掉。
- **提交前留快照。** 配置历史开启时（默认开启），改坏了可以回退。

操作步骤：

1. 运行 `sudo loha`，输入 `6`。
2. LOHA 提示这是面向高级用户的原始编辑，并说明 `rules.conf` 里的注释在其他 LOHA 命令重写该文件后不会保留（见[上文](#8-规则文件)），然后询问是否继续。输入 `y`；直接回车是取消。
3. 编辑器打开规则文件的副本。改完后保存并退出编辑器。
4. LOHA 显示“正在校验编辑后的 rules.conf...”。通过后显示“规则集检查成功；未进行运行时更改。”和“rules.conf 校验通过。”，内容有变化的话，此时已经写入 `/etc/loha/rules.conf`。
5. 回到主菜单输入 `5`，或者退出后执行 `sudo loha reload`。**不 reload，修改不会生效。**

几种结果：

- **校验失败**：显示“rules.conf 校验失败。”和具体原因，规则文件里的错误带行号，正式文件保持不变。随后询问“是否重新编辑同一份副本？输入 n 放弃这次的修改（Y/n）”。回车或 `y` 用同一份副本重新打开编辑器，之前的修改都在，退出编辑器后再次校验。`n` 显示“已放弃这次的修改；rules.conf 没有改动。”并删除副本。
- **Ctrl-C 或输入结束（Ctrl-D）**：取消编辑，不保存。副本里有未保存的修改时保留副本，显示“rules.conf 没有改动；这次的修改保留在 {path}，重启后清除。”，其中路径在 `/run/loha` 下；否则删除副本。
- **提交被拒绝**（编辑期间别的命令改了配置或规则，或锁被占用）：显示错误，已通过校验的副本保留，并显示同一条提示，修改可以照着重做。
- **编辑器以非 0 状态退出**：视为放弃，不校验，不保存。想中途放弃，就让编辑器不保存并以错误状态退出，例如 vim 的 `:cq`。
- **内容没有变化**：照常校验一遍，不写文件，也不产生快照。
- **`/etc/loha/loha.conf` 不存在**：不会打开编辑器，提示先运行 `sudo loha setup`。

编辑器由环境变量 `EDITOR` 指定，没有设置时用 `nano`。菜单不经 shell 运行它，所以有几条限制：

- `EDITOR` 只能是一个程序名或一个路径，不能带参数，也不能含空格；`EDITOR="vim -f"` 会被拒绝。它必须指向一个可执行的普通文件。
- 只写程序名时，只在 `/usr/sbin`、`/usr/bin`、`/sbin`、`/bin` 里找。装在别处的编辑器要写完整路径。
- `sudo` 默认不会把你 shell 里的环境变量带给 root 进程，所以在自己的 shell 里 `export EDITOR=vim` 往往不起作用。把变量直接写在命令上：

  ```bash
  sudo EDITOR=vim loha
  ```

在这里写进文件的注释会原样保存；但如上所述，之后只要有命令重写这份文件，注释就会被去掉。

### 批量删除规则

不想进编辑器，又要一次删掉多条规则时，用 `port prune`：

```bash
sudo loha port prune --dest WEB
sudo loha port prune --proto tcp --range 5001-5100
```

至少要给一个过滤条件，同时满足所有条件的规则才会被删除；没有任何规则匹配时以状态 3 结束。`--dest` 按规则里写的后端名称或地址匹配。`--range` 比较的是监听端口，不看监听地址，所以会删除所有地址上匹配的规则。可以先加 `--check` 看看会不会有变化。

`--range` 的语义是“整条规则的监听范围完整落在过滤区间内才删除”，部分重叠的规则保持原样，LOHA 不会替你拆分。例如当前有：

```text
PORT    tcp     5001-5100   WEB         5001-5100
PORT    tcp     5120-5150   WEB         5120-5150
```

执行 `sudo loha port prune --proto tcp --range 5001-5130`：第一条被删除；第二条虽然与区间有重叠，但 `5131-5150` 超出了区间，整条保留。要么删整条，要么不动。

### 指定地址的规则与冲突

同一协议的两条规则，只要监听端口有重叠（部分重叠也算），并且可能在同一个地址上收到流量，就互相冲突：

- 两条通用规则总是冲突，因为二者都在每个监听地址上生效；
- 通用规则与指定地址的规则冲突，无论后者写的是哪个地址——通用规则已经覆盖了那个地址；
- 两条指定地址的规则，只有写的是同一个地址时才冲突。

TCP 和 UDP 互不影响。所以同一个端口可以在不同监听地址上转到不同后端，只要每条规则都写明自己的地址：

```text
PORT    tcp     203.0.113.10:443   WEB   443
PORT    tcp     203.0.113.11:443   API   443
```

但再加一条通用的 `PORT tcp 443 ...` 就会被拒绝，报错会指出与哪一条（文件里是哪一行）重叠。重叠在规则校验阶段就被拒绝，不会作为互相竞争的映射交给 nftables。

对指定地址的规则还有这些检查：

- 地址必须是 `LISTEN_IPS` 中的一个。这样规则只能作用于本机自己的外部地址，不会把内部客户端发往别的主机的流量（比如 `8.8.8.8:53`）截走。仍有规则在用某个地址时，从 `LISTEN_IPS` 里删掉它会被拒绝。
- `LISTEN_IPS="dynamic"` 时任何规则都不能写地址，两个方向都拒绝：动态方式下添加这种规则，以及存在这种规则时切换到 `dynamic`。
- `port rm` 按监听列的原样写法匹配：`sudo loha port rm tcp 203.0.113.11:8443` 删除指定地址的规则，同端口的通用规则（如果有）不受影响。

### 规模上限

LOHA 按展开区间后的映射条数计数：`PORT tcp 5001-5100 ...` 算 100 条。通用规则和指定地址的规则合计；通用规则无论 `LISTEN_IPS` 有几个地址都只算一次。对这个条数有两层上限，所有主机相同：

- 超过 65,535 条时拒绝规则，报错给出条数和上限。这一层只拦明显写错的规则，例如在多个地址上写满全端口范围。
- 超过 20,002 条时，配置总览和 `loha doctor` 提示低配机器上 `reload` 和状态查询可能变慢，不阻止保存或启动。

两个数值都是用 LOHA 本身实测得出的：65,535 条映射时，在 4 vCPU、8 GB 的主机上完整读取一次状态，用时不超过读回超时的一半；20,002 条映射时，在低配主机上完整读取一次状态不到两秒。

## 9 高级功能

### 高级 NAT

**回流 NAT（Hairpin）。** 回流指 `LAN_NETS` 中的客户端通过**外部地址**访问映射端口、被转发到 `LAN_NETS` 中后端的连接。`ENABLE_HAIRPIN`（默认 `on`）只决定 LOHA 是否把这类连接的源地址改写成本机地址（masquerade），不决定它们是否被转发：无论开关如何，它们都会被 DNAT 到后端。区别在回程——

- `on`：后端把回包发给本机，与后端同一网段的客户端也能收到回包。代价是后端看到的客户端地址变成了本机的内部地址。
- `off`：与后端同一网段的客户端直接收到后端的回包，源地址不是它所连接的那个，连接失败；经本机从其他网段访问后端的客户端仍能连通。

**默认出口 SNAT。** `ENABLE_EGRESS_SNAT="on"` 时，LOHA 顺便承担内部网络访问外部时的源地址转换：源地址在 `EGRESS_NETS`（留空则为 `LAN_NETS`）内、从外部接口出去的连接，源地址改成 `DEFAULT_SNAT_IP`。默认关闭；主机上已经有别的规则在做这件事时不需要再开。让 LOHA 来管的好处是它和端口映射在同一张表里，同样原子生效、可以回退。

**WAN-to-WAN。** 通常后端在内部网络里。要把监听地址上的端口转给**外部接口那一侧**的另一台主机，就需要 `ENABLE_WAN_TO_WAN="on"`：对从外部接口进来、又从外部接口出去的授权连接，LOHA 把源地址改成 `DEFAULT_SNAT_IP`，让目标主机把回包发回本机。不开的话，DNAT 仍然会做，但目标主机直接应答客户端，客户端收到的回包来自一个它没有访问过的地址，连接建立不起来。绝大多数部署用不到它。

动态监听方式下，后两项改用 masquerade，源地址取外部接口当时的地址。

**rp_filter。** 需要回流或 WAN-to-WAN 时，就要了解 `rp_filter`。它是内核检查数据包来路是否与回程路由一致的开关：0 为关闭，1 为严格，2 为宽松；对每个接口，内核取 `net.ipv4.conf.all.rp_filter` 与该接口自身值中较大的一个。严格过滤可能丢弃回流和 WAN-to-WAN 用到的非对称路径，宽松过滤不会。LOHA 提供两种模式：

| `RP_FILTER_MODE` | 含义 |
| --- | --- |
| `system`（默认） | LOHA 不管理 `rp_filter`，也不为它写调优文件。主机自身的设置已经允许这些路径时使用 |
| `loose_scoped` | LOHA 把受管接口（外部接口和各内部接口）的 `rp_filter` 设为 2，从不写入 `all` 或 `default`。主机把 `rp_filter` 设为 1 时使用，例如做过加固的主机：由于取较大值，接口上的 2 总会生效 |

```bash
sudo loha rpfilter status
sudo loha rpfilter set loose-scoped
sudo loha rpfilter set system
```

> [!NOTE]
> 第二种模式在不同位置的写法不同：命令行 `loha rpfilter set loose-scoped` 用连字符；`loha.conf` 和 `loha config set RP_FILTER_MODE loose_scoped` 用下划线。

按项目的实测记录，Debian 12 上 `all`、`default` 和所有接口的 `rp_filter` 都是 0；Debian 13 上 `all` 为 0，`default` 和所有接口为 2。在这两个版本上，`system` 模式都允许回流和 WAN-to-WAN。其他系统请用 `sudo loha rpfilter status` 查看当前生效的值。

专用命令和高级菜单入口会立即改写 LOHA 管理的文件 `/etc/sysctl.d/90-loha-forwarding.conf` 并应用。改回 `system` 时，LOHA 删除自己的文件，并执行一次 `sysctl -e --system`，把这些键交还给主机自己的 sysctl 配置。这次重新加载是全局的，LOHA 不管理的运行时参数也可能随之变化。**特别要注意**：主机上如果另有 sysctl 文件把 `net.ipv4.ip_forward` 设成了 1 以外的值，这次重新加载会把转发关掉；`loha doctor` 发现这样的文件时会提前告警。因此在这次重新加载之后，命令（`loha rpfilter set system`、`loha conntrack system`、把 `RP_FILTER_MODE` 或 `CONNTRACK_MODE` 设为 `system` 的 `loha config set`，以及对应的菜单项）按 `loha.service` 的状态处理：

- **正在运行**：释放控制锁之后，像 `sudo loha reload` 一样重新加载服务，加载器在核验规则之后重新开启转发。这次重新加载载入整份已保存的状态，所以之前保存但还没有 reload 的改动（例如 `loha port add`）也会一并生效。命令输出 `完整规则集已成功初始化。`。重新加载失败时，命令以状态 5 退出并给出重新加载的错误；新模式保持已保存，转发可能一直关闭，直到 `sudo loha reload` 成功。
- **未运行**：转发保持这次重新加载之后的状态，命令以 0 退出，并在标准错误上警告：`` 警告：`sysctl -e --system` 重新载入了主机的 sysctl 配置，可能已关闭 net.ipv4.ip_forward；loha.service 未运行，转发保持现状。运行 `sudo loha start` 载入规则并重新开启转发。 ``
- **状态未知**（systemd 没有给出回答，或缺少 `systemctl`）：同样处理，警告的结尾是 `` 无法确定 loha.service 是否在运行，因此未重新载入。运行 `sudo loha reload` 重新开启转发。 ``

命令本身从不开启转发，只有加载器在规则就位之后才开启。

### 动态监听方式

外部地址会变化时使用，例如由 DHCP 分配或由 PPPoE 拨号获得。`LISTEN_IPS="dynamic"` 时，映射端口在外部接口当时的每个地址上开放，地址变化既不需要改配置，也不需要 reload。固定方式（`LISTEN_IPS` 中写地址列表）仍是默认。

开启方法：在安装器、`loha setup` 或 `loha config wizard` 的外部地址一步选择“动态”，或者执行：

```bash
sudo loha config set LISTEN_IPS dynamic
sudo loha reload
```

这个选择要经过内核和 `nft` 的检查：保存之前，LOHA 像安装时的能力探测一样，用临时名字加载这种方式的规则表。系统不支持时拒绝这个选择，`loha.conf` 保持不变，而不是等到 reload 才失败。`--dry-run` 和 `config set --check` 不加载任何东西，也不做这项检查。

与固定方式的不同：

1. **授权不看地址。** 连接的协议、端口、后端地址和后端端口与某条映射一致就放行。其他程序把**任何**地址的同一协议端口转换到某条映射的后端地址和端口时，LOHA 也会转发；固定方式下这种连接被丢弃。
2. **外部接口上的所有地址都开放**，包括辅助地址。规则只写端口，指定地址的规则会被拒绝。
3. **只有 `LAN_IFS` 上的客户端能回流。** 内部客户端访问外部地址时到达后端。其他接口上的客户端（Docker 网桥、VPN、第二条上联）访问外部地址时不会被转发；固定方式下会。不要为此把 `docker0` 加进 `LAN_IFS`。
4. **本机访问不到映射。** 本机进程访问本机某个地址上的映射端口时，到达的是本机自己，而不是后端；固定方式下到达后端。原因是 output 钩子上无法判断目的地址属于哪个接口，如果做映射，会把本机其他上联或 VPN 地址上的服务也一并截走。在本机上请直接访问后端自己的地址。
5. **本机的其他地址要写进 `HAIRPIN_EXCLUDE_NETS`。** 回流入口接收内部客户端发往本机任何地址的连接，只排除 `127.0.0.0/8`、`LAN_NETS` 和 `HAIRPIN_EXCLUDE_NETS`。因此内部客户端访问本机 Docker 网桥地址、管理口或 VPN 地址上的映射端口时，会被转给后端，除非这些网段已被排除。向导发现这类地址时会询问是否加入；`loha doctor` 的“回流检查”会列出尚未排除的地址，并给出可以直接执行的 `loha config set HAIRPIN_EXCLUDE_NETS ...` 命令。这个列表来自配置而不是主机：这类地址变化时，要更新它并 reload。
6. **`LAN_NETS`、`HAIRPIN_EXCLUDE_NETS` 不能盖住外部地址。** 被盖住时，内部客户端访问这个地址到达的是本机，而不是后端。配置时还不知道外部地址，所以只能由 `loha doctor` 告警，并指出是哪个配置项盖住了它。
7. **出口方向用 masquerade。** 默认出口 SNAT 和 WAN-to-WAN 的源地址由内核按外部接口当时的地址选择。`DEFAULT_SNAT_IP` 在这种方式下没有意义，保存时被清空；单独设置它会被拒绝。
8. **内核要支持 `fib` 匹配**（能力项 C9）。
9. **接口被重新创建时照常工作**，例如 PPPoE 每次重拨：规则按接口名匹配，新接口一有地址就开始转发，不需要 reload。
10. **Docker 自己的转发规则**可能丢弃发往未发布端口的容器流量。LOHA 的放行越不过其他表里的丢弃；`loha doctor` 会列出其他默认丢弃的 forward 链。

固定方式下 `HAIRPIN_EXCLUDE_NETS` 不起作用，但值会保留，来回切换不会丢。

这种方式下 doctor 的地址检查和两项回流检查只会通过或告警，不会失败：它们看的是主机此刻的地址，DHCP 续约、重拨和新建网桥都会改变它们，而且都不会扩大外部能访问的范围。

#### 从固定方式切换过来

`rules.conf` 里还有指定地址的规则时，切换会被拒绝：

```
错误：规则 tcp 203.0.113.11:8443 指定了监听地址，而 LISTEN_IPS=dynamic 时规则只写端口；请先运行 loha port rm tcp 203.0.113.11:8443，再只写端口重新添加该规则，或在 loha 菜单中编辑 rules.conf，然后再设置 LISTEN_IPS
```

处理顺序是先改规则，再改配置：

1. 把所有指定地址的规则改成通用规则，或者删掉。条数少时逐条处理：

   ```bash
   sudo loha port rm tcp 203.0.113.11:8443
   sudo loha port add tcp 8443 WEB 443
   ```

   条数多时用[菜单编辑 rules.conf](#用菜单编辑-rulesconf)，在编辑器里一次去掉所有地址前缀。去掉前缀后如果有两条规则变成同协议同端口，需要你决定留哪一条。通用规则在固定方式下同样合法，所以这一步可以先做完。
2. `sudo loha config set LISTEN_IPS dynamic`。
3. `sudo loha reload`。映射不变时，带 `--drop-connections` 也不会断开任何连接。
4. 运行 `sudo loha doctor`，看“回流检查”有没有提示需要加入 `HAIRPIN_EXCLUDE_NETS` 的地址。

#### 切回固定方式

切回单个固定地址：`sudo loha config set LISTEN_IPS 203.0.113.10` 后 reload，`DEFAULT_SNAT_IP` 随之取这个地址。`sudo loha config set LISTEN_IPS auto` 会切到外部接口当前的地址（有多个时全部取用），`DEFAULT_SNAT_IP` 取其中第一个。

除 `auto` 外，`config set` 一次只改一个键，所以不能直接写入多个地址的列表：动态方式下 `DEFAULT_SNAT_IP` 为空，而多个地址时它是必填的，命令以状态 3 失败。请用 `sudo loha config wizard`，或者在 `/etc/loha/loha.conf` 里同时写好这两个键，再执行 `sudo loha reload`。

### conntrack 调优

宿主机要承载大量 NAT 连接时，`conntrack` 很容易成为真正的容量边界。遇到这些现象，应优先检查它：高峰期新连接建立失败；内核日志出现 `nf_conntrack: table full`；宿主机需要承载大量短连接或高并发转发。

| `CONNTRACK_MODE` | `nf_conntrack_max` | 哈希桶数 |
| --- | --- | --- |
| `system`（默认） | 不管理 | 不管理 |
| `conservative` | 65,536 | 16,384 |
| `standard` | 262,144 | 65,536 |
| `high` | 1,048,576 | 262,144 |
| `custom` | `CONNTRACK_TARGET_MAX` 的值 | 按每 4 个连接至少一个桶计算，向上取整为 2 的幂，最少 1,024 |

```bash
sudo loha conntrack status
sudo loha conntrack profile standard
sudo loha conntrack set 500000       # 自定义上限
sudo loha conntrack system           # 交还给系统
```

和 `rp_filter` 一样，这几条专用命令保存后立即应用，而 `loha config wizard` 里的设置只写入期望值。LOHA 写两个文件：`/etc/sysctl.d/90-loha-conntrack.conf`（两个 sysctl 值）和 `/etc/modprobe.d/loha-conntrack.conf`（让哈希表大小在模块加载时就生效）。

使用时注意：

- **容量不是吞吐保证。** 哈希桶会额外占用内存。应用后检查 `loha conntrack status`，并在有代表性的负载下验证。
- **缩小容量有保护。** 当前活动的连接数超过新的上限时，LOHA 拒绝缩小，而不是让内核开始丢连接。
- **`conntrack system` 不恢复原值。** 它删除 LOHA 的文件并执行 `sysctl -e --system`（影响与[高级 NAT](#高级-nat)一节所说的相同，包括随后对服务的重新加载），但不声称恢复 LOHA 开始管理之前的数值。
- **失败时可以重试。** 写入调优文件或应用它失败时，命令返回非零，期望配置可能已经保存。排除原因后重复同一条命令即可；reload 也会重写与配置不符的调优文件。sysctl 命令成功，也不代表其他服务以后不会覆盖这些值，`loha doctor` 会报告不一致。

### 配置历史与回退

配置历史开启时（`ENABLE_CONFIG_HISTORY`，默认 `on`），每次通过 LOHA 修改 `loha.conf` 或 `rules.conf` 之前，当前的这一对文件会先存成一份快照，放在 `/etc/loha/history/`。

- 每次修改都有自己的快照，保存的是这次修改**之前**的状态；快照写入后不再改写。
- 当前状态与最新快照完全相同时，不会重复保存。
- 常规历史保留最近 20 份，更早的会被删除。
- 直接手工编辑文件不会产生快照。

```bash
sudo loha config history            # 列出快照，编号 1 是最新的
sudo loha config history status
sudo loha config history disable    # 关闭自动快照；已有的快照仍然保留，仍可回退
sudo loha config history enable
```

列表里每份快照有创建时间、来源（`cli`、`setup`、`rollback`）、原因（例如 `port-add`、`config-set-listen_ips`、`raw-rules-edit`）以及两个文件的哈希。回退到第 N 项，恢复的是倒数第 N 次修改之前的状态。

```bash
sudo loha config rollback              # 恢复最新的回退目标，只恢复文件
sudo loha config rollback --apply      # 恢复并立即应用
sudo loha config rollback 3 --apply    # 恢复列表中编号为 3 的快照
```

回退总是同时恢复两个文件。不带 `--apply` 时只恢复文件，之后要自己 reload；带 `--apply` 时恢复后立即 reload，要求服务正在运行。

这让两类工作变得更安全：高频微调规则，以及撤销最近一次错误的修改。还有几个需要知道的行为：

- **回退可以撤销。** 回退前的那一对文件会存成一个单独的“回退检查点”，不占 20 份的名额。有检查点时，`rollback`（即 `latest`）恢复的是检查点，也就是回到这次回退之前；再做任何一次正常修改，检查点就被丢弃。回退本身也是一次变更，同样在常规历史里留一份快照。
- **应用失败会自动恢复。** `--apply` 时如果 reload 失败，LOHA 把回退前的文件放回去并重新应用，然后以状态 6 报告。如果连恢复也做不到，或者期间配置被别的命令改了，回退前的文件会留在 `/etc/loha` 下一个 `loha-rollback-` 开头的救援目录里，路径会打印出来。保留用户数据的卸载也保留这些救援目录。
- **快照先校验再恢复。** 快照里的两个文件如果通不过当前版本的校验，回退会在改动任何东西之前被拒绝。

### 其它高级网关设置

这些开关都能在高级菜单里独立调整，也可以用 `loha config set`，保存后 reload 生效。

**TCP MSS Clamp。** `ENABLE_TCPMSS_CLAMP="on"` 时，对源地址在 `LAN_NETS` 内、从外部接口出去的 TCP SYN 包，LOHA 把其中的 MSS 调整为出口路由的 MTU 所允许的值。用于外部链路 MTU 偏小（例如 PPPoE）、路径 MTU 发现又不可靠时，避免一部分连接卡住。

**规则计数器。** `COUNTER_MODE` 决定哪些规则带计数器：`off` 不带；`minimal`（默认）只有丢弃类的规则带；`all` 再加上放行授权连接的规则。`foreign_dnat` 和 `strict_drop` 两个具名计数器不受它影响。用 `sudo nft list table ip loha_port_forwarder` 查看；每次 reload 清零。

**严格内部源地址校验。** `ENABLE_STRICT_LAN_VALIDATION="on"` 时，从 `INTERNAL_IFS` 进来的新连接，源地址不在 `TRUSTED_INTERNAL_NETS` 内就丢弃；两个值留空时分别取 `LAN_IFS` 和 `LAN_NETS`。它拦的是内部接口上“不该出现的来源”，只有清楚这些接口上应该有哪些网段时才适合开启：内部接口后面如果还有别的路由网段而没有列进去，那些网段的流量会被丢弃。

**语言。** 菜单第 9 项，或 `sudo loha config set LOCALE zh_CN`，立即生效。

### 脱离 LOHA 自行维护

有些人只想让 LOHA 帮忙生成一份带授权保护的规则，之后由自己的 nftables 配置来加载和维护。面向这种用法的完整通道计划在后续版本提供。这一节只说现在已经能做的。

**导出规则**

```bash
sudo loha rules render > loha.nft
```

导出的是一份完整的 nft 脚本：开头的 `define` 行给出接口和地址，后面是整张 `ip loha_port_forwarder` 表。它是按保存的 `loha.conf` 和 `rules.conf` 渲染的，不读内核里的表。导出前留意两点：

- 导出时如果 LOHA 的表正在运行，脚本开头会多一行 `destroy table ip loha_port_forwarder`（nft 不支持 `destroy` 时是 `delete table ...`）。这一行是为替换正在运行的表准备的。`delete table` 在表不存在时会报错并让整个脚本失败，所以放进开机加载的配置之前，请确认这一行适合你的加载方式，不需要就删掉。先 `sudo loha stop` 再导出，就不会有这一行。
- 固定监听方式下，没有已完成的加载记录时（例如 stop 之后）导出，LOHA 会在标准错误里提示“注意：还没有已完成加载的记录，这里按本系统具备 nftables fib 匹配（C9）、可以校验本机地址来渲染；实际加载哪种规则以 loader 的探测为准”。这条提示不会混进导出的文件。

**交给 nftables.service**

把导出的内容并入由 `nftables.service` 加载的 `/etc/nftables.conf`（或它包含的文件），用 `sudo nft -c -f <文件>` 检查通过后启用。

> [!IMPORTANT]
> LOHA 和你自己的配置不要同时管理这张表。交接时先停掉并禁用 LOHA 的服务（`sudo loha stop`，再 `sudo systemctl disable loha.service`），或者直接卸载。卸载时不加 purge，`/etc/loha` 里的配置和规则会保留，以后还能再用 LOHA 重新生成。

**此后由你负责的事**

- **IPv4 转发。** LOHA 是在规则核验之后才打开 `net.ipv4.ip_forward` 的，而且不持久化它。脱离 LOHA 后要由你来打开。如果把它写进 `/etc/sysctl.d`，要清楚开机时转发会先于规则生效；LOHA 正是为了避开这段空窗才不这样做的。
- **内核调优。** rp_filter 和 conntrack 的调优文件在卸载时会被删除。还需要的话，自己写一份。
- **启动顺序。** LOHA 的服务单元原本排在探测到的主机防火墙之后启动。改由自己加载之后，加载的先后、别的防火墙启动时会不会清掉这张表，都要你自己安排。
- **转发与保护保持一致。** 这是最容易出错的地方。每一条映射在表里出现三处：映射表 `dnat_rules`（或 `dnat_rules_by_ip`）里的“监听端口到后端”，授权集合 `dnat_bindings`（或 `dnat_bindings_by_ip`）里对应的那一条，以及 `protected_backend_hosts` 里的后端地址。手工增删映射时三处都要改。只加映射表而漏了授权集合，连接会被 DNAT 却通不过授权：后端在保护范围内时，它被当作其他软件的转发丢弃；不在保护范围内时，它是在没有保护的情况下被转发的。只删映射表而留着授权集合，则留下一条多余的授权。
- **不再有核验、快照和回退。** 同步状态检查、`loha doctor`、配置历史都建立在 LOHA 管理这张表的前提上。

> [!TIP]
> 更省事的折中是继续让 LOHA 保存配置：需要改动时用 `loha` 命令修改、用 `loha rules render` 重新导出，把导出的结果作为你自己配置的输入。这样三处的一致性仍然由 LOHA 保证。

## 10 与现有防火墙共存

LOHA 不是用来承担宿主机全部防火墙职责的；它负责的是把端口转发收拢成一个清楚的控制层。对大多数使用 LOHA 的宿主机来说，只要主机直面公网，系统防火墙仍然应该启用并认真配置——用了 LOHA，不等于可以不再管理宿主机的防火墙：访问主机自身服务的流量、IPv6，都不归 LOHA 管。

所以它经常与这些组件共存：Proxmox VE 防火墙、UFW、firewalld、`nftables.service`、`netfilter-persistent`，以及传统的 `iptables` 或 `ip6tables` 服务。日常运维里先记住两点：

- LOHA 负责的是自己的转发路径，不代表云安全组、运营商过滤或后端主机的防火墙会自动同步放行。
- 外部访问不通时，不能只看 LOHA，也要同时看宿主机的其他防火墙层和后端主机自身的状态。

**LOHA 只动自己的表。** reload 只替换 `ip loha_port_forwarder`，stop 只删除它，别的表不读不改。它不使用 ct mark、ct label 和包标记，不存在与别的软件抢标记位的问题。

**启动顺序上保持轻耦合。** `loha.service` 的基础依赖只有 `network.target`。安装器和 `loha setup` 如果能识别出当前真正负责写宿主机规则的服务，就只额外添加一条 `After=`，写在 drop-in `host.conf` 里；不会给对方加 `Requires=` 或 `PartOf=`。识别的顺序是：在 Proxmox VE 上跟随当前的防火墙后端（`proxmox-firewall.service` 或 `pve-firewall.service`）；在其他主机上，取 `firewalld`、`ufw`、`nftables`、`netfilter-persistent`、`iptables`、`ip6tables` 中正在运行或已启用的第一个；都识别不到，就只依赖 `network.target`。这样做的目的不是把 LOHA 变成另一个防火墙管理器，而是尽量避免自己的规则被后启动的防火墙覆盖掉。

`After=` 只建立启动顺序，不传播 reload，也不保证规则永远还在。有两件事要自己留意：

- **别的防火墙后续 reload 可能删掉 LOHA 的表**，例如它清空了整个规则集（`nft flush ruleset`）。这时运行态变为 `unsynced`，`loha doctor` 以失败项报告“实时 LOHA nft 表在 LOHA 加载后被改动或删除”。执行 `sudo loha reload` 即可重建；反复出现时，要找出是谁在清规则集。
- **LOHA 的 `accept` 越不过别的链的 `drop`。** forward 钩子上的每条 base chain 依次判定同一个包，`accept` 只结束它所在的链，而任何一条链里的 `drop` 都是最终结果。主机上别的防火墙如果在 forward 上默认丢弃，就必须自己放行 LOHA 转发的流量：至少要有放行已建立连接的 `ct state established,related accept` 和放行经过地址转换的连接的 `ct status dnat accept`；默认出口 SNAT 也交给了 LOHA 的话，还要放行内部网络访问外部的新连接。`loha doctor` 会列出其他默认丢弃的 forward 链。

多张表挂在同一个钩子上时，内核按优先级从小到大执行。LOHA 的优先级是固定的：nat 链 -128（排在通常的 -100 之前），postrouting 99（排在通常的 100 之前），forward -5（排在通常的 0 之前）。所以别的表如果对同一个监听地址和端口也做端口转发，生效的是 LOHA 的映射，对方的不生效，与两张表谁先加载无关。

### 同一保护范围只能有一个保护者

从外部进入保护范围的转发流量，没有经过 LOHA 授权的，LOHA 一律丢弃。同一台主机上如果还有其他软件往这个范围做端口转发（例如 Proxmox 防火墙或别的转发工具把端口映射给内部网络里的虚拟机），这些连接同样会被丢弃。同一保护范围只能有一个保护者，而且它必须知道这个范围内所有合法的映射。

办法有两个：把那段地址移出 `PROTECTED_NETS`，让对方的转发通过；或者改由 LOHA 来做这个映射。在[严格模式](#严格模式)下，保护范围是全部目标，只剩后一种办法。落点不在保护范围内的转发，LOHA 不管，照常通过。

`loha doctor` 会让这类冲突看得见，每一项都只告警：

- 被其他软件转换进保护范围、因此被丢弃的连接，单独记在计数器 `foreign_dnat` 里（`sudo nft list counter ip loha_port_forwarder foreign_dnat`）。它不受 `COUNTER_MODE` 控制，每次 reload 清零，所以非零就表示上次 reload 以来发生过这种丢弃。
- 其他 nft 表对 LOHA 的监听地址和端口做端口转发时，指出所在的表和链。
- 其他默认策略为 drop 的 forward base chain 会被列出。
- 外部接口是网桥、`net.bridge.bridge-nf-call-iptables` 为 1，并且开着严格模式，或别的表的 forward 链里有丢弃从外部接口进来（`iifname`）的流量的规则（如[兜底表](#停止-loha-后由主机防火墙兜底)的最后一条）时，“网桥检查”会告警：两者都会丢弃进出桥接在它上面的虚拟机的所有 IPv4 新连接。接口、这个键或规则集读不到时，它告警而不是通过。

> [!NOTE]
> doctor 只读取 nft 规则集；经传统 `iptables`（不是 `iptables-nft`）加载的规则，它看不到。

### 停止 LOHA 后由主机防火墙兜底

`loha stop` 删除整张 LOHA 规则表（包括保护规则），`net.ipv4.ip_forward` 保持原样，输出里会就此给出警告。它不关闭转发，因为主机上的其他软件（Docker、VPN、虚拟机）可能依赖转发，而 LOHA 无法知道。所以 LOHA 停止后，转发仍开着，却不再有 LOHA 的过滤：与外部接口同一网段的邻居或上游路由器，只要把目的为内部地址的包路由到本机，就能访问每台内部主机的所有端口。卸载之后也是如此。

如果 LOHA 停止期间内部网络仍须受保护，就让主机防火墙丢弃从外部接口进来、且没有经过端口转发的转发流量：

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

把 `eth0` 换成外部接口（`EXTERNAL_IFS`），随主机防火墙一起加载这张表，例如写进 `/etc/nftables.conf`。它属于主机防火墙，不归 LOHA 管。

三条规则从上到下依次判断，第一条做出裁决的规则说了算：

1. `ct state established,related accept`：已建立的连接和与之相关的包放行。内部主机主动访问外部时，回包是从外部接口进来的，靠这一条通过。
2. `ct status dnat accept`：经过目的地址转换的连接放行。LOHA 的映射就是这样的连接，它们的第一个包从外部接口进来，靠这一条通过；哪些转换可以进入保护范围，LOHA 已经在更靠前的优先级上把过关了。
3. `iifname "eth0" drop`：其余从外部接口进来的包全部丢弃。

链的默认策略是 accept，所以从内部接口进来的转发（内部网络访问外部）不受限制。

**顺序为什么重要。** 第三条必须排在最后。把它放到前面，外部应答内部主机的回包和 LOHA 映射的连接都会先被它丢掉：内部主机上不了网，端口转发全部中断。前两条的先后不影响结果，把已建立连接放在最前面，是因为绝大多数包都走这一条。

**为什么不写成“丢弃去往内部网络的流量”。** 那样看起来更直接，却会连 LOHA 转发的流量一起丢掉：LOHA 表里的 `accept` 越不过这张表里的 `drop`，而 LOHA 转发的连接，目的地正是内部网络。按“是否经过地址转换”来区分，才能让 LOHA 的映射通过。

LOHA 运行时，这张表不妨碍它：映射由第二条放行，回包属于已建立的连接，内部网络访问外部的连接不是从外部接口进来的。LOHA 停止后，再没有谁为从外部进来的新连接做地址转换，它们全部被第三条丢弃。使用前请留意：

- 第二条放行的是**所有**做过 DNAT 的连接，不只是 LOHA 的。LOHA 停止期间，主机上其他程序的端口转发仍然由它放行。
- 这张表的类型是 `inet`，对 IPv6 同样生效，而 LOHA 本身不过滤 IPv6。要经由它开放 IPv6 端口，见下一节。
- **外部接口是一个还桥接着虚拟机的网桥时**（例如桥接了虚拟机的 `vmbr0`），先确认桥接的 IPv4 是否会进入 IP 钩子。加载了 `br_netfilter` 且 `net.bridge.bridge-nf-call-iptables` 为 1 时，桥接的 IPv4 流量会经过 forward 钩子，入接口报成网桥本身，于是最后一条规则会丢弃进出这些虚拟机的所有 IPv4 新连接（ARP 不经过 IP 钩子，它们的地址仍能解析）。没有加载这个模块或该值为 0 时，桥接流量根本不会进入这张表。用 `sysctl net.bridge.bridge-nf-call-iptables` 检查；这个键不存在，说明没有加载 `br_netfilter`。这样的主机上不要照搬这张表：规则需要按网桥结构调整，本手册不涉及那种写法。`loha doctor` 的“网桥检查”在这样的主机上发现这种规则时会告警。

### 用主机防火墙保护转发的 IPv6

LOHA 不过滤 IPv6：它的表只处理 IPv4。主机转发 IPv6（`net.ipv6.conf.all.forwarding=1`）、内部主机又持有全局可路由的 IPv6 地址时（例如托管商路由给本机的前缀），只要主机防火墙不过滤，这些地址的每个端口都能从外部访问，无论 LOHA 是否在运行。主机不需要路由 IPv6 时，关闭 IPv6 转发；否则让主机防火墙丢弃从外部接口进来的新 IPv6 连接，再按“地址 + 协议 + 端口”逐项放行要对外开放的服务。主机上已有上一节的兜底表时，放行规则写进它的链里，放在丢弃规则之前：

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

把 `eth0` 换成外部接口，把地址和端口换成要开放的服务的，每个“地址 + 协议 + 端口”一条规则。这张表能否生效取决于规则的顺序：

1. `ct state established,related accept` 在最前。它放行内部主机主动发起的连接的回包、经放行规则进来的连接的后续包，以及与这两类连接有关的 ICMPv6 差错报文。
2. `ct status dnat accept` 让 LOHA 的 IPv4 映射通过，作用与上一节相同。LOHA 不做 IPv6 端口转发，没有哪个 IPv6 连接能靠这一条通过。
3. 接着是放行规则，每条放行发往一个地址、协议和端口的新连接。
4. `iifname "eth0" drop` 在最后，丢弃从外部接口进来的其他一切：IPv6，以及和兜底表一样，没有经过端口转发的 IPv4。写在它后面的规则永远不会被匹配。

几点要注意：

- **不要挡住 ICMPv6 差错报文。** IPv6 路由器不分片，主机靠 Packet Too Big 得知更小的路径 MTU。与已跟踪连接有关的 ICMPv6 差错报文属于 `related`，由第一条放行；不要去掉 `related`，也不要在第一条之前加丢弃 ICMPv6 的规则，否则包一旦超过路径 MTU，连接就会卡住。从外部来的其他 ICMPv6（例如发给内部主机的回显请求）属于新流量，由最后一条丢弃。
- **放行规则要写进这条链，不要写进另一张表。** 别的表里的 `accept` 越不过这张表的 `drop`。
- **这张表只过滤转发的流量。** 邻居发现以及其他发给主机本身的流量走 input 钩子，这张表既不会打断它们，也不保护主机自己的服务。
- **桥接到外部网桥的虚拟机不经主机路由。** 默认情况下（没有加载 `br_netfilter`，或 `net.bridge.bridge-nf-call-ip6tables` 为 0），它们的流量在二层交换，不经过主机的 forward 钩子，这张表管不到它们；请在虚拟机内过滤，或使用作用于桥接流量的防火墙。加载了 `br_netfilter` 且该值为 1 时，桥接的 IPv6 也会经过 forward 钩子，入接口报成网桥本身：如果这个网桥就是外部接口，最后一条规则会丢弃桥接虚拟机的邻居发现以及进出它们的所有新连接，这些虚拟机的 IPv6 随之断网，为它们的地址写放行规则也无济于事。用 `sysctl net.bridge.bridge-nf-call-ip6tables` 检查。这样的主机上不要照搬上面的示例。

> [!NOTE]
> 配置好之后，`loha doctor` 的“IPv6 检查”仍然会告警：它只看转发开关和内部接口上的地址与路由，不判断别的表是否已经过滤了它们。确认主机防火墙已经处理，这条告警就可以忽略。

## 11 排错建议

### 安装前先演练

准备第一次安装或重装时，先用已验证的安装命令在末尾追加 `--dry-run` 跑一遍；已经装好的主机用 `sudo loha setup --dry-run`。它不修改系统，却能提前暴露很多环境层面的问题。

### 先看摘要 诊断 规则表

多数问题先看这三处就能缩小范围：

```bash
sudo loha list
sudo loha doctor
sudo nft list table ip loha_port_forwarder
```

它们分别回答三件事：LOHA 自己保存了什么；LOHA 认为系统哪里异常；内核里现在到底有没有 `loha_port_forwarder` 表、里面是什么。

doctor 是只读的，不会改动任何东西。每项检查输出一行，前面是级别；有些检查下面还有缩进的细节和处理建议。下面是一段节选：

```
[通过] 配置检查：loha.conf 有效
[警告] 控制面运行状态检查：无法证明运行状态已同步
  同步原因：apply_unrecorded
[失败] nft 运行检查：loha 服务正在运行，但 live loha_port_forwarder table 不存在
  Error: No such file or directory
  请执行 `loha reload`，或检查 `systemctl status loha` 以恢复 live table。
诊断总结：1 项失败，3 项警告
```

**失败**表示 LOHA 现在不能正常工作，或者运行的不是你保存的配置，需要处理；有失败项时退出状态是 1。**警告**表示有需要你判断的情况，不一定是问题，不影响退出状态。

| 检查 | 内容 |
| --- | --- |
| 依赖检查 | `python3`、`nft`、`ip` 是否可用 |
| 控制面运行状态检查 | 正在运行的是否就是保存的配置 |
| 能力检查 | 最近一次加载是否因内核或 nft 缺少能力被拒绝；组件版本是否低于已验证的最低版本 |
| 配置检查、规则检查 | 两个文件能否解析、是否合法。`loha.conf` 无效时，后面的检查不再进行 |
| systemd 检查 | 服务单元是否存在、是否启用、是否在运行 |
| 运行时 sysctl 检查 | `ip_forward` 是否为 1；有没有 sysctl 文件会把它关掉。这样的文件在调优模式改回 `system` 时生效；命令随后重新加载正在运行的服务，服务未运行时只给出警告，见[高级 NAT](#高级-nat) |
| nft 运行检查 | 内核里有没有 LOHA 的表和映射表 |
| 共存检查 | 保护拦截了多少其他软件的转发；别的表是否对同一监听地址和端口做转发；别的 forward 链是否默认丢弃 |
| 网桥检查 | 外部接口是网桥且 `net.bridge.bridge-nf-call-iptables` 为 1 时，严格模式或别的表里针对该接口的丢弃规则是否切断了桥接在它上面的虚拟机 |
| 监听冲突检查 | 本机有没有进程在映射会接管的地址上监听映射端口，与 `port add` 的检查相同 |
| 对外暴露检查 | 每个监听地址开放了哪些端口 |
| 保护检查 | 当前的保护范围，以及没有被保护到的内部网段 |
| 规模检查 | 映射数量是否超过建议值（仅超过时出现） |
| 运行时绑定检查 | 外部接口和监听地址的配置；监听地址是否在本机上；是否具备本机地址检查的能力 |
| 地址检查 | 外部接口的地址是否是动态的 |
| 回流检查 | 动态监听方式下，回流会映射本机的哪些地址 |
| IPv6 检查 | IPv6 转发是否让内部主机暴露在外 |
| 渲染检查 | 保存的配置能否渲染成规则 |
| rp_filter、Conntrack 检查 | 调优文件和内核里的实际值是否与配置一致 |

其中两项告警指出的是 LOHA 不覆盖的情况，值得单独说明：

- **IPv6 转发已开启，且内部接口上有可从外网访问的 IPv6。** “内部接口”指除 `lo` 和外部接口以外的所有接口；“可从外网访问”指不在 `fc00::/7`（唯一本地地址）和 `fe80::/10`（链路本地）之内——接口上的全局地址，或主路由表里经内部接口出去的非默认路由，例如路由给下游路由器的前缀。告警逐条列出。转发开着但没有这样的地址或路由时（例如 Docker 打开了转发，内部只有唯一本地地址），这一项通过；读不到地址或路由时告警，而不判为通过。处理办法见[用主机防火墙保护转发的 IPv6](#用主机防火墙保护转发的-ipv6)。
- **外部接口的地址是动态的，而 `LISTEN_IPS` 写的是固定地址。** 地址一变，新地址不在 `LISTEN_IPS` 里，原来的映射随之失效。请改用[动态监听方式](#动态监听方式)，或给外部接口配置静态地址、DHCP 保留地址。

### 外部访问不通时这样查

按从近到远的顺序：

1. **规则保存了吗，应用了吗。** `sudo loha list` 看规则在不在、监听地址下有没有那个端口。再看 `sudo loha doctor` 的“控制面运行状态检查”：原因是 `config_not_applied`，说明改完没有 reload。
2. **服务在运行吗。** doctor 的 systemd 检查和 nft 运行检查。服务没运行就 `sudo loha start`。
3. **客户端访问的是不是监听地址。** 固定方式下，目的地址必须在 `LISTEN_IPS` 里，并且在本机上（“运行时绑定检查”）。指定地址的规则只对它写的那个地址有效。
4. **包到了主机吗。** 在外部接口上抓包确认。包根本没到，问题在上游：云安全组、上级路由器，或者地址没有路由到这台主机。
5. **LOHA 丢了它吗。** `sudo nft list table ip loha_port_forwarder` 看 forward 链里各条丢弃规则的计数器有没有增长。把 `COUNTER_MODE` 设成 `all` 再 reload，放行授权连接的规则也会计数，可以确认连接有没有被 LOHA 放行。
6. **别的防火墙丢了它吗。** doctor 的“共存检查”报告别的 forward 链默认丢弃，或别的表对同一个地址和端口做转发时，见[第 10 章](#10-与现有防火墙共存)。
7. **后端的回包回得来吗。** LOHA 对外部来的映射连接不改源地址，后端看到的是客户端的真实地址。因此后端的回包必须经这台主机返回：检查后端的默认网关，或相应的回程路由。
8. **后端自己在听吗。** 检查后端主机的监听状态和它自己的防火墙。
9. **本机也在监听这个端口吗。** “监听冲突检查”有告警时，从监听地址访问这个端口到达的是后端，而不是本机上的同端口服务。

问题只出现在回流或 WAN-to-WAN 场景时，补查 `ENABLE_HAIRPIN` 是否开启、动态方式下的“回流检查”，以及当前的 `rp_filter`：

```bash
sudo loha rpfilter status
sudo sysctl net.ipv4.conf.all.rp_filter net.ipv4.conf.default.rp_filter
```

### reload 失败时这样分层

reload 的错误可以按失败在哪一层来分，退出状态已经给出了第一层线索。

**状态 4：有别的操作在进行。** 稍后重试。

**状态 2 或 3：保存的文件有问题。** reload 开始前先解析两个文件，语法错误（2）和内容不合法（3）会直接报出来，`rules.conf` 的错误带行号——常见的是语法写错、引用了没有声明的后端名称，或者手工写进 `loha.conf` 的 `auto` 没有经过 `config normalize` 展开。修正文件，或者用 `sudo loha config rollback` 回到上一份快照。报 `loha.conf 与 rules.conf 不相容`（状态 5）时，两个文件各自合法、放在一起却不能配合，多半是指定地址的规则与 `LISTEN_IPS` 对不上；错误信息会告诉你是用回退还是手工修正。报 `缺少 loha.conf；请先运行 'sudo loha setup'`（状态 9）则是还没有配置过，运行 `sudo loha setup`。

想在不动内核的前提下单独确认“保存的文件能不能渲染并通过 nft 的检查”，可以直接让加载器检查一遍（Debian 包的路径是 `/usr/libexec/loha/loader.sh`）：

```bash
sudo /usr/local/libexec/loha/loader.sh check
```

**状态 5，`loha.service 未运行`。** 服务没有运行，用 `sudo loha start`。

**状态 5，systemd 报告 reload 失败。** 文件通过了解析，加载器在应用时失败了。看服务状态和日志：

```bash
sudo systemctl status loha --no-pager
sudo journalctl -u loha -b --no-pager
```

常见的原因：

- **nft 拒绝了规则。** 事务整体被拒绝，内核里的旧表不变，转发照旧。日志里是 `capability_missing: C...` 时，说明内核或 nft 缺少某项能力，`loha doctor` 的“能力检查”会给出 nft 的原始报错。
- **内核调优没有应用成功。** 例如缩小 conntrack 容量被拒绝，或某个 sysctl 值写入后回读不一致（可能被别的配置覆盖）。
- **某个命令超时。** 日志里有 `timed out after ... seconds and was killed`。

`LISTEN_IPS` 中的地址不在本机上**不会**使 reload 失败：reload 照常成功并给出告警。

**状态 5，`runtime synchronization is not verified`。** 加载器结束了，但事后核对没有通过，括号里是原因，见下一节。

**状态 8。** 只在 `--drop-connections` 时出现，见[应用变更](#应用变更)。

无论哪种失败，都可以用 `sudo loha rules render` 看 LOHA 打算加载什么；`/run/loha/loha_debug.nft` 是最近一次**成功**加载的规则副本，两者对比就能看出这次改动了什么。加载失败之后，直到下一次成功的 reload 之前，`loha doctor` 会一直提示 `apply_unrecorded`。这是有意的：一次没有完成的加载不能算数。

#### 能力代号

| 代号 | 能力 |
| --- | --- |
| C1 | 四条基础链及其钩子 |
| C2 | 授权判定用到的 conntrack 匹配 |
| C3 | 用 conntrack 的值拼接成键、在集合中查找 |
| C4 | 用映射表做 DNAT |
| C5 | 网段集合 |
| C6 | SNAT 和 masquerade |
| C7 | TCP MSS Clamp（仅启用该功能时需要） |
| C8 | 加载后的表能被读回并解析 |
| C9 | `fib` 本机地址匹配（动态监听方式必需；固定方式可选） |

### 运行态未同步时这样看

`sync_status` 为 `unsynced` 时，`sync_reason` 说明原因。它出现在 `loha doctor` 的“同步原因”一行，以及 `--json` 输出的 `control_plane` 里。状态查询只读、不修复。

| 原因 | 含义 | 怎么办 |
| --- | --- | --- |
| `apply_unrecorded` | 没有已完成的加载记录：从未加载过、上次加载失败或被中断、服务已经 stop，或者刚开机服务还没启动 | `sudo loha reload`；服务没运行则 `sudo loha start` |
| `config_not_applied` | 保存的配置或规则不是当前这张表加载时用的那一份；保存的文件无法解析时也是这个原因 | `sudo loha reload` |
| `service_inactive` | 服务没有运行 | `sudo loha start` |
| `sysctl_unverified` | LOHA 管理的内核参数与配置不符或读不到，例如 `ip_forward` 被改成了 0 | `sudo loha reload`，并找出是谁改的 |
| `nft_table_missing` | LOHA 的表不存在了 | `sudo loha reload`；见[第 10 章](#10-与现有防火墙共存) |
| `nft_semantic_mismatch` | 表的结构与预期不符：链、集合、映射表、元素或规则条数被改动 | 同上 |
| `nft_drift` | 结构相符，但表的内容自加载之后发生了变化 | 同上 |
| `service_state_unknown`、`nft_observation_unknown`、`observation_timeout` | 没能读到服务状态或内核里的表，或者查询超时 | 先重试状态查询 |
| `state_changed_during_observation` | 查询期间配置被别的命令改了 | 重试 |

`nft_table_missing`、`nft_semantic_mismatch`、`nft_drift` 三种意味着表在加载之后被改动或删除了，doctor 把它们报为失败项，并提示可能是其他程序所为；其余原因只报警告。倒数第二行的三种原因表示“没有证明已同步”，不表示“规则不对”——写自动化时应先重试查询，不要直接 reload。

### 高并发或 table full

怀疑问题出在容量而不是语法时，先看：

```bash
sudo loha conntrack status
```

出现 `table full` 时，优先考虑提高 `nf_conntrack_max`、相应调整哈希桶数，并重新评估宿主机的内存和连接模型，见 [conntrack 调优](#conntrack-调优)。

## 12 常见问题

### FAQ 1 每条新连接都检查，开销大吗

通常不大。检查只在新连接建立时做一次，是集合里的哈希查找；已建立连接的数据包不再检查。

从来收不到回包的连接（例如单向 UDP 流）每个包都算新连接，每个包都要检查一次。按项目在低配网关上的实测，只有这种情形比打标记的做法明显多花开销：单条 10 万包/秒的流，约多占一个 CPU 核的 11%。吞吐和建连速度没有差别。

### FAQ 2 Traefik 这类带转发功能的软件和 LOHA 怎么分工协作

Traefik、Pangolin、Nginx Proxy Manager 这类工具更偏应用入口与代理编排。以 Pangolin 为例，假如你现在把它直接跑在 PVE 宿主机上，同时还让它承担大量基础转发，更清楚的协作方式是：

1. 在宿主机上安装 LOHA。
2. 把 Pangolin 放到单独的 VM。
3. 用 LOHA 把 `80/tcp`、`443/tcp` 以及它的隧道端口（如 `51820/udp`、`21820/udp`）转给 Pangolin VM。
4. 让 Pangolin 继续负责它擅长的 Web 反代、认证、策略和穿透。
5. 不需要应用层能力的服务端口，直接由 LOHA 转给目标后端。

这样分工的原因很直接：LOHA 适合宿主机上的三层、四层转发控制，Pangolin 这类工具适合应用层入口、代理和访问策略。收益也不只是性能：宿主机负责公网入口、基础 NAT 和端口转发，应用入口 VM 负责站点、证书、身份认证和访问策略，职责分开之后边界更清楚，也更容易维护。

### FAQ 3 上游防火墙后端变化后怎么办

例如在 Proxmox VE 上，节点开启 `nftables: 1` 之后，宿主机防火墙后端会从 `pve-firewall.service` 变成 `proxmox-firewall.service`，LOHA 的启动顺序应该跟着变。三种处理方式：

1. 运行 `sudo loha setup` 并接受已保存的回答，或运行 `sudo loha setup --non-interactive`。Debian 包和源码安装都适用。
2. 源码安装也可以重新运行已验证的安装命令。
3. 自己添加一个 drop-in，例如 `/etc/systemd/system/loha.service.d/override.conf`，内容为 `[Unit]` 和 `After=proxmox-firewall.service`，再执行 `systemctl daemon-reload`。

前两种方式会重新探测上游防火墙，重写 `host.conf`。不要直接修改 `host.conf`：它归 LOHA 管理，下次 setup 会被重写；自己的设置放进另一个 drop-in 文件。目录里有你自己的文件时，卸载会保留 `loha.service.d` 目录并给出提示。

### FAQ 4 无法写入 rules.conf 通常是什么原因

大多数情况下是权限问题，不是规则语法问题。所有管理命令，包括新增后端、修改端口规则、`reload`、`doctor` 和读取运行状态，都必须以 root 执行。只有 `loha version` 和帮助输出例外；不存在可由普通账号执行的管理命令，只读的也不行。

### FAQ 5 当前版本是否必须依赖 systemd

是的。LOHA 的数据面是内核里的 `nftables` 规则，不是常驻的用户态进程；但安装、服务管理、`reload` 和 `doctor` 都围绕 `systemd` 设计。

### FAQ 6 改了规则，为什么不生效

所有修改都只是保存，要 `sudo loha reload` 才应用。`loha doctor` 的“控制面运行状态检查”会告诉你保存的与正在运行的是否一致。

### FAQ 7 reload 会断开现有的连接吗

不会。连被删除的映射上的连接也会继续，直到自己结束。要立即断开，用 `reload --drop-connections`（UDP 有一项限制，见[应用变更](#应用变更)）。另外，每次 reload 都重建整张表，计数器会从零开始。

### FAQ 8 我写在配置文件里的注释不见了

LOHA 重写 `rules.conf` 或 `loha.conf` 时使用规范格式，不保留注释和原来的排列。

### FAQ 9 Docker 发布的端口不通了

多半是容器地址落在了保护范围里，或者启用了严格模式。看 doctor 的“共存检查”，处理办法见[同一保护范围只能有一个保护者](#同一保护范围只能有一个保护者)。

### FAQ 10 loha stop 之后，外面还能直接访问内部主机

stop 不关闭转发，见[停止 LOHA 后由主机防火墙兜底](#停止-loha-后由主机防火墙兜底)。

### FAQ 11 重启主机之后要手动做什么吗

不用。`loha.service` 开机自动加载保存的规则，核验之后才开启转发；监听地址晚一些才出现也没关系，见[为什么不需要常驻用户态进程](#为什么不需要常驻用户态进程)。

## 13 命令参考

所有管理命令都需要 root 权限；只有帮助输出和 `loha version` 可由非 root 用户执行。各命令的 `--help` 是最终依据。

### 如何阅读命令写法

- `<...>` 表示必填参数，`[...]` 表示可选参数。
- 命令名、选项、配置键和路径保持实际写法，不翻译。
- 参数名不够直观时，在命令下面补一行说明。

### 常用命令总览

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

不带任何命令运行 `loha` 打开交互菜单。

### 后端与端口规则

```bash
sudo loha backend add <name> <ip>
sudo loha backend rm <name>

sudo loha port add [--force] <tcp|udp> <orig_port_spec> <dest_addr> [dest_port_spec]
sudo loha port rm <tcp|udp> <orig_port_spec>
sudo loha port prune [--dest <name|ip>] [--proto <tcp|udp>] [--range <orig_port_spec>]
```

- `name`：后端名称，以字母开头，只含字母、数字和 `_`，保存时统一为大写。`backend add` 对已有名称是修改地址；`backend rm` 只能删除没有被规则引用的后端。
- `orig_port_spec`：监听端口，可以是单端口、`起-止` 范围或 `起点+偏移`；前面可以加监听地址，如 `203.0.113.11:8443`。`port rm` 用同样的写法。
- `dest_addr`：后端名称或 IPv4 地址。
- `dest_port_spec`：后端端口；不写时与监听端口相同。
- `--force`：跳过本机监听冲突检查。
- `port prune` 至少要一个过滤条件，见[批量删除规则](#批量删除规则)。

这些命令都支持 `--check`。

### 渲染、重新加载与诊断

```bash
sudo loha rules render
sudo loha list
sudo loha start
sudo loha stop
sudo loha reload [--drop-connections]
sudo loha doctor
loha version
```

- `rules render` 输出按当前 `loha.conf` 和 `rules.conf` 渲染出的完整 nft 规则，不应用，不加载任何东西，也不读内核里的表。固定方式的入口规则按上次完成的加载时的样子渲染（带或不带本机地址检查）；没有加载记录时按带检查渲染，并在标准错误里说明。
- `list` 展示的是保存的配置和映射摘要，不是完整的运行诊断。
- `reload`、`start`、`stop` 的语义见[应用变更](#应用变更)。`start` 是普通的 `systemctl start`，不是“服务已经 active 时也强制重建一次”的捷径。
- `doctor` 把 systemd、内核里的表、监听冲突、运行时绑定和系统特性一起检查，见[先看摘要 诊断 规则表](#先看摘要-诊断-规则表)。

### 配置与回退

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

- `config show` 把核心配置、运行时绑定和系统特性状态一起显示。
- `config set` 校验并保存一个配置项，列表用逗号分隔。支持 `--check`。
- `config normalize` 把 `loha.conf` 重写成规范格式，并展开 `auto` 这类输入捷径。支持 `--check`。
- `config history` 不带参数时等同于 `show`。
- `config rollback` 的 `latest`（默认）表示最近的可用回退目标，`<1-20>` 按 `config history` 列表里的编号选择；`--apply` 表示恢复文件后立刻应用，不带时只恢复文件。
- `config wizard` 交互式修改核心配置，只保存。
- `setup` 问同样的问题，然后保存配置、重写调优文件和 drop-in，服务在运行时 reload，没有运行时 start；它不支持 `--json`。

### rp_filter 与 conntrack

```bash
sudo loha rpfilter status
sudo loha rpfilter set <system|loose-scoped>

sudo loha conntrack status
sudo loha conntrack profile <conservative|standard|high>
sudo loha conntrack set <max>
sudo loha conntrack system
```

- 这些命令独立维护内核调优，保存后立即应用，不必回到完整的配置向导。`set`、`profile`、`system` 都支持 `--check`。
- `conntrack set <max>`：1 到 1,048,576 之间的 `nf_conntrack_max` 目标值。
- `conntrack system`：删除 LOHA 的调优文件，把后续的管理权交回系统；不恢复 LOHA 开始管理之前的数值。
- `CONNTRACK_MODE` 可取 `system`、`conservative`、`standard`、`high` 或 `custom`；配置为其他值时会被拒绝，错误信息列出这些模式。

### 更新检查命令

```bash
sudo loha update status
sudo loha update check
sudo loha update auto [status|enable|disable]
```

- `update status` 显示缓存的结果，不联网。
- `update check` 立即检查并刷新缓存；检查失败时以状态 5 退出，另一次检查正在进行时以状态 4 退出。
- `update auto` 显示（`status`，默认）或修改菜单是否自动检查。
- 它们都不下载、也不安装任何东西，见[更新检查](#更新检查)。

### 面向自动化的能力

LOHA 从一开始就把脚本、编排工具和 Agent 当作与人同等的使用者，而不是事后补一个机器接口。菜单能做的每一件事都有对应的命令；每条命令都能先预演、再执行；执行的结果和失败的原因都有稳定的分类，不需要去解析给人看的文字；两个调用方同时修改时，结果要么一致，要么明确告诉你撞车了。具体来说：

- **`--json`**：写成 `loha --json <command>`，也可以写在命令之后（`loha list --json`）。每个命令只输出一个 JSON 文档，出错时也是，参数错误也不例外。适用于除 `setup` 以外的所有命令。
- **`--check`（也可写作 `--dry-run`）**：适用于会修改 `loha.conf`、`rules.conf` 或调优文件的命令。它完成全部校验并预演结果，但不写文件、不留快照、不执行 sysctl。
- **稳定的分类**：每个响应都带 `schema_version`（目前是 2）、结果分类或错误分类，以及与进程退出状态一致的 `exit_code`。
- **明确的锁冲突**：另一条命令持有控制锁时，返回状态 4，而不是把两次写入悄悄交错在一起，见[控制面一致性与并发修改](#控制面一致性与并发修改)。
- **可查询的运行态**：`sync_status` 随时回答“正在运行的是不是保存的那一份”。

成功的响应：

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

失败的响应：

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

`error.message` 是英文原文，不随 `LOCALE` 变化；程序判断请用 `error.category`、`error.code` 和 `exit_code`。

从自动化一侧消费 LOHA 的状态时，最实用的是这些入口和字段：

- `loha --json config show`：`control_plane` 里有 `sync_status`、`sync_reason`、`exposed_ports`（按保存的规则，每个监听地址开放的端口，例如 `{"203.0.113.10": ["tcp 443"]}`；动态方式下只有一个键 `dynamic`）、`missing_listen_ips` 和 `listen_local_check`。
- `loha --json list`：每条端口规则带 `listen_ip`，指定地址的规则为该地址，通用规则为 `null`；`summary` 里有 `listen_mode`（`static` 或 `dynamic`）、`listen_ips` 和 `hairpin_exclude_nets`。它只反映保存的配置。
- `loha --json reload`、`start`、`stop`：返回 `sync_status` 和 `sync_reason`；reload 与 start 另有 `missing_listen_ips` 和 `listen_local_check`；带 `--drop-connections` 时另有 `connections`（`revoked_mappings`、`matched`、`deleted`），失败时 `error.details` 里有 `committed`、`matched`、`deleted`、`remaining` 和 `errors`。
- `--check` 配合 `--json`：`would_change` 表示是否会有变化，`artifacts` 列出每个会被写入或删除的文件及其新内容。
- 不带 `--check` 的修改命令（`backend`、`port`、`config set`、`normalize`、`wizard`、`rollback`、`config history enable` 与 `disable`、`rpfilter set`、`conntrack`、`update auto enable` 与 `disable`）：文字输出要求运行 `sudo loha reload` 时，`reload_required` 为 `true`，判断方式见 [7 日常使用](#7-日常使用)；服务已停止时为 `false`，因为下次启动会加载保存的内容。保存之后读不到状态时为 `null`，例如另一个命令占用控制锁超过 10 秒等待：改动照样已保存，命令仍以 0 退出，文字输出会提示 reload；是否真的需要，运行 `sudo loha doctor` 查看。这时 `loha --json config rollback` 的 `sync_status` 和 `sync_reason` 也为 `null`。`--check` 的输出没有这个字段，因为什么都没有保存；当前状态见其 `control_plane`。
- `loha --json rpfilter set`、`conntrack`，以及修改调优键的 `config set`：改动删除了 LOHA 的 sysctl 文件时，`actions` 中有 `sysctl_system: true` 和 `service_reload`；随后重新加载了正在运行的服务时 `service_reload` 为 `true`，见[高级 NAT](#高级-nat)。为 `false` 时，`warnings` 列出文字输出给出的警告，含 `message_key`（`mutation.sysctl_reload_service_stopped` 或 `mutation.sysctl_reload_service_unknown`）和 `rendered`。
- `loha --json backend add`：`previous` 是这个名称原来的地址，新名称为 `null`；`--check` 也给出。
- `loha --json doctor`：每项检查有 `level`（`pass`、`warn`、`fail`）、`summary`、`detail`、`hint`，以及适合程序判断的 `summary_key`；只要有失败项，`ok` 就是 `false`。
- `loha --json config history status`、`loha --json config rollback`：直接给出快照状态和恢复来源，不需要解析给人看的输出。

几个字段的含义：

- `sync_status` 取 `synced` 或 `unsynced`（只有上面 `config rollback` 那种情况为 `null`）；`sync_reason` 只在 `unsynced` 时有值，各原因见[运行态未同步时这样看](#运行态未同步时这样看)。
- `missing_listen_ips` 列出此刻不在本机上的 `LISTEN_IPS` 地址，全部都在时为 `[]`，读不到时为 `null`。它不影响 `sync_status`。
- `listen_local_check`：上次完成的加载带着本机地址检查时为 `true`（动态方式总是如此）；系统缺少 C9 时为 `false`；没有已完成加载的记录时为 `null`。

给自动化的约定：收到状态 4，按明确的重试策略重试；`unsynced` 且原因是 `observation_timeout`、`service_state_unknown` 或 `nft_observation_unknown` 时，表示“没有证明已同步”，应先重试状态查询，不要直接 reload。

### 退出状态

三个程序使用下列退出状态，与 `--help` 列出的相同。取消一律以 130 退出：在任何提问处按 Ctrl-C 或 Ctrl-D、在总览里选取消，以及在卸载确认处回答否。告警不改变退出状态：监听地址尚未出现在本机上，或系统缺少 C9，命令仍以 0 退出。

`loha`：

| 状态 | 含义 | JSON `error.category` |
| --- | --- | --- |
| 0 | 成功 | — |
| 1 | 下文未列出的错误，例如 LOHA 拒绝的不安全路径、预检失败、`loha setup` 的某一步失败；`loha doctor` 有失败项 | `internal` |
| 2 | 参数无效，或 `loha.conf`、`rules.conf` 有语法错误，例如某行不是 `KEY="VALUE"` 形式、某条记录的字段数不对 | `syntax` |
| 3 | 取值未通过校验：配置值、规则里的端口或地址、规则冲突、不存在的后端 | `validation` |
| 4 | 另一条 LOHA 命令持有控制锁，或另一次更新检查正在进行；本命令读取 `loha.conf`、`rules.conf` 之后另一条命令保存了它们（配置向导、`config normalize`），本次什么都没保存；对 `reload --drop-connections`，另一个正在进行，或请求之后配置被改动。重新运行即可 | `lock` |
| 5 | 应用变更失败，例如 nft 或 sysctl 拒绝、命令超时、服务没有运行；配置可能已经保存。手动更新检查失败也是 5 | `apply` |
| 6 | 配置历史或回退失败 | `history` |
| 7 | 需要 root 权限 | `permission` |
| 8 | `reload --drop-connections` 未能断开连接 | `connections` |
| 9 | `loha.conf` 不存在或为空：LOHA 还没有配置过；运行 `sudo loha setup` | `not_configured` |
| 130 | 已取消 | `cancelled` |

`loha-install`（仅源码安装）：

| 状态 | 含义 |
| --- | --- |
| 0 | 成功 |
| 1 | 安装、卸载或 `--config` 文件被拒绝、失败或未完成 |
| 2 | 参数无效 |
| 7 | 需要 root 权限 |
| 130 | 已取消 |

`loha-loader`（由 `loha.service` 运行，请通过 `loha` 命令操作，不要直接用它加载或删除规则）：

| 状态 | 含义 |
| --- | --- |
| 0 | 成功 |
| 1 | 失败 |
| 2 | 参数无效 |
| 7 | 需要 root 权限 |

## 14 文档 测试 翻译

想继续深入，按下面的入口查：

- 快速定位和项目介绍：[README_zh_CN.md](./README_zh_CN.md)
- 英文版手册：[MANUAL.md](./MANUAL.md)
- 各版本的更新记录：[CHANGELOG_zh_CN.md](./CHANGELOG_zh_CN.md)
- 发布签名与验证：[docs/release-trust_zh_CN.md](./docs/release-trust_zh_CN.md)
- nftables 规则如何生成：[docs/nft-renderer-architecture.md](./docs/nft-renderer-architecture.md)
- 术语与翻译基线：[docs/translation-baseline.md](./docs/translation-baseline.md)
- 参与贡献：[CONTRIBUTING.md](./CONTRIBUTING.md)

仓库的验证入口主要是两个脚本：

- `scripts/run_tests.sh`
- `scripts/run_smoke.sh`

翻译相关的文件：

- 仓库内：`locales/*.toml`
- 安装后：源码安装为 `/usr/local/share/loha/locales/*.toml`，Debian 包为 `/usr/share/loha/locales/*.toml`

LOHA 已为多语言做好准备。无论你是想修正文案、补充新语言，还是改进 README 和手册，本项目都欢迎这类贡献。
