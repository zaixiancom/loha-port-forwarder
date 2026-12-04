# LOHA Port Forwarder

[English](./README.md) | 简体中文

LOHA Port Forwarder（简称 LOHA）是一个基于 `nftables` 的 Linux 端口转发 / NAT 控制层：它摒弃了用 `ct mark` / `ct label` 给连接打标记的方法来判断连接是否合法，而是直接核对内核记录的地址转换结果，只放行与映射完全一致的连接。规则加载后程序即退出，不常驻进程。

急着安装？直接看[快速开始](#快速开始)。完整原理、CLI/TUI 参考和排障见 [MANUAL_zh_CN.md](./MANUAL_zh_CN.md)。

[![三分钟看懂 LOHA：官网上的介绍短片，有声、无旁白](./docs/images/film-cover_zh_CN.png)](https://loha.zaixian.com/zh-cn/#film)

## 它解决什么问题

虽然人们越来越少地在公网直接暴露端口，但是端口转发仍然是一种很常见的需求。网上教程常见的纯手写 `nftables` / `iptables` 规则在规模变大后越来越难审查、修改和回退；为此再额外部署一台防火墙 VM，又会引入新的资源开销、运维复杂度和故障域。我们需要一个简单、安全、好管理的方法。

LOHA 适合这样的场景：

- 对外入口已经在 Linux 宿主机上，你需要把它转给 VM、容器或内部主机，同时保留宿主机侧的可见性和可控性。
- 你希望配置可备份、可脚本化、可审查，既方便人工维护，也方便接入 Ansible、编排脚本或 AI Agent。
- 你需要的不只是几条能生效的规则，还包括清楚的安装、配置、`reload`、回退路径。（也可以[只把 LOHA 当作规则生成器](./MANUAL_zh_CN.md#脱离-loha-自行维护)）

## 关于 LOHA 这个名字

LOHA 这个名字体现了项目的设计取向：

- **L**ightweight（轻量）：不需要额外的防火墙 VM，也不依赖常驻的用户态转发进程；规则加载完成后，控制脚本即可退出。
- **O**bservable（可观测）：保存的配置、渲染后的规则和当前运行状态都可以直接查看；程序本身也是装在本机的 Python 源码，随时可以打开审查，而不是黑盒二进制。
- **H**ost-native（宿主机原生）：直接运行在 Linux 宿主机上，复用宿主机自己的 `nftables`、`systemd` 和 `sysctl`，不额外套一层设备式封装。
- **A**uthorization-driven（授权驱动）：新连接只有在内核记录的地址转换与 LOHA 的某条映射完全一致时，才会被转发到受保护的后端，而不是只把 LOHA 当成几条裸 `DNAT` 规则的堆叠。

## 核心特性

- **授权驱动的转发保护**：不同于常见的 ct mark / ct label 打标记做法，LOHA 核对内核 conntrack 记录的原始目的地址、协议、端口与回程源地址、端口，与某条映射完全一致才放行到受保护的后端。其他软件或其他表做的 DNAT 即使指向受保护的后端，也会被拦截并计数；LOHA 不占用任何标记位，与 PVE 防火墙、Docker、WireGuard、策略路由共存时没有标记冲突。
- **简洁的映射管理**：命名后端、单端口与端口范围映射、通用规则与指定监听地址的规则；既可用命令行操作，也有交互式菜单。
- **固定与动态外部地址**：固定外部 IP 可显式列出监听地址；DHCP、PPPoE 等动态地址场景可设为 `LISTEN_IPS="dynamic"`，映射自动跟随外部接口当前地址。
- **回流 NAT 与可选网关功能**：默认开启回流 NAT（Hairpin NAT）；按需开启默认出口 SNAT、WAN-to-WAN 转发、TCP MSS 钳制、严格内部源地址校验，以及 `rp_filter` / `conntrack` 内核调优。
- **原子生效与可回退**：每次 `reload` 在单个 `nftables` 事务中替换整张表；配置变更自动留快照（保留最近 20 份），可回退。
- **适合自动化**：`loha --json <command>` 输出稳定的结果与错误分类；控制面写入串行化，并发修改要么得到一致结果，要么明确返回锁冲突。
- **自检**：`loha doctor` 检查依赖、服务、规则表、端口冲突、共存防火墙与内核参数。

## 当前定位与边界

- 它是端口转发 / NAT 控制层，不是完整防火墙发行版；规则都在独立表 `ip loha_port_forwarder` 中。
- **LOHA 不保护主机自身的服务。** 它的 table 没有 input 链，SSH、网页管理界面等主机服务能否被访问，由主机自己的防火墙决定；严格模式也不改变这一点。
- **IPv6 不受保护。** LOHA 只处理 IPv4：主机自身的 IPv6 服务和转发的 IPv6 流量，完全由主机防火墙决定。IPv6 转发开启且内部接口有可从外网访问的 IPv6 时，`loha doctor` 会警告；请关掉转发，或用主机防火墙保护 IPv6。
- 当前范围聚焦 IPv4、`systemd`，以及“一个外部接口 + 一个或多个对外暴露的外部 IPv4 地址”的常见模型；不以多外部接口对称回程、复杂路由编排、集中式多节点策略管理为当前目标。

## 运行基线

- 已验证的最低版本：Linux kernel 6.1+、`systemd` 252+、`Python` 3.11+（仅标准库）、`nftables` 1.0.6+；推荐 `nftables` 1.0.7+。详见手册的[运行要求](./MANUAL_zh_CN.md#5-运行要求与当前边界)。
- 低于这些版本但通过安装前能力探测的系统仍可运行，属于未经验证的环境，会给出提示。

## 快速开始

1. 安装经过验证的签名发布

LOHA 目前只在 GitHub 发布，每个版本都要与官网 `https://loha.zaixian.com/verify/` 上的副本一致才可信（[发布如何验证](./MANUAL_zh_CN.md#发布如何验证)）。在 Debian 12、13（含 Proxmox VE 8、9）上，以**普通用户**运行：两份下载脚本一致才执行，它只下载和核对，不安装、不调用 `sudo`。

```bash
curl -fsSL --proto '=https' https://loha.zaixian.com/verify/get.txt -o site.txt
curl -fsSL --proto '=https' https://raw.githubusercontent.com/zaixiancom/loha-port-forwarder/main/release/verify/get.txt -o repo.txt
if cmp site.txt repo.txt >/dev/null; then sh site.txt --platform github; else echo "ERROR: site.txt and repo.txt differ or cannot be compared; run neither, and try again later" >&2; false; fi
```

验证通过后，运行它打印的命令：

```bash
sudo apt install ./loha-port-forwarder-<版本>/loha-port-forwarder_<版本>_all.deb
sudo loha setup
```

`loha setup` 探测网络接口、引导你确认配置，然后启动服务。

其他系统或源码安装，见[交互安装](./MANUAL_zh_CN.md#交互安装)；不要在工作目录里以 root 运行 `./install.sh`。

2. 做最基本的安装后检查

```bash
sudo loha doctor
```

> [!TIP]
> 不习惯命令行的用户从这里起可以直接运行 `sudo loha`，在交互式菜单（TUI）里完成下面所有操作。

3. 添加一条最小可工作的转发规则（示例中的地址和端口请换成你自己的）

```bash
sudo loha backend add WEB 192.168.10.20
sudo loha port add tcp 80 WEB
sudo loha reload
```

修改只写入 `/etc/loha/`，`reload` 后才生效。每个命令都会说明是否保存了内容、是否需要 reload。

4. 查看当前配置并预览渲染结果

```bash
sudo loha list
sudo loha rules render
```

端口范围：

```bash
sudo loha port add tcp 8080+9 WEB 18080+9
```

对外 `8080-8089` 转发到 `18080-18089`，两段只要求长度一致。只在某个监听地址上开放时，在端口前写地址：

```bash
sudo loha port add tcp 203.0.113.11:8443 WEB 443
```

## 日常使用

| 操作 | 命令 |
| --- | --- |
| 打开交互式菜单 | `sudo loha` |
| 应用修改 | `sudo loha reload` |
| 应用修改并断开已删除或改写映射上的连接 | `sudo loha reload --drop-connections` |
| 停止 / 启动转发服务 | `sudo loha stop` / `sudo loha start` |
| 查看配置历史 / 回退到上一份快照 | `sudo loha config history` / `sudo loha config rollback --apply` |
| 重新运行配置向导 | `sudo loha setup` |
| 查看版本（无需 root） | `loha version` |

- 配置在 `/etc/loha/loha.conf`，规则在 `/etc/loha/rules.conf`。
- `reload` 要求服务正在运行（否则用 `start`），会清零 LOHA 的计数器；已建立的连接继续转发，加 `--drop-connections` 才断开。
- 管理操作只能以 root 运行，只有帮助信息和 `loha version` 例外；不要给日常账号开覆盖 `loha`、`loha-install`、`loha-loader` 的宽泛 sudo 规则。
- `loha update` 只检查新版本，从不下载或安装。

## 卸载

- **Debian 包安装**：
  - 卸载程序，保留 `/etc/loha` 中的配置与历史快照：`sudo apt remove loha-port-forwarder`
  - 同时删除配置、历史与锁目录：`sudo apt purge loha-port-forwarder`
- **源码安装**：
  - 卸载并保留配置：`sudo loha-install --uninstall`
  - 卸载并删除 `/etc/loha` 中的配置与历史及锁目录：`sudo loha-install --uninstall --purge`

卸载会停止并禁用 `loha.service`，删除 `ip loha_port_forwarder` 规则表，并移除 LOHA 写入的内核调优文件。

## 全面了解与进阶使用

- [MANUAL_zh_CN.md](./MANUAL_zh_CN.md)：工作原理、安装与卸载、CLI / TUI 参考、高级功能、排错和常见问题。
- [发布信任与源码构建](./docs/release-trust_zh_CN.md)：签名 release tag、验证与提权边界、可选的源码树摘要核对和密钥轮换规则。
- [CHANGELOG_zh_CN.md](./CHANGELOG_zh_CN.md)：各版本的更新记录。

## 多语言支持

i18n 是 LOHA 的原生能力。欢迎提出语言需求，或参考 `locales/*.toml` 提交翻译。

## 参与贡献

GitHub 目前是唯一的公开仓库和公共 PR 入口。参见 [CONTRIBUTING.md](CONTRIBUTING.md) 与[发布信任和源码构建](docs/release-trust_zh_CN.md)。

## 许可证

本项目采用 [MIT License](./LICENSE) 授权。

nftables 和 netfilter 是 netfilter 项目的名称；LOHA 与该项目没有隶属关系，也未获其背书。
