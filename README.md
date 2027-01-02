<h1 align="center">
  <img src="Meta.png" alt="Meta Kernel" width="200">
  <br>mihomo · eBPF<br>
</h1>

<p align="center">
  <a href="https://github.com/baiyi461/mihomo/actions"><img src="https://img.shields.io/github/actions/workflow/status/baiyi461/mihomo/build.yml?branch=Alpha&style=flat-square&label=build"></a>
  <img src="https://img.shields.io/github/go-mod/go-version/baiyi461/mihomo/Alpha?style=flat-square">
  <a href="https://github.com/baiyi461/mihomo/releases"><img src="https://img.shields.io/github/release/baiyi461/mihomo/all.svg?style=flat-square"></a>
</p>

这是基于 [mihomo](https://github.com/MetaCubeX/mihomo) 的 Linux / Android eBPF 透明入站分支。mihomo 通用配置与规则语法请参考[上游文档](https://wiki.metacubex.one/)；本文聚焦本分支保留的功能。

## 核心变动

| 特性 | 说明 | 适用场景 |
| --- | --- | --- |
| **eBPF 透明入站** | 通过内核接管本机和下联设备的 TCP / UDP 流量，支持按角色设置策略，并可将符合条件的流量直接放行。 | Linux 网关、Android 热点、旁路由 |
| **规则与 DNS 优先级** | 支持 `ipcidr` RuleSet 绕过和可精确表达的有序静态 DIRECT 预匹配；Fake-IP 与启用中的 DNS 策略优先于端口绕过。 | 本机与下联设备分流 |
| **运行状态诊断** | 提供 `/ebpf` 和 `/ebpf/summary` 接口查看 eBPF 入站状态。 | 部署与故障排查 |

## 配置指南

### eBPF 透明入站

最小配置示例：

```yaml
listeners:
  - name: ebpf-in
    type: ebpf
    mode: hybrid              # local、shared 或 hybrid
    network: [tcp, udp]
    local:
      data-plane: cgroup     # cgroup（默认）或 tc
      dns-mode: hijack        # hijack、respect_policy 或 off
    shared:
      interface: [br0]       # 下联设备接口
      data-plane: packet_rewrite  # packet_rewrite（默认）或 socket_assign
      dns-mode: hijack
```

`local` 处理本机发起的流量，`shared` 处理从 `shared.interface` 转发的下联流量，`hybrid` 同时启用两者。也可以使用 `local.enable` / `shared.enable` 选择角色；`mode` 与 `enable` 不要同时配置。共享网络需要相应的内核特性、权限和网络接口条件。

通过 `bypass-rule-set` 可将真实目标 IP 命中的流量直接放行。规则提供者必须使用 `behavior: ipcidr`；顶层列表作用于所有角色，`local.bypass-rule-set` 和 `shared.bypass-rule-set` 可分别追加角色策略。`local.bypass-exclude` / `shared.bypass-exclude` 则让指定目标优先进入 mihomo 核心，但不选择最终出站。例如：

```yaml
rule-providers:
  CN-IP:
    type: http
    behavior: ipcidr
    format: mrs
    interval: 86400
    path: ./rule_provider/cn-ip.mrs
    url: https://github.com/MetaCubeX/meta-rules-dat/raw/meta/geo/geoip/cn.mrs

listeners:
  - name: ebpf-in
    type: ebpf
    mode: hybrid
    bypass-rule-set: [CN-IP] # 顶层配置对 local 和 shared 生效
    shared:
      interface: [br0]
```

静态 DIRECT 预匹配只编译顺序前缀中可由内核精确表达的目标 `IP-CIDR`、`DST-PORT` 和 `ipcidr` RuleSet。遇到不支持的条件或动作会停止预匹配，剩余规则仍由 mihomo 按原顺序处理。启用 DNS 策略时，端口 53 不进入端口绕过表；存在 Fake-IP 且数据面无法保持其优先级时，静态端口规则留在用户态处理。

启用 Fake-IP 时，Fake-IP 地址需由核心恢复成域名后再按规则处理；`bypass-rule-set` 只针对真实目标 IP，不会为了判断绕过而在 Fake-IP 答案前额外预解析。Fake-IP 过滤仍按 mihomo 的域名过滤配置工作。

配置重载时，`udp-timeout` 和 `bypass-tun-direct` 可原地更新；`bypass-rule-set` 内容会跟随 RuleSet 更新，配置列表变更仍受 shared 规则集为空/非空及 local/shared 是否共用规则表的限制。其他 eBPF 入站选项变化会重建入站，细节见完整配置文档。

### 与 TUN 共存

默认 `bypass-tun-direct: true` 会让被 eBPF 放行、同时被 TUN auto-route 捕获的目标直接连接。不要在同一接口上同时配置 eBPF `shared` 与 TUN `auto-redirect`；`tun.strict-route` 建议保持关闭。完整行为和限制见 [eBPF 配置文档](docs/ebpf-inbound.md)。

### 网络与 DNS

DNS 的 UDP、TCP 和 DoT 上游默认复用连接。若要对其中某个上游关闭复用，可在 UDP/TCP/DoT 服务器地址后添加 `#disable-reuse=true`；此参数不控制 DoH 或 DoQ：

```yaml
dns:
  nameserver:
    - 'tls://1.1.1.1:853#disable-reuse=true'
```

TUN 默认使用 `mips` 协议栈，也可配置 `gvisor`、`mixed` 或 `system`；`mips` 支持设置 TCP 拥塞控制算法：

```yaml
tun:
  enable: true
  stack: mips
  congestion-controller: bbr
```

详细配置、内核能力要求和运行限制见 [docs/ebpf-inbound.md](docs/ebpf-inbound.md)，设备验证记录见 [docs/ebpf-validation.md](docs/ebpf-validation.md)。

## 编译构建

eBPF 功能需要 `with_ebpf` 构建标签。仓库提交了预编译 BPF 对象；Makefile 的 eBPF 发布目标会先生成对象，因此生成阶段需要 Android NDK r29 / Clang 21：

```sh
make linux-amd64-ebpf
make linux-arm64-ebpf
make android-arm64-ebpf
make ebpf_check
```

`make all-ebpf` 构建 Linux amd64 和 arm64；Android arm64 使用独立目标。手动 Go 构建需使用 `with_gvisor with_ebpf` 标签，具体目标和参数以 [Makefile](Makefile) 为准。

## 来源与致谢

- 当前仓库：[baiyi461/mihomo](https://github.com/baiyi461/mihomo)
- 分支基础：[liuran001/mihomo](https://github.com/liuran001/mihomo)
- mihomo 上游：[MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo)
- eBPF 相关实现来源：[TanakaLun/mihomo 的 ebpf-inbound 分支](https://github.com/TanakaLun/mihomo/tree/ebpf-inbound)及 [CHIZI-0618/sing-box](https://github.com/CHIZI-0618/sing-box)

## 许可证

本项目遵循 [GPL-3.0](LICENSE) 许可证。
