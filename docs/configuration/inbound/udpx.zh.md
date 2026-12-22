# UDPX 入站 (`udpx`)

`udpx` 是 `xhttp-box` 自研的高性能多路复用传输协议（需编译标签 `with_udpx`），支持 **QUIC（默认，跨平台）** 与 **FakeTCP（Linux `AF_PACKET`，绕开 UDP QoS）** 两种底层载体，内置 ARQ 可靠重传、可选 FEC 前向纠错、CUBIC / BBR / BBR-QUICHE（可选）/ Brutal 拥塞控制与 1 MiB 流控窗口。

---

## 配置结构

### 1. FakeTCP 模式（推荐，Linux + root / `CAP_NET_RAW`）

```json
{
  "type": "udpx",
  "tag": "udpx-in",
  "listen": "0.0.0.0",
  "listen_port": 58443,
  "transport": "faketcp",
  "psk": "你的32位随机密钥",
  "cipher": "chacha20-poly1305",
  "cc": "brutal",
  "fec": true,
  "server_names": ["cache1-hkg1.steamcontent.com"]
}
```

> 服务端必须放行目标端口并丢弃内核自动发出的 TCP `RST`：
> ```bash
> iptables -I OUTPUT -p tcp --sport 58443 --tcp-flags RST RST -j DROP
> ```

### 2. QUIC 模式（默认，跨平台，支持多条带与端口跳跃）

```json
{
  "type": "udpx",
  "tag": "udpx-in",
  "listen": "0.0.0.0",
  "listen_port": 58443,
  "certificate_path": "/etc/xhttp-box/tls/server.crt",
  "key_path": "/etc/xhttp-box/tls/server.key",
  "ca_path": "/etc/xhttp-box/tls/ca.crt",
  "cc": "bbr",
  "fec": false
}
```

---

## 字段说明

| 字段 | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `listen` / `listen_port` | string / uint16 | 必填 | 监听地址与端口 |
| `transport` | string | `"quic"` | 底层载体：`"quic"`（mTLS 1.3 QUIC）或 `"faketcp"`（Linux `AF_PACKET` FakeTCP） |
| `cc` | string | `"cubic"` | 内层拥塞控制：`"cubic"` / `"bbr"` / `"bbr_quiche"` / `"brutal"`（2 MiB 固定窗口、丢包不降窗）；`bbr_quiche` 为可选 QUICHE 衍生 Go BBR，见下文 |
| `fec` | bool | `false` | 是否启用前向纠错（弱网/高并发小包建议开启；固定模式为 8+1） |
| `path_strategy` | string | `"round_robin"` | 多路径调度策略：`"round_robin"`（默认）或实验性 `"adaptive"` |
| `fec_policy` | string | `"fixed"` | 前向纠错策略：`"fixed"`（默认）或实验性 `"auto"`；`"auto"` 必须同时设置 `"fec": true` |
| `path_explore` | bool | `false` | 实验性已建立路径候选探索；仅 `path_strategy` 为 `"adaptive"` 且 `stripes >= 4` 时生效，默认关闭 |
| `outer_cc` | bool | `false` | 仅 QUIC 模式：是否保留外层 QUIC 拥塞控制（默认关闭，交由内层控制） |
| `psk` | string | FakeTCP 必填 | FakeTCP 预共享密钥（建议 32 字符以上随机串） |
| `cipher` | string | `"chacha20-poly1305"` | FakeTCP AEAD 加密算法：`"chacha20-poly1305"` 或 `"aes-256-gcm"` |
| `server_names` | []string | `[]` | FakeTCP TLS 1.3 伪装 SNI 白名单（空则不限制） |
| `interface` / `local_ip` / `gateway_mac` | string | 自动发现 | FakeTCP 网卡、本地 IPv4、网关 MAC 手动覆盖 |
| `certificate_path` / `key_path` / `ca_path` | string | QUIC 必填 | QUIC 模式双向 mTLS 1.3 证书、私钥与 CA 路径 |

---

## 可选 QUICHE 衍生 BBR（`cc: "bbr_quiche"`）

- 需显式配置 `cc: "bbr_quiche"`，默认值仍为 `cubic`，原 `bbr` 行为与默认配置不变。
- 实现复用 `go.mod` 中 `github.com/sagernet/sing-quic/congestion_meta2` 的 Go BBR（源自 Google QUICHE 的移植），**不是**官方 C++ QUICHE 库；不改变 UDPX 线协议、外层 QUIC 旁路（默认仍由内层掌握拥塞控制，除非显式 `outer_cc: true`）。
- 每个路径拥有独立实例与路径内字节在途统计；ACK/丢失/重复与迟到反馈只结算一次，控制帧占用窗口与 pacing 但不进入带宽采样，空闲后通知应用受限以支持快速恢复。
- 自适应调度、FEC 自动策略与 `path_explore` 仍按既定条件工作；`bbr_quiche` 只替换每路径拥塞控制实现。

## 多路径与自适应实验（默认关闭）

入站与出站共享同一组实验配置字段，线上握手格式保持不变：

- `path_strategy: "adaptive"` 需配合出站 `stripes >= 2` 生效，按路径独立执行质量采样、降级与受限试发；控制帧与 ACK 不受试发限速。
- `fec_policy: "auto"` 要求 `fec: true`，由发送端按对端 ACK/重传反馈在关闭、8+1、6+2 间逐级切换；接收端仍兼容既有多级解码与迟到旧组，不需要额外配置。
- `path_explore: true` 仅使用已经完成身份与地址验证的已建立 stripe，不新增连接；候选晋升后重置质量代次并冷却 30 秒。
- 路径连接失败按代次隔离：单条 QUIC 连接关闭只停用对应路径，其余路径继续服务；全部连接关闭才回收会话。旧配置未填写新字段时行为与原先完全一致。
