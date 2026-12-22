# UDPX 出站 (`udpx`)

`udpx` 出站支持 **FakeTCP（Linux `AF_PACKET`）** 与 **QUIC（跨平台）** 两种载体，内置连接池、0-RTT 建流（FakeTCP）、多路径条带与 Make-Before-Break 目的端口跳跃（QUIC）、以及 TCP + UDP 全流量代理。

---

## 配置结构

### 1. FakeTCP 模式（推荐，绕开跨海 UDP QoS）

```json
{
  "type": "udpx",
  "tag": "hwhk-udpx",
  "server": "203.0.113.10",
  "server_port": 58443,
  "server_name": "cache1-hkg1.steamcontent.com",
  "transport": "faketcp",
  "psk": "你的32位随机密钥",
  "cipher": "chacha20-poly1305",
  "cc": "brutal",
  "fec": true,
  "pool_size": 2,
  "max_streams_per_session": 16
}
```

> 客户端同样需要丢弃内核对服务端端口发出的 TCP `RST`：
> ```bash
> iptables -I OUTPUT -p tcp -d 203.0.113.10 --dport 58443 --tcp-flags RST RST -j DROP
> ```

### 2. QUIC 模式（支持多条带 + 目的端口跳跃）

```json
{
  "type": "udpx",
  "tag": "udpx-quic",
  "server": "203.0.113.10",
  "server_port": 58443,
  "server_ports": "58443-58460",
  "server_name": "cache1-hkg1.steamcontent.com",
  "certificate_path": "/etc/xhttp-box/tls/client.crt",
  "key_path": "/etc/xhttp-box/tls/client.key",
  "ca_path": "/etc/xhttp-box/tls/ca.crt",
  "cc": "bbr",
  "stripes": 4,
  "pool_size": 4,
  "max_streams_per_session": 16,
  "hop_interval": "30s"
}
```

---

## 字段说明

| 字段 | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `server` / `server_port` | string / uint16 | 必填 | 服务端 IPv4 与端口 |
| `server_name` | string | 必填 | TLS SNI（建议使用真实域名） |
| `transport` | string | `"quic"` | `"quic"` 或 `"faketcp"` |
| `cc` | string | `"cubic"` | `"cubic"` / `"bbr"` / `"bbr_quiche"` / `"brutal"` |
| `fec` | bool | `false` | 开启前向纠错（固定模式为 8+1） |
| `path_strategy` | string | `"round_robin"` | 多路径调度策略：`"round_robin"`（默认）或实验性 `"adaptive"` |
| `fec_policy` | string | `"fixed"` | 前向纠错策略：`"fixed"`（默认）或实验性 `"auto"`；`"auto"` 必须同时设置 `"fec": true` |
| `path_explore` | bool | `false` | 实验性已建立路径候选探索；仅 `path_strategy` 为 `"adaptive"` 且 `stripes >= 4` 时生效 |
| `pool_size` | int | `1` | 会话连接池大小（日常小请求稳延迟建议 `2`，高并发大吞吐建议 `4`） |
| `max_streams_per_session` | int | `16` | 单会话最大并发流数（支持 M2 并发 `OpenStream`） |
| `stripes` | int | `1` | 仅 QUIC 模式：单会话多路径条带数（`1..8`） |
| `server_ports` | string | `""` | 仅 QUIC 模式：目的端口范围（如 `"58443-58460,58500"`） |
| `hop_interval` | duration | `""` | 仅 QUIC 模式：Make-Before-Break 平滑端口轮换间隔 |
| `psk` / `cipher` | string | FakeTCP 必填 | 预共享密钥与 AEAD 算法（`chacha20-poly1305` / `aes-256-gcm`） |
| `interface` / `local_ip` / `gateway_mac` | string | 自动发现 | FakeTCP 网卡与网关 MAC 手动覆盖 |

---

## 保活与性能调优建议
- **双层保活**：FakeTCP 层每 **10s** 发送加密心跳（服务端超时 120s），UDPX 会话层每 **20s** 空闲 PING（90s 超时），断线后连接池自动重建。
- **0-RTT 建流**：FakeTCP 模式默认开启 `SetZeroRTTOpen(true)`，流建立与首包数据同批发出，节省 1 个完整 RTT。
- **OS 协议栈仿真**：FakeTCP 内置 Windows / macOS / Linux 协议栈指纹（TTL、RFC 7323 Window Scale、动态接收窗口），提升抗主动探测与有状态防火墙兼容性。

---

## 可选 QUICHE 衍生 BBR（`cc: "bbr_quiche"`）

- 需显式配置 `cc: "bbr_quiche"`，默认值仍为 `cubic`，原 `bbr` 行为与默认配置不变。
- 实现复用 `go.mod` 中 `github.com/sagernet/sing-quic/congestion_meta2` 的 Go BBR（源自 Google QUICHE 的移植），**不是**官方 C++ QUICHE 库；不改变 UDPX 线协议、外层 QUIC 旁路（默认仍由内层掌握拥塞控制，除非显式 `outer_cc: true`）。
- 每个路径（含多条带 `stripes` 与迁移后的新路径）拥有独立实例与路径内字节在途统计；ACK/丢失/重复与迟到反馈只结算一次，控制帧占用窗口与 pacing 但不进入带宽采样，空闲后通知应用受限以支持快速恢复。
- 配置校验仅接受 `"cubic"` / `"bbr"` / `"bbr_quiche"` / `"brutal"`（空值等价默认）；schema 中该字段已限定枚举。自适应调度、FEC 自动策略与 `path_explore` 仍按既定条件工作；`bbr_quiche` 只替换每路径拥塞控制实现。

## 多路径与自适应实验（默认关闭）

以下能力不改变线上协议（握手仍为版本 3 与既有多条带元数据），默认全部关闭，需显式配置：

```json
{
  "type": "udpx",
  "tag": "udpx-quic",
  "server": "203.0.113.10",
  "server_port": 58443,
  "server_name": "cache1-hkg1.steamcontent.com",
  "certificate_path": "/etc/xhttp-box/tls/client.crt",
  "key_path": "/etc/xhttp-box/tls/client.key",
  "ca_path": "/etc/xhttp-box/tls/ca.crt",
  "fec": true,
  "cc": "bbr",
  "stripes": 4,
  "path_strategy": "adaptive",
  "fec_policy": "auto",
  "path_explore": false
}
```

- **路径隔离与恢复**：每个数据包只走其帧内路径 ID 对应的有效连接；单路径连接失败只停用该路径和对应代次，不把其他路径的 ACK 误判为丢失，也不因旧连接迟到错误停用新连接。仅当所有连接都已关闭时结束会话。
- **观测**：`adaptive`/`auto` 自动开启固定窗口质量统计（每秒汇总、最近 10 秒，至少 64 个可确认包才判定路径样本有效）；不改变调度顺序、PN 分配或定时器。质量报告仅聚合计数，不含载荷与密钥。
- **自适应调度 (`path_strategy: "adaptive"`)**：以各路径超时率较低者为基准，连续 3 个成熟窗口超过 `基准 + 2×容差`（容差取 2 个百分点与基准 25% 的较大值）或相对自身最小 RTT 持续膨胀且存在健康替代时降级；降级路径每 2 秒最多试发 1 个受现有拥塞控制约束的业务包，连续 8 次及时确认后进入试用，逐步放量到 64 个成熟样本并连续 5 窗回到容差内后恢复。控制帧不受试发限速，始终至少保留一条路径。
- **候选路径探索 (`path_explore: true`)**：仅对已协商建立的 stripe 做本地 `N-1` 业务 + 1 候选筛选，不隐式新增连接，不扩展线上握手格式；先支持 `stripes=4`（3+1），验证后可配置 `stripes=5`（4+1），候选不计入业务调度，失败保留原路径，晋升后冷却 30 秒并按新代次清空样本。
- **自适应 FEC (`fec_policy: "auto"`)**：每 5 秒决策且要求至少 256 个成熟样本，仅在关闭、8+1、6+2 间逐级切换；连续 2 窗超时率超过 1%（且存在重传）升至 8+1、超过 4% 升至 6+2；连续 4 窗低于对应阈值一半退一级；RTT 持续超过基线 1.5 倍时停止升档；试升后重传未降且有效吞吐恶化则回退。切档复用 `seal` 逻辑，仅在没有在途发送、待发修复片与已暂存分片时进行。
