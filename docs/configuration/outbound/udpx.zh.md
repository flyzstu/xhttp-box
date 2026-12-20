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
| `cc` | string | `"cubic"` | `"cubic"` / `"bbr"` / `"brutal"` |
| `fec` | bool | `false` | 开启前向纠错 |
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
