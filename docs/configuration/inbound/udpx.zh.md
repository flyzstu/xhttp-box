# UDPX 入站 (`udpx`)

`udpx` 是 `xhttp-box` 自研的高性能多路复用传输协议（需编译标签 `with_udpx`），支持 **QUIC（默认，跨平台）** 与 **FakeTCP（Linux `AF_PACKET`，绕开 UDP QoS）** 两种底层载体，内置 ARQ 可靠重传、可选 FEC 前向纠错、CUBIC / BBR / Brutal 拥塞控制与 1 MiB 流控窗口。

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
| `cc` | string | `"cubic"` | 内层拥塞控制：`"cubic"` / `"bbr"` / `"brutal"`（2 MiB 固定窗口、丢包不降窗） |
| `fec` | bool | `false` | 是否启用前向纠错（弱网/高并发小包建议开启） |
| `outer_cc` | bool | `false` | 仅 QUIC 模式：是否保留外层 QUIC 拥塞控制（默认关闭，交由内层控制） |
| `psk` | string | FakeTCP 必填 | FakeTCP 预共享密钥（建议 32 字符以上随机串） |
| `cipher` | string | `"chacha20-poly1305"` | FakeTCP AEAD 加密算法：`"chacha20-poly1305"` 或 `"aes-256-gcm"` |
| `server_names` | []string | `[]` | FakeTCP TLS 1.3 伪装 SNI 白名单（空则不限制） |
| `interface` / `local_ip` / `gateway_mac` | string | 自动发现 | FakeTCP 网卡、本地 IPv4、网关 MAC 手动覆盖 |
| `certificate_path` / `key_path` / `ca_path` | string | QUIC 必填 | QUIC 模式双向 mTLS 1.3 证书、私钥与 CA 路径 |
