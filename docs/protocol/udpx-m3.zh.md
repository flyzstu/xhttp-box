# UDPX M3 外层设计与接口评审

仅 with_udpx 注册 udpx，release 不自动启用。使用仓库已锁定的 sagernet/quic-go、TLS 1.3 双向认证和 RFC 9221 DATAGRAM。每个 TCP 连接或 UDP 关联独占一个 QUIC 连接，服务端共享监听。ALPN 为 udpx/3/tcp 或 udpx/3/udp。双方必须配置 certificate_path、key_path、ca_path（PEM 文件），出站另需 server_name、server（IP）、server_port，入站使用 listen 和 listen_port。私有 CA 应仅签发受信的代理客户端，所有受信客户端享有同一权限。禁止跳过验证、0-RTT、会话票据与协议回退。证书变更需重启。

QUIC 负责密钥、CID、重放防护、地址验证和外层拥塞控制。双方先检查 ALPN、已验证证书链、DATAGRAM 支持和 1200 B 本地发送预算，用 QUIC 双向流交换就绪字节，成功后才创建 v3 会话。1200 B 全零探测帧不是业务帧。实际 MTU 不足时关闭连接。TCP 流首部为 SOCKS 地址和端口，UDP 使用 association 1，每包带同样地址，地址加数据超过 1182 B 拒绝。默认关闭内层 FEC，可用 fec 布尔值显式选择 8+1。QUIC 与内部窗口叠加的影响需要独立测量。

接口更新由客户端通过 QUIC AddPath、Probe 和 Switch 切换本地 UDP socket。地址验证失败保留原路径。内层只用 path 0，禁止把模拟 CID 事件当作认证依据。连接关闭释放客户端 socket，服务端子连接不持有监听 socket。外层设计为本地工程评审，未经过外部安全审计。

## 配置示例

两端均以 with_udpx 构建。示例使用回环地址和测试域名。替换为实际可读的证书路径、服务器 IP 与证书 SAN。服务器与客户端使用各自独立的叶证书和私钥。服务端 ca_path 只信任客户端签发 CA，客户端 ca_path 只信任服务端签发 CA。

入站对象

```json
{
  "type": "udpx", "tag": "udpx-in",
  "listen": "127.0.0.1", "listen_port": 8443,
  "certificate_path": "server.pem", "key_path": "server.key",
  "ca_path": "client-ca.pem", "fec": false
}
```

出站对象

```json
{
  "type": "udpx", "tag": "udpx-out",
  "server": "127.0.0.1", "server_port": 8443,
  "server_name": "proxy.example.org",
  "certificate_path": "client.pem", "key_path": "client.key",
  "ca_path": "server-ca.pem", "fec": false
}
```

## 验证和约束

运行 `go test -race -tags with_udpx ./protocol/udpx/...`。TestLoopback 验证缺失客户端证书、错误主机名、真实 UDP 回环、TCP 回显、域名数据报、超长拒绝和客户端端口迁移。TestRegistryLifecycle 经注册表构建两端并验证开启 FEC 的 TCP 回显。

每个连接保留初始 socket 和至多三个成功切换的 socket，达到上限后保持当前路径直至重连。外层只有一个活动路径。没有跨服务器迁移、早期数据、自动纠错定标或真实公网性能结论。控制流就绪只验证本地可入队的最大报文，不能证明网络沿途 MTU。测试服务器使用回显路由，部署前还需按实际路由验证授权与访问边界。
