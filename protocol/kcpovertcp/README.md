# KCP-over-TCP 实验版

仅支持 Linux IPv4 以太网。构建时添加 `with_kcp_over_tcp`，默认构建不注册该类型。
运行需要原始套接字权限，并由管理员管理网络环境。程序不安装或清理主机防火墙规则。
此版本未加入正式发行包。分发前请核对上游许可证、对应源码和网络用户获取源码的入口。

## 配置

入站与出站的 `type` 均为 `kcp-over-tcp`。双方使用相同的 `psk` 和 `server_name`；
`mode`、`mtu`、`window`、`data_shards`、`parity_shards` 也必须一致，否则握手后行为不可预期。
请使用独立随机密钥，长度至少 16 字节。固定使用上游 v1.0.0 的 AES-256-GCM 和 TLS 外层封装。
`server_name` 属于该协议握手参数，身份验证依赖 PSK。

| 字段 | 方向 | 用途 |
|---|---|---|
| listen、listen_port | 入站 | 本地 IPv4 字面量地址（如 `0.0.0.0`）与端口 |
| server、server_port | 出站 | 服务器 IPv4 地址与端口，必须为 IPv4 字面量 |
| interface | 双方 | 可选网卡名 |
| local_ip | 双方 | 可选本机 IPv4 覆盖（veth/路由表无法自动发现时使用） |
| gateway_mac | 出站 | 可选下一跳网关 MAC 覆盖（服务端回复始终使用入包源 MAC） |
| psk | 双方 | 预共享密钥，至少 16 字节 |
| server_name | 双方 | 握手参数，非空且不能是 IP |
| mode、mtu | 双方 | 默认 fast2、1350；启用 TLS 封装下 mtu 范围 256–1431（开启 FEC 时为 256–1423） |
| window | 双方 | 收发窗口，默认各 1024 个分片 |
| data_shards、parity_shards | 双方 | 默认均为 0，关闭 FEC；两者之和不超过 255 |
| conn_num | 出站 | 连接池大小，默认 1，最大 32，按流轮询 |

`conn_num > 1` 时每条流固定绑定池内一条连接，单流吞吐不会超过单连接，只有多流并发才受益。

入站通过路由器转发 TCP 与 UDP，UDP 在收到首个数据报后选择路由。
出站实现标准 `adapter.Outbound`（TCP+UDP），可直接按 `tag` 加入 `selector`、`urltest`、`fallback` 等出站组；
其底层直接使用原始链路，不经过系统代理或其他出站（不支持 `detour`），且未内置自动限速或自适应 FEC。
同一密钥的连接共享入站策略。上线前需确认访问范围、连接数上限（`conn_num` ≤ 32）与带宽预算。

连接池按需重连：某条连接失效后，下一条流会占用该槽位重新握手，其余流继续使用健康连接，
因此 `conn_num` 只影响并发上限，不会因单条连接关闭而永久降级。

客户端每 20 秒发一次 keepalive，连续 3 个周期没收到任何帧即判定连接失效；服务端会话 90 秒无流量后回收并发送 RST，
待处理表项的过期时间为 5 秒。这些阈值沿用上游默认值，当前未暴露为配置项。

## 行为与限制

- 握手阶段 SYN 与 ClientAuth 均有重试；ServerAuth 只在握手窗口内重试，之后不再重发。
- 数据帧不重传。链路丢包由 KCP 层处理；一旦单帧在 KCP 重传预算耗尽后丢失，该连接会停住直到超时。
- 服务端在会话超时、计数器耗尽或收到无法处理的帧时发送 RST；客户端据此立即关闭。
- 统计通过 `Stats()` 暴露：`tx_bytes`、`rx_bytes` 计有效载荷，`wire_tx_bytes`、`wire_rx_bytes` 计整帧
  （含封装与 AEAD 开销），另有 `auth_drops`、`reconnects`、`fec_recovered`、`retransmits`。
- kcp-go 只提供进程级 `DefaultSnmp`，`fec_recovered` 与 `retransmits` 因此按每秒一次的采样差分累计；
  同一进程中多个端点会各自看到全进程的增量，且使用 `kcp_no_snmp` 构建时恒为 0。统计尚未接入 Clash API。

## 隔离测试

在一次性 Linux 测试环境中运行，需要网络命名空间管理权限、iproute2、iptables、ping 和 Python 3。
脚本创建一对临时网络命名空间和测试用 veth，防火墙规则仅存在于临时命名空间。
测试数据和测试密钥仅用于回环回显。原版参考程序使用上游 v1.0.0 Linux amd64 静态构建。

```sh
go build -tags with_kcp_over_tcp -o /tmp/xhttp-kcp ./cmd/sing-box
go test -race -tags with_kcp_over_tcp ./protocol/kcpovertcp/...
BOX=/tmp/xhttp-kcp ORIGINAL=/path/to/kcp-over-tcp-static bash protocol/kcpovertcp/testdata/lab.sh
```

[testdata/gen.py](testdata/gen.py) 生成两端示例配置。结果中的首字母表示客户端，次字母表示服务端，o 为原版，n 为原生版。
每组先验证 TCP 和 UDP 回显，再按单流下载、单流上传、三流下载的顺序输出并发数、每流字节数和总吞吐 MB/s。负字节数代表上传。

弱网验证需要 `tc`：[testdata/lab_netem.sh](testdata/lab_netem.sh) 在两端注入延迟、丢包和乱序，
[testdata/udpbench.py](testdata/udpbench.py) 校验 UDP 关联。本机未安装 `tc`，该脚本尚未执行过。

`-tags with_kcp_over_tcp` 未加入 [release/DEFAULT_BUILD_TAGS_OTHERS](../../release/DEFAULT_BUILD_TAGS_OTHERS)，
默认发行包不包含此实验协议；`docs/schema.json` 已通过带标签的 `make schema` 收录该类型。

## 2026-12-16 基线（修复后复测）

Linux amd64，同机隔离 netns veth，无人为延迟或丢包，基于 `08435afb` 加本模块构建。双方使用 `fast2`、窗口 2048、FEC 10+3、三连接池。
每轮单方向总计 24 MB，含本地 SOCKS 请求、数据生成和完整性校验耗时。混合版本（`no`/`on`）各验证一次，同版本（`oo`/`nn`）取五次中位数。

| MB/s | 上游两端 (`oo`) | 原生两端 (`nn`) | 相对上游 | `no`（原生→上游） | `on`（上游→原生） |
|---|---:|---:|---:|---:|---:|
| 单流下载 | 138.71 | 179.61 | 129.5% | 148.23 | 148.53 |
| 单流上传 | 145.12 | 181.51 | 125.1% | 159.05 | 170.19 |
| 三流下载 | 155.36 | 345.91 | 222.7% | 354.10 | 129.93 |

四种组合（`oo`/`nn`/`no`/`on`）均通过 TCP 与 UDP 双向回显校验，单流吞吐达到上游参考值的 125%–129%（超过 ≥ 95% 目标）。
弱网恢复已在单测（`TestTunnelOverLossyMockLink` 10% 对称丢包、`TestTunnelWithFECEnabled` 15% 丢包 + FEC 4+2、`TestLossyLinkHandshakeSurvivesDoubleLoss` 20% 握手丢包）与 `TestTunnelAutoReconnectsOnFakeTCPReset` 中通过 `-race` 验证。
**尚未完成项**：公网/跨境真实链路压测、24/72 小时稳定性拷机、主机 `tc/netem` 端到端实验（当前宿主机未安装 `tc`）。

## P2 循证评估（暂不默认启用）

- **自适应窗口与 FEC**：当前 KCP 固定 `window` 与静态 Reed-Solomon (`data_shards`/`parity_shards`)。在无丢包链路上开启 FEC 10+3 会增加约 30% 线速开销；自适应 FEC/窗口需改变两端协商或带内信令，会破坏与上游 v1.0.0 的协议兼容，故暂不引入。
- **拥塞公平性**：`fast2`/`fast3` 默认关闭 KCP 拥塞控制（`nc=1`），在共享瓶颈链路上会压制普通 TCP 流；公网部署前应结合 `mode: normal` 或外部流量整形（`tc`/限速）控制带宽预算。
- **连接池扩缩容与预热**：当前按需建立并复用 `conn_num` 个槽位，单槽断线后下次 `OpenStream` 自动重连；预热（启动即建连）会增加空闲握手与服务端会话表占用，暂保持按需建连。
- **流优先级与 MTU**：`smux` 无内置流优先级调度；启用 TLS 封装时 MTU 上限为 1431（开启 FEC 时为 1423），由以太网 1500 减去 IPv4(20)+TCP(20)+TLS/AEAD(+FEC) 封装开销决定，PPPoE(1492) 等链路建议下调至 1350 或更低。
- **Windows / OpenWrt 可行性**：当前依赖 Linux `AF_PACKET` + BPF 过滤器；OpenWrt（Linux 内核）在启用 `CONFIG_PACKET` 与 `CAP_NET_RAW` 的路由器上可直接交叉编译运行，但受限于低端 CPU 的 AES-GCM 与用户态包处理开销；Windows 需引入 Npcap/WinDivert 驱动及独立权限模型，不在当前范围。
