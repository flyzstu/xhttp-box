# UDPX v0.1 编码成熟度评审

**裁决：有条件可以。允许 WP3 立即开工，WP1 仅限基础编解码和测试框架，暂缓冻结 WP4 接口及实现完整会话状态机。**

草案已经具备原型验证价值，但尚未达到可按文档独立实现、保证两端行为一致的成熟度。尤其是流复用架构、可靠控制通道、FEC 分组和多路径状态管理，存在会引发结构性返工的问题。

本次已逐文件核实复用资产，并检查 §13 全部 24 条发现。全程只读，未修改文件，未运行构建或测试。

以下以 [协议草案 P](/root/workspace/github/own/xhttp-box/docs/protocol/udpx-prototype.zh.md) 和 [实现方案 W](/root/workspace/github/own/xhttp-box/docs/protocol/udpx-implementation-plan.zh.md) 标注行号。

---

## 一、P0 — 编码前必须解决的阻塞项

### 1. smux 与自研逐流可靠层存在架构冲突

**证据：** P:116–120、138、208–211、246–248、256–257，W:17、33–37。

现有工程中：

- [client.go:164–172](/root/workspace/github/own/xhttp-box/protocol/kcpovertcp/internal/tunnel/client.go:164) 将一个 KCP Session 交给 `smux.Client`。
- [server.go:136–160](/root/workspace/github/own/xhttp-box/protocol/kcpovertcp/internal/tunnel/server.go:136) 在该连接上接受 smux 流。
- [kcp.go:28–29](/root/workspace/github/own/xhttp-box/protocol/kcpovertcp/internal/tunnel/kcp.go:28) 明确开启 KCP 字节流模式。

[smux v1.5.63 的接口](https://pkg.go.dev/github.com/xtaci/smux@v1.5.63#Client) 接收单个 `io.ReadWriteCloser`。按现有方式接入，底层 UDPX 看到的是复用后的连续字节流，无法自然获得各应用流的独立 offset、信用、重传预算和关闭语义。

这会直接影响草案承诺的流间无队头阻塞、单流失败隔离及 UDP 独立调度。

**必须先裁决：**

- 保留原生 smux，接受连接级有序可靠传输的限制。
- 由 UDPX 自己承担逐流复用、流控和重组，重新定义 adapter 与 session 的接口。

按照现有目标，建议选择第二条路线。它会明显改变 WP4、WP7 的工作量。

### 2. 可靠控制通道尚无可实现的线格式

**证据：** P:133–159、254–257、278–284，W:33–34、46–60。

存在四个直接缺口：

- ACK 的正式字段表没有 `ctl_ack`，正文却要求用其确认控制帧。
- `(type,key)` 无法区分同一流连续两次 `WINDOW_UPDATE`，迟到确认可能错误清除新更新。
- “随每包捎带重传”未定义无业务流量时如何推进重传。
- “ACK/PING/PATH_* 之外的帧”按字面包含 STREAM 和 FEC，与独立 ARQ、FEC 机制重叠。

此外，`ranges[]` 的编码、边界和非法输入处理也未定义。

**编码前必须补齐**控制帧分类、确认标识、位图语义、重复与乱序处理、独立重传定时器、失败终态和状态容量上限。

蓝队 #3 尚未闭环。WP1 的帧编解码和 WP4 均受阻。

### 3. FEC 数据分片缺少可恢复所需的身份信息

**证据：** P:138–139、147、261–285，W:56–60。

当前定义中只有 FEC 校验帧携带 `group_id/seq/k/r`，STREAM 不携带分组身份。

接收端无法确定：

- 已收到的 STREAM 属于哪个 group、哪个数据分片。
- 变长 STREAM 如何组成等长 RS 分片，恢复后如何还原原始长度。
- 半满 group 实际发送了哪些成员。
- 重传、跨路径迁移后的数据是否仍属于原组。

另有文字冲突。P:261 将 `k+r` 个 STREAM 描述为产生 `r` 个校验帧，与后文 `8+1` 等档位的含义不一致。

`GROUP_ABANDON(group_id)` 也没有携带足以识别半满组边界的信息。若它先于旧数据抵达，接收方如何处理迟到数据没有规定。

**必须补齐**分组映射、分片序列化、切档生效边界、废弃与迟到数据的状态转换、恢复后确认语义。

WP6 的主要风险来自协议状态管理，现阶段评为低风险不成立。

### 4. ACK、ARQ 与接收窗口存在永久丢数据风险

**证据：** P:130、137–138、156–159、246–247、254–257、289–293。

草案允许一个包承载多个内层帧，同时规定超窗 STREAM 可以直接丢弃并请求重传。

假设同一 PN 中，一个 STREAM 已接收，另一个 STREAM 超窗：

- 确认整个 PN，发送端可能释放尚未交付的数据。
- 不确认整个 PN，其他已经处理的帧可能被重复传输。

现有帧表也没有定义按 offset 请求重传的信令，FEC 恢复后的发送端记账同样缺失。

另外，`offset:4B` 在单流累计传输 4 GiB 后需要明确处理，不能依靠自然整数回绕。

参考 [RFC 9000 §13.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-13.1)，包确认必须与包内帧的成功处理建立明确关系。

**必须先定义**接收准入、确认、丢弃、重传和释放缓存之间的不变量。

### 5. CID 轮换与会话索引缺少完整生命周期

**证据：** P:72、148、165–176、190–201、303、385–387。

草案定义了 `RETIRE_CID`，但完整帧表中没有新 CID 的签发与绑定机制。

尚未解决：

- 新 CID 如何关联已有 Conn 和 Path。
- 新旧 CID 重叠期间如何处理重复包及迟到 ACK。
- 旧 CID 的回收条件、映射数量上限及超时清理。
- 备用路径仍为 `probing` 时，主路径故障能否直接承载业务。
- 多个 `servers` 指向独立服务器时，会话状态如何共享。

尤其最后一点，按 DCID 查询本机会话表不能自动实现跨独立服务器的无缝迁移。

§12.5 已准确识别风险，但“实现时按真实 QUIC 语义做”不足以替代 UDPX 自己的状态机规范。

### 6. 包序号、认证状态与防重放窗口没有统一契约

**证据：** P:83–98、156–159、289–293，W:11–12。

[session.go:27–60](/root/workspace/github/own/xhttp-box/protocol/kcpovertcp/internal/crypto/session.go:27) 使用内部递增 counter，且已有 AES 实现为 AES-256-GCM。

[replay.go:6–30](/root/workspace/github/own/xhttp-box/protocol/kcpovertcp/internal/crypto/replay.go:6) 的窗口固定为 128 个序号，拒绝序号 0。

这与草案的独立路径 PN、动态字节乱序窗口存在接口失配。以每包 1350B 估算，128 包仅覆盖约 169 KiB，小于草案最低 256 KiB 乱序窗口。

此外，P:83–84 对标准 Initial 派生及 Handshake 加密层级的描述与 [RFC 9001 §4、§5.2](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.2) 不一致。不能将当前文字作为已经通过标准一致性验证的依据。

**必须补齐**各方向、路径和加密阶段的序号作用域，认证上下文的生命周期，nonce 唯一性约束，以及防重放与合法乱序之间的边界。正式实现应以成熟库和标准测试向量验证。

---

## 二、P1 — 进入对应工作包前必须解决

### 7. 0-RTT 持久化与握手重发缓存缺少资源边界

**证据：** P:103–111、305–326，W:29–30、72。

目前只有机制方向，没有规定：

- token 有效期、已用记录的保留期和清理方式。
- Bloom 与持久化记录各自是否具有最终裁决权。
- 并发消费同一 token 时的原子性。
- 数据库写入失败、重启和缓存淘汰后的行为。
- 握手缓存的全局容量、单来源配额、字节上限和过期条件。
- 相同 DCID、不同握手内容的处理规则。

还有一个应用层问题。通用 TCP/UDP 代理无法可靠判断任意应用请求是否幂等。

P:110 的反放大预算也应明确作用于未验证地址，不能只按整个 Conn 汇总。参见 [RFC 9000 §8](https://www.rfc-editor.org/rfc/rfc9000.html#section-8)。

**建议首版禁用业务数据 0-RTT**，先验证完整握手、重试和有界状态管理。

### 8. WP4 三个接口不足以冻结

**证据：** W:43–61。

| 接口 | 主要缺口 | 影响 |
|---|---|---|
| `PathSink` | `Enqueue` 的布尔结果无法区分队满、路径失效、关闭等状态，缺少帧所有权和发送完成契约 | 回退、重调度、缓存释放 |
| `CongestionControl` | 缺少实际发包事件、发送字节数与时间、ACK 对应发送样本、带宽估计及跨路径协调接口 | pacing、BBR、共享瓶颈耦合、FEC 拥塞判别 |
| `FECGroup` | 无显式接收校验片入口，`missing` 键语义不明，缺少档位变化、超时、错误和资源释放契约 | 恢复、切档、半组废弃 |

还缺少四个跨模块契约：

- WP1 ↔ WP4 的包与帧类型、缓冲区所有权。
- WP2 ↔ WP4 的握手完成、会话初始化和关闭。
- WP3 ↔ WP4 的收发、地址元数据、错误与关闭。
- WP4 ↔ WP7 的流和数据报接口。

建议先定义状态归属和事件顺序，再冻结 Go interface，同时明确公共类型的包归属，避免循环 import。

### 9. 发送队列回退和拥塞控制规则不完整

**证据：** P:208–225、238–242、248、272–274。

- `sendQ` 已满时，draining 路径的未上线帧如何退回没有定义。
- 50% 重传上限的分母是队列容量还是当前占用量不明确。
- 暂停新数据准入后，如何保证重传和新数据都能继续推进没有规定。
- FEC、控制帧与重传是否统一计入拥塞预算不明确。
- 1350B payload 与配置 `mtu:1350` 没有扣除包头及认证开销。

蓝队 #1、#5、#6 的修订方向成立，尚不足以证明不会出现队列死锁和资源超限。

### 10. UDP 独立队列与现有 adapter 复用方式冲突

**证据：** P:223–225，W:13、37。

[packets.go:34–45](/root/workspace/github/own/xhttp-box/protocol/kcpovertcp/packets.go:34) 为每个 UDP 目标创建独立 SOCKS 流。

[packets.go:445–468](/root/workspace/github/own/xhttp-box/protocol/kcpovertcp/packets.go:445) 最终调用 `socks5.WriteUDPFrame` 写入 `net.Conn`。

因此，直接复用 `udpBindConn` 仍会把 UDP 纳入可靠字节流。草案也没有独立的数据报帧类型。

蓝队 #12 的 64KB 队列和 200ms deadline 需要贯穿 adapter、session、scheduler 三层，并明确超时后已入队数据的处理语义。

---

## 三、P2 — 文档一致性及工程估算

| 问题 | 证据 | 建议 |
|---|---|---|
| 单 socket 与每路径独立 socket 冲突 | P:20、120、170 | 统一连接与路径资源模型 |
| build tag 决策冲突 | P:365，W:77 | 统一采用 `with_udpx` |
| JSON 重复定义 `congestion` | P:341、344 | 删除重复配置 |
| 漂移配置仍为旧值 120s | P:192–195、340 | 统一正文和配置 |
| 乱序窗口有固定值、动态值及硬上限三种表述 | P:247、291、345，W:81 | 区分默认值、动态目标及硬上限 |
| 工作量统计口径不清 | W:67–73、87 | 七项相加为 4050 行，需区分生产代码和测试代码 |

WP7 估算尤其偏低。现有 `adapter.go`、`packets.go`、`schema.go`、`stats.go` 合计已经达到 1173 行。即使复用其中不少逻辑，250 行估算仍缺乏依据。

---

## 四、可复用资产逐文件核实

**所有点名的源文件均存在，但多数只能复用设计或局部逻辑。**

| 资产及源码证据 | 核实结果 |
|---|---|
| [tls_camouflage.go:193–224](/root/workspace/github/own/xhttp-box/protocol/kcpovertcp/internal/crypto/tls_camouflage.go:193)、[313–320](/root/workspace/github/own/xhttp-box/protocol/kcpovertcp/internal/crypto/tls_camouflage.go:313)、[469–493](/root/workspace/github/own/xhttp-box/protocol/kcpovertcp/internal/crypto/tls_camouflage.go:469) | 手工构造 TLS Record，没有调用 uTLS。服务端使用随机填充模拟握手尾部，没有实现真实证书链。W:10 的“直接复用”不成立 |
| [handshake.go:24–31](/root/workspace/github/own/xhttp-box/protocol/kcpovertcp/internal/crypto/handshake.go:24)、[48–59](/root/workspace/github/own/xhttp-box/protocol/kcpovertcp/internal/crypto/handshake.go:48) | 现有 nonce 为 16B，认证逻辑绑定 TCP ISN。只能复用握手模式 |
| [session.go:124–146](/root/workspace/github/own/xhttp-box/protocol/kcpovertcp/internal/crypto/session.go:124)、[166–184](/root/workspace/github/own/xhttp-box/protocol/kcpovertcp/internal/crypto/session.go:166) | `SealInto/OpenInto` 存在，但使用自有记录格式、counter 和保护机制，需重构 |
| [replay.go:6–32](/root/workspace/github/own/xhttp-box/protocol/kcpovertcp/internal/crypto/replay.go:6) | 128-bit 滑动窗口真实存在，需调整序号语义和窗口范围 |
| [socks5/proto.go:110–163](/root/workspace/github/own/xhttp-box/protocol/kcpovertcp/internal/socks5/proto.go:110) | 地址、流头编解码可移植。UDP 帧依赖有序字节流 |
| [packets.go:34–54](/root/workspace/github/own/xhttp-box/protocol/kcpovertcp/packets.go:34) | association 生命周期管理具有复用价值，发送路径需重新设计 |
| [adapter.go:95–136](/root/workspace/github/own/xhttp-box/protocol/kcpovertcp/adapter.go:95)、[203–234](/root/workspace/github/own/xhttp-box/protocol/kcpovertcp/adapter.go:203) | 注册和 Scope 清理模式可复用，实际启动逻辑强依赖 rawlink/faketcp |
| [schema.go:14–37](/root/workspace/github/own/xhttp-box/protocol/kcpovertcp/schema.go:14) | Describer 模式可复用，字段和枚举必须重写 |
| [stats.go:22–61](/root/workspace/github/own/xhttp-box/protocol/kcpovertcp/stats.go:22)、[130–138](/root/workspace/github/own/xhttp-box/protocol/kcpovertcp/stats.go:130) | 原子计数器和报告模式可复用，Hooks 返回 `faketcp.Hooks`，删除 SNMP 仍不足以直接移植 |
| [tunnel/kcp.go:44–53](/root/workspace/github/own/xhttp-box/protocol/kcpovertcp/internal/tunnel/kcp.go:44) | `NewSmuxConfig` 确实存在，是否保留取决于 P0 #1 |
| [rawlink/mock.go:27–56](/root/workspace/github/own/xhttp-box/protocol/kcpovertcp/internal/rawlink/mock.go:27)、[weaknet_test.go:99–108](/root/workspace/github/own/xhttp-box/protocol/kcpovertcp/weaknet_test.go:99) | 确实存在丢包、乱序及 20% 丢包握手测试，适合复用测试模式 |
| [go.mod:39](/root/workspace/github/own/xhttp-box/go.mod:39)、[72](/root/workspace/github/own/xhttp-box/go.mod:72)、[136](/root/workspace/github/own/xhttp-box/go.mod:136) | `sagernet/bbolt`、`xtaci/smux` 已存在，`reedsolomon v1.14.2` 确为 indirect |

**还有一项全局工程限制。** 上述 kcpovertcp 源文件均受 `linux && with_kcp_over_tcp` 约束，且 `protocol/udpx` 无法直接导入兄弟目录的 `kcpovertcp/internal/*`，受 [Go internal 包可见性规则](https://pkg.go.dev/cmd/go#hdr-Internal_Directories) 限制。

因此，W:10–18 所称直接复用需要改为提取共享包、独立移植或仅复用设计，并保留原有来源归属。

---

## 五、红蓝队 24 条处置复核

以下“已落文”仅表示原问题已有明确的文字处置，未经运行验证，也不代表流量不可区分等目标已得到证明。

### 红队

| 编号 | 状态 | 复核依据 |
|---|---|---|
| R1 | 未闭环 | P:83–102，标准描述与实际资产不匹配 |
| R2 | 已落文 | P:321–322，明确区分消息承载阶段 |
| R3 | 部分 | P:65、107–109，未知版本响应与静默规则边界待统一 |
| R4 | 未闭环 | P:72、148、385–387，CID 生命周期缺失 |
| R5 | 部分 | P:192–195、340，配置仍保留旧值 |
| R6 | 残余风险 | P:275–277、381–384，已有风险记录，无验证结果 |
| R7 | 部分 | P:275–277、381–384，效果尚无实测依据 |
| R8 | 部分 | P:231–235、341–344，默认算法与配置冲突 |
| R9 | 部分 | P:110–111、199–201，缺少多地址预算边界 |
| R10 | 未闭环 | P:103–106、323–326，持久化与幂等语义不足 |
| R11 | 部分 | P:89–98，方向已明确，完整安全契约待定义 |
| R12 | 已落文 | P:64，已有明确的填充范围 |

### 蓝队

| 编号 | 状态 | 复核依据 |
|---|---|---|
| B1 | 部分 | P:220–222，回退时容量和所有权未定义 |
| B2 | 部分 | P:247、289–293，窗口与信用规则尚未统一 |
| B3 | 未闭环 | P:137、151–155，`ctl_ack` 编码缺失 |
| B4 | 部分 | P:103–106、305–316，重发缓存身份和过期规则不足 |
| B5 | 部分 | P:239–241、272–274，W:51–55 缺少观测与耦合契约 |
| B6 | 部分 | P:221、248，50% 限制的执行语义不明 |
| B7 | 部分 | P:323–326，已规定回退，早期数据交付状态仍不明 |
| B8 | 未闭环 | P:138–139、281–285，缺失组成员身份及废弃边界 |
| B9 | 部分 | P:156–159、190–201，路径编号存在，但迁移生命周期不足 |
| B10 | 已落文 | P:63，类型映射明确 |
| B11 | 部分 | P:192–195、340，与 R5 同源 |
| B12 | 未闭环 | P:223–225，现有 UDP adapter 无独立发送路径 |

**汇总：3 条已明确落文，14 条部分闭环，6 条未闭环，1 条明确接受残余风险。**

因此，P:4–7 所称已经修复全部高、中严重度发现，现有文本不足以支持这一结论。

---

## 六、建议编码起步顺序

### 第一阶段：现在即可开始

1. **WP3 优先。** 实现 UDP 链路抽象、确定性 Mock、可控时钟、丢包乱序延迟注入、关闭及 deadline 测试。
2. **WP1 限定范围并行。** 先做基础数据类型、长度边界、编解码测试框架和非法输入测试。
3. 建立 `with_udpx` 独立构建与测试入口。可参考 [include/kcp_enabled.go:1–12](/root/workspace/github/own/xhttp-box/include/kcp_enabled.go:1)、[registry.go:72](/root/workspace/github/own/xhttp-box/include/registry.go:72) 和 [ci.yml:119–131](/root/workspace/github/own/xhttp-box/.github/workflows/ci.yml:119)。

### 第二阶段：WP4 开工门槛

建议先形成 v0.2 修订，至少补齐以下七项：

- [ ] 决定 smux 与 UDPX 逐流复用的职责归属。
- [ ] 冻结完整帧表、ACK 与可靠控制通道。
- [ ] 定义包确认、数据交付、ARQ 和缓存释放关系。
- [ ] 定义路径、CID、PN 及认证状态生命周期。
- [ ] 定义 FEC 分片映射、切档和废弃状态机。
- [ ] 明确队列容量、回退所有权、流控与资源上限。
- [ ] 修订 WP4 接口，并补齐 WP2、WP3、WP7 的边界契约。

### 第三阶段：验证最小会话

建议调整原定顺序为：

**WP3 + WP1 基础 → WP4 单路径可靠回环 → WP5 CUBIC → WP2 完整握手 → WP7 基础适配 → WP6 FEC → 多路径迁移与可选功能。**

在 W:83–85 原定六个专项测试之外，至少增加：

- 同一控制键连续更新，旧 ACK 后到。
- 一个包包含多个流，其中一个流超窗。
- sendQ、txQ 同时满时发生路径关闭。
- 乱序超过 128 包及单流跨越 4 GiB。
- 握手缓存达到容量上限、持久化失败及服务重启。
- 一个流耗尽重传预算，其他流继续正常传输。

**最终建议：批准基础设施和原型验证开工，暂不批准按现有接口全面铺开七个工作包。** 当前最值得先解决的是 smux 与逐流可靠层的架构选择。该决策将决定 WP4 的核心数据结构、WP7 的复用程度，以及约 4000 行的总量估算是否仍有参考价值。
