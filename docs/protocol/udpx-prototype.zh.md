# UDPX v0.2 · 传输核心编码规范

状态为 M1 可实现，M2/M3 为扩展设计。配套 [工作包与验收](udpx-implementation-plan.zh.md)。本文前半部分取代下方历史稿。M1 是进程内可互测的可靠传输核心，禁止将测试封装接入公网或注册到 release。保留自研 ARQ、CC、FEC 和多路径的路线。外层 QUIC 目标待独立评审，不承诺流量不可区分。

## 1. 分层与版本

adapter → 原生流或数据报 → 单写者 Session → PacketIO。去掉 smux 和 kcp-go。一个逻辑连接拥有多个流，流间独立排序。M1 每对端一个已建立的测试连接，单路径 0。每次新建使用全新隔离的 mock pair。M2 起一个候选路径对应一个本地 socket，服务端监听 socket 可共享。多路径必须落到同一会话所有者，独立服务器只能新建连接。

### M1 二进制格式

所有整数无符号、大端，数字后缀表示位宽。每个 PacketIO 数据报最多 1200 字节，只有一个帧。固定头 14 字节，依次为 version:u8=2、type:u8、path:u16、pn:u64、len:u16，len 精确等于剩余字节数。每方向连接级 PN 从 1 递增，包含 ACK、探测和重发，路径切换不重置。耗尽前关闭。这里的 PN 仅用于传输记账，独立于外层记录号。未知版本、超长、截断、尾随、未知类型及保留位非零一律丢弃且不 ACK，不按声明长度预分配。

| Type (hex) | body，按顺序 | 语义 |
|---|---|---|
| 01 PING | 空 | 触发 ACK，不重发 |
| 02 ACK | ackPath:u16, count:u8, count × (lo:u64, hi:u64) | 仅确认，不触发 ACK |
| 03 STREAM | id:u32, offset:u64, flags:u8, data:余下字节 | bit0=FIN，其余为零，空数据仅允许 FIN |
| 04 OPEN | id:u32 | 建立双向字节流 |
| 05 MAX_DATA | id:u32, limit:u64 | 本方向允许对端发送的排他末端 |
| 06 RESET | id:u32, code:u16 | 双向终止，1 取消、2 重试耗尽、3 拒绝、4 协议错误 |
| 07 DATAGRAM | association:u32, data:余下字节 | 不保序、不重传，允许空载荷 |
| 08 CLOSE | code:u16 | 尽力一次，0 正常、1 超时、2 协议错误、3 资源耗尽 |

黄金向量（空格仅为阅读方便），OPEN 流 1，PN 1：

```text
02 04 0000 0000000000000001 0004 00000001
02 02 0000 0000000000000001 0013 0000 01 0000000000000001 0000000000000001
```

第二行是反方向的 ACK。STREAM 上限 1173B，DATAGRAM 上限 1182B。M1 association 为调用者约定的非零编号，不隐含地址。外层接入时 PacketIO 必须保证 1200B 明文预算，无法满足则拒绝建立，禁止截断。

## 2. 接收、流控与控制可靠性

- M1 只有客户端开流，奇数 id 从 1 连续递增，不复用。OPEN 串行，收到 ACK 才允许下一个 OPEN 或该流的数据。服务端按期望 ID 建流并投递一次，重复旧 ID 只确认，跳号丢弃。并发最多 64 流，accept 队列 64；满时记录拒绝、推进期望 ID 并可靠发送 RESET(3)。拒绝的 OPEN 及其副本在 RESET 确认前均不 ACK、不置接收位，重复 OPEN 不重置重试预算。客户端收到对应 RESET(3) 即以拒绝结束 OPEN，停止重试、确认 RESET、允许下一 ID，迟到 ACK 不改变结果。RESET 确认后旧 OPEN 可按旧 ID 确认。待确认 RESET 总数上限 128，超限关闭连接。客户端取消已发 OPEN 时保留其重试，确认后发 RESET。OPEN 终态失败关闭连接，防止跳号。
- 两个方向独立，offset 从 0 起。初始 limit=262144，收到 MAX_DATA 取最大值。应用读取累计每增加 65536B，或读空且信用已消耗，发布 consumed+262144，检查加法溢出。每流已收未读及乱序合计 ≤256KiB，连接 ≤16MiB。使用固定页及有效位图或等价有界结构，禁止为每个单字节缺口分配对象。动态 BDP 窗留待后续版本。
- 校验 offset+长度无溢出且不越 limit，FIN 确定唯一 final size。相同范围去重，重叠缓冲字节必须一致，已交付前缀跳过。连续区间交付，读至 final size 才返回 EOF。越信用、冲突终点或数据冲突转 RESET(4)。暂时无法入缓冲则不确认，保留发送端所有权。未知未来流丢弃；已终止的旧流帧只确认，禁止重建。双方 FIN 已收发、本端所有 STREAM 片段（含 FIN）均已确认且接收缓冲读空后释放。FIN 的 ACK 不累计确认更早的数据片段。RESET 立即唤醒读写并释放数据，独立保留待确认的 RESET。
- 收到且完成处理后才 ACK。每个非 ACK 立即原路回 ACK，count=1..32，闭区间从大到小排列，lo≥1，lo≤hi，不重叠不相邻，必须包含本次接收 PN。M1 可仅回单区间。拒绝超过已分配 PN 的 ACK，按本地记录匹配 path 和 PN，禁止遍历对端声明的整数跨度。重复 ACK 无副作用。维护最近 4096 个 PN 的接收位图，超过当前最高 PN 的包不得按旧槽位判重，仅成功处理后推进窗口、清除跨过的槽位（含新 PN 对应槽位）并置位，重复非 ACK 再确认，过旧丢弃，由新 PN 重传恢复。DATAGRAM 即便接收队列满也作已处理并统计丢弃。
- **删除 ctl_ack。** 单帧单包，包 ACK 即该次操作的回执。可靠集合仅 OPEN、STREAM、MAX_DATA、RESET。每次发送记录 (path,pn) → 逻辑操作；同一操作任一副本确认仅完成一次。STREAM 身份含 id、offset、长度和 FIN，分段重发不改变边界。MAX_DATA 新值覆盖旧值，旧 ACK 不能清除更高值。每流至多一个待发更新和一个 RESET。无业务时仍由定时器驱动重发。
- 只有实际匹配在途或待完成操作的 ACK 才算进展。每次成功写链路后才计入在途。初始 SRTT=200ms、RTTVar=100ms，采样取首次确认且未判丢的发送时间差，先更新 Var=(3×Var+|SRTT−样本|)/4，再更新 SRTT=(7×SRTT+样本)/8。每路径按成功发包顺序编号，三个更晚的可确认包已确认，或到达 clamp(SRTT+4×Var,200ms,3s)，即判丢一次。每次重发使用新 PN，最多 8 次重发。STREAM 耗尽转 RESET(2)，未被替代的可靠控制耗尽关闭连接。旧副本判丢后可保留映射直到操作完成，迟到 ACK 不重复扣减 inflight或增长窗口。已完成操作的其他在途副本仍按各自 ACK/超时结算，不再重发。

## 3. 调度、资源和关闭

- 4MiB 发送预算覆盖待发、已选、在途和待重发的唯一 STREAM 数据，另限 4096 个逻辑片段。写入时复制并预留，预算满时等待释放，全部接纳才返回成功；超时或关闭时返回已接纳字节数和错误。每流至多占 2MiB 和 2048 个片段，超过对端信用的数据留在发送预算内，不进入 txQ。每路径 txQ 最多 64 个描述符，只持引用。迁移撤销未发送描述符，原预留不变。写失败只撤销本次发送的临时预留，可靠操作仍持有原数据和预算，重新调度不重复扣款、不消耗重传次数。逻辑操作完成、取消或终止时仅释放一次，Send 借用的缓冲须等返回后再复用。写失败不建立在途记录，PN 不回收。永久链路错误终止路径，无可用路径则关闭。
- ACK 独立有界队列 64，满时允许丢 ACK。其余在 cwnd 下调度，控制优先但连续最多 4 包后让出一次数据机会。数据机会在 UDP 与 STREAM 间交替，空队列跳过。STREAM 按流轮询，有新旧数据竞争时重发和新发交替。撤销原 50% 队列硬限制。UDP 收发各 64KiB 且各最多 256 条，按完整帧计，发送默认 200ms 到期，调用者更早 deadline 优先。入队成功即返回，过期未发丢弃计数，过大立即报错。
- M1 基线为固定 10×1200B 窗口，每 SRTT/10 允许一包，空闲不积累突发。除 ACK/CLOSE 外全部计入，包括 UDP 和重传。每路径在途最多 4096 包。每路径至多 16384 个当前及历史发送映射，满时优先淘汰最早已判丢映射，后续迟到 ACK 忽略。最后一次有效对端进展后 20s 空闲发 PING，90s 无新有效对端包关闭。仅本端发送不刷新空闲期。CLOSE 不回 ACK，不重发。关闭幂等，停止计时器、取消 I/O、释放所有预留，阻塞调用返回关闭错误。

## 4. M2 扩展约束（独立版本，M1 拒绝）

实验实现使用独立线版本 v3，详见 [M2 实施与验收](udpx-m2.zh.md)。

- **FEC**：每方向每路径一个编码器，组号 u64 由本端 Session 跨路径单调分配，新组首次 Prepare 前分配，组内沿用，废弃组号不复用。仅首次发送的 STREAM 参与，先按 k 个数据片生成 r 个校验片。扩展类型 10/11（十六进制）共用 group:u64,index:u8,k:u8,r:u8,shard:1152B。数据下标 0..k−1，校验下标 k..k+r−1。数据片为 bodyLen:u16 + STREAM body + 零填充，数据上限 1137B，全部重发沿用此切片上限并走普通 STREAM。允许 8+1、6+2、4+2、3+3。首次成功发出才提交组成员。收齐任意 k 片后恢复，验证长度及流信用，复用 STREAM 去重。恢复不伪造 PN ACK，允许一次冗余 ARQ，发送端依靠正常确认释放。
- 切档、关闭 FEC、迁移前封存旧组。完整组按旧参数结算，半组可靠发送 12 ABANDON(group:u64,used:u8)，used 为已提交的数据片数。新组无需等旧组 ACK。接收方立即释放旧校验状态，迟到数据仍按 STREAM 处理，迟到校验忽略。每方向保留最近 128 个组号的终态窗口，更旧组不再解码。每路径最多 32 个活组，首次接收后 2×SRTT+200ms 到期或超限淘汰最旧组，均不阻塞发送端 ARQ。校验纳入 pacing 与 cwnd。先验证固定档，再接自适应。
- **迁移**：连接级 PN 不重置，path ID 在连接内不复用。外层必须先提供双向 CID 签发、对端确认和地址验证事件。新映射安装并确认后方可探测，验证成功才允许承载新数据。切换按递增代次应用，旧代次仅确认。旧路径只处理迟到数据和 ACK，未发描述符撤销，在途按原路径结算，重发走新路径。退役确认且原在途清零后再等 3 个原路径 RTO 删除别名。每方向最多 4 个活跃及退役中 CID，满时暂停轮换。禁止跨独立服务器继承连接。外层未提供这些能力时禁用迁移。
- **M3 握手**：独立评审外层标准实现、证书验证、认证绑定和错误状态。禁止把历史稿派生伪代码或测试 PN 直接用于生产加密。默认关闭 0-RTT，不接受代理早期字节。若未来启用，仅允许显式声明幂等的上层操作。重复握手须同时匹配地址、原始连接标识与认证请求摘要，缓存每项 ≤16KiB、全局 ≤16MiB/1024 项、每来源地址 ≤8 项、5s 到期，淘汰后重新握手。所有重发计入各未验证地址的 3 倍预算。token 有效 10min，持久化精确已用集原子查重提交后才能交付，最多 100000 项，过期清理，满、写失败或状态不可信均拒绝早期数据并回退完整握手。不得提前逐出有效记录。Bloom 仅作提示。禁止将 0-RTT 当作默认功能。

---

# 附录 · v0.1 历史原文（含原 §13，全部非规范性）

# UDPX 协议原型（草案 v0.1）

> 状态：原型设计，未实现。目标承载：xhttp-box 入站/出站各一个新类型 `udpx`。
> v0.1：按红蓝对抗审查（2026-12-17，见 §13）修订——伪装威胁模型升级为"Initial 可被解密"
> 的现网国家级 DPI，修复帧上线前丢弃无兜底、控制帧无重传、握手重试与防重放冲突、
> reorder 按帧计数失配 BDP、FEC 拥塞正反馈、DCID 并行复用、0-RTT 放错包类型、
> stateless reset 探测 oracle 等红蓝两队全部高/中严重度发现。
> 设计基线：复用 `protocol/kcpovertcp` 的工程骨架（rawlink 除外），链路层换成标准 UDP socket，
> 伪装层从“仿真 TCP 帧换成裸 UDP + 仿真 QUIC 指纹”。

## 1. 目标与非目标

目标：

1. **唯一但普通**：协议内部设计独立（不与任何现有协议互通），但在 DPI/NDPI/流分类视角下与
   真实 QUIC/HTTP-3 流量不可区分——包括包长分布、时序、版本号、ACK 行为、连接迁移。
   **威胁模型**（v0.1 修正）：审查者可解密 QUIC Initial（Initial 密钥仅由公开 DCID 推导，
   GFW 自 2024 起现网部署 Initial 解密 + SNI 审查），可做长时序流量统计，可对可疑流注入
   受控丢包。一切伪装声明须在该模型下成立，"需要定制中间盒"不再是免责理由。
2. **UDP 原生**：单 UDP socket 承载全部流量，NAT 友好，无需 CAP_NET_RAW，可跑在 Windows/OpenWrt。
3. **线路感知**：多端点、多路径、端口漂移；每路径独立 RTT/丢包估计，加权选择，秒级故障切换。
4. **抗阻塞**：pacing 发送、与 QUIC 一致的拥塞行为、应用层写阻塞背压、按路径隔离的队列。
5. **丢包策略**：ARQ + 自适应 FEC，冗余度随测量丢包率调整，乱序容忍可配置。

非目标：

- 与 Xray/sing-box 任何现有 UDP 传输互通。
- 隐藏“这是一个加密代理”这一事实于主动探测者之外（依赖 PSK 拒答，与 kcpovertcp REALITY 式策略一致）。
- 流量整形绕过带宽预算（不做 infinity pumping）。

## 2. 伪装模型：外表是 QUIC v1

### 2.1 为什么是 QUIC

- UDP 上“看起来普通”的候选：DNS、STUN、WireGuard、QUIC。DNS/STUN 包太小，撑不起代理吞吐；
  WireGuard 指纹太显眼（固定包长 148/92、无版本协商）；QUIC 是公网占比最高的加密 UDP 协议，
  且其形态天然就是“随机字节 + 1200 字节初始包 + 频繁 ACK”——代理流量的形态与之重合度最高。
- NDPI/中间盒普遍对 QUIC 放行或限速温和；QoS 策略通常把 QUIC 当 HTTPS 对待。

### 2.2 外层线格式（DPI 所见）

严格复刻 QUIC v1 RFC 9000 的头部语法，但不实现 QUIC 语义：

```
初始/握手阶段（长头部）:
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
|1| F(=1)|T (按 RFC 9000 类型表)| R |PP|  Version = 0x00000001     |
|  DCID Len |  DCID (客户端选 8-20B, 首包固定 8B)               |
|  SCID Len |  SCID (服务端首包后固定 16B)                      |
|  Token Len | Token (服务端发的 address validation token)      |
|  Length |  Packet Number (1-4B, 变长) |  Protected Payload ... |
|  AEAD Tag (16B) |

数据阶段（短头部）:
|0|1|S|R|R|K|  DCID (连接 ID, 16B)  | PN | Payload | Tag(16B) |
```

逐项仿真要求（全部为指纹硬指标）：

| 指标 | 规则 |
|---|---|
| 长头类型 T | 严格按 RFC 9000 §17.2：Initial=0b00、0-RTT=0b01、Handshake=0b10、Retry=0b11（v0.1 修正：原 0x2/0x3 字面值会被 QUIC 感知 DPI 首包识破） |
| 初始包长 | 仅 Initial 数据报凑整到 ≥1200B（RFC 9000 §14.1 / quic-go 行为）；Handshake 包按内容定长（v0.1 修正：v0 要求"首飞所有包"填充，与真实握手期包长向量不符） |
| Version | 恒 `0x00000001`；被未知 version 探测包敲时按 RFC 9368 回 **Version Negotiation 包**（真实随机版本列表） |
| DCID 长度 | 首包 8B，TLS 层后切换为 16B（模拟真实客户端 CID 迁移习惯） |
| 包号 | 标准 QUIC 变长编码 + 单飞 PN 加密（pn/header 保护，RFC 9001 §5.4），样本 2B 为主 |
| ACK | 真实生成 QUIC ACK 帧（range 编码），行为参数与 Chrome 对齐：max_ack_delay=25ms、ack_ratio=2 |
| 连接关闭 | 发真实格式 CONNECTION_CLOSE 帧后进入 draining，不再收发 |
| PTO/重传 | 用与真实 QUIC 相同的 PTO 计时器发探测包（PING 帧），不是裸重放 |
| MTU 探测 | 周期性发 DPLPMTUD 探测包（1500/1472），失败回退 1240 |
| CID 轮换 | 客户端按真实 Chrome 习惯定期换 DCID（NEW_CONNECTION_ID 等价物）：每路径独立 CID，路径切换/漂移即换 CID，CID 生存期 60–180s 随机。**禁止同一 CID 复现于多条并行路径**——DPI 用"DCID→四元组集合>2 持续 60s"单条规则即可零误报识别（红队发现 4） |

**实现上不引入 quic-go**：只复刻头部语法与帧编码（`internal/udpx/quicface`），约 600 行，
避免依赖体积与性能损耗。已有 kcpovertcp 的 TLS1.3 ClientHello 伪造代码（`internal/crypto/tls_camouflage.go`）
证明这条“语法仿真”路线在本仓库可行，QUIC 头部仿真是同一思路的 UDP 版。

### 2.3 载荷加密与密钥通道

外层“QUIC 包”的 payload 就是我们的加密载荷，双曲线：

```
外层 Initial/Handshake 包：**直接使用 RFC 9001 标准 Initial 密钥**
（`HKDF-Extract(0, DCID)` 派生，与真实 QUIC 完全一致）——现网 DPI 解 Initial 是常规操作，
外层必须解得开、CRYPTO 帧必须是字节级合法 TLS ClientHello，SNI 与服务端真实证书链匹配
（v0.1 修正：v0 的 PSK 派生外层 + 私有握手块会在被动解密下即刻暴露）。
握手完成后切自有密钥：

外层(数据阶段): AEAD_AES_128_GCM, key = HKDF(psk, x25519_shared, "udpx-v1-outer", side)
      —— 与 X25519 绑定，获得前向保密（v0.1 修正：v0 外层只依赖长期 PSK+客户端可控 DCID，
         PSK 泄露即可回溯解密全部历史外层）。
内层: AEAD_CHACHA20_POLY1305（与外层不同算法，双门）:
      key/iv = HKDF-Extract(PSK, X25519-shared, clientNonce, serverNonce,
                            "udpx-v1-keys", cipherName="chacha20-poly1305")
```

- 握手复用 kcpovertcp 的 PSK + X25519 + HMAC 绑定模式，但域字符串、随机数长度（24B）、
  tag 放置位置全部不同，保证与 kcpovertcp 握手帧零相似。
- CRYPTO 帧：内容 = 字节级合法 TLS 1.3 ClientHello（复用 `internal/crypto/tls_camouflage.go` 的
  构造能力），PSK/X25519 握手参数藏于自定义扩展。服务端回真实格式的 ServerHello + 证书链
  （可用真实站点证书，复用 REALITY 式证书借用），crypto tag 藏扩展内。旁观者解 Initial 后
  看到的是一个完整、可解析、SNI 合法的 TLS 握手开头——与真实 QUIC 不可区分。
- 防重放（v0.1 细化，修复握手重试冲突）：**bloom 只记 0-RTT token 哈希，不记 Initial nonce**。
  同 DCID 的重复 Initial 视为幂等重发：服务端按 DCID 缓存握手飞行，重复 Initial → 重发缓存飞行
  （同真实 QUIC 重传语义）。跨连接重放由 token 单次有效性拦截。token 已用集需持久化
  （bbolt，go.mod 已有），服务重启后重放窗口不归零。
- 防主动探测（v0.1 修正，v0 事实错误）：对一切无法认证的 Initial/短头包**完全静默丢弃**
  （RFC 9000 §5.2.2 真实行为）。**不回 stateless reset**——SR 需要 reset token，随机包不存在
  token，真实服务端不可能回 SR；回包即成探测 oracle 与反射源。
- 反放大（v0.1 新增）：地址验证完成前，服务端对单连接发送字节 ≤ 3× 已接收字节
  （RFC 9000 §8.1），杜绝被重放的 Initial 用作反射放大源。

## 3. 架构

```
┌─ 应用层 (adapter.Outbound / Inbound: TCP流 + UDP PacketConn)
├─ 流复用层  smux v2（沿用, 与 kcpovertcp 相同配置基线）
├─ 会话层    UDPSession: 帧调度 / 多路径 / FEC / 重传 / 拥塞   ← 本协议核心
├─ 伪装层    quicface: QUIC 头部/帧编解码 + TLS ClientHello 构造 + 外层 AEAD
└─ 链路层    多条 UDP socket（每 endpoint×port 一条），标准 net.PacketConn
```

与 kcpovertcp 的差异：链路层从 AF_PACKET+FakeTCP 换成普通 UDP socket →
失去 TCP 伪装但获得跨平台与部署便利；KCP（xtaci/kcp-go）整体弃用，重传/FEC/窗口自己实现，
原因：KCP 的段格式与计时行为是已知指纹（UDP 载荷熵分析可辨 KCP 特征），且 `fast2` 模式
无拥塞控制在共享瓶颈上行为恶劣（README P2 评估已记录）。

## 4. 线格式（内层帧）

每个外层 QUIC 包载荷 = 若干内层帧的拼接，整体作为内层 AEAD 一个记录加密：

```
InnerFrame:
| Type(1B) | Len(2B, 仅 STREAM/FEC) |  body  |

0x01 PING          保活/探测，无 body
0x02 ACK           {path_id:1B, largest:4B, ack_delay:2B(µs), range_count:1B, ranges[]}
0x03 STREAM        {stream_id:4B, offset:4B, fin:1B, data}
0x04 FEC           {group_id:4B, seq:1B, k:1B, r:1B, data}   RS 校验块, k/r 自描述
0x05 PATH_CHALLENGE {path_id:1B, nonce:8B}
0x06 PATH_RESPONSE {path_id:1B, nonce:8B}
0x07 NEW_PATH_HINT {path_id:1B, ep_idx:1B, port:2B}   告知对端可用的漂移目标
0x08 WINDOW_UPDATE {stream_id:4B, credit:4B}
0x09 MIGRATE       {old_path_id:1B, new_path_id:1B}  权威切换
0x0A CLOSE_STREAM  {stream_id:4B, err:2B}
0x0B CONN_CLOSE    {err:2B, reason_len:1B, reason}
0x0C GROUP_ABANDON {group_id:4B}   发送端废弃半满 FEC group（v0.1 新增）
0x0D RETIRE_CID    {cid_seq:4B}    CID 轮换通知（v0.1 新增）
```

- **控制帧可靠性（v0.1 新增，v0 缺陷）**：ACK/PING/PATH_* 之外的帧走**可靠控制通道**——
  控制帧也携带 `(type, key)` 进入重传记账（WINDOW_UPDATE 键=stream_id，MIGRATE 键=path_id 对，
  GROUP_ABANDON 键=group_id，RETIRE_CID 键=cid_seq），同键未确认帧随每包捎带重传，
  确认由对端在 ACK 帧新增的 `ctl_ack` 位图字段回执。杜绝 WINDOW_UPDATE/MIGRATE 丢失导致
  流死锁或路径记账错位。
- ACK 帧新增 `path_id` 字段：多路径下 PN 空间按路径独立，ACK 必须显式归属，不靠四元组反推
  （v0.1 修正）。同时规定：ACK 严格按数据到达的 socket 原路返回，双重保险。
- 无全局序列号：重传按 `(stream_id, offset)` 定位，路径切换天然无缝。
- 外层包号（QUIC PN）仅用于路径内 ACK/RTT 测量，不复用于流排序。

## 5. 线路管理（多路径）

### 5.1 路径模型

一条 **Conn**（客户端视角 = 一个 4 元组 session）含 1..N 条 **Path**：

```
Path {
  id            1B
  conn          *net.UDPConn        独立 socket（独立本地端口 → 独立 NAT 映射）
  state         probing | active | draining | dead
  rtt_srtt/rttvar  EWMA
  loss_rate     区间估计（见 §7.3）
  cwnd/pacer    每路径独立拥塞状态（共享瓶颈时按 §6.2 耦合）
  txQ           每路径独立发送队列（有界, 按 stream 轮询出队, 防队头阻塞跨流）
  cid           当前路径 DCID（随 CID 轮换更新, 见 §2.2）
}
```

### 5.2 线路选择

- 配置提供 endpoint 列表（`[[{server, server_port, weight}]]`），每个 endpoint 可展开
  `ports: [a,b]` 得到多条候选路径，上限 `max_paths = 8`。
- **常驻**：1 条 primary（active）+ 至多 1 条备用 probing（v0.1 修正：并行路径数压到 ≤2，
  8 路并行共享同一 DCID/服务器是零成本 DPI 规则）。备用探测错峰：PATH_CHALLENGE 间隔
  8–20s 泊松分布（v0.1 修正：v0 的每 3s 固定节奏在时序统计上是"永远在探测的路径"，真实 QUIC
  迁移探测是瞬态的）。
- **选择**：`score = w_rtt·srtt + w_loss·loss_rate·1000 + w_weight·(1/weight)`，取 active 中最小；
  迁移使用迟滞（新路径 score 需连续 3 个测量窗优 30% 才切换），防乒乓。
- **故障切换**：primary 连续 `rtt_timeout = max(srtt·4, 300ms)` 无 ACK → 新数据立即走最优备用，
  原 path 转 draining（指针：仍在途帧照常被收），无需重建 smux 会话——流状态在 Conn 不在 Path。
- **端口漂移（抗封锁/抗 QoS 定向，v0.1 修正）**：漂移改为**事件驱动 + 泊松化**——
  无事件时按小时级指数分布随机触发（均值 45min），或由 QoS 降速/丢包尖峰事件触发；
  删除 v0 的 120s 固定周期（周期性迁移在长时序统计上是明确的"非自然 QUIC"签名）。
  切换时同步执行 CID 轮换（RETIRE_CID + 新 CID），使 DCID 无法作为跨漂移的长期跟踪键。

### 5.3 服务端视角

服务端不主动发起路径；对任何新 (src, dst) 上的有效 PATH_CHALLENGE，用同 socket 回 PATH_RESPONSE，
并通过 NEW_PATH_HINT 告知客户端服务端监听的备用端口集。会话按 DCID 索引而非四元组（同真实 QUIC），
因此 NAT rebinding 免费获得容忍。

## 6. 阻塞与拥塞

### 6.1 发送路径

```
stream.Write → smux → Conn.sendQ(全局, 上限 4MB)
  → 调度器: 按 stream 权重轮询切帧（MAX 1350B payload）
  → 目标路径 txQ(上限 64 包) → pacer(token bucket, 速率=cwnd/srtt)
  → quicface 封外层 → socket.send
```

应用层阻塞语义：sendQ 满 → Write 阻塞（带 deadline）。**这是"阻塞策略"的核心：
背压终点在应用层，绝不无限排队制造假延迟。**

v0.1 修正帧准入规则（v0 的"txQ 满丢整帧由重传/FEC 兜底"不成立——未上线的帧既无 PN 也无
FEC group 成员资格，丢了就是永久流黑洞）：

- txQ 满 → 新帧**滞留 sendQ**（调度器暂停向该路径出队），绝不丢弃已记账帧。
- 每路径重传帧占 txQ 比例硬上限 50%，超出则暂停该路径新数据准入（防重传风暴挤占）。
- 路径转 draining 时，其 txQ 中未上线帧全部回退 sendQ 重新调度到目标路径。
- UDP 数据报（ListenPacket 路径）不进全局 sendQ：走独立小配额队列（默认 64KB，
  可配置），deadline 默认 200ms——TCP 下载打满 sendQ 不得拖垮 DNS/游戏类数据报的时延
  （v0.1 修正：v0 的全局 4MB sendQ 让 UDP 共享 TCP 拥塞延迟）。

### 6.2 拥塞控制

自定义 CC，形态对齐真实公网 QUIC（指纹一致性），数学对齐 BBRv1：

- **默认 CUBIC，BBR 可选**（v0.1 修正：Chrome/quiche 客户端默认 CUBIC，BBR 默认关闭，
  公网 QUIC 主流是 CUBIC 慢启动→AIMD 锯齿；v0 的 8 相位 ProbeBW 增益脉冲本身是可分类指纹，
  尤其"非 Google 自治域跑 BBR QUIC"高度可疑）。指纹优先场景用 CUBIC；
  高损长肥管道场景由配置显式选 BBR 并自担指纹风险。
- BBR 模式保留 v0 状态机 `Startup → Drain → ProbeBW → ProbeRTT` 与 pacing_gain 序列。
- CUBIC/BBR 均启用 pacing（真实 QUIC 必然 pacing）。
- 外部观测：包间间隔（pacing）、 inflight 包数曲线、ACK 时序 —— 与 Chrome QUIC 不可区分。
- 每路径独立实例；流之间共享路径 cwnd。
- **共享瓶颈耦合（v0.1 新增）**：多条路径探测到相同/相近瓶颈（RTT 与瓶颈带宽乘积一致，
  或同端点不同端口）时，联合 cwnd 按路径数归一（MPTCP coupled 思路），杜绝 8 路独立
  Startup 联合超订 23 倍把瓶颈打爆、触发 FEC 正反馈锁死（见 §7.2 判别条款）。
- 反压联动：cwnd 下降 → sendQ 消费变慢 → 应用 Write 自然阻塞，无需额外信令。

### 6.3 队头阻塞控制

- smux 单流内保序、流间不保序：STREAM 帧带 offset，接收端每流独立重组缓冲
  （上限 `max_stream_reorder = 1MB`，溢出即断该流——沿用 kcpovertcp c48979c1 的边界决策）。
- 重传不占队头：retransmit 帧插入 txQ 头部优先级 0，新数据优先级 1（受 §6.1 的 50% 上限约束）。

## 7. 丢包策略

### 7.1 ARQ

- ACK 携带 SACK ranges（按 path_id 归属，见 §4）；发送端 `loss = largest_acked - 3` 且未确认
  + RTO(srtt·4) 兜底重传。
- 重传预算：同一 `(stream_id, offset)` 连续 `max_retries = 8` 次失败 → 关闭该 stream（发 CLOSE_STREAM），
  Conn 不死（区别于 kcpovertcp “KCP 预算耗尽整连接停住”的行为，见其 README 已知限制）。

### 7.2 FEC（自适应）

- Reed-Solomon(255, k) over GF(256)，每 `group = k+r` 个 STREAM 帧产出 r 个 FEC 帧（Type 0x04）。
- 自适应档位（丢包率 p 由 ACK 缺口 EWMA 估计，2s 平滑）：

| p 区间 | k+r | 冗余开销 |
|---|---|---|
| 0 – 1% | 关闭 | 0 |
| 1 – 5% | 8+1 | 12.5% |
| 5 – 15% | 6+2 | 33% |
| 15 – 30% | 4+2 | 50% |
| >30% | 3+3 | 100% + 触发路径切换评估 |

- **拥塞判别（v0.1 新增）**：升档前检查带宽估计——若 loss_rate 上升同时估计带宽下降
  ≥20%，判定为拥塞型丢包，**禁止升档**（转而降 cwnd），从根上切断
  "丢包→升冗余→负载翻倍→更多丢包"的正反馈锁死。FEC 只对随机信道丢包负责。
- 档位边界随机化（v0.1 新增，对抗"注入受控丢包观测阶跃"的主动指纹）：
  每会话对档位阈值加 ±15% 随机偏移，parity 帧与数据帧交错打散发送（不背靠背成簇），
  消除 (长度，间隔) 序列在 k+r 周期上的自相关峰。
- 迟滞：档位升级即时（受判别条款约束），降级需稳定 10s（防振荡）。档位切换走 §4 的
  可靠控制通道（v0.1 修正：v0 搭 NEW_PATH_HINT 无重传，丢失后对端无从得知）。
  两端按发送端声明的 group 参数解（FEC 帧内 k/r 自描述，无需协商一致）。
- 半满 group（v0.1 新增）：档位切换/路径漂移时，发送端对未凑满的旧 group 发
  GROUP_ABANDON(group_id)；接收端收到后立即对该 group 缺口走 ARQ，不再等校验块。
  接收端对任何不完整 group 另设 `2·srtt + 200ms` 的 ARQ 兜底时限（GROUP_ABANDON
  丢失也不挂死）。
- 恢复顺序：先 FEC 恢复（无 RTT 代价），缺口仍在再 ARQ。

### 7.3 乱序容忍

- 接收窗口按**字节**计（v0.1 修正：v0 的 32 帧 ≈43KB 对高 BDP 链路失明——10Mbps×100ms 的
  BDP 是 125KB，单丢一帧会让 cwnd 内其余 ~90 帧全被判"超窗丢弃"并重传，诱发级联雪崩）：
  `reorder_window = max(2×BDP估计, 256KB)`，且与发送窗口/信用联动，路径切换后首 RTT 内翻倍
  （新路径初始乱序大）。
- 乱序超窗的 STREAM 帧直接丢弃并请求重传（offset 定位），不无限缓冲。

## 8. 保活 / 生命周期

| 定时器 | 值 | 行为 |
|---|---|---|
| keepalive | 20s ± 15% 抖动 | PING 帧（外层形态 = 真实 QUIC idle keepalive PING） |
| conn idle | 90s | 双向无帧 → CLOSE + draining 3s → 删表 |
| path probe | 8–20s 泊松 | 备用路径 PATH_CHALLENGE（错峰，见 §5.2） |
| drift | 事件驱动 / 均值 45min 指数分布 | 端口漂移切换（见 §5.2） |
| cid rotate | 60–180s 随机 | DCID 轮换 + RETIRE_CID |
| pmtu probe | 60s | DPLPMTUD |
| handshake window | 5s | 超时未完成 → 静默删状态 |

## 9. 状态机

```
Client: InitIdle → [send Initial flight(合法 TLS ClientHello)] Handshaking
        → [recv server flight] Established
        任何态 → [5s 超时 / 静默] → 指数退避重试(1s,2s,4s..上限 30s, 抖动 20%) → Closed
        重试重发同一握手块是**幂等**的：服务端按 DCID 重发缓存飞行（见 §2.3），不再被
        replay 拦截（v0.1 修正：v0 的 bloom 会把合法重试当重放静默吞掉，连接永不建立）。
Server: 收 Initial → 验 tag → [失败: 完全静默（不回任何包）]
        → [成功: token 签发(含客户端地址+时间戳+序列号, 0-RTT 续连免 1-RTT)] Established
```

0-RTT（v0.1 修正）：

- 数据放 **0-RTT 包类型（长头 T=0b01）**，不放 Initial——RFC 9000 §17.2.2 禁止 Initial 携带
  STREAM 帧，QUIC 感知 DPI 解 Initial 看到一个字节即识破（v0 的"与真实 QUIC 形态一致"是错的）。
- token 失败（地址校验不过/已用/过期）**永远回退完整 1-RTT 握手**，不进 bloom、不静默——
  CGNAT 换址与服务端应答丢失是常态，不能让 token 变毒丸。
- 0-RTT 重放语义：0-RTT 数据必须幂等（只发握手后立即需要的只读请求），非幂等请求等 1-RTT
  （与真实 QUIC/HTTP3 的 0-RTT 约束一致）；token 已用集持久化（见 §2.3），服务重启不归零。

## 10. 配置草案

```json
{
  "type": "udpx",
  "psk": "（≥16B 随机）",
  "server_name": "example.com",
  "servers": [
    { "server": "1.2.3.4", "server_port": 443, "weight": 1.0, "ports": [443, 8443] },
    { "server": "5.6.7.8", "server_port": 443, "weight": 0.6 }
  ],
  "max_paths": 4,
  "drift_interval": "120s",
  "congestion": "bbr-like",
  "fec": "adaptive",
  "mtu": 1350,
  "congestion": "cubic",
  "window": { "send_queue": 4194304, "udp_queue": 65536, "stream_reorder": 262144 }
}
```

入站对称（`listen`/`listen_port`）。入站出站均实现标准 `adapter` 接口（TCP DialContext + UDP
ListenPacket/Association），可直接进 `selector`/`urltest`，复用 kcpovertcp adapter.go 的注册模式。
`Stats()` 沿用其 lock-free 计数器方案：`tx/rx_payload`、`wire_tx/rx`、`fec_recovered`、
`retransmits`、`path_switches`、`auth_drops`，外加每路径 srtt/loss 直方图（本协议自实现 CC，
不再有 kcp-go DefaultSnmp 的进程级采样缺陷）。

## 11. 与 kcpovertcp 的对比与落地路径

| | kcpovertcp | udpx（本协议） |
|---|---|---|
| 链路 | AF_PACKET Fake-TCP（Linux only, CAP_NET_RAW） | UDP socket（全平台） |
| 外部形态 | 仿真 TCP 会话 | 真实 QUIC v1 指纹 |
| 可靠层 | xtaci/kcp-go（黑盒指纹、无 CC） | 自研 CC + ARQ/FEC（可控、可观测） |
| 多路径 | 连接池轮询（单流不切换） | 路径内无缝迁移 + 漂移 |
| 单流断链 | 停住到超时 | 流级重传预算，路径级切换 |

落地：`protocol/udpx/`（无 build tag 门槛，需注册进 release tags 时再议），模块划分：
`internal/quicface`（头/帧/外层 AEAD）、`internal/session`（调度/路径/CC/FEC）、
`internal/handshake`、`adapter.go`/`schema.go`（照抄 kcpovertcp 结构）。
依赖新增：`github.com/klauspost/reedsolomon`（go.mod 已有，indirect → direct）。

## 12. 风险与开放问题

1. **QUIC 指纹完备性**（v0.1 已收窄）：CRYPTO 帧已改为字节级合法 TLS ClientHello + 真实证书链
   （§2.3），被动 Initial 解密不再能识破。残余风险：TLS ClientHello 的 GREASE/扩展顺序/密码套件
   组合须与目标浏览器指纹（uTLS clientHelloID）逐字节对齐——`internal/crypto/tls_camouflage.go`
   已有基础，需补 QUIC 传输参数扩展的拟真。
2. **UDP QoS**：部分运营商对长时大流量 UDP 限速。漂移 + 多端口 + path probing 天然缓解；
   极端环境下应自动降级到 kcpovertcp（两协议共存同一 psk 体系外的独立实例，由 selector 编排）。
3. **自研 CC 的正确性风险**：BBR-like 无公平性保证（同 KCP fast2 的老问题）。缓解：ProbeBW
   相位天然让出带宽；文档明确建议配合限速配置。上线前需 netem 矩阵测试
   （复用 protocol/kcpovertcp/testdata/lab_netem.sh 模式）。
4. **FEC 帧的时序特征**（v0.1 已收窄）：真实 QUIC 无 FEC 帧。FEC 帧在外层看与其他包无差别
   （都是密文），RS 校验块定长（与数据块同长）不产生异常长度；时序上的 k+r 自相关峰由
   parity 交错打散（§7.2）消除。残余风险：档位阶跃仍可被"注入受控丢包"的主动探测观测——
   阈值随机化缩小但未消除该窗口，接受的残余概率已记录。
5. **CID 轮换的实现复杂度**（v0.1 新增）：按 Chrome 习惯轮换 DCID 意味着服务端会话表需支持
   一会话多 CID 的映射与 RETIRE_CID 回收，正确处理"旧 CID 在途帧 + 新 CID 并行"的重叠窗口。
   实现时按真实 QUIC 的 CID 语义做，不可简化为"永久单 CID"——那是红队零误报规则。
6. **漂移事件源的可用性**（v0.1 新增）：事件驱动漂移依赖 QoS 降速/丢包尖峰的可靠检测；
   检测器误报会导致迁移频率反常升高（又成指纹），漏报则退化为纯泊松。漂移触发需双条件
   （测量劣化 + 持续时间）并设最小间隔 10min。

## 13. 对抗审查记录（2026-12-17）

v0 草案经红蓝两队独立对抗审查（同模型 reviewer agent），本节留档裁决依据。

### 红队（DPI/主动探测/流量分析）关键发现与处置

| # | 发现 | 严重度 | v0.1 处置 |
|---|---|---|---|
| 1 | Initial 密钥仅由公开 DCID 推导，GFW/TSPU 现网已做 Initial 解密+SNI 审查；CRYPTO 帧装私有握手块一次解密即暴露 | 高 0.95 | §2.3：外层改用 RFC 9001 标准 Initial 密钥 + 字节级合法 TLS ClientHello + 真实证书链 |
| 2 | 0-RTT 数据放 Initial 违反 RFC 9000 §17.2.2，解密后看帧类型字节即识破 | 高 0.9 | §9：0-RTT 数据移入 0-RTT 包类型（T=0b01） |
| 3 | 对无效 Initial 回 stateless reset 是探测 oracle，且 v0 对真实 QUIC 行为的描述是事实错误（真实服务端静默丢弃） | 高 0.85 | §2.3/§9：一切无法认证的包完全静默 |
| 4 | 同一 DCID 复现于 ≤8 条并行路径，DPI 单条规则（DCID→四元组>2 持续 60s）零误报识别；CID 不轮换成为跨漂移跟踪键 | 高 0.9 | §2.2/§5.2：CID 按路径独立 + 60–180s 轮换 + RETIRE_CID |
| 5 | 120s±20% 周期漂移与 3s 固定探测节奏在长时序统计上是"非自然 QUIC"签名 | 中 0.85 | §5.2/§8：漂移改事件驱动+小时级泊松，探测改 8–20s 泊松错峰 |
| 6 | 主动注入受控丢包（1/6/16/31%）诱发 FEC 档位阶跃，包速率上升 +12.5/+33/+50/+100% 即判定，最便宜的主动指纹 | 高 0.8 | §7.2：档位阈值 ±15% 随机化 + parity 交错打散；残余窗口已记录于 §12.4 |
| 7 | FEC 组结构在 (长度,间隔) 序列上留下 k+r 周期自相关峰（v0 只论证了包长无异常，漏了时序簇） | 中 0.75 | §7.2：parity 与数据帧交错打散 |
| 8 | "与真实 QUIC 实现同款 BBR"是事实错误：Chrome/quiche 默认 CUBIC，BBRv1 增益脉冲本身可分类 | 中 0.75 | §6.2：默认 CUBIC，BBR 改显式配置项 |
| 9 | 无反放大约束，被捕获的 Initial 等 bloom 逐出后可重放作反射源 | 中 0.7 | §2.3：RFC 9000 §8.1 3× 反放大上限 |
| 10 | 0-RTT 重放防护依赖概率性 bloom + 未持久化的 token 已用集，重启窗口重放必成功 | 中 0.7 | §2.3/§9：token 已用集持久化（bbolt）；0-RTT 只发幂等请求 |
| 11 | 外层密钥只依赖长期 PSK+客户端可控 DCID，无前向保密，PSK 泄露可回溯解密全部历史外层 | 中 0.65 | §2.3：数据阶段外层密钥绑定 X25519 |
| 12 | 首飞所有包凑 1200B 与真实行为（仅 Initial 填充）不符，握手期包长向量可模板匹配 | 低–中 0.7 | §2.2：仅 Initial 填充 |

### 蓝队（正确性/并发/故障场景）关键发现与处置

| # | 发现 | 严重度 | v0.1 处置 |
|---|---|---|---|
| 1 | "txQ 满丢整帧由重传/FEC 兜底"不成立：未上线帧无 PN 无 FEC 成员资格，丢弃即永久流黑洞 90s | 高 0.8 | §6.1：txQ 满滞留 sendQ 不丢弃；draining 时未上线帧回退重调度 |
| 2 | reorder_window=32 帧≈43KB 对字节 BDP 失明，高 BDP 链路单丢包引发丢弃-重传级联雪崩 | 高 0.75 | §7.3：窗口改字节计 max(2×BDP, 256KB) 并与发送窗口联动 |
| 3 | 控制帧无重传机制：WINDOW_UPDATE 丢失即单流静默死锁，MIGRATE 丢失致路径记账错位 | 高 0.7 | §4：可靠控制通道，控制帧入重传记账 + ACK ctl_ack 位图回执 |
| 4 | 握手重试与 replay bloom 冲突：服务端应答丢失后客户端重发同 nonce 被 bloom 吞掉，连接永不建立 | 高 0.7 | §2.3/§9：bloom 只记 token；同 DCID 重复 Initial 幂等重发缓存飞行 |
| 5 | 拥塞型丢包下 FEC 100% 冗余正反馈锁死；多路径独立 BBR 联合超订 23 倍 | 中 0.65 | §7.2 拥塞判别禁升档 + §6.2 共享瓶颈耦合 cwnd |
| 6 | 重传插队 + 切换迟滞窗口组合，最大化新帧暴露于高损路径的时长 | 中 0.6 | §6.1：重传占比 50% 硬上限 + 滞留不丢 |
| 7 | 0-RTT token 地址绑定未定义回退：CGNAT 换址/应答丢失后 token 变毒丸 | 中 0.6 | §9：token 失败永远回退完整 1-RTT，不进 bloom |
| 8 | 半满 FEC group 在档位切换/漂移时结局未定义，接收端空等校验块 | 中 0.55 | §4 新增 GROUP_ABANDON + §7.2 接收端 ARQ 兜底时限 |
| 9 | ACK 帧无 path_id，跨路径 PN 空间归属靠四元组反推，漂移后可产生假丢包/假确认 | 中 0.55 | §4：ACK 加 path_id + 原路返回规则 |
| 10 | 长头类型 T=0x2/0x3 字面值违反 RFC 9000 类型表，QUIC 感知 DPI 首包识破 | 中 0.5 | §2.2：严格按 §17.2 类型表 |
| 11 | 周期漂移/固定探测的时序指纹（与红队 #5 同源，独立命中） | 低 0.55 | 同上 |
| 12 | 全局 4MB sendQ 让 UDP 数据报共享 TCP 拥塞延迟，adapter UDP 语义退化 | 低 0.5 | §6.1：UDP 独立小配额队列 64KB / deadline 200ms |

### 未采纳/部分采纳

- 红队建议"FEC 与不可区分目标冲突、应做成可选项"：未采纳默认关闭——丢包策略是本协议
  核心诉求之一；以阈值随机化 + 交错打散 + 拥塞判别收窄指纹面，残余风险显式记录（§12.4）。
- 蓝队建议乱序窗与信用联动细节：方向采纳（§7.3），具体联动公式留待实现阶段依据 BDP
  估计器精度定标，文档只锁原则不锁数值。

### 残余开放风险（两队共同确认，v0.1 未消除）

1. 主动丢包探测对 FEC 阈值随机化后的残余区分窗口（§12.4）。
2. TLS ClientHello 逐字节拟真（GREASE/扩展序/QUIC 传输参数）的工程量与维护成本（§12.1）。
3. 自研 CC 在共享瓶颈上的公平性仍弱于内核 TCP（§12.3），需 netem 矩阵实测后定档。
