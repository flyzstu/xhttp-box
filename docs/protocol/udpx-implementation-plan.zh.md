# UDPX v0.2 实现方案

依据 [传输核心规范](udpx-prototype.zh.md) 前四节。目标目录 protocol/udpx。M1 只交付可重复运行的双端回环，无公网监听、无透明降级。M2 为拥塞控制、纠错与迁移实验，M3 才接入经审查的安全传输及产品注册。版本间不做隐式兼容。原 4000 行估算撤回，分别统计生产代码、测试和共享代码。

M2 的实验接口、默认参数及回归命令见 [M2 实施与验收](udpx-m2.zh.md)。
M3 外层设计、配置及验证见 [安全传输与接入](udpx-m3.zh.md)。

## 1. 依赖和复用裁决

- protocol/kcpovertcp/internal 下所有候选资产均受 Go internal 可见性和 linux && with_kcp_over_tcp 约束。禁止直接导入或要求同时启用两个 tag。若提取公共包，保留来源声明并对旧模块做回归。
- crypto/tls_camouflage.go 是手写 TLS Record，handshake.go 绑定 TCP ISN，session.go 自管 counter 和记录格式，replay.go 固定 128 位且拒绝 0。均不复制进新协议。删除 tunnel/kcp.go 的 NewSmuxConfig 依赖。
- internal/socks5/proto.go 可提取地址及 TCP 流头逻辑。packets.go 仅参考目标映射、回收、deadline 及并发测试，不能沿用 UDP over stream。adapter.go、schema.go 参考注册、Scope 与 Describer。stats.go 保留原子计数思路，重写 hooks，去掉 faketcp 和 KCP SNMP。
- internal/rawlink/mock.go 的 NewMockPair 与 weaknet_test.go 的 lossyPair 仅作测试模式参考。testdata/lab_netem.sh 依赖旧拓扑，不直接运行。go.mod 已有 klauspost/reedsolomon v1.14.2，WP6 实际导入后升 direct。已有 sagernet/bbolt，M1 无数据库。

## 2. 包边界与接口

internal/wire 持有帧类型及纯编解码，internal/contract 持有下列公共类型，仅依赖标准库。link、cc、fec、session 单向依赖 contract，session 另依赖 wire。顶层组装实现，不允许 cc/fec 回调 session 或持有 txQ。以下为可独立解析的 Go 契约。

```go
package contract

import (
    "context"
    "net"
    "time"
)

type Packet struct {
    Path uint16
    Bytes []byte
}

type PacketIO interface {
    Receive(context.Context) (Packet, error)
    Send(context.Context, Packet) error
    Close() error
}

type Timer interface {
    C() <-chan time.Time
    Stop() bool
}
type Clock interface {
    Now() time.Time
    NewTimer(time.Duration) Timer
}

type Sent struct {
    Path uint16
    PN uint64
    Size int
    At time.Time
    InflightAfter int
}
type Feedback struct {
    Packet Sent
    Now time.Time
    RTT, SRTT time.Duration
    InflightAfter int
    DeliveredBytes uint64
}
type CongestionControl interface {
    Allow(now time.Time, size, inflight int) (bool, time.Duration)
    OnSent(Sent)
    OnAck(Feedback)
    OnLoss(Feedback)
    WindowBytes() int
    RateBytesPerSecond() (uint64, bool)
}

type Shard struct {
    Group uint64
    Index, K, R uint8
    Data [1152]byte
}
type FECEncoder interface {
    Prepare(group uint64, body []byte) (Shard, error)
    Commit() ([]Shard, error)
    Cancel()
    Abandon() (group uint64, used uint8, ok bool)
}
type FECDecoder interface {
    Add(now time.Time, srtt time.Duration, s Shard) (recovered [][]byte, err error)
    Abandon(group uint64, used uint8) error
    Expire(now time.Time)
}

type Stream interface {
    net.Conn
    CloseWrite() error
}

type Transport interface {
    OpenStream(context.Context) (Stream, error)
    AcceptStream(context.Context) (Stream, error)
    SendDatagram(context.Context, uint32, []byte) error
    ReceiveDatagram(context.Context) (uint32, []byte, error)
    Close() error
}
```

- WP3 Receive 转移独占缓冲，Send 同步借用至返回，成功表示本地已发送，模拟网络丢包也返回成功。Close 幂等且解除阻塞。每端一个读协程、一个写协程，单写者事件循环独占所有协议状态。写请求全连接至多一个未完成，发出前登记 pending，提前到达的对应 ACK 暂存到写结果返回。失败仅撤销本次发送临时预留，保留可靠操作的原始预算和所有权，重调度不得重复计费，成功才提交发送时间、分组和在途账。取消、超时和完成仅一个终态。计时器一次性，替换时停止并忽略旧事件。
- 删除 PathSink。调度器独占准入、信用、重传、释放。队满保留原所有权，路径死亡重新调度，连接关闭统一释放。AcceptStream 取消与交付并发时，已交付的流仍返回给调用方。net.Conn 返回稳定逻辑地址，Write 全部接纳才返回成功，短写必须返回已接纳字节数和非空错误，读写超时可用 errors.Is(err, os.ErrDeadlineExceeded) 判断；Close 取消流，Stream.CloseWrite 幂等地在已接纳数据之后排入 FIN，后续写返回 net.ErrClosed，读方向保持可用。无接收能力的角色调用 Open/Accept 返回不支持。SendDatagram 复制后返回，deadline 取入队请求时刻起算，ReceiveDatagram 转移所有权。
- 每路径一个 CC 实例，所有长度均为完整内部包字节数。Allow 只读，拒绝且等待为零表示等待反馈，否则定时重试。OnSent 仅成功写后调用，每个在途记录只触发一次 Ack 或 Loss。RTT 无样本为零。DeliveredBytes 为本路径累计确认字节。共享瓶颈总预算由 session 在 Allow 前检查。估计不可用时禁止自适应升档。
- 每方向每路径按档位构造 FECEncoder，组号由 session 的连接级分配器提供。Prepare 显式传入组号，活组拒绝不同组号，单个暂存，Commit 返回自有校验片，失败前 Cancel，切档先完成或撤销暂存再 Abandon。Decoder 每方向一个，返回独占 STREAM body 列表。错误不交付恢复数据，释放该组并计数，正常 ARQ 继续。
- M1 构造入口 session.New(client bool, io contract.PacketIO, clock contract.Clock) contract.Transport，内部安装固定窗口。M3 只把认证完成的 PacketIO 交给 session，协商失败不得创建业务流。共享监听 socket 由 listener 管理，子连接 Close 仅注销自身。

## 3. 按提交拆分与验收

| 顺序 | 工作包 | 交付和通过条件 |
|---|---|---|
| M1.1 并行 | WP1 wire | 黄金向量双向、全部帧 round-trip、边界及截断表、ACK 范围 fuzz，不接受历史格式 |
| M1.1 并行 | WP3 link | MockPair、手动时钟、定向丢包/重复/乱序/延迟、写失败、取消与关闭。脚本按方向和发送序号触发，独立复制数据 |
| M1.2 | WP4a | OPEN、单流读写、FIN、ACK、固定窗口、定时重发。无真实睡眠，丢 OPEN/末包/ACK 后仍只交付一次 |
| M1.3 | WP4b | 并发流、信用、RESET、UDP、公平调度、资源统计和 shutdown。完成下方全部 M1 测试 |
| M2.1 | WP5 | 接入 CUBIC 和 pacing，固定窗口仅保留作测试对照。核对逐包账、空闲恢复和共享瓶颈公平性。BBR 后置 |
| M2.2 | WP6 | 先固定 8+1，后覆盖其余档位。丢 ≤r 可恢复，超过 r 由 ARQ 恢复。验证半组切换、迟到校验、缓存淘汰。自适应策略需独立定标 |
| M2.3 | WP4c | 双 mock 路径验证迁移、旧 ACK、CID 重叠、满队列回退。真实切换依赖 WP2 的路径契约 |
| M3 | WP2 + WP7 | 先完成外层设计评审，再接安全握手和 adapter。WP7 可提前用 Transport 假实现测试生命周期 |

M3 前另行冻结外层协议、认证及密钥生命周期、路径事件与 CID 编码、地址与数据报映射、超大 UDP 处理、配置 schema。未通过前禁用相关能力。0-RTT 独立立项。不得把历史稿的双重 congestion 配置或漂移参数当作默认值。

## 4. M1 合并门槛

- 两流并发，A 连续丢到预算耗尽，B 仍完整到达。直接向接收端注入逆序的 129 个连续小片段（独立 PN，信用内），验证按序且只交付一次，端到端另测固定 10 包窗口内乱序、重复与重叠、末端溢出、偏移跨 4GiB（预置相邻状态）、FIN 先到。
- 队满拒绝时丢首个 RESET(3)、重复 OPEN、延迟 RESET 的 ACK，断言 OpenStream 返回拒绝且无可用流，后续 ID 可开流。临时写失败后重试检查预算不变，成功确认后只释放一次。
- 丢失最后一个 MAX_DATA 且无业务，定时器必须恢复；旧更新 ACK 后到不得清新值。ACK-only 不触发回包。模拟 ACK 先于 Send 完成。
- 填满 4MiB 和 64 描述符后取消写、写失败、关闭，计数归零。UDP 在 TCP 饱和时仍有发送机会，过期丢弃，超长报错。用虚拟时钟验证空闲断开。
- 同时 Close、取消 Open/Accept、修改 deadline，所有 goroutine 退出。测试断言活跃流、逻辑片段、队列、在途字节及重复交付计数。随机脚本失败打印 seed。
- 新模块统一 with_udpx，测试同 tag。M1 不改 include；M3 补 include 启用/禁用文件和 registry 双向注册，参考 include/kcp_enabled.go、kcp_disabled.go、registry.go。CI 增加专用任务，release tags 保持不变。

仓库根目录执行（待对应包创建后）：

```sh
go test -race -count=1 -tags with_udpx ./protocol/udpx/...
go test -tags with_udpx ./protocol/udpx/internal/wire -fuzz '^FuzzDecode$' -fuzztime 30s
go test ./include
go test -tags with_udpx ./include
```

M2/M3 新增专项门槛包括同组切换与迁移竞态、旧 CID 回收后迟到包、重复握手容量限制、地址变更、持久化失败及重启回退。每项功能通过对应测试后才允许在配置中启用。
