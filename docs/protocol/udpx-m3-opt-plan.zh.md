# UDPX M3 弱网与跨境优化实施计划（1–3）

目标仓库：`/root/workspace/github/own/xhttp-box`（包路径 `protocol/udpx`）。
基线：在当前工作区未提交的 `dispatchSend` 关闭竞态修复与 `pacingAt` 定时器修复之上继续实施，**不回退、不破坏已有 M1/M2/M3 测试与 `with_udpx` 编译标签隔离**。

---

## 一、实施范围（1–3 全部完成）

### 1. 消除外层 QUIC × 内层 UDPX 双重拥塞控制（优先落地）
- **位置**：`protocol/udpx/transport.go`
- **设计**：
  - 实现轻量 `passthroughCC`（满足 `github.com/sagernet/quic-go/congestion.CongestionControl` 接口）：
    - 固定宽松拥塞窗口上限（如 `4 * 1024 * 1024` bytes，避免完全无界 OOM），`HasPacingBudget` 返回 `true`，`TimeUntilSend` 返回 `0`，`CanSend(bytesInFlight)` 返回 `bytesInFlight < cwnd`，丢包/超时回调不做乘性降窗。
  - 在 `establish()` 握手校验通过后，对双端 `*quic.Conn` 调用 `q.SetCongestionControl(newPassthroughCC())`，让拥塞控制与 Pacing 统一由内层 UDPX `session` 负责，外层 QUIC 仅承担加密、认证与路径验证。
- **配置开关**：默认启用（`Security` 中可保留 `OuterCC bool` 或默认关闭外层 CC，确保向后兼容旧 JSON 配置无需新增必填字段）。

### 2. 长连接池 + 多流复用（Session Pooling & Stream Multiplexing）
- **位置**：`protocol/udpx/outbound.go`、`protocol/udpx/inbound.go`、`protocol/udpx/packet.go`
- **配置项**（均可选，零值保持合理默认）：
  - `OutboundOptions` 新增：
    - `PoolSize int`（`json:"pool_size,omitempty"`，默认 `4`，上限如 `16`；设为 `1` 即单长连接复用）
    - `MaxStreamsPerSession int`（`json:"max_streams_per_session,omitempty"`，默认 `32`，上限 `64` 与 `session.go` `maxActiveStreams` 对齐）
- **客户端（`outbound.go`）**：
  - 维护 `tcpPool`（最多 `PoolSize` 个活跃 `pooledSession`，每个包含 `tr session.Experiment`、`q *quic.Conn`、活跃流计数 `streams atomic.Int32`、关闭标志）。
  - `DialContext("tcp", dst)`：
    1. 从池中选择健康且 `streams < MaxStreamsPerSession` 的会话（轮询或最少流优先）；若池未满或全部满载则按需新建并入池；
    2. 调用 `tr.OpenStream(ctx)` 并写入目标地址 `M.SocksaddrSerializer.WriteAddrPort(st, dst)`；
    3. 返回包装流 `pooledStream`：**`Close()` 仅关闭当前 stream（`st.Close()`）并递减计数，不再调用 `tr.Close()` 杀掉整条 QUIC 会话**；
    4. 若 `OpenStream` 或 `WriteAddrPort` 因会话断开失败，立即将该会话从池中摘除并关闭，允许重试一次新建会话。
  - 生命周期清理：`q.Context()` 结束或 `c.ctx` 取消时自动从池中摘除并关闭所有底层 socket，无 FD/goroutine 泄漏。
  - `ListenPacket`（UDP）保持独立 `udpALPN` 会话逻辑不变，不破坏 `TestLoopback` UDP 测试。
- **服务端（`inbound.go`）**：
  - `serve(q)` 在 TCP ALPN 分支改为循环 `tr.AcceptStream(s.ctx)`，每收到一条流起一个 goroutine 读取目标地址（带 `setupTimeout` 读超时，读完清零）并调用 `s.router.RouteConnectionEx(ctx, st, md, nil)`（直接传 `st`，不再用 `ownedStream` 在单流关闭时杀掉整条会话）；
  - 当 `AcceptStream` 返回错误（会话关闭/空闲超时）时退出循环并调用 `tr.Close()`。

### 3. 多路径条带化（Multi-path Striping）+ 定时端口跳跃（Port Hopping）
- **位置**：`protocol/udpx/transport.go`、`protocol/udpx/outbound.go`、`protocol/udpx/inbound.go`（必要时微调 `protocol/udpx/internal/session/`）
- **配置项**（均可选，零值保持单路径兼容）：
  - `OutboundOptions` 新增：
    - `Stripes int`（`json:"stripes,omitempty"`，默认 `1`，允许 `1..8`：单条 UDPX 会话底层并行使用的独立 QUIC/UDP 五元组通道数）
    - `HopInterval option.Duration` 或 `int` 秒（`json:"hop_interval,omitempty"`，默认 `0` 关闭；开启后按周期对底层 QUIC 连接执行端口迁移 `migrate`）
- **多路径聚合设计（`multiLink`）**：
  - 扩展 `establish()` 控制流握手（保持向后兼容）：
    - 在控制流中交换版本字节 + 16 字节 `sessionID` + 1 字节 `stripeIndex` + 1 字节 `stripeTotal`（客户端生成随机 `sessionID`；当 `stripeTotal == 1` 时等价单路径，无需服务端跨连接聚合表）。
    - 服务端 `server` 维护并发安全的 `stripeGroups map[[16]byte]*stripeGroup`：
      - 首个到达的 `sessionID` 创建 `multiLink` 与 `session.NewM2(false, multiLink, clock{})`，并在 goroutine 中运行 `serveSession(tr)`；
      - 后续同 `sessionID` 的 `quic.Conn` 附着到同一个 `multiLink`；
      - 当 `multiLink` 关闭或所有底层 `quic.Conn` 断开时，清理 `stripeGroups[sessionID]`，防止内存/FD 泄漏。
  - `multiLink` 实现 `contract.PacketIO`：
    - `Send(ctx, pkt)`：按原子轮询（round-robin）从当前健康底层 `quic.Conn` 列表中选择一条发送 `SendDatagram`（跳过已关闭通道；若全部关闭返回 `net.ErrClosed`），实现单条逻辑流数据在多个 UDP 五元组间条带化打散，接收端由 UDPX 现有乱序重组透明还原。
    - `Receive(ctx)`：每个附着的 `quic.Conn` 启动一个读协程将收到的 `wire.VersionM2` datagram 汇聚到共享有界 channel（退出时随 `ctx` 或所有 conn 关闭而关闭）。
    - `Close()`：关闭所有底层 `quic.Conn`。
- **定时端口跳跃（Port Hopping）**：
  - 当 `HopInterval > 0` 时，客户端后台协程按周期（受 `c.ctx` 控制）对活跃 QUIC 连接调用 `c.migrate(...)`；
  - 改进 `outbound.go` 的 `paths.sockets` 管理：原来硬上限 `len(p.sockets) >= 4` 会导致跳跃 3 次后永久停止；改为保留最近 2 个旧 socket 并在延迟宽限期（如 15s）后关闭最老的已退役 socket，使长时间运行可持续端口跳跃且 FD 有界。

---

## 二、验收标准（评审门槛）

1. **正确性与兼容性**：
   - `go test -race -count=1 -tags with_udpx ./protocol/udpx/...` 全绿；
   - `go test -race -count=50 -tags with_udpx -run TestLoopback ./protocol/udpx` 全绿；
   - `go vet -tags with_udpx ./protocol/udpx/...`、`gofmt -l protocol/udpx`、`go test ./include`、`go test -tags with_udpx ./include` 全绿。
2. **新增单元测试（必须覆盖 1–3）**：
   - **外层 CC**：验证 `passthroughCC` 不会在 `OnCongestionEvent`/`OnRetransmissionTimeout` 后缩窗，且 `CanSend`/`HasPacingBudget` 符合预期；
   - **连接池与多流复用**：验证多次 `DialContext("tcp", ...)` 复用同一底层 QUIC 会话（底层连接数 `<= PoolSize`）、并发多流收发逐字节一致、单流 `Close()` 不影响同会话其他流、会话异常断开后自动摘除并重建；
   - **多路径条带化 + 端口跳跃**：验证 `Stripes: 3` 时客户端建立 3 条独立本地 UDP 端口的 QUIC 通道绑定到同一服务端会话，单条大流数据跨越多个通道正确收发，且关闭后服务端 `stripeGroups` 归零、无 goroutine/FD 泄漏；验证 `migrate` 连续迁移超过 4 次仍可正常工作并回收旧 socket。
3. **代码质量**：
   - 无数据竞态、无锁内阻塞网络 I/O、无未释放的 goroutine/timer/socket。
