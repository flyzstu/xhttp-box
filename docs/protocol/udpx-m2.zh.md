# UDPX M2 实施与验收计划

M2 只用于 with_udpx 下的进程内实验。保留 New 和 v2 作为 M1 对照，M2 两端显式使用 NewM2 和 v3，拒绝混用。外层认证、真实 socket、注册和配置留给 M3。

## 1. WP5 拥塞控制
按路径维护 CUBIC、RTT、在途字节及发包时刻。初始窗口 10 MSS，慢启动后按 C=0.4、β=0.7 更新，每个恢复周期只减窗一次。空闲恢复限制突发。沿用事件循环定时器驱动 pacing。验证慢启动、重复丢包、恢复、空闲及双流共享瓶颈。

## 2. WP6 纠错
先验证 8+1，再覆盖 6+2、4+2、3+3。采用规范第 4 节的 v3 分片和 ABANDON。只在本地写成功后提交分片，重传走普通 STREAM。校验受窗口和 pacing 约束。接收端按组限时限量缓存，恢复数据复用流重组，不替丢失的 PN 应答。验证恢复边界、超额丢包的 ARQ、切档、迟到包及淘汰。自动切档需单独定标。

## 3. WP4c 模拟迁移
由测试端注入映射确认、地址验证和退役事件。每条路径独立结算，连接共享 PN 与组号。切换前封存半组，撤销未发描述符并保留原预算。验证双路径切换、旧 ACK、代次、别名上限与退役等待。禁止用于公网。

## 验收
每阶段增加确定性单测和双端模拟测试。运行 go test -race -tags with_udpx ./protocol/udpx/... 和 go vet，并检查两种标签下的 include。实验结果与未覆盖情况分别记录。

## 实验接口和边界

- 两端使用 session.NewM2(client, link, clock)。默认 CUBIC、8+1、路径 0。SetFEC(0, 0) 停止新组。切档和迁移遇到尚未完成的本地写入、待发校验或控制资源不足时返回 ErrBusy，调用方在排空后重试。M2 即使关闭纠错也按 1137B 切片，保证后续切档安全。
- ApplyPath 接受 PathEvent。测试驱动先在两端准备映射，再注入 Confirmed、Validated 和递增 Generation。ID 在连接内唯一，代表一对模拟 CID，最多共存四对。退役使用原 ID、Confirmed 和 Retired。只允许一个活动发送路径，非活动路径保留旧包结算能力。MockPair 按 Packet.Path 区分逻辑路径，未实现真实 CID 签发、地址探测或 socket 切换。
- 组号从 1 开始。v3 保留 v2 头布局，0x10 和 0x11 的完整帧长 1177B，0x12 长 23B。模拟层须确保 Packet.Path 与帧头一致。半组的 ABANDON 可经新路径到达，接收端在所有存活路径封存该组。恢复仅投递 STREAM，丢失的原始发送记录仍按正常丢包规则结算。
- CUBIC 的节奏按窗口与平滑 RTT 计算，空闲超过 max(1s, 3×SRTT) 后限制到初始窗口。M2 每次只预选一个可靠发送描述符，避免先到流占满后续发送机会。共享窗口测试检查同一连接的两条流均取得进展，跨连接公平性与真实网络吞吐仍需独立测量。

### 回归入口

在仓库根目录执行。

```sh
go test -race -tags with_udpx -run '^TestM2' -count=10 ./protocol/udpx/internal/session
go test -tags with_udpx ./protocol/udpx/internal/wire -fuzz '^FuzzM2$' -fuzztime 30s
```
