# 六阶段性能工作报告（本地验证）

## 范围与约束

本报告对应仓库 `xhttp-box` 的六阶段性能工作。所有测试在本机回环地址运行，不连接外部目标、不采集用户流量、不访问 VPS；测试夹具创建本地 TCP/UDP 服务，并使用生产 `common/sniff`、路由规则匹配和 DNS 客户端代码。

环境：Linux amd64，Intel(R) Core(TM) i5-10400 CPU @ 2.90GHz。Go benchmark 使用 `-benchmem`，各组重复 3 或 5 次，详见原始记录；真实套接字回归使用每个用例 32 次连接。原始完整输出保存在 [`docs/perf/raw/`](./raw/)。

## 阶段提交

| 阶段 | 内容 | 本地提交 |
|---|---|---|
| P1 | sniff、route、DNS 基线与环境记录 | `f40eb41265`（历史基线） |
| P2 | PeekStream 重卷/截断重试、route 惰性字符串 | `500d3ca9f6` |
| P3 | 首包 gate、轻量 TLS SNI、差分测试与 fuzz | `d979da3aeb` |
| P4 | 按需进程查询、规则候选过滤、网络项优化 | `1c6a06d4a6` |
| P5 | 保守静态路由决策缓存、DNS 单飞重试 | `d41c68e7c5` |
| P6 | 真实 TCP/UDP 回归、DNS 并发回归、本报告 | `abada5fd27` |

P1–P4 的原始数据分别见 `baseline-*`、`fixed-*`、`p3-sniff.txt`、`p4-route.txt`。P5 和 P6 的数据见本报告末尾的原始输出索引。

## P1–P4 结果

- P2 修复了 `PeekStream` 多 sniffer 共用已消费 reader 的识别缺陷；P2 fixed 的多 sniffer HTTP/DNS/SSH 等识别率从基线的 0 提升为 1。TLS 轻量解析和分片重试为 P3 的主要收益来源。
- P3 stream benchmark：TLS `168512 → 1534 ns/op`，DNS `4368 → 1215 ns/op`，SSH `6945 → 2431 ns/op`，Unknown `9287 → 2426 ns/op`；TLS-NoSNI 约 `500 ns/op`。这些是 sniff microbenchmark，不包含真实套接字建立。
- P4 `BenchmarkPreMatchProcessDemand` 中位数 `445.5 ns/op`、`1056 B/op`、`5 allocs/op`、`0 process-lookups/op`；29 条规则的 HitLast 中位数 `3052 ns/op`、`592 B/op`、`28 allocs/op`，Miss 中位数 `2849 ns/op`、`688 B/op`、`26 allocs/op`。

P4 仅在 PreMatch 阶段按需查询进程，完整连接仍为拨号和流量追踪收集进程信息。候选过滤主要依据网络类型。另一组 3 次采样（p4-route-full）中，29 条规则末条命中和未命中的中位数分别为 6982 和 6672 ns/op。两次运行差异较大，无法据此推断普通路由的稳定提速幅度。

## P5 结果与安全边界

路由决策缓存只缓存连续至少 8 条静态终止规则的“选中规则 index”，不缓存 action、outbound 或匹配副作用；进程、来源地址/端口、IP/DNS、规则集、网络状态、逻辑规则、未知 item、sniff、resolve 都是边界。容量为每路由器 4096 项；规则重载建立新缓存，网络重置清空缓存。

缓存默认关闭，通过 `route.cache_static_decisions` 显式启用。五次采样取各指标中位数：64 条静态域名规则的热命中 `677.7 ns/op / 984 B/op / 4 allocs/op`，原路径 `8619 ns/op / 1488 B/op / 67 allocs/op`；冷 miss 缓存路径 `9378 ns/op / 2325 B/op / 67 allocs/op`，原路径 `9206 ns/op / 1939 B/op / 66 allocs/op`，约 1.9% 回退且多一次分配，因此不默认启用。

DNS `beginExchange` 先查完整缓存，未命中后才取得 in-flight owner；等待者收到失败/拒绝后重新计算 key 并重新竞争 owner。TTL、response checker、消息 ID、EDNS、显式 resolve 和 DNS server selection 均保持原语义。P5 的单线程 Exchange hot-cache benchmark 为约 `1.7–2.4 µs/op`、`1160 B/op`、`25 allocs/op`；该项主要验证边界，不宣称 Lookup 热路径收益。

## P6 真实套接字回归

测试文件：[`route/socket_regression_test.go`](../../route/socket_regression_test.go) 和 [`dns/socket_regression_test.go`](../../dns/socket_regression_test.go)。TCP 用本地 HTTP/TLS/echo 服务，UDP 用本地 DNS 和 quic-go QUIC 服务；嗅探所得首包缓冲在发送后才继续读取 live socket，验证首包没有丢失或重排。每个用例 32 次，以下是当前版本的 `P50/P95/P99`，单位为 µs；CPS 是整个本地代理夹具的观测连接/请求速率，不是生产吞吐承诺。

| 用例 | 识别率 | 路由一致率 | Sniff P50/P95/P99 | Route P50/P95/P99 | CPS |
|---|---:|---:|---:|---:|---:|
| HTTP | 32/32 | 32/32 | 12/38/608 | 5/10/12 | 3388 |
| HTTP-Fragmented-16B | 32/32 | 32/32 | 34/52/58 | 5/6/7 | 3666 |
| HTTP-Fragmented-1B | 32/32 | 32/32 | 410/727/776 | 6/6/11 | 1380 |
| TLS | 32/32 | 32/32 | 312/486/2154 | 6/11/23 | 392 |
| TLS-Fragmented-64B | 32/32 | 32/32 | 478/839/892 | 7/12/13 | 355 |
| TLS-Fragmented-1B | 32/32 | 32/32 | 20354/21852/22161 | 23/45/70 | 43 |
| TLS-NoSNI | 32/32 | 32/32 | 493/863/915 | 6/57/67 | 279 |
| TCP DNS | 32/32 | 32/32 | 9/30/44 | 4/5/11 | 2995 |
| TCP DNS-Fragmented-1B | 32/32 | 32/32 | 263/544/813 | 4/20/33 | 1524 |
| SSH | 32/32 | 32/32 | 12/46/59 | 4/8/20 | 3216 |
| Unknown（保持未识别） | 32/32 | 32/32 | 11/31/299 | 3/8/22 | 3321 |
| UDP DNS | 32/32 | 32/32 | 18/55/70 | 4/19/43 | 5005 |
| QUIC | 32/32 | 32/32 | 830/1381/2097 | 15/59/83 | 212 |

“Unknown 32/32”表示 32 次都保持 `Protocol==""`、`Domain==""`，不是误识别。

### 新旧差异

- 原始基线 `f40eb41265`：TCP HTTP、HTTP 分片、TCP DNS、SSH 的识别率为 `0/32`；TCP DNS 嗅探约 500 ms 超时；Unknown 仍保持未识别。P2 fixed 已修复上述识别/截断路径，当前继续通过完整响应和首包重放。
- P2 fixed 与当前都使 HTTP/TLS/QUIC、TCP/UDP DNS、SSH、Unknown 的路由结果保持一致。当前 DNS/TLS/HTTP 分片的具体延迟受本地调度影响，报告以完整 raw 输出为准，不将单次 32 样本的波动归因于某个优化。
- DNS 并发回归：25 个真实 UDP 客户端并发冷成功请求，当前上游调用 `1`、峰值并发 `1`；首次上游失败后当前总调用 `2`、峰值并发 `1`。原始基线约 `20` 次调用、峰值 `18`；P2 fixed 约 `15` 次调用、峰值 `14`。这是 DNS 失败重试单飞修复的直接证据。
- QUIC 和部分 TLS 分片仍是高成本路径；当前 QUIC sniff P50/P95/P99 为 `830/1381/2097 µs`。这部分只有回归证据，没有宣称相对基线全面加速。

## 验证命令

已执行并通过：

```text
golangci-lint fmt ...
go test ./route ./route/rule ./dns ./option -count=1
go test -race ./route ./route/rule ./dns -run 'Test(RouteDecisionCache|StaticDecision|Exchange)' -count=1
go test ./route ./dns -run '^TestSocket' -count=1 -v
```

P6 真实回归命令（32 样本）及旧树兼容采样：

```text
PERF_SOCKET_SAMPLES=32 go test ./route ./dns -run '^TestSocket' -count=1 -v
PERF_SOCKET_LEGACY=1 PERF_SOCKET_SAMPLES=32 go test ./route ./dns -run '^TestSocket' -count=1 -v
```

P6 最后一次代码修改后，以下检查全部通过：

```text
make schema
go test ./route ./route/rule ./dns ./common/sniff ./option -count=1
go test -race ./route ./route/rule ./dns ./common/sniff -count=1
golangci-lint run ./route/... ./dns/... ./common/sniff/... ./option/...
git diff --check
```

普通测试的五个包均通过；race 的四个包均通过；lint 为 `0 issues`；diff 检查无输出。旧树测试中的已知失败重试并发问题通过 `PERF_SOCKET_LEGACY=1` 记录而不掩盖。

### 测量边界

真实套接字测试调用生产 `actionSniff` 和 `matchRule`，再由夹具转发到本地目标，未覆盖完整 Box 的 inbound/outbound 管理器、动态出站选择和启动生命周期。29 条规则中的 sniff 被独立计时，剩余 28 条规则随后匹配；19 个规则集使用真实 headless matcher 和测试注册包装，动态规则集更新另外由 `TestStaticDecisionRuleSetReload` 验证。分片由连接包装器限制每次 Read 的长度，不模拟网络丢包、重传或 RTT。

32 个样本的 P99 等于样本最大值；数据包含首次握手/调度开销，不能用于生产尾延迟承诺。TLS-1B、TLS-NoSNI、UDP DNS 和 QUIC 的真实连接测量未体现全面收益；这些回退保留在表中。没有收集用户私有流量，也没有声称完成远端或全 Box 部署验证。

## 原始输出索引

- [`baseline-env.txt`](./raw/baseline-env.txt)
- [`baseline-sniff.txt`](./raw/baseline-sniff.txt)
- [`baseline-route.txt`](./raw/baseline-route.txt)
- [`baseline-dns.txt`](./raw/baseline-dns.txt)
- [`fixed-sniff.txt`](./raw/fixed-sniff.txt)
- [`fixed-route.txt`](./raw/fixed-route.txt)
- [`fixed-dns.txt`](./raw/fixed-dns.txt)
- [`p4-route-full.txt`](./raw/p4-route-full.txt)
- [`p3-sniff.txt`](./raw/p3-sniff.txt)
- [`p4-route.txt`](./raw/p4-route.txt)
- [`p5-route.txt`](./raw/p5-route.txt)
- [`p5-dns.txt`](./raw/p5-dns.txt)
- [`p5-dns-exchange.txt`](./raw/p5-dns-exchange.txt)
- [`p6-socket-baseline.txt`](./raw/p6-socket-baseline.txt)
- [`p6-socket-fixed.txt`](./raw/p6-socket-fixed.txt)
- [`p6-socket-current.txt`](./raw/p6-socket-current.txt)
