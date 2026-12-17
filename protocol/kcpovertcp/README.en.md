# KCP-over-TCP (Experimental)

Linux IPv4 Ethernet only. Enable at build time with `-tags with_kcp_over_tcp`; default builds do not register this protocol.
Running requires raw-socket privileges (`CAP_NET_RAW`) and administrator-managed firewall/routing rules. The binary never installs or removes host firewall rules.
This protocol is excluded from default release builds. Before distributing binaries built with this tag, review the upstream AGPLv3 license in [LICENSE](LICENSE) and [NOTICE.md](../../NOTICE.md).

## Configuration

Both inbound and outbound use `"type": "kcp-over-tcp"`. Both ends must share the same `psk`, `server_name`, `mode`, `mtu`, `window`, `data_shards`, and `parity_shards`.
Use an independent random `psk` of at least 16 bytes. Wire encryption is fixed to upstream v1.0.0 AES-256-GCM with TLS-like outer framing.

| Field | Role | Description |
|---|---|---|
| `listen`, `listen_port` | Inbound | Local IPv4 literal (e.g. `0.0.0.0`) and port |
| `server`, `server_port` | Outbound | Server IPv4 literal and port |
| `interface` | Both | Optional network interface name |
| `local_ip` | Both | Optional local IPv4 override (useful for veth/non-standard routes) |
| `gateway_mac` | Outbound | Optional next-hop gateway MAC override (inbound always replies to incoming source MAC) |
| `psk` | Both | Pre-shared key (≥ 16 bytes) |
| `server_name` | Both | Handshake SNI parameter (non-empty, non-IP) |
| `mode`, `mtu` | Both | Defaults: `fast2`, `1350` (with TLS framing: `256–1431` without FEC, `256–1423` with FEC) |
| `window` | Both | Send/receive KCP window in segments (default `1024`, max `65535`) |
| `data_shards`, `parity_shards` | Both | Reed-Solomon FEC shards (default `0`, sum ≤ `255`) |
| `conn_num` | Outbound | Connection pool size (default `1`, max `32`, round-robin per stream) |

### Routing, Groups, and Resource Limits

- Inbound routes TCP and UDP through the router (UDP selects the route on the first datagram).
- Outbound implements `adapter.Outbound` (TCP+UDP) and integrates directly into `selector`, `urltest`, and `fallback` outbound groups by tag. It uses raw sockets directly (`detour` is not supported) and has no built-in rate limiter.
- Pool slots reconnect lazily on demand after a Fake-TCP reset or keepalive timeout (client keepalive every 20s, 3 missed intervals = dead; server session timeout 90s; pending handshake table timeout 5s).
- `Stats()` exposes `tx_bytes`, `rx_bytes`, `wire_tx_bytes`, `wire_rx_bytes`, `auth_drops`, `reconnects`, `fec_recovered`, and `retransmits` (KCP SNMP counters are process-wide deltas sampled every 1s).

## Isolated Verification & Baseline (2026-12-16)

```sh
go build -tags with_kcp_over_tcp -o /tmp/xhttp-kcp ./cmd/sing-box
go test -race -tags with_kcp_over_tcp ./protocol/kcpovertcp/...
BOX=/tmp/xhttp-kcp ORIGINAL=/path/to/kcp-over-tcp-static bash protocol/kcpovertcp/testdata/lab.sh
```

Linux amd64 isolated netns veth (no artificial loss/delay), `fast2`, window `2048`, FEC `10+3`, `conn_num=3`, 24 MB per direction, 5-round medians for `oo`/`nn` and single cross-interop runs for `no`/`on` (all 4 combinations passed TCP+UDP echo):

| MB/s | Upstream (`oo`) | Native (`nn`) | Native / Upstream | `no` (Native→Upstream) | `on` (Upstream→Native) |
|---|---:|---:|---:|---:|---:|
| 1-stream down | 138.71 | 179.61 | 129.5% | 148.23 | 148.53 |
| 1-stream up | 145.12 | 181.51 | 125.1% | 159.05 | 170.19 |
| 3-stream down | 155.36 | 345.91 | 222.7% | 354.10 | 129.93 |

**Pending validations**: real public/cross-border network benchmarks, 24h/72h soak testing, and host `tc/netem` runs (host lacks `tc`).

## P2 Evidence-Based Notes

- **Adaptive window / FEC**: Not enabled by default to preserve wire compatibility with upstream v1.0.0; static FEC `10+3` adds ~30% wire overhead on clean links.
- **Congestion fairness**: `fast2`/`fast3` disable KCP congestion control (`nc=1`); use `normal` mode or external traffic shaping when sharing bottleneck links.
- **Pool scaling & warm-up**: On-demand lazy dialing avoids idle handshake churn and server session-table pressure.
- **Stream priority & MTU**: `smux` has no per-stream priority; with TLS framing the MTU ceiling is `1431` (`1423` with FEC) to stay within 1500-byte Ethernet frames (lower to `≤ 1350` on PPPoE).
- **Windows / OpenWrt**: OpenWrt (Linux) works via cross-compilation when `CONFIG_PACKET` and `CAP_NET_RAW` are present (watch CPU budget for AES-GCM); Windows would require Npcap/WinDivert and is out of scope.
