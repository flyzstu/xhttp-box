`http` outbound is a HTTP CONNECT proxy client.

The HTTP proxy supports TCP tunnels. CONNECT-UDP is unsupported.

### Structure

```json
{
  "type": "http",
  "tag": "http-out",
  
  "server": "127.0.0.1",
  "server_port": 1080,
  "username": "sekai",
  "password": "admin",
  "path": "",
  "headers": {},
  "version": 0,
  "disable_version_fallback": false,
  "tls": {},

  ... // HTTP2 Fields / QUIC Fields
  ... // Dial Fields
}
```

### Fields

#### server

==Required==

The server address.

#### server_port

==Required==

The server port.

#### username

Basic authorization username.

#### password

Basic authorization password.

#### path

Path of HTTP request.

#### headers

Extra headers of HTTP request.

#### version

!!! question "Since sing-box 1.15.0"

HTTP version.

Available values: `1`, `2`, `3`.

`2` is used by default, or `1` if `path` or the `Host` header is set.

`path` and the `Host` header are only available for `1`.

When `3`, [HTTP2 Fields](#http2-fields) are replaced by [QUIC Fields](#quic-fields).

#### early_connect

Only applies to HTTP/2 TCP CONNECT. Defaults to false for `http` and true for `represents3`. When enabled, payload can reach the proxy before it confirms the tunnel. Rejection may surface during I/O. Disable to wait for confirmation during dial.

#### disable_version_fallback

!!! question "Since sing-box 1.15.0"

Disable automatic fallback to lower HTTP version.

#### tls

TLS configuration, see [TLS](/configuration/shared/tls/#outbound).

### HTTP2 Fields

!!! question "Since sing-box 1.15.0"

When `version` is `2` (default).

See [HTTP2 Fields](/configuration/shared/http2/) for details.

### QUIC Fields

!!! question "Since sing-box 1.15.0"

When `version` is `3`.

See [QUIC Fields](/configuration/shared/quic/) for details.

### Dial Fields

See [Dial Fields](/configuration/shared/dial/) for details.

### represents3

Use `represents3` for TCP tunnels through a [represents3](https://github.com/yeahwu/represents3) HTTPS proxy. It uses the HTTP outbound fields. Omitting `tls` enables TLS and the default port is 443. If you specify `tls`, set `enabled` to true. The default prefers HTTP/2 with HTTP/1.1 fallback. Set `version` to 1 to force HTTP/1.1. UDP and HTTP/3 are unsupported.

```json
{
  "type": "represents3",
  "tag": "represents3-out",
  "server": "proxy.example.com",
  "username": "user",
  "password": "replace-me"
}
```
