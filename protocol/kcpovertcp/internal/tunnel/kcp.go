//go:build linux && with_kcp_over_tcp

// Adapted from filefox/kcp-over-tcp v1.0.0 (AGPL-3.0), 2026-12-16. Local imports and build constraints.
package tunnel

import (
	"time"

	"github.com/sagernet/sing-box/protocol/kcpovertcp/internal/config"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
)

// ApplyKCPConfig applies preset nodelay parameters, MTU, and window sizes to a KCP session.
func ApplyKCPConfig(sess *kcp.UDPSession, cfg config.KCPConfig) {
	switch cfg.Mode {
	case "normal":
		sess.SetNoDelay(0, 40, 2, 1)
	case "fast":
		sess.SetNoDelay(0, 30, 2, 1)
	case "fast3":
		sess.SetNoDelay(1, 10, 2, 1)
	default: // fast2
		sess.SetNoDelay(1, 20, 2, 1)
	}
	//nolint:staticcheck // Keep v1.0.0 stream framing for upstream interoperability.
	sess.SetStreamMode(true)
	sess.SetWriteDelay(false)
	// ACK-no-delay flushes on every received data segment (upstream v1.0.0
	// behavior). Profiling on veth shows the per-segment ACK flush saturates
	// the send path; periodic ACKs (every interval ms) keep ARQ semantics
	// identical while letting bulk transfer run at line rate. Wire format is
	// unchanged, so mixed-version peers interoperate.
	sess.SetACKNoDelay(false)
	if cfg.MTU > 0 {
		sess.SetMtu(cfg.MTU)
	}
	if cfg.SndWnd > 0 && cfg.RcvWnd > 0 {
		sess.SetWindowSize(cfg.SndWnd, cfg.RcvWnd)
	}
}

// NewSmuxConfig returns the smux v2 configuration used by both client and server.
func NewSmuxConfig() *smux.Config {
	cfg := smux.DefaultConfig()
	cfg.Version = 2
	cfg.KeepAliveInterval = 10 * time.Second
	cfg.KeepAliveTimeout = 30 * time.Second
	cfg.MaxReceiveBuffer = 16 * 1024 * 1024
	cfg.MaxStreamBuffer = 4 * 1024 * 1024
	return cfg
}
