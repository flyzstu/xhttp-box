//go:build !linux || !with_kcp_over_tcp

package include

import (
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
)

// The protocol needs Linux raw sockets; on other targets the types stay
// unregistered and the config loader reports them as unknown.
func registerKCPInbound(r *inbound.Registry)   {}
func registerKCPOutbound(r *outbound.Registry) {}
