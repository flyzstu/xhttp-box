//go:build linux && with_kcp_over_tcp

package include

import (
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/protocol/kcpovertcp"
)

func registerKCPInbound(r *inbound.Registry)   { kcpovertcp.RegisterInbound(r) }
func registerKCPOutbound(r *outbound.Registry) { kcpovertcp.RegisterOutbound(r) }
