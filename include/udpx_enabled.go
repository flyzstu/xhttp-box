//go:build with_udpx

package include

import (
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/protocol/udpx"
)

func registerUDPXInbound(r *inbound.Registry)   { udpx.RegisterInbound(r) }
func registerUDPXOutbound(r *outbound.Registry) { udpx.RegisterOutbound(r) }
