//go:build !with_udpx

package include

import (
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
)

func registerUDPXInbound(r *inbound.Registry)   {}
func registerUDPXOutbound(r *outbound.Registry) {}
