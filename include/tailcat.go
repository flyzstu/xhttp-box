//go:build with_tailcat

package include

import (
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/protocol/tailcat"
)

func registerTailcatInbound(r *inbound.Registry)   { tailcat.RegisterTailcatInbound(r) }
func registerTailcatOutbound(r *outbound.Registry) { tailcat.RegisterTailcatOutbound(r) }
