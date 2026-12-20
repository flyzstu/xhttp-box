//go:build !with_tailcat

package include

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

const tailcatUnavailable = "Tailcat is not included in this build, rebuild with -tags with_tailcat"

func registerTailcatInbound(r *inbound.Registry) {
	inbound.Register[option.TailcatInboundOptions](r, C.TypeTailcat, func(context.Context, adapter.Router, log.ContextLogger, string, option.TailcatInboundOptions) (adapter.Inbound, error) {
		return nil, E.New(tailcatUnavailable)
	})
}

func registerTailcatOutbound(r *outbound.Registry) {
	outbound.Register[option.TailcatOutboundOptions](r, C.TypeTailcat, func(context.Context, adapter.Router, log.ContextLogger, string, option.TailcatOutboundOptions) (adapter.Outbound, error) {
		return nil, E.New(tailcatUnavailable)
	})
}
