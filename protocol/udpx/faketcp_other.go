//go:build !linux && with_udpx

package udpx

import (
	"context"
	"errors"
	"net"

	"github.com/sagernet/sing-box/adapter"
)

type fakeTCPClientState struct{}

func (s *server) startFakeTCP(_ *adapter.Scope) error {
	return errors.New("udpx: faketcp transport is only supported on Linux")
}

func (c *client) startFakeTCP(_ *adapter.Scope) error {
	return errors.New("udpx: faketcp transport is only supported on Linux")
}

func (c *client) dialFakeTCPSession(_ context.Context) (*pooledSession, error) {
	return nil, errors.New("udpx: faketcp transport is only supported on Linux")
}

func (c *client) listenFakeTCPPacket(_ context.Context) (net.PacketConn, error) {
	return nil, errors.New("udpx: faketcp transport is only supported on Linux")
}
