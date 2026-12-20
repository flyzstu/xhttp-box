//go:build with_udpx

package udpx

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
	"github.com/sagernet/sing-box/protocol/udpx/internal/wire"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/pipe"
)

type packetConn struct {
	tr          contract.Transport
	local       net.Addr
	ctx         context.Context
	read, write pipe.Deadline
	inbox       chan []byte
}

func newPacketConn(l link, tr contract.Transport) *packetConn {
	return newPacketConnWithAddr(l.q.Context(), l.q.LocalAddr(), tr)
}

func newPacketConnWithAddr(ctx context.Context, local net.Addr, tr contract.Transport) *packetConn {
	p := &packetConn{tr: tr, local: local, ctx: ctx, read: pipe.MakeDeadline(), write: pipe.MakeDeadline(), inbox: make(chan []byte, 32)}
	go func() {
		defer close(p.inbox)
		for {
			id, data, err := tr.ReceiveDatagram(p.ctx)
			if err != nil {
				return
			}
			if id != 1 {
				continue
			}
			select {
			case p.inbox <- data:
			case <-p.ctx.Done():
				return
			}
		}
	}()
	return p
}
func (p *packetConn) LocalAddr() net.Addr                { return p.local }
func (p *packetConn) Close() error                       { return p.tr.Close() }
func (p *packetConn) SetDeadline(t time.Time) error      { p.read.Set(t); p.write.Set(t); return nil }
func (p *packetConn) SetReadDeadline(t time.Time) error  { p.read.Set(t); return nil }
func (p *packetConn) SetWriteDeadline(t time.Time) error { p.write.Set(t); return nil }
func (p *packetConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		select {
		case <-p.read.Wait():
			return 0, nil, os.ErrDeadlineExceeded
		case <-p.ctx.Done():
			return 0, nil, net.ErrClosed
		case data, ok := <-p.inbox:
			if !ok {
				return 0, nil, net.ErrClosed
			}
			r := bytes.NewReader(data)
			dst, err := M.SocksaddrSerializer.ReadAddrPort(r)
			if err != nil || !dst.IsValid() || dst.Port == 0 {
				continue
			}
			if r.Len() > len(b) {
				return 0, nil, io.ErrShortBuffer
			}
			return copy(b, data[len(data)-r.Len():]), dst, nil
		}
	}
}
func (p *packetConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	dst := M.SocksaddrFromNet(addr)
	if !dst.IsValid() || dst.Port == 0 {
		return 0, net.InvalidAddrError("invalid UDP destination")
	}
	if len(b)+M.SocksaddrSerializer.AddrPortLen(dst) > wire.MaxDatagramData {
		return 0, wire.ErrTooLarge
	}
	var out bytes.Buffer
	if err := M.SocksaddrSerializer.WriteAddrPort(&out, dst); err != nil {
		return 0, err
	}
	out.Write(b)
	ctx, cancel := context.WithCancelCause(p.ctx)
	defer cancel(nil)
	deadline := p.write.Wait()
	select {
	case <-deadline:
		return 0, os.ErrDeadlineExceeded
	default:
	}
	go func() {
		select {
		case <-deadline:
			cancel(os.ErrDeadlineExceeded)
		case <-ctx.Done():
		}
	}()
	if err := p.tr.SendDatagram(ctx, 1, out.Bytes()); err != nil {
		return 0, err
	}
	return len(b), nil
}

// Preserve domain names across the sing packet API.
func (p *packetConn) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	_, addr, err := b.ReadPacketFrom(p)
	if err != nil {
		return M.Socksaddr{}, err
	}
	return M.SocksaddrFromNet(addr), nil
}
func (p *packetConn) WritePacket(b *buf.Buffer, dst M.Socksaddr) error {
	defer b.Release()
	_, err := p.WriteTo(b.Bytes(), dst)
	return err
}
