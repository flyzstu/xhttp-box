//go:build with_gvisor

package wireguard

import (
	"bytes"
	"testing"

	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	wgTun "github.com/sagernet/wireguard-go/tun"

	"github.com/stretchr/testify/require"
)

func TestStackReadSpacing(t *testing.T) {
	d := &stackDevice{packetOutbound: make(chan *buf.Buffer, 1)}
	payload := []byte("packet")
	d.packetOutbound <- buf.As(payload)
	slab := bytes.Repeat([]byte{0xff}, 2*wgTun.ReadPacketSpacing+len(payload))
	packets := make([]wgTun.ReadPacket, 1)
	n, err := d.Read(slab, packets)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.Equal(t, wgTun.ReadPacket{Offset: wgTun.ReadPacketSpacing, Size: len(payload)}, packets[0])
	require.Equal(t, payload, slab[wgTun.ReadPacketSpacing:len(slab)-wgTun.ReadPacketSpacing])
	d.packetOutbound <- buf.As(payload)
	_, err = d.Read(slab[:len(slab)-1], packets)
	require.ErrorIs(t, err, wgTun.ErrTooManySegments)
}

type batchReadTun struct{ tun.LinuxTUN }

func (batchReadTun) BatchRead(buffers [][]byte, offset int, sizes []int) (int, error) {
	for i, b := range buffers {
		sizes[i] = copy(b[offset:], []byte{byte(i), 1, 2})
	}
	return len(buffers), nil
}

func TestSystemBatchReadSpacing(t *testing.T) {
	d := &systemDevice{options: DeviceOptions{MTU: 1280}, batchDevice: batchReadTun{}}
	const stride = wgTun.ReadPacketSpacing + 1280
	slab := make([]byte, 2*stride+wgTun.ReadPacketSpacing)
	packets := make([]wgTun.ReadPacket, 3)
	n, err := d.Read(slab, packets)
	require.NoError(t, err)
	require.Equal(t, 2, n)
	for i, p := range packets[:n] {
		require.Equal(t, wgTun.ReadPacket{Offset: i*stride + wgTun.ReadPacketSpacing, Size: 3}, p)
		require.Equal(t, []byte{byte(i), 1, 2}, slab[p.Offset:p.Offset+p.Size])
	}
}
