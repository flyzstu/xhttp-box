package transport

import (
	"bytes"
	"encoding/binary"
	"testing"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestWriteMessageCompressedLength(t *testing.T) {
	var message mDNS.Msg
	message.SetQuestion("www.example.org.", mDNS.TypeA)
	rr, err := mDNS.NewRR("www.example.org. 60 IN A 192.0.2.1")
	require.NoError(t, err)
	message.Answer = []mDNS.RR{rr}
	var stream bytes.Buffer
	require.NoError(t, WriteMessage(&stream, 1, &message))
	require.Less(t, stream.Len()-2, message.Len())
	require.Equal(t, stream.Len()-2, int(binary.BigEndian.Uint16(stream.Bytes())))
	require.NoError(t, WriteMessage(&stream, 2, &message))
	for _, id := range []uint16{1, 2} {
		got, err := ReadMessage(&stream)
		require.NoError(t, err)
		require.Equal(t, id, got.Id)
		require.Equal(t, rr.String(), got.Answer[0].String())
	}
	require.Zero(t, stream.Len())
}
