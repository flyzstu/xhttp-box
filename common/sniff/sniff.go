package sniff

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

type (
	StreamSniffer = func(ctx context.Context, metadata *adapter.InboundContext, reader io.Reader) error
	PacketSniffer = func(ctx context.Context, metadata *adapter.InboundContext, packet []byte) error
)

var ErrNeedMoreData = E.New("need more data")

func Skip(metadata *adapter.InboundContext) bool {
	// skip server first protocols
	switch metadata.Destination.Port {
	case 25, 465, 587:
		// SMTP
		return true
	case 143, 993:
		// IMAP
		return true
	case 110, 995:
		// POP3
		return true
	}
	return false
}

func PeekStream(ctx context.Context, metadata *adapter.InboundContext, conn net.Conn, buffers []*buf.Buffer, buffer *buf.Buffer, timeout time.Duration, sniffers ...StreamSniffer) error {
	if timeout == 0 {
		timeout = C.ReadPayloadTimeout
	}
	deadline := time.Now().Add(timeout)
	var sniffError error
	readers := make([]io.Reader, len(buffers)+1)
	byteReaders := make([]*bytes.Reader, len(buffers)+1)
	for i, it := range buffers {
		bufferReader := bytes.NewReader(it.Bytes())
		readers[i] = bufferReader
		byteReaders[i] = bufferReader
	}
	lastReader := bytes.NewReader(nil)
	readers[len(buffers)] = lastReader
	byteReaders[len(buffers)] = lastReader
	var head [gateHeadLen]byte
	for i := 0; ; i++ {
		err := conn.SetReadDeadline(deadline)
		if err != nil {
			return E.Cause(err, "set read deadline")
		}
		_, err = buffer.ReadOnceFrom(conn)
		_ = conn.SetReadDeadline(time.Time{})
		if err != nil {
			if i > 0 {
				break
			}
			return E.Cause(err, "read payload")
		}
		lastReader.Reset(buffer.Bytes())
		sniffError = nil
		streamPrefix := streamHead(head[:], buffers, buffer.Bytes())
		for _, sniffer := range sniffers {
			// provable non-match from the stream prefix: skip the parse and
			// contribute exactly what the real sniffer would have contributed
			if skip, skipErr := snifferSkip(sniffer, streamPrefix); skip {
				sniffError = E.Errors(sniffError, skipErr)
				continue
			}
			// rewind every reader so each sniffer sees the full stream,
			// including bytes a previous sniffer already consumed
			for _, byteReader := range byteReaders {
				_, _ = byteReader.Seek(0, io.SeekStart)
			}
			err = sniffer(ctx, metadata, io.MultiReader(readers...))
			if err == nil {
				return nil
			}
			sniffError = E.Errors(sniffError, err)
		}
		if !errors.Is(sniffError, ErrNeedMoreData) {
			break
		}
	}
	return sniffError
}

func PeekPacket(ctx context.Context, metadata *adapter.InboundContext, packet []byte, sniffers ...PacketSniffer) error {
	var sniffError []error
	for _, sniffer := range sniffers {
		err := sniffer(ctx, metadata, packet)
		if err == nil {
			return nil
		}
		sniffError = append(sniffError, err)
	}
	return E.Errors(sniffError...)
}
