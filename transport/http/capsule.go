package http

import (
	"context"
	"io"
	"net/http"

	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
)

func VarintLen(value uint64) int {
	switch {
	case value < 1<<6:
		return 1
	case value < 1<<14:
		return 2
	case value < 1<<30:
		return 4
	default:
		return 8
	}
}

type DatagramStream interface {
	io.ReadWriteCloser
	SendDatagram(payload []byte) error
	ReceiveDatagram(ctx context.Context) ([]byte, error)
}

var (
	HTTP3StreamFunc        func(ctx context.Context, writer http.ResponseWriter) (DatagramStream, bool)
	ErrDatagramUnsupported = E.New("datagram unsupported")
)

type DatagramTooLargeError struct {
	MaxPayloadSize int
}

func (e *DatagramTooLargeError) Error() string {
	return F.ToString("datagram too large, maximum payload size is ", e.MaxPayloadSize)
}

func (e *DatagramTooLargeError) Unwrap() error {
	return ErrDatagramUnsupported
}
