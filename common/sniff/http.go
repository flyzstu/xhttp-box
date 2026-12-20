package sniff

import (
	std_bufio "bufio"
	"context"
	"errors"
	"io"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/protocol/http"
)

func HTTPHost(_ context.Context, metadata *adapter.InboundContext, reader io.Reader) error {
	request, err := http.ReadRequest(std_bufio.NewReader(reader))
	if err != nil {
		if isHTTPIncomplete(err) {
			return E.Cause1(ErrNeedMoreData, err)
		} else {
			return err
		}
	}
	metadata.Protocol = C.ProtocolHTTP
	if domain := M.ParseSocksaddr(request.Host).Fqdn; domain != "" {
		metadata.Domain = domain
	}
	return nil
}

// isHTTPIncomplete reports whether err may be resolved by reading more of the
// stream, so the caller retries after the next read instead of giving up on a
// partially received request.
func isHTTPIncomplete(err error) bool {
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		return true
	}
	// net/http reports a truncated request line or header line as an
	// unexported *badStringError ("malformed HTTP request", "malformed
	// HTTP version", "malformed MIME header: ..."); any of these can still
	// become a valid request once more of the stream arrives.
	return strings.HasPrefix(err.Error(), "malformed")
}
