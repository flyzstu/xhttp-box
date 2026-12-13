package v2rayhttp

import (
	"context"
	"io"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing/common/baderror"
	M "github.com/sagernet/sing/common/metadata"
)

var _ net.Conn = (*lateStream)(nil)

// lateStream bridges a streaming request body and its asynchronous response.
type lateStream struct {
	reader io.Reader
	writer *io.PipeWriter
	body   io.ReadCloser

	create chan struct{}
	err    error

	cancel  context.CancelFunc
	onClose func()

	closeOnce sync.Once
	closeErr  error
}

func newLateStream(cancel context.CancelFunc) *lateStream {
	body, writer := io.Pipe()
	return &lateStream{
		writer: writer,
		body:   body,
		create: make(chan struct{}),
		cancel: cancel,
	}
}

// established hands over the response body; every waiter wakes up with the
// result.
func (s *lateStream) established(reader io.Reader, err error) {
	s.reader = reader
	s.err = err
	close(s.create)
}

func (s *lateStream) Read(p []byte) (n int, err error) {
	if c := s.create; c != nil {
		<-c
		if s.err != nil {
			return 0, baderror.WrapH2(s.err)
		}
	}
	n, err = s.reader.Read(p)
	return n, baderror.WrapH2(err)
}

func (s *lateStream) Write(p []byte) (n int, err error) {
	n, err = s.writer.Write(p)
	return n, baderror.WrapH2(err)
}

// Close ends the round trip, which is what releases the stream from its
// connection, and then stops the request body.
func (s *lateStream) Close() error {
	s.closeOnce.Do(func() {
		s.cancel()
		s.closeErr = s.writer.Close()
		if s.onClose != nil {
			s.onClose()
		}
	})
	return s.closeErr
}

func (s *lateStream) LocalAddr() net.Addr                { return M.Socksaddr{} }
func (s *lateStream) RemoteAddr() net.Addr               { return M.Socksaddr{} }
func (s *lateStream) SetDeadline(t time.Time) error      { return nil }
func (s *lateStream) SetReadDeadline(t time.Time) error  { return nil }
func (s *lateStream) SetWriteDeadline(t time.Time) error { return nil }
func (s *lateStream) NeedAdditionalReadDeadline() bool   { return true }
