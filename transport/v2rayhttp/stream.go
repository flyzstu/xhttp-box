package v2rayhttp

import (
	"context"
	"io"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing/common/baderror"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

var (
	_ io.Reader     = (*lateStream)(nil)
	_ io.Writer     = (*lateStream)(nil)
	_ net.Conn      = (*lateStream)(nil)
	_ io.WriterTo   = (*writerPayload)(nil)
	_ io.ReadCloser = (*writerPayload)(nil)
	_ io.Closer     = (*pipeWriter)(nil)
)

// lateStream is the client side of one HTTP/2 tunnel stream.
//
// net/http owns stream registration: Transport.RoundTrip adds a stream to its
// connection only after the request reached the peer and removes it when the
// round trip returns, so a connection's active count is the number of round
// trips in flight. Releasing the connection once its streams are closed
// therefore means ending the round trip: closing the pooled stream does not
// remove it, cancelling the request context does, because RoundTrip returns
// with an error and net/http resets the stream and drops it.
type lateStream struct {
	reader io.Reader
	writer *pipeWriter
	body   io.ReadCloser

	create chan struct{}
	err    error

	cancel  context.CancelFunc
	onClose func()

	closeOnce sync.Once
	closeErr  error
}

func newLateStream(cancel context.CancelFunc) *lateStream {
	writer := newPipeWriter()
	return &lateStream{
		writer: writer,
		body:   writer.body,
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
		s.closeErr = s.body.Close()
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

// pipeWriter is the request body handed to net/http. It moves the caller's
// payload to net/http's body writer without copying it: a payload is handed
// over as the same backing array through WriteTo or through Write, and the
// write completes only once the frame writer consumed it. A body that stops
// being consumed (peer reset, round trip finished) reports that back to the
// stream's Write instead of losing the error in the round trip's cleanup.
type pipeWriter struct {
	payload chan []byte
	exited  chan struct{}
	body    *writerPayload

	closeOnce sync.Once
}

func newPipeWriter() *pipeWriter {
	writer := &pipeWriter{
		payload: make(chan []byte),
		exited:  make(chan struct{}),
	}
	writer.body = &writerPayload{pipeWriter: writer}
	return writer
}

// Write hands the payload to the body writer; WriteTo below is what net/http
// prefers.
func (p *pipeWriter) Write(data []byte) (int, error) {
	return p.write(data)
}

// WriteTo is the no-copy path: net/http asks for the payload instead of
// copying it into its scratch buffer.
func (p *pipeWriter) WriteTo(writer io.Writer) (int64, error) {
	var written int64
	reader := io.Reader(readerFunc(func(buffer []byte) (int, error) {
		n, err := p.write(buffer)
		if err != nil {
			return n, err
		}
		written += int64(n)
		return n, nil
	}))
	_, err := io.Copy(writer, reader)
	return written, err
}

func (p *pipeWriter) write(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	select {
	case p.payload <- data:
	case <-p.exited:
		return 0, baderror.WrapH2(E.New("http2: request body closed before the payload was written"))
	}
	select {
	case <-p.payload:
		return len(data), nil
	case <-p.exited:
		return 0, baderror.WrapH2(E.New("http2: request body closed before the payload was written"))
	}
}

func (p *pipeWriter) Close() error {
	p.closeOnce.Do(func() {
		close(p.exited)
	})
	return nil
}

// writerPayload is the request body handed to net/http: the payload write
// paths plus the Read and Close of the body interface.
type writerPayload struct {
	*pipeWriter
}

// Read serves the payload of the write waiting to be consumed, then EOF: the
// body reader is handed back one payload per read request.
func (p *writerPayload) Read(buffer []byte) (int, error) {
	select {
	case data := <-p.payload:
		n := copy(buffer, data)
		p.payload <- data
		return n, nil
	case <-p.exited:
		return 0, io.EOF
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }
