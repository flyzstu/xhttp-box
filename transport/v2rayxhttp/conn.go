package v2rayxhttp

import (
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

type responseConn struct {
	reader  io.Reader
	writer  http.ResponseWriter
	flusher http.Flusher
	done    <-chan struct{}
	access  sync.Mutex
	closed  atomic.Bool
}

func newResponseConn(reader io.Reader, writer http.ResponseWriter, done <-chan struct{}) *responseConn {
	flusher, _ := writer.(http.Flusher)
	return &responseConn{reader: reader, writer: writer, flusher: flusher, done: done}
}

func (c *responseConn) Read(buffer []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	return c.reader.Read(buffer)
}

func (c *responseConn) Write(buffer []byte) (int, error) {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	n, err := c.writer.Write(buffer)
	if err == nil && c.flusher != nil {
		c.flusher.Flush()
	}
	return n, err
}

func (c *responseConn) Close() error {
	c.access.Lock()
	defer c.access.Unlock()
	c.closed.Store(true)
	return nil
}

var emptyAddr net.Addr = M.Socksaddr{}

func (c *responseConn) LocalAddr() net.Addr              { return emptyAddr }
func (c *responseConn) RemoteAddr() net.Addr             { return emptyAddr }
func (c *responseConn) SetDeadline(time.Time) error      { return os.ErrInvalid }
func (c *responseConn) SetReadDeadline(time.Time) error  { return os.ErrInvalid }
func (c *responseConn) SetWriteDeadline(time.Time) error { return os.ErrInvalid }
