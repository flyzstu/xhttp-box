package http

import (
	"errors"
	"net/http"
	"reflect"
	"unsafe"
)

type clientConnMirror interface {
	Available() int
	Close() error
	Err() error
	InFlight() int
	Release()
	Reserve() error
	RoundTrip(*http.Request) (*http.Response, error)
}

func compatibleClientConn(t reflect.Type) bool {
	if t.Kind() != reflect.Struct || t.NumField() == 0 {
		return false
	}
	f := t.Field(0)
	mirror := reflect.TypeFor[clientConnMirror]()
	return f.Name == "cc" && f.Offset == 0 && f.Type.Kind() == reflect.Interface && f.Type.NumMethod() == mirror.NumMethod() && f.Type.Implements(mirror)
}

var clientConnCompatible = compatibleClientConn(reflect.TypeFor[http.ClientConn]())

// ClientConn.RoundTrip rejects :protocol before the HTTP/2 encoder sees it.
// Check the private interface before dispatching through its method table.
func (c *http2ClientConn) roundTripExtendedConnect(request *http.Request) (*http.Response, error) {
	if !clientConnCompatible {
		c.ClientConn.Release()
		if request.Body != nil {
			request.Body.Close()
		}
		return nil, errors.New("extended CONNECT: unsupported net/http.ClientConn layout")
	}
	mirror := *(*clientConnMirror)(unsafe.Pointer(c.ClientConn))
	return mirror.RoundTrip(request)
}
