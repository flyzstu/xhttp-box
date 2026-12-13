package http

import (
	"net/http"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestClientConnMirrorLayout checks what roundTripExtendedConnect depends on:
// (*http.ClientConn)'s first field must be an interface value, and the mirror
// interface must declare exactly the method set of the stdlib interface stored
// in that field, which the stdlib never exposes. A toolchain that reshapes the
// layout, or the method set, would turn the reinterpretation into a silent
// misdispatch, so the test fails instead of the request.
func TestClientConnMirrorLayout(t *testing.T) {
	require.True(t, compatibleClientConn(reflect.TypeFor[http.ClientConn]()))
	require.False(t, compatibleClientConn(reflect.TypeFor[struct{ cc http.RoundTripper }]()))
	require.False(t, compatibleClientConn(reflect.TypeFor[struct {
		other int
		cc    clientConnMirror
	}]()))
}
