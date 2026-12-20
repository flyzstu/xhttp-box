//go:build linux || darwin

package libbox

import (
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func requireNativeExit(t *testing.T, session ShellSession, want int32) {
	t.Helper()
	t.Cleanup(func() { session.Close() })
	done := make(chan struct{})
	var code int32
	var err error
	go func() { code, err = session.WaitExit(); close(done) }()
	select {
	case <-done:
		require.NoError(t, err)
		require.Equal(t, want, code)
	case <-time.After(5 * time.Second):
		t.Fatal("shell did not exit")
	}
}

func TestNativeShellPTY(t *testing.T) {
	args := newIterator([]string{"custom-shell", "-c", `[ "$0" = custom-shell ] && [ "$TERM" = xterm ] && [ -t 0 ] && : </dev/tty && exit 23; exit 1`})
	s, err := OpenNativeShellSession("/bin/sh", "/", args, nil, "xterm", 24, 80, -1, -1, nil)
	require.NoError(t, err)
	requireNativeExit(t, s, 23)
}

func TestNativeShellDropCredentials(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires permission to change UID and GID")
	}
	args := newIterator([]string{"sh", "-c", `[ "$(id -u)" = 65534 ] && [ "$(id -g)" = 65534 ] && [ "$(id -G)" = 65534 ]`})
	s, err := OpenNativeShellSession("/bin/sh", "/", args, nil, "", 24, 80, 65534, 65534, nil)
	require.NoError(t, err)
	requireNativeExit(t, s, 0)
}
