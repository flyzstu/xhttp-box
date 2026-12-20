//go:build linux || darwin

package nativeshell

import (
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestPipeEOF(t *testing.T) {
	args := []string{"custom-shell", "-c", `[ "$0" = custom-shell ] || exit 1; read line || exit 27`}
	shell, err := OpenSocketpairShell("/bin/sh", args, nil, "/", os.Getuid(), os.Getgid(), nil)
	require.NoError(t, err)
	defer shell.Close()
	// Closing the parent endpoint must deliver EOF without killing the child.
	require.NoError(t, shell.master.Close())
	select {
	case <-shell.waiter.done:
		code, err := shell.Wait()
		require.NoError(t, err)
		require.Equal(t, uint32(27), code)
	case <-time.After(5 * time.Second):
		t.Fatal("child retained the parent socket")
	}
}
