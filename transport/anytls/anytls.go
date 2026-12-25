package anytls

import (
	"context"
	"net"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	commandWaste               = 0
	commandSYN                 = 1
	commandPSH                 = 2
	commandFIN                 = 3
	commandSettings            = 4
	commandAlert               = 5
	commandUpdatePaddingScheme = 6
	commandSYNACK              = 7
	commandHeartRequest        = 8
	commandHeartResponse       = 9
	commandServerSettings      = 10
)

const (
	protocolVersion = 2
	frameOverhead   = 7
	maxFrameSize    = 0xffff
	// alignedFramePayload aligns a full commandPSH frame (7 + payload = 65536)
	// to an exact multiple of the 16 KiB TLS 1.3 record size and sing/buf's
	// 64 KiB pool bucket, eliminating 6-byte trailing runt TLS records.
	alignedFramePayload     = (1 << 16) - frameOverhead
	passwordLen             = 32
	sessionReadBufferSize   = 32 * 1024
	streamReadQueueSlots    = 16
	streamReadQueueMaxBytes = 512 * 1024
)

const (
	settingVersion    = "v"
	settingClient     = "client"
	settingPaddingMD5 = "padding-md5"
)

const (
	defaultIdleSessionCheckInterval = 30 * time.Second
	defaultIdleSessionTimeout       = 30 * time.Second
	minimumIdleSessionInterval      = 5 * time.Second
	streamOpenTimeout               = 2500 * time.Millisecond
	controlFrameWriteTimeout        = 5 * time.Second
	maxIdleSessionAge               = 10 * time.Minute
	idleHeartbeatInterval           = 20 * time.Second

	defaultHedgedDialDelay   = 400 * time.Millisecond
	prewarmFailureCooldown   = 5 * time.Second
	maxConcurrentPrewarms    = 2
	slowSessionMinThreshold  = 1500 * time.Millisecond
	slowSessionEWMAMultipler = 3
	maxRetryReplayBytes      = 4096
)

var (
	ErrAuthentication  = E.New("anytls: authentication failed")
	ErrMissingSettings = E.New("anytls: client did not send its settings")
	ErrPaddingScheme   = E.New("anytls: invalid padding scheme")
	ErrFallbackClosed  = E.New("anytls: fallback disabled")
)

type DialOutFunc = func(ctx context.Context) (net.Conn, error)
