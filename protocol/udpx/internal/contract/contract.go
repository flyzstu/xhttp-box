//go:build with_udpx

// Package contract holds the public UDPX v0.2 types shared by link, cc, fec
// and session. It depends only on the standard library. See
// docs/protocol/udpx-implementation-plan.zh.md §2.
package contract

import (
	"context"
	"net"
	"time"
)

// Packet is one datagram on a path. Receive transfers exclusive ownership of
// Bytes to the caller; Send borrows Bytes synchronously until it returns.
type Packet struct {
	Path  uint16
	Bytes []byte
}

// PacketIO is the datagram link below a session.
//
// Receive transfers an exclusively owned buffer. Send borrows the packet only
// until it returns; success means the packet was handed to the local link, and
// a simulated network drop still returns success. Close is idempotent and
// unblocks every pending call.
type PacketIO interface {
	Receive(context.Context) (Packet, error)
	Send(context.Context, Packet) error
	Close() error
}

// DirectPacketSender is an optional PacketIO capability for non-blocking links
// (such as AF_PACKET FakeTCP or in-memory test links). When implemented, the
// session event loop can invoke SendDirect synchronously without bouncing
// every packet through the background writer goroutine, preserving strict
// post-send CC accounting while eliminating per-packet goroutine handoffs.
type DirectPacketSender interface {
	SendDirect(Packet) error
}

// Timer is a one-shot timer. When replaced, the old timer must be stopped and
// its late event ignored.
type Timer interface {
	C() <-chan time.Time
	Stop() bool
}

// Clock abstracts time for deterministic tests.
type Clock interface {
	Now() time.Time
	NewTimer(time.Duration) Timer
}

// Sent records one successful link write.
type Sent struct {
	Path          uint16
	PN            uint64
	Size          int
	At            time.Time
	InflightAfter int
	// Control marks a transport-control frame as described on Feedback.Control.
	Control bool
}

// Feedback reports an ACK or loss settlement for one inflight record.
// RTT is zero when no sample is available; DeliveredBytes is the cumulative
// acknowledged byte count of the path.
type Feedback struct {
	Packet         Sent
	Now            time.Time
	RTT, SRTT      time.Duration
	InflightAfter  int
	DeliveredBytes uint64
	// Control marks a transport-control frame (MAX_DATA, PING, stream
	// lifecycle) rather than application-bearing STREAM/DATAGRAM data.
	// It still consumes and releases congestion window, but its delivery
	// must not count as a bandwidth sample.
	Control bool
}

// CongestionControl is one instance per path; every size is a full internal
// packet byte count. Allow is read-only: a refusal with zero wait means wait
// for feedback, otherwise retry after the returned duration. OnSent is called
// only after a successful write; each inflight record triggers exactly one
// OnAck or OnLoss. Adaptive upshifts are forbidden while the estimate is
// unavailable.
type CongestionControl interface {
	Allow(now time.Time, size, inflight int) (bool, time.Duration)
	OnSent(Sent)
	OnAck(Feedback)
	OnLoss(Feedback)
	WindowBytes() int
	RateBytesPerSecond() (uint64, bool)
}

// Shard is one FEC member: data indices 0..k-1, parity indices k..k+r-1.
type Shard struct {
	Group       uint64
	Index, K, R uint8
	Data        [1152]byte
}

// FECEncoder is constructed per direction, per path and per tier. Prepare
// takes the session-assigned group number explicitly; a live group rejects a
// different group number. A single shard is staged; Commit returns owned
// parity shards, Cancel precedes any failure, and a tier switch completes or
// cancels the staged shard before Abandon.
type FECEncoder interface {
	Prepare(group uint64, body []byte) (Shard, error)
	Commit() ([]Shard, error)
	Cancel()
	Abandon() (group uint64, used uint8, ok bool)
}

// FECDecoder is one instance per direction. Add returns an exclusive list of
// recovered STREAM bodies; on error no recovered data is delivered, the group
// is released and counted, and normal ARQ continues.
type FECDecoder interface {
	Add(now time.Time, srtt time.Duration, s Shard) (recovered [][]byte, err error)
	Abandon(group uint64, used uint8) error
	Expire(now time.Time)
}

// Stream is a logical bidirectional byte stream. CloseWrite idempotently
// queues a FIN after already accepted data; later writes return net.ErrClosed
// while the read direction stays usable.
type Stream interface {
	net.Conn
	CloseWrite() error
}

// Transport is the session surface. OpenStream/AcceptStream return an
// unsupported error for roles without the corresponding capability.
// SendDatagram copies before returning; its deadline is measured from the
// enqueue request time. ReceiveDatagram transfers ownership.
type Transport interface {
	OpenStream(context.Context) (Stream, error)
	AcceptStream(context.Context) (Stream, error)
	SendDatagram(context.Context, uint32, []byte) error
	ReceiveDatagram(context.Context) (uint32, []byte, error)
	Close() error
}

// SendFailureKind classifies a path-scoped send failure so the session can
// distinguish a temporary backpressure from a retired path or a fully closed
// link without parsing error strings.
type SendFailureKind uint8

const (
	SendFailureBackpressure SendFailureKind = iota + 1
	SendFailurePath
	SendFailureAllClosed
)

// PathSendError is a classified link write failure bound to one path and
// connection generation. A stale generation lets the session ignore a late
// failure from a connection that was already replaced.
type PathSendError struct {
	Kind       SendFailureKind
	Path       uint16
	Generation uint64
	Err        error
}

func (e *PathSendError) Error() string {
	if e == nil || e.Err == nil {
		return "udpx: path send failed"
	}
	return e.Err.Error()
}

func (e *PathSendError) Unwrap() error { return e.Err }

// PathStatus reports whether one path currently has an active connection.
type PathStatus struct {
	ID         uint16
	Generation uint64
	Up         bool
}

// PathStatusProvider is an optional PacketIO capability. A session uses it to
// stop scheduling a path after a path-scoped send failure and to wake when a
// replacement connection becomes available.
type PathStatusProvider interface {
	PathStatuses() []PathStatus
	PathChanged() <-chan struct{}
}
