package main

// Go netem for the kcp-over-tcp lab. This host has no tc, so the impairment is
// applied in user space: the proxy dials the impairer, which relays every
// datagram to the real server after delay, jitter, loss and reordering, and
// hands the server's replies back to the proxy.
//
// Each datagram leaves from a socket of its own. Replies go back out the front
// socket to the address that datagram came from, which is the only address the
// proxy listens on; the front socket's own port is nobody's.
//
//   impairednet -local 127.0.0.1:11000 -remote 192.0.2.2:40443 \
//       -delay 80ms -jitter 20ms -loss 1 -reorder 25 -reorder-gap 50ms
//
// A developer tool only. It is UDP-only, so the lab must not run TCP through
// it, and it must never be used outside the isolated lab.

import (
	"context"
	"flag"
	"log"
	"math/rand/v2"
	"net"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type packet struct {
	payload []byte
	replyTo *net.UDPAddr
	at      time.Time
}

type impairer struct {
	rng        *rand.Rand
	delay      time.Duration
	jitter     time.Duration
	loss       float64
	reorder    float64
	reorderGap time.Duration

	received atomic.Int64
	sent     atomic.Int64
	dropped  atomic.Int64
}

// schedule returns the send time, or zero when the packet must be dropped.
func (i *impairer) schedule() time.Time {
	if i.loss > 0 && i.rng.Float64()*100 < i.loss {
		return time.Time{}
	}
	delay := i.delay
	if i.jitter > 0 {
		delay += time.Duration(i.rng.Int64N(int64(i.jitter)))
	}
	if i.reorder > 0 && i.rng.Float64()*100 < i.reorder {
		delay += i.reorderGap
	}
	return time.Now().Add(delay)
}

func main() {
	local := flag.String("local", "127.0.0.1:11000", "address the proxy dials instead of the real server")
	remote := flag.String("remote", "", "real server address")
	delay := flag.Duration("delay", 0, "base one-way delay")
	jitter := flag.Duration("jitter", 0, "uniform extra delay in [0,jitter)")
	loss := flag.Float64("loss", 0, "drop probability in percent")
	reorder := flag.Float64("reorder", 0, "reorder probability in percent")
	reorderGap := flag.Duration("reorder-gap", 50*time.Millisecond, "extra delay for a reordered packet")
	flag.Parse()
	if *remote == "" {
		log.Fatal("-remote is required")
	}
	remoteAddr, err := net.ResolveUDPAddr("udp4", *remote)
	if err != nil {
		log.Fatal(err)
	}
	front, err := net.ListenPacket("udp4", *local)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	imp := &impairer{
		rng:        rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), 0x5eed)),
		delay:      *delay,
		jitter:     *jitter,
		loss:       *loss,
		reorder:    *reorder,
		reorderGap: *reorderGap,
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		relay(ctx, front, remoteAddr, imp)
	}()
	go func() {
		<-ctx.Done()
		_ = front.Close()
	}()
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				log.Printf("impairer stopped: received=%d sent=%d dropped=%d", imp.received.Load(), imp.sent.Load(), imp.dropped.Load())
				return
			case <-ticker.C:
				log.Printf("stats: received=%d sent=%d dropped=%d", imp.received.Load(), imp.sent.Load(), imp.dropped.Load())
			}
		}
	}()
	<-ctx.Done()
	wg.Wait()
}

// relay sends each proxied datagram from its own socket. One socket cannot do
// it: whoever replies sends back to the address those datagrams came from, and
// a fresh socket per datagram is the only way to keep that reply off a socket
// that is already sending.
func relay(ctx context.Context, front net.PacketConn, remoteAddr *net.UDPAddr, imp *impairer) {
	due := make(chan packet, 4096)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			case pkt := <-due:
				if !waitUntil(ctx, pkt.at) {
					continue
				}
				conn, err := net.DialUDP("udp4", nil, remoteAddr)
				if err != nil {
					continue
				}
				// One goroutine per socket, started before the write, so it
				// cannot race the reply it is about to collect.
				go drainReplies(front, pkt.replyTo, conn)
				if _, err := conn.Write(pkt.payload); err != nil {
					_ = conn.Close()
					continue
				}
				imp.sent.Add(1)
			}
		}
	}()

	buf := make([]byte, 65535)
	first := true
	for {
		n, addr, err := front.ReadFrom(buf)
		if err != nil {
			break
		}
		replyTo, ok := addr.(*net.UDPAddr)
		if !ok {
			continue
		}
		if first {
			first = false
			log.Printf("first datagram from %v to %v (%d bytes)", addr, remoteAddr, n)
		}
		imp.received.Add(1)
		at := imp.schedule()
		if at.IsZero() {
			imp.dropped.Add(1)
			continue
		}
		select {
		case due <- packet{payload: append([]byte(nil), buf[:n]...), replyTo: replyTo, at: at}:
		case <-ctx.Done():
			close(stop)
			wg.Wait()
			return
		}
	}
	close(stop)
	wg.Wait()
}

// drainReplies hands everything the server sends back to this socket to the
// proxy until the socket has been idle for a while. The first reply gets no
// deadline: a handshake step may take as long as the impairment allows.
func drainReplies(front net.PacketConn, frontAddr *net.UDPAddr, conn *net.UDPConn) {
	defer conn.Close()
	buf := make([]byte, 65535)
	for {
		// No read deadline: the socket's life is the caller's. Anything that
		// shortens it races the very reply this goroutine exists to collect.
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		// The proxy owns the front socket's association, so replies have to
		// leave from that same socket and port.
		if _, err := front.WriteTo(buf[:n], frontAddr); err != nil {
			return
		}
	}
}

func waitUntil(ctx context.Context, at time.Time) bool {
	timer := time.NewTimer(time.Until(at))
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}
