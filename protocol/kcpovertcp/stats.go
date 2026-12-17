//go:build linux && with_kcp_over_tcp

package kcpovertcp

import (
	"context"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/protocol/kcpovertcp/internal/faketcp"

	"github.com/xtaci/kcp-go/v5"
)

// Stats holds lock-free counters for a kcp-over-tcp endpoint. Every field is
// updated with sync/atomic only, so the hooks can run on the packet hot path
// without taking a lock. TxBytes/RxBytes count payload; WireTxBytes/WireRxBytes
// count whole frames, so the gap is the header and AEAD tag.
type Stats struct {
	TxBytes      atomic.Int64 // payload bytes accepted by the peer
	RxBytes      atomic.Int64 // payload bytes received from the peer
	WireTxBytes  atomic.Int64 // frame bytes this side wrote to the link
	WireRxBytes  atomic.Int64 // frame bytes this side read from the link
	AuthDrops    atomic.Int64 // frames dropped by authentication or replay checks
	Reconnects   atomic.Int64 // connection re-establishments
	FECRecovered atomic.Int64 // packets rebuilt from FEC parity shards
	Retransmits  atomic.Int64 // KCP segments retransmitted

	snmpMu      sync.Mutex
	lastFEC     uint64
	lastRetrans uint64
	sampled     bool

	rateMu         sync.Mutex
	rateFrom       time.Time
	rateTx, rateRx int64
	// txPerSecond and rxPerSecond hold payload rates over the most recent
	// completed interval, zero before there is enough history.
	txPerSecond atomic.Int64
	rxPerSecond atomic.Int64
}

// SampleKCP reads the process-wide kcp counters and adds the growth since the
// previous call to FECRecovered and Retransmits. kcp-go publishes these only
// through kcp.DefaultSnmp, and the `kcp_no_snmp` build tag zeroes them, so a
// deployment that disables Snmp reports no KCP figures at all.
func (s *Stats) SampleKCP() {
	current := kcp.DefaultSnmp.Copy()
	s.snmpMu.Lock()
	fec, retrans := current.FECRecovered, current.RetransSegs
	if s.lastFEC != 0 || s.lastRetrans != 0 || s.sampled {
		s.FECRecovered.Add(int64(fec - s.lastFEC))
		s.Retransmits.Add(int64(retrans - s.lastRetrans))
	}
	s.lastFEC = fec
	s.lastRetrans = retrans
	s.sampled = true
	s.snmpMu.Unlock()
}

// reportInterval is how often the operator summary is logged. The counters cost
// nothing until then.
const reportInterval = 5 * time.Minute

// logReports writes the operator summary until ctx ends. Nothing is logged
// while the endpoint has moved no payload, so an idle link stays silent.
func (s *Stats) logReports(ctx context.Context, logger log.ContextLogger) {
	ticker := time.NewTicker(reportInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			report := s.Report()
			if report.TxBytes == 0 && report.RxBytes == 0 {
				continue
			}
			for _, line := range report.LogLines() {
				logger.Info(line)
			}
		}
	}
}

// sampleRates folds the payload counters into per-second rates. It is called
// from the same ticker as SampleKCP, so nothing here touches the hot path.
func (s *Stats) sampleRates(now time.Time) {
	tx, rx := s.TxBytes.Load(), s.RxBytes.Load()
	s.rateMu.Lock()
	if s.rateFrom.IsZero() {
		s.rateFrom, s.rateTx, s.rateRx = now, tx, rx
		s.rateMu.Unlock()
		return
	}
	if elapsed := now.Sub(s.rateFrom); elapsed < statsSampleInterval/2 {
		s.rateMu.Unlock()
		return
	}
	elapsed := now.Sub(s.rateFrom).Seconds()
	s.txPerSecond.Store(int64(float64(tx-s.rateTx) / elapsed))
	s.rxPerSecond.Store(int64(float64(rx-s.rateRx) / elapsed))
	s.rateFrom, s.rateTx, s.rateRx = now, tx, rx
	s.rateMu.Unlock()
}

// statsSampleInterval bounds how stale the KCP figures get; one sample per
// second costs two atomic loads and a mutex, never a syscall.
const statsSampleInterval = time.Second

func (s *Stats) sampleLoop(ctx context.Context) {
	ticker := time.NewTicker(statsSampleInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			s.SampleKCP()
			s.sampleRates(now)
		}
	}
}

// Hooks returns faketcp callbacks that feed this Stats value. The returned
// closures never allocate and never block.
func (s *Stats) Hooks() faketcp.Hooks {
	return faketcp.Hooks{
		OnTx:       func(n int) { s.TxBytes.Add(int64(n)) },
		OnRx:       func(n int) { s.RxBytes.Add(int64(n)) },
		OnWireTx:   func(n int) { s.WireTxBytes.Add(int64(n)) },
		OnWireRx:   func(n int) { s.WireRxBytes.Add(int64(n)) },
		OnAuthDrop: func() { s.AuthDrops.Add(1) },
		OnClose:    func(error) {},
	}
}

// overheadRatio is wire over payload, 1.0 when nothing has been sent yet.
func overheadRatio(payload, wire int64) float64 {
	if payload <= 0 {
		return 1
	}
	return float64(wire) / float64(payload)
}

// Snapshot returns a consistent-enough point-in-time copy of the counters for
// logging or an API response. Concurrent hook invocations are safe.
func (s *Stats) Snapshot() map[string]int64 {
	return map[string]int64{
		"tx_bytes":      s.TxBytes.Load(),
		"rx_bytes":      s.RxBytes.Load(),
		"wire_tx_bytes": s.WireTxBytes.Load(),
		"wire_rx_bytes": s.WireRxBytes.Load(),
		"auth_drops":    s.AuthDrops.Load(),
		"reconnects":    s.Reconnects.Load(),
		"fec_recovered": s.FECRecovered.Load(),
		"retransmits":   s.Retransmits.Load(),
	}
}

// Report is the operator view: the payload each side accepted against the wire
// each side spent, and the two separate multipliers a link can hide, one from
// frame and AEAD overhead and one from loss repair.
type Report struct {
	TxBytes int64
	RxBytes int64
	// TxWireRatio is what transmitting costs on this side: wire written per
	// payload byte accepted. Above 1 is header, AEAD tag and retransmits.
	TxWireRatio float64
	// RxWireRatio is what receiving costs on this side: wire read per payload
	// byte delivered. Above 1 is overhead plus parity and duplicated frames.
	RxWireRatio float64
	AuthDrops   int64
	Reconnects  int64
	// FECRecovered counts packets rebuilt from parity.
	FECRecovered int64
	// Retransmits counts KCP segments sent twice.
	Retransmits int64
	// TxPerSecond and RxPerSecond are payload rates over the last interval.
	TxPerSecond int64
	RxPerSecond int64
}

// Report reads every counter once and derives the ratios from that one read.
func (s *Stats) Report() Report {
	tx := s.TxBytes.Load()
	rx := s.RxBytes.Load()
	return Report{
		TxBytes:      tx,
		RxBytes:      rx,
		TxWireRatio:  overheadRatio(tx, s.WireTxBytes.Load()),
		RxWireRatio:  overheadRatio(rx, s.WireRxBytes.Load()),
		AuthDrops:    s.AuthDrops.Load(),
		Reconnects:   s.Reconnects.Load(),
		FECRecovered: s.FECRecovered.Load(),
		Retransmits:  s.Retransmits.Load(),
		TxPerSecond:  s.txPerSecond.Load(),
		RxPerSecond:  s.rxPerSecond.Load(),
	}
}

// LogLines renders the report as stable key=value lines for the periodic
// operator summary. Both endpoints use the same format, so a client log and a
// server log can be compared directly.
func (r Report) LogLines() []string {
	return []string{
		"payload tx=" + strconv.FormatInt(r.TxBytes, 10) + "B rx=" + strconv.FormatInt(r.RxBytes, 10) + "B rate tx=" + strconv.FormatInt(r.TxPerSecond, 10) + "B/s rx=" + strconv.FormatInt(r.RxPerSecond, 10) + "B/s",
		"wire tx=" + strconv.FormatFloat(r.TxWireRatio*100, 'f', 1, 64) + "% of payload rx=" + strconv.FormatFloat(r.RxWireRatio*100, 'f', 1, 64) + "%",
		"repair retransmits=" + strconv.FormatInt(r.Retransmits, 10) + " fec_recovered=" + strconv.FormatInt(r.FECRecovered, 10) + " auth_drops=" + strconv.FormatInt(r.AuthDrops, 10) + " reconnects=" + strconv.FormatInt(r.Reconnects, 10),
	}
}
