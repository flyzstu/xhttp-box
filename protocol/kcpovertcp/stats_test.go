//go:build linux && with_kcp_over_tcp

package kcpovertcp

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"

	"github.com/xtaci/kcp-go/v5"
)

func TestStatsHooksConcurrency(t *testing.T) {
	t.Parallel()
	var stats Stats
	hooks := stats.Hooks()
	if hooks.OnTx == nil || hooks.OnRx == nil || hooks.OnAuthDrop == nil || hooks.OnClose == nil {
		t.Fatal("Hooks returned a nil callback")
	}
	hooks.OnClose(nil)
	hooks.OnWireTx(100)
	hooks.OnWireRx(200)
	if wire := stats.WireTxBytes.Load(); wire != 100 {
		t.Fatalf("OnWireTx counted %d", wire)
	}
	if wire := stats.WireRxBytes.Load(); wire != 200 {
		t.Fatalf("OnWireRx counted %d", wire)
	}

	const goroutines = 8
	const iterations = 1000

	stop := make(chan struct{})
	var snapshotWG sync.WaitGroup
	snapshotWG.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			snapshot := stats.Snapshot()
			if len(snapshot) != 8 {
				t.Errorf("Snapshot returned %d keys, want 6", len(snapshot))
				return
			}
			for _, key := range []string{"tx_bytes", "rx_bytes", "wire_tx_bytes", "wire_rx_bytes", "auth_drops", "reconnects", "fec_recovered", "retransmits"} {
				if _, ok := snapshot[key]; !ok {
					t.Errorf("Snapshot is missing key %q", key)
					return
				}
			}
			if snapshot["tx_bytes"] < 0 || snapshot["rx_bytes"] < 0 {
				t.Errorf("Snapshot returned negative payload counters: %v", snapshot)
				return
			}
		}
	})

	var wg sync.WaitGroup
	for range goroutines {
		wg.Go(func() {
			for range iterations {
				hooks.OnTx(1)
				hooks.OnRx(1)
				hooks.OnAuthDrop()
			}
		})
	}
	wg.Wait()
	close(stop)
	snapshotWG.Wait()

	snapshot := stats.Snapshot()
	const wantTotal = goroutines * iterations
	expected := map[string]int64{
		"tx_bytes":      wantTotal,
		"rx_bytes":      wantTotal,
		"wire_tx_bytes": 100,
		"wire_rx_bytes": 200,
		"auth_drops":    wantTotal,
		"reconnects":    0,
		"fec_recovered": 0,
		"retransmits":   0,
	}
	if len(snapshot) != len(expected) {
		t.Fatalf("Snapshot returned %d keys, want %d: %v", len(snapshot), len(expected), snapshot)
	}
	for key, want := range expected {
		got, ok := snapshot[key]
		if !ok {
			t.Fatalf("Snapshot is missing key %q: %v", key, snapshot)
		}
		if got != want {
			t.Errorf("Snapshot[%q] = %d, want %d", key, got, want)
		}
	}
}

func TestStatsCountersIndependent(t *testing.T) {
	t.Parallel()
	var stats Stats
	hooks := stats.Hooks()
	hooks.OnTx(1200)
	hooks.OnRx(300)
	hooks.OnAuthDrop()
	hooks.OnAuthDrop()
	stats.WireTxBytes.Add(1400)
	stats.WireRxBytes.Store(360)
	stats.Reconnects.Add(2)
	stats.FECRecovered.Add(3)

	snapshot := stats.Snapshot()
	expected := map[string]int64{
		"tx_bytes":      1200,
		"rx_bytes":      300,
		"wire_tx_bytes": 1400,
		"wire_rx_bytes": 360,
		"auth_drops":    2,
		"reconnects":    2,
	}
	for key, want := range expected {
		if got := snapshot[key]; got != want {
			t.Errorf("Snapshot[%q] = %d, want %d", key, got, want)
		}
	}
	if got := stats.FECRecovered.Load(); got != 3 {
		t.Errorf("FECRecovered = %d, want 3", got)
	}
}

// SampleKCP turns the process-wide kcp counters into per-endpoint deltas: the
// first call establishes a baseline, later calls add only the growth, so two
// endpoints sampling the same process never double count each other.
func TestSampleKCPAddsOnlyGrowth(t *testing.T) {
	// Not parallel: it rewrites kcp.DefaultSnmp, which every other session in
	// the process reads.
	var first, second Stats
	first.SampleKCP()
	second.SampleKCP()

	before := kcp.DefaultSnmp.Copy()
	kcp.DefaultSnmp.FECRecovered = before.FECRecovered + 4
	kcp.DefaultSnmp.RetransSegs = before.RetransSegs + 7
	defer func() {
		kcp.DefaultSnmp.FECRecovered = before.FECRecovered
		kcp.DefaultSnmp.RetransSegs = before.RetransSegs
	}()

	first.SampleKCP()
	second.SampleKCP()
	for name, stats := range map[string]*Stats{"first": &first, "second": &second} {
		if got := stats.Snapshot()["fec_recovered"]; got != 4 {
			t.Errorf("%s fec_recovered = %d, want 4", name, got)
		}
		if got := stats.Snapshot()["retransmits"]; got != 7 {
			t.Errorf("%s retransmits = %d, want 7", name, got)
		}
	}

	first.SampleKCP()
	if got := first.Snapshot()["fec_recovered"]; got != 4 {
		t.Errorf("unchanged counters grew to %d", got)
	}
}

// A report has to separate the two multipliers a link hides: frame overhead and
// loss repair. WireTxBytes is fed solely by FakeTCP's OnWireTx callback (which
// already includes retransmitted frames), so SampleKCP must not double-count
// wire bytes from process-wide SNMP counters.
func TestReportSeparatesOverheadFromRepair(t *testing.T) {
	var stats Stats
	hooks := stats.Hooks()
	const payload = 100
	const frame = 100 + 64
	for range 10 {
		hooks.OnTx(payload)
		hooks.OnWireTx(frame)
	}
	hooks.OnRx(payload)
	hooks.OnWireRx(frame)

	wireBefore := stats.WireTxBytes.Load()
	if want := int64(10 * frame); wireBefore != want {
		t.Fatalf("wire after 10 frames = %d, want %d", wireBefore, want)
	}

	report := stats.Report()
	if report.TxBytes != 10*payload || report.RxBytes != payload {
		t.Fatalf("payload counters are wrong: %+v", report)
	}
	if want := float64(10*frame) / float64(10*payload); report.TxWireRatio != want {
		t.Errorf("TxWireRatio = %v, want %v", report.TxWireRatio, want)
	}
	if want := float64(frame) / float64(payload); report.RxWireRatio != want {
		t.Errorf("RxWireRatio = %v, want %v", report.RxWireRatio, want)
	}

	// Process-wide SNMP retransmits update Retransmits without double-counting WireTxBytes.
	sampleRetransmits(t, &stats, 2)
	if got := stats.WireTxBytes.Load(); got != wireBefore {
		t.Errorf("WireTxBytes changed after SampleKCP: got %d, want %d", got, wireBefore)
	}
	if got := stats.Report().Retransmits; got != 2 {
		t.Errorf("Retransmits = %d, want 2", got)
	}
}

func sampleRetransmits(t *testing.T, stats *Stats, n uint64) {
	t.Helper()
	stats.SampleKCP()
	before := kcp.DefaultSnmp.Copy()
	kcp.DefaultSnmp.RetransSegs = before.RetransSegs + n
	defer func() { kcp.DefaultSnmp.RetransSegs = before.RetransSegs }()
	stats.SampleKCP()
}

func TestReportLinesAreStable(t *testing.T) {
	t.Parallel()
	report := Report{TxBytes: 2048, RxBytes: 1024, TxWireRatio: 1.25, RxWireRatio: 2, Retransmits: 3, FECRecovered: 1, AuthDrops: 2, Reconnects: 4, TxPerSecond: 512, RxPerSecond: 256}
	lines := report.LogLines()
	if len(lines) != 3 {
		t.Fatalf("LogLines returned %d lines: %v", len(lines), lines)
	}
	for i, want := range []string{
		"payload tx=2048B rx=1024B rate tx=512B/s rx=256B/s",
		"wire tx=125.0% of payload rx=200.0%",
		"repair retransmits=3 fec_recovered=1 auth_drops=2 reconnects=4",
	} {
		if lines[i] != want {
			t.Errorf("line %d = %q, want %q", i, lines[i], want)
		}
	}
}

func TestSampleRatesUsesLastInterval(t *testing.T) {
	t.Parallel()
	var stats Stats
	start := time.Unix(0, 0)
	stats.sampleRates(start)
	if got := stats.Report().TxPerSecond; got != 0 {
		t.Fatalf("first sample reported %d B/s", got)
	}
	stats.TxBytes.Store(2000)
	stats.RxBytes.Store(4000)
	stats.sampleRates(start.Add(2 * time.Second))
	report := stats.Report()
	if report.TxPerSecond != 1000 || report.RxPerSecond != 2000 {
		t.Errorf("rates = %d/%d B/s, want 1000/2000", report.TxPerSecond, report.RxPerSecond)
	}
}

// logReports has to stop with its context and stay silent while the endpoint
// has moved nothing; a passed deadline is the only way to observe both without
// waiting five minutes for a real tick.
func TestLogReportsStopsWithContext(t *testing.T) {
	t.Parallel()
	var stats Stats
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() {
		stats.logReports(ctx, log.NewNOPFactory().Logger())
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("logReports outlived its context")
	}
}
