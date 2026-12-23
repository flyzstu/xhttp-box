//go:build with_udpx

package session

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
)

func TestBrutalUnlimited(t *testing.T) {
	b := newBrutal(0)
	if rate, ok := b.RateBytesPerSecond(); ok || rate != 0 {
		t.Fatalf("unlimited brutal rate = (%d, %v), want (0, false)", rate, ok)
	}
	now := time.Unix(1000, 0)
	ok, wait := b.Allow(now, 1200, 0)
	if !ok || wait != 0 {
		t.Fatalf("Allow = (%v, %v), want (true, 0)", ok, wait)
	}
	ok, wait = b.Allow(now, 1200, brutalWindowBytes)
	if ok || wait != 0 {
		t.Fatalf("Allow over window = (%v, %v), want (false, 0)", ok, wait)
	}
}

func TestBrutalPacingRate(t *testing.T) {
	// 10 Mbps = 1,250,000 B/s
	b := newBrutal(10)
	rate, ok := b.RateBytesPerSecond()
	if !ok || rate != 1_250_000 {
		t.Fatalf("RateBytesPerSecond = (%d, %v), want (1250000, true)", rate, ok)
	}

	now := time.Unix(1000, 0)
	// Drain initial burst (~20ms @ 1.25 MB/s = 25 KB -> ~21 packets of 1200B).
	sent := 0
	for i := 0; i < 64; i++ {
		allowed, wait := b.Allow(now, 1200, 0)
		if !allowed {
			if wait <= 0 {
				t.Fatalf("pacing refusal returned non-positive wait: %v", wait)
			}
			break
		}
		// Verify Allow is read-only (calling twice without OnSent still allows).
		if ok2, _ := b.Allow(now, 1200, 0); !ok2 {
			t.Fatal("Allow mutated state without OnSent")
		}
		b.OnSent(contract.Sent{PN: uint64(i + 1), At: now, Size: 1200})
		sent++
	}
	if sent == 0 || sent >= 64 {
		t.Fatalf("expected bounded initial burst, sent=%d", sent)
	}

	// Simulate 1 second of steady sending; total bytes should closely match 1.25 MB/s.
	end := now.Add(time.Second)
	totalBytes := 0
	for !now.After(end) {
		allowed, wait := b.Allow(now, 1250, 0)
		if !allowed {
			now = now.Add(wait)
			continue
		}
		b.OnSent(contract.Sent{At: now, Size: 1250})
		totalBytes += 1250
	}
	// Expect ~1,250,000 B (+ small burst tolerance).
	if totalBytes < 1_200_000 || totalBytes > 1_300_000 {
		t.Fatalf("1s paced bytes = %d, want ~1,250,000", totalBytes)
	}
}
