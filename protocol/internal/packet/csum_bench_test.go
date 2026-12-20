//go:build linux && (with_kcp_over_tcp || with_udpx)

package packet

import (
	"math/rand/v2"
	"testing"
)

func refSumBytes(b []byte) uint32 {
	var sum uint32
	i := 0
	for ; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if i < len(b) {
		sum += uint32(b[i]) << 8
	}
	return sum
}

func TestSumMatchesReference(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	for range 5000 {
		b := make([]byte, rng.IntN(1600))
		for i := range b {
			b[i] = byte(rng.Uint32())
		}
		want := foldChecksum(refSumBytes(b))
		if got := foldChecksum(sumBytes(b)); got != want {
			t.Fatalf("len=%d got=%04x want=%04x", len(b), got, want)
		}
	}
}

var benchSink uint32

func BenchmarkSumBytes(b *testing.B) {
	data := make([]byte, 1350)
	rng := rand.New(rand.NewPCG(3, 4))
	for i := range data {
		data[i] = byte(rng.Uint32())
	}
	b.SetBytes(int64(len(data)))
	var s uint32
	for b.Loop() {
		s += sumBytes(data)
	}
	benchSink = s
}

func BenchmarkSumBytesReference(b *testing.B) {
	data := make([]byte, 1350)
	rng := rand.New(rand.NewPCG(3, 4))
	for i := range data {
		data[i] = byte(rng.Uint32())
	}
	b.SetBytes(int64(len(data)))
	var s uint32
	for b.Loop() {
		s += refSumBytes(data)
	}
	benchSink = s
}
