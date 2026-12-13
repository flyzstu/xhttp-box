package v2rayxhttp

import (
	"testing"

	"golang.org/x/net/http2/hpack"
)

func TestHuffmanEncodeLength(t *testing.T) {
	values := []string{
		"",
		"a",
		"abc",
		"www.example.com",
		"0123456789",
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
		"\x00\x01\x02\xff\xfe",
		"session-7f3a2b",
	}
	for _, v := range values {
		want := hpack.HuffmanEncodeLength(v)
		got := uint64(huffmanEncodeLength(v))
		if want != got {
			t.Errorf("huffmanEncodeLength(%q) = %d, want %d", v, got, want)
		}
	}
	// all byte values exhaustively
	for b := 0; b < 256; b++ {
		s := string([]byte{byte(b)})
		if want, got := hpack.HuffmanEncodeLength(s), uint64(huffmanEncodeLength(s)); want != got {
			t.Errorf("huffmanEncodeLength(0x%02x) = %d, want %d", b, got, want)
		}
	}
}
