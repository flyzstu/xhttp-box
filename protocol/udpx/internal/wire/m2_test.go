//go:build with_udpx

package wire

import "testing"

func FuzzM2(f *testing.F) {
	for _, body := range []Body{&Member{Group: 1, K: 8, R: 1}, &Member{Group: 1, K: 3, R: 3, Index: 4}, &Abandon{Group: 1, Used: 2}} {
		b := make([]byte, EncodedSize(body))
		if _, err := EncodeVersion(VersionM2, b, 1, 2, body); err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		frame, err := DecodeVersion(VersionM2, b)
		if err != nil {
			return
		}
		if _, err := Decode(b); err == nil {
			t.Fatal("v3 accepted as v2")
		}
		out := make([]byte, len(b))
		n, err := EncodeVersion(VersionM2, out, frame.Path, frame.PN, frame.Body)
		if err != nil || n != len(b) || string(b) != string(out) {
			t.Fatalf("round trip failed: %v", err)
		}
	})
}
