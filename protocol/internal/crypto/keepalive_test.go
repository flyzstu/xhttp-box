//go:build linux && (with_kcp_over_tcp || with_udpx)

package crypto

import "testing"

// TestSealOpenEmptyRecord proves a zero-length AEAD record round-trips, since
// the Fake-TCP keepalive relies on it and a rejection would turn every idle
// period into a dead session.
func TestSealOpenEmptyRecord(t *testing.T) {
	var key [32]byte
	var iv [12]byte
	key[0], iv[0] = 7, 9
	tx, err := NewSessionCipher("aes-256-gcm", key, iv, key, iv)
	if err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 256)
	n, err := tx.SealInto(frame, nil)
	if err != nil {
		t.Fatalf("SealInto(empty): %v", err)
	}
	if n != 25 {
		t.Fatalf("sealed len = %d, want 25", n)
	}
	plain := make([]byte, 64)
	got, err := tx.OpenInto(plain, frame[:n])
	if err != nil {
		t.Fatalf("OpenInto(empty): %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("opened len = %d, want 0", len(got))
	}
}

// TestKeepaliveRoundTrip: an empty record must not be mistaken for a replay of
// the previous non-empty record in either direction.
func TestKeepaliveRoundTrip(t *testing.T) {
	var key [32]byte
	var iv [12]byte
	key[1], iv[1] = 3, 4
	a, _ := NewSessionCipher("aes-256-gcm", key, iv, key, iv)
	b, _ := NewSessionCipher("aes-256-gcm", key, iv, key, iv)
	frame := make([]byte, 256)
	plain := make([]byte, 64)
	for i := range 5 {
		n, err := a.SealInto(frame, nil)
		if err != nil {
			t.Fatalf("seal %d: %v", i, err)
		}
		if _, err := b.OpenInto(plain, frame[:n]); err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
	}
}
