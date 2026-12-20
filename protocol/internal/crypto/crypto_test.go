//go:build linux && (with_kcp_over_tcp || with_udpx)

// Adapted from filefox/kcp-over-tcp v1.0.0 (AGPL-3.0), 2026-12-16. Local imports and build constraints.
package crypto

import (
	"bytes"
	"math"
	"testing"
)

func TestHandshakeAndBidirectionalCipher(t *testing.T) {
	psk := []byte("super-secret-psk")
	for _, cipherName := range []string{"aes-256-gcm", "chacha20-poly1305"} {
		t.Run(cipherName, func(t *testing.T) {
			isnC, isnS := uint32(0x11223344), uint32(0xAABBCCDD)
			ch, clientAuth, err := NewClientHandshake(psk, isnC, isnS)
			if err != nil {
				t.Fatalf("NewClientHandshake: %v", err)
			}
			if len(clientAuth) != AuthFrameLen {
				t.Fatalf("clientAuth len = %d, want %d", len(clientAuth), AuthFrameLen)
			}

			// Wrong PSK rejected
			if _, _, err := ServerHandleClientAuth([]byte("wrong"), isnC, isnS, clientAuth, cipherName); err == nil {
				t.Fatalf("expected error for wrong PSK")
			}

			serverAuth, srvCipher, err := ServerHandleClientAuth(psk, isnC, isnS, clientAuth, cipherName)
			if err != nil {
				t.Fatalf("ServerHandleClientAuth: %v", err)
			}

			// Tampered ServerAuth rejected
			badServerAuth := append([]byte(nil), serverAuth...)
			badServerAuth[len(badServerAuth)-1] ^= 0x01
			if _, err := ch.Complete(badServerAuth, cipherName); err == nil {
				t.Fatalf("expected error for tampered ServerAuth")
			}

			cliCipher, err := ch.Complete(serverAuth, cipherName)
			if err != nil {
				t.Fatalf("ClientHandshake.Complete: %v", err)
			}

			// C -> S
			var wire [1600]byte
			var plain [1600]byte
			msgC2S := []byte("client to server kcp packet")
			n, err := cliCipher.SealInto(wire[:], msgC2S)
			if err != nil {
				t.Fatalf("cli SealInto: %v", err)
			}
			out, err := srvCipher.OpenInto(plain[:], wire[:n])
			if err != nil {
				t.Fatalf("srv OpenInto: %v", err)
			}
			if !bytes.Equal(out, msgC2S) {
				t.Errorf("C->S mismatch: got %q, want %q", out, msgC2S)
			}

			// Reflection attack (C->S frame fed back into cliCipher.OpenInto) must fail
			if _, err := cliCipher.OpenInto(plain[:], wire[:n]); err == nil {
				t.Errorf("expected reflection attack to fail")
			}

			// S -> C
			msgS2C := []byte("server to client kcp packet")
			n, err = srvCipher.SealInto(wire[:], msgS2C)
			if err != nil {
				t.Fatalf("srv SealInto: %v", err)
			}
			out, err = cliCipher.OpenInto(plain[:], wire[:n])
			if err != nil {
				t.Fatalf("cli OpenInto: %v", err)
			}
			if !bytes.Equal(out, msgS2C) {
				t.Errorf("S->C mismatch: got %q, want %q", out, msgS2C)
			}
		})
	}
}

func TestHandshakeReplayAndCounterWindow(t *testing.T) {
	psk := []byte("psk-replay-test")
	ch, clientAuth, err := NewClientHandshake(psk, 100, 200)
	if err != nil {
		t.Fatalf("NewClientHandshake: %v", err)
	}

	// 1. Replaying ClientAuth with a different isnS fails
	if _, _, err := ServerHandleClientAuth(psk, 100, 201, clientAuth, "aes-256-gcm"); err == nil {
		t.Fatalf("expected replayed ClientAuth with different isnS to fail")
	}

	serverAuth, srvCipher, err := ServerHandleClientAuth(psk, 100, 200, clientAuth, "aes-256-gcm")
	if err != nil {
		t.Fatalf("ServerHandleClientAuth: %v", err)
	}
	cliCipher, err := ch.Complete(serverAuth, "aes-256-gcm")
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}

	// Prepare 5 encrypted packets (counters 1..5)
	pkts := make([][]byte, 6)
	for i := 1; i <= 5; i++ {
		buf := make([]byte, 64)
		n, err := cliCipher.SealInto(buf, []byte{byte(i)})
		if err != nil {
			t.Fatalf("SealInto %d: %v", i, err)
		}
		pkts[i] = buf[:n]
	}

	var plain [64]byte
	// 2. Out-of-order delivery: 1, 5, 3, 2, 4 all succeed
	for _, idx := range []int{1, 5, 3, 2, 4} {
		out, err := srvCipher.OpenInto(plain[:], pkts[idx])
		if err != nil {
			t.Fatalf("OpenInto out-of-order %d failed: %v", idx, err)
		}
		if len(out) != 1 || out[0] != byte(idx) {
			t.Errorf("OpenInto %d got %v", idx, out)
		}
	}

	// 3. Replaying counter 3 fails
	if _, err := srvCipher.OpenInto(plain[:], pkts[3]); err == nil {
		t.Errorf("expected replay of counter 3 to fail")
	}

	// 4. Advance counter to 200, then verify counter 50 (>128 behind) fails
	cliCipher.txCounter = 49
	buf50 := make([]byte, 64)
	n50, _ := cliCipher.SealInto(buf50, []byte{50})

	cliCipher.txCounter = 199
	buf200 := make([]byte, 64)
	n200, _ := cliCipher.SealInto(buf200, []byte{200})

	if _, err := srvCipher.OpenInto(plain[:], buf200[:n200]); err != nil {
		t.Fatalf("OpenInto 200 failed: %v", err)
	}
	if _, err := srvCipher.OpenInto(plain[:], buf50[:n50]); err == nil {
		t.Errorf("expected stale counter 50 (>128 behind 200) to fail")
	}

	// 5. Tampered ciphertext with valid counter 201 fails AND does not mark 201 seen
	buf201 := make([]byte, 64)
	n201, _ := cliCipher.SealInto(buf201, []byte{201})
	tampered := append([]byte(nil), buf201[:n201]...)
	tampered[len(tampered)-1] ^= 0x80
	if _, err := srvCipher.OpenInto(plain[:], tampered); err == nil {
		t.Fatalf("expected tampered packet 201 to fail")
	}
	if _, err := srvCipher.OpenInto(plain[:], buf201[:n201]); err != nil {
		t.Fatalf("valid packet 201 should still succeed after tampered attempt: %v", err)
	}
}

func TestSessionCipherCounterExhaustion(t *testing.T) {
	var k [32]byte
	var iv [12]byte
	c, err := NewSessionCipher("aes-256-gcm", k, iv, k, iv)
	if err != nil {
		t.Fatalf("NewSessionCipher: %v", err)
	}
	c.txCounter = math.MaxUint64
	var dst [64]byte
	if _, err := c.SealInto(dst[:], []byte("hi")); err != ErrCounterExhausted {
		t.Fatalf("err = %v, want ErrCounterExhausted", err)
	}
}

func TestSealOpenZeroAllocs(t *testing.T) {
	var k [32]byte
	var iv [12]byte
	tx, _ := NewSessionCipher("aes-256-gcm", k, iv, k, iv)
	rx, _ := NewSessionCipher("aes-256-gcm", k, iv, k, iv)

	var wire [1600]byte
	var plain [1600]byte
	input := make([]byte, 1350)

	allocs := testing.AllocsPerRun(500, func() {
		n, err := tx.SealInto(wire[:], input)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rx.OpenInto(plain[:], wire[:n]); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Errorf("SealInto+OpenInto allocs = %v, want 0", allocs)
	}
}

func BenchmarkSealOpenAESGCM(b *testing.B) {
	var k [32]byte
	var iv [12]byte
	tx, _ := NewSessionCipher("aes-256-gcm", k, iv, k, iv)
	rx, _ := NewSessionCipher("aes-256-gcm", k, iv, k, iv)
	var wire [1600]byte
	var plain [1600]byte
	input := make([]byte, 1350)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		n, _ := tx.SealInto(wire[:], input)
		_, _ = rx.OpenInto(plain[:], wire[:n])
	}
}
