//go:build linux && (with_kcp_over_tcp || with_udpx)

// Adapted from filefox/kcp-over-tcp v1.4.1 (AGPL-3.0), 2026-12-20. Local imports and build constraints.
package crypto

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

const (
	minSampledFirstAppRecord = AuthTagLen + 4 // 36B (>= 32B serverTag)
	maxSampledFirstAppRecord = 1180           // keeps ServerHello + CCS + first AppData inside 1360B Seg 1
	maxSampledTrailAppRecord = 1355           // each trailing record fits in 1 TCP segment (<=1360B with 5B hdr)
	maxSampledAppRecords     = 8
	maxSampledTotalAppBytes  = 8192
)

// TLSFlightProfile captures the wire-level TLS 1.3 ServerHello flight shape
// observed from a real HTTPS fallback origin.
type TLSFlightProfile struct {
	CipherSuite uint16
	HasCCS      bool
	RecordSizes []int
}

// TLSFlightStore holds normalized TLSFlightProfiles for lock-free concurrent
// lookup on the server handshake path.
type TLSFlightStore struct {
	profiles atomic.Pointer[[]TLSFlightProfile]
	rr       atomic.Uint32
}

// NewTLSFlightStore returns an empty TLSFlightStore.
func NewTLSFlightStore() *TLSFlightStore {
	return &TLSFlightStore{}
}

// Set validates, normalizes, and atomically replaces the active flight profiles.
// Invalid profiles are ignored; if none remain valid, the store is cleared so
// the server falls back to its built-in realistic flight generator.
func (s *TLSFlightStore) Set(in []TLSFlightProfile) {
	if s == nil {
		return
	}
	var clean []TLSFlightProfile
	for _, p := range in {
		if norm, ok := normalizeFlightProfile(p); ok {
			clean = append(clean, norm)
		}
	}
	if len(clean) == 0 {
		s.profiles.Store(nil)
		return
	}
	s.profiles.Store(&clean)
}

// Count returns the number of active sampled flight profiles.
func (s *TLSFlightStore) Count() int {
	if s == nil {
		return 0
	}
	ptr := s.profiles.Load()
	if ptr == nil {
		return 0
	}
	return len(*ptr)
}

// Pick returns one sampled TLSFlightProfile using a lock-free round-robin/jittered selector.
func (s *TLSFlightStore) Pick() (TLSFlightProfile, bool) {
	if s == nil {
		return TLSFlightProfile{}, false
	}
	ptr := s.profiles.Load()
	if ptr == nil || len(*ptr) == 0 {
		return TLSFlightProfile{}, false
	}
	list := *ptr
	idx := int(s.rr.Add(1)-1) % len(list)
	return list[idx], true
}

func isValidTLS13Cipher(suite uint16) bool {
	switch suite {
	case tlsCipherAES128GCM, tlsCipherAES256GCM, tlsCipherChaCha20Poly1305:
		return true
	default:
		return false
	}
}

// normalizeFlightProfile ensures a real server's sampled record sizes always
// preserve 1-RTT Segment 1 delivery (ServerHello + CCS + first AppData >= 32B
// within 1360B) while faithfully matching the real site's cipher suite and
// encrypted flight volume.
func normalizeFlightProfile(p TLSFlightProfile) (TLSFlightProfile, bool) {
	if !isValidTLS13Cipher(p.CipherSuite) || len(p.RecordSizes) == 0 {
		return TLSFlightProfile{}, false
	}
	raw := make([]int, 0, len(p.RecordSizes))
	for _, sz := range p.RecordSizes {
		if sz > 0 {
			raw = append(raw, sz)
		}
	}
	if len(raw) == 0 {
		return TLSFlightProfile{}, false
	}

	// Ensure the first ApplicationData record can hold serverTag (>= 36B) and
	// still fit alongside ServerHello + CCS in Segment 1 (<= maxSampledFirstAppRecord).
	if raw[0] < minSampledFirstAppRecord {
		if len(raw) > 1 && raw[0]+raw[1] <= maxSampledFirstAppRecord {
			raw[0] += raw[1]
			raw = append(raw[:1], raw[2:]...)
		} else {
			deficit := minSampledFirstAppRecord - raw[0]
			raw[0] = minSampledFirstAppRecord
			if len(raw) > 1 && raw[1] > deficit+32 {
				raw[1] -= deficit
			}
		}
	}

	out := make([]int, 0, len(raw)+2)
	total := 0
	for i, sz := range raw {
		limit := maxSampledTrailAppRecord
		if i == 0 {
			limit = maxSampledFirstAppRecord
		}
		rem := sz
		for rem > 0 && len(out) < maxSampledAppRecords && total < maxSampledTotalAppBytes {
			chunk := rem
			if chunk > limit {
				chunk = limit
			}
			if total+chunk > maxSampledTotalAppBytes {
				chunk = maxSampledTotalAppBytes - total
			}
			if len(out) == 0 && chunk < minSampledFirstAppRecord {
				chunk = minSampledFirstAppRecord
			}
			out = append(out, chunk)
			total += chunk
			rem -= chunk
			limit = maxSampledTrailAppRecord
		}
	}
	if len(out) == 0 || out[0] < AuthTagLen {
		return TLSFlightProfile{}, false
	}
	return TLSFlightProfile{
		CipherSuite: p.CipherSuite,
		HasCCS:      p.HasCCS,
		RecordSizes: out,
	}, true
}

// ProbeSiteTLS performs up to count real TLS 1.3 ClientHello handshakes against
// addr (host:port) and records the exact wire-level ServerHello cipher suite,
// ChangeCipherSpec presence, and encrypted ApplicationData record lengths.
func ProbeSiteTLS(ctx context.Context, addr, sni string, alpn []string, count int) ([]TLSFlightProfile, error) {
	dialer := &net.Dialer{Timeout: 2500 * time.Millisecond}
	return probeSiteTLSWithDialer(ctx, dialer.DialContext, addr, sni, alpn, count)
}

func probeSiteTLSWithDialer(
	ctx context.Context,
	dial func(ctx context.Context, network, addr string) (net.Conn, error),
	addr, sni string,
	alpn []string,
	count int,
) ([]TLSFlightProfile, error) {
	if count <= 0 {
		count = 3
	}
	if count > 5 {
		count = 5
	}
	if sni == "" {
		if host, _, err := net.SplitHostPort(addr); err == nil {
			if _, ipErr := netip.ParseAddr(host); ipErr != nil {
				sni = host
			}
		}
	}
	if len(alpn) == 0 {
		alpn = []string{"h2", "http/1.1"}
	}

	var results []TLSFlightProfile
	var lastErr error
	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		p, err := probeSingleTLSFlight(ctx, dial, addr, sni, alpn)
		if err != nil {
			lastErr = err
			continue
		}
		if norm, ok := normalizeFlightProfile(p); ok {
			results = append(results, norm)
		}
	}
	if len(results) == 0 {
		if lastErr == nil {
			lastErr = errors.New("no valid TLS 1.3 ServerHello flight observed")
		}
		return nil, fmt.Errorf("probe TLS site %s: %w", addr, lastErr)
	}
	return results, nil
}

func probeSingleTLSFlight(
	ctx context.Context,
	dial func(ctx context.Context, network, addr string) (net.Conn, error),
	addr, sni string,
	alpn []string,
) (TLSFlightProfile, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return TLSFlightProfile{}, err
	}
	var clientRandom, sessionID, pub [32]byte
	if _, err := io.ReadFull(rand.Reader, clientRandom[:]); err != nil {
		return TLSFlightProfile{}, err
	}
	if _, err := io.ReadFull(rand.Reader, sessionID[:]); err != nil {
		return TLSFlightProfile{}, err
	}
	copy(pub[:], priv.PublicKey().Bytes())

	ch := buildClientHelloRecord(clientRandom, sessionID, pub, TLSOptions{
		Enabled:     true,
		SNI:         sni,
		ALPN:        alpn,
		Fingerprint: "chrome",
	})

	sampleCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	conn, err := dial(sampleCtx, "tcp", addr)
	if err != nil {
		return TLSFlightProfile{}, err
	}
	defer conn.Close()

	if dl, ok := sampleCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(ch); err != nil {
		return TLSFlightProfile{}, err
	}

	var prof TLSFlightProfile
	gotSH := false
	var hdr [5]byte
	for len(prof.RecordSizes) < maxSampledAppRecords {
		if gotSH && len(prof.RecordSizes) > 0 {
			// Once ServerHello + first encrypted record arrive, use a short idle
			// deadline to collect any remaining flight records without blocking.
			_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		}
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			if gotSH && len(prof.RecordSizes) > 0 {
				break
			}
			return TLSFlightProfile{}, err
		}
		recType := hdr[0]
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen == 0 || recLen > 16384+256 {
			return TLSFlightProfile{}, ErrInvalidTLSRecord
		}
		body := make([]byte, recLen)
		if _, err := io.ReadFull(conn, body); err != nil {
			if gotSH && len(prof.RecordSizes) > 0 {
				break
			}
			return TLSFlightProfile{}, err
		}

		switch recType {
		case TLSRecordHandshake:
			if gotSH {
				continue
			}
			suite, isTLS13, err := parseRealServerHelloCipher(body)
			if err != nil || !isTLS13 {
				return TLSFlightProfile{}, ErrInvalidTLSRecord
			}
			prof.CipherSuite = suite
			gotSH = true
		case TLSRecordChangeCipherSpec:
			prof.HasCCS = true
		case TLSRecordAppData:
			if !gotSH {
				return TLSFlightProfile{}, ErrInvalidTLSRecord
			}
			prof.RecordSizes = append(prof.RecordSizes, recLen)
		default:
			// Alert (0x15) or unexpected record: stop probing this connection.
			if gotSH && len(prof.RecordSizes) > 0 {
				return prof, nil
			}
			return TLSFlightProfile{}, ErrInvalidTLSRecord
		}
	}

	if !gotSH || len(prof.RecordSizes) == 0 {
		return TLSFlightProfile{}, ErrInvalidTLSRecord
	}
	return prof, nil
}

// helloRetryRequestRandom is RFC 8446 Section 4.1.3 SHA-256("HelloRetryRequest").
var helloRetryRequestRandom = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

func parseRealServerHelloCipher(payload []byte) (suite uint16, isTLS13 bool, err error) {
	if len(payload) < 4+2+32+1 || payload[0] != TLSHandshakeServerHello {
		return 0, false, ErrInvalidTLSRecord
	}
	hsLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	if 4+hsLen > len(payload) {
		return 0, false, ErrInvalidTLSRecord
	}
	body := payload[4 : 4+hsLen]
	if len(body) < 2+32+1 {
		return 0, false, ErrInvalidTLSRecord
	}
	var rnd [32]byte
	copy(rnd[:], body[2:34])
	if rnd == helloRetryRequestRandom {
		return 0, false, ErrInvalidTLSRecord
	}
	off := 34
	sidLen := int(body[off])
	off++
	if off+sidLen+3+2 > len(body) {
		return 0, false, ErrInvalidTLSRecord
	}
	off += sidLen
	suite = binary.BigEndian.Uint16(body[off : off+2])
	off += 3 // cipher_suite (2B) + compression (1B)
	extLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if off+extLen > len(body) {
		return 0, false, ErrInvalidTLSRecord
	}
	exts := body[off : off+extLen]
	for len(exts) >= 4 {
		et := binary.BigEndian.Uint16(exts[0:2])
		el := int(binary.BigEndian.Uint16(exts[2:4]))
		exts = exts[4:]
		if el > len(exts) {
			return 0, false, ErrInvalidTLSRecord
		}
		eb := exts[:el]
		exts = exts[el:]
		if et == tlsExtSupportedVersions && len(eb) == 2 && binary.BigEndian.Uint16(eb) == TLSVersion13 {
			isTLS13 = true
		}
	}
	return suite, isTLS13, nil
}
