//go:build linux && (with_kcp_over_tcp || with_udpx)

// Adapted from filefox/kcp-over-tcp v1.0.0 (AGPL-3.0), 2026-12-16. Local imports and build constraints.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"

	"github.com/sagernet/sing-box/protocol/internal/packet"

	"golang.org/x/crypto/chacha20poly1305"
)

var (
	ErrCounterExhausted = errors.New("aead tx counter exhausted")
	ErrReplay           = errors.New("replayed or stale packet counter")
	ErrInvalidDataFrame = errors.New("invalid encrypted data frame")
	ErrDstTooSmall      = errors.New("destination buffer too small")
)

type SessionCipher struct {
	tlsMode bool

	txMu      sync.Mutex
	txAEAD    cipher.AEAD
	txHP      cipher.Block // AES-256 block for QUIC-style counter header protection in TLS mode
	txIV      [12]byte
	txNonce   [12]byte
	txAAD     [13]byte
	txMask    [16]byte
	txCounter uint64

	rxMu     sync.Mutex
	rxAEAD   cipher.AEAD
	rxHP     cipher.Block
	rxIV     [12]byte
	rxNonce  [12]byte
	rxAAD    [13]byte
	rxMask   [16]byte
	rxWindow ReplayWindow
}

func makeAEAD(cipherName string, key [32]byte) (cipher.AEAD, error) {
	switch cipherName {
	case "aes-256-gcm":
		blk, err := aes.NewCipher(key[:])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(blk)
	case "chacha20-poly1305":
		return chacha20poly1305.New(key[:])
	default:
		return nil, fmt.Errorf("unsupported cipher %q", cipherName)
	}
}

func NewSessionCipher(cipherName string, txKey [32]byte, txIV [12]byte, rxKey [32]byte, rxIV [12]byte) (*SessionCipher, error) {
	txAEAD, err := makeAEAD(cipherName, txKey)
	if err != nil {
		return nil, err
	}
	rxAEAD, err := makeAEAD(cipherName, rxKey)
	if err != nil {
		return nil, err
	}
	return &SessionCipher{
		txAEAD: txAEAD,
		txIV:   txIV,
		rxAEAD: rxAEAD,
		rxIV:   rxIV,
	}, nil
}

// NewTLSSessionCipher creates a SessionCipher that wraps every packet in a standard
// TLS 1.3 Application Data record (0x17 0x03 0x03 <len>) and masks the 8-byte counter
// using AES-256 header protection keyed by per-direction HP keys over the 16-byte AEAD tag.
func NewTLSSessionCipher(cipherName string, txKey [32]byte, txIV [12]byte, txHPKey [32]byte, rxKey [32]byte, rxIV [12]byte, rxHPKey [32]byte) (*SessionCipher, error) {
	sc, err := NewSessionCipher(cipherName, txKey, txIV, rxKey, rxIV)
	if err != nil {
		return nil, err
	}
	txHP, err := aes.NewCipher(txHPKey[:])
	if err != nil {
		return nil, err
	}
	rxHP, err := aes.NewCipher(rxHPKey[:])
	if err != nil {
		return nil, err
	}
	sc.tlsMode = true
	sc.txHP = txHP
	sc.rxHP = rxHP
	return sc, nil
}

func (s *SessionCipher) IsTLSMode() bool { return s.tlsMode }

func (s *SessionCipher) MaxPlaintextLen() int {
	if s.tlsMode {
		return packet.MaxTLSPlaintextLen
	}
	return packet.MaxPlaintextLen
}

func fillNonce(dst *[12]byte, iv *[12]byte, counter uint64) {
	*dst = *iv
	dst[4] ^= byte(counter >> 56)
	dst[5] ^= byte(counter >> 48)
	dst[6] ^= byte(counter >> 40)
	dst[7] ^= byte(counter >> 32)
	dst[8] ^= byte(counter >> 24)
	dst[9] ^= byte(counter >> 16)
	dst[10] ^= byte(counter >> 8)
	dst[11] ^= byte(counter)
}

// SealInto encrypts plaintext directly into dst with zero heap allocations.
// Native mode: [0x03][8B Counter][Ciphertext][16B Tag]
// TLS mode:    [0x17 0x03 0x03 2B-Len][8B HP-Masked Counter][Ciphertext][16B Tag]
func (s *SessionCipher) SealInto(dst []byte, plaintext []byte) (int, error) {
	if s.tlsMode {
		return s.sealTLSInto(dst, plaintext)
	}
	needed := packet.AEADHeaderLen + len(plaintext) + packet.AEADTagLen
	if len(dst) < needed {
		return 0, ErrDstTooSmall
	}

	s.txMu.Lock()
	if s.txCounter == math.MaxUint64 {
		s.txMu.Unlock()
		return 0, ErrCounterExhausted
	}
	s.txCounter++
	counter := s.txCounter
	dst[0] = FrameData
	binary.BigEndian.PutUint64(dst[1:9], counter)
	fillNonce(&s.txNonce, &s.txIV, counter)
	s.txAEAD.Seal(dst[9:9], s.txNonce[:], plaintext, dst[:9])
	s.txMu.Unlock()
	return needed, nil
}

func (s *SessionCipher) sealTLSInto(dst []byte, plaintext []byte) (int, error) {
	recordPayloadLen := 8 + len(plaintext) + packet.AEADTagLen
	needed := packet.TLSRecordHeaderLen + recordPayloadLen
	if len(dst) < needed || recordPayloadLen > 0xFFFF {
		return 0, ErrDstTooSmall
	}

	s.txMu.Lock()
	if s.txCounter == math.MaxUint64 {
		s.txMu.Unlock()
		return 0, ErrCounterExhausted
	}
	s.txCounter++
	counter := s.txCounter

	// Write 5-byte TLS 1.3 Application Data record header.
	dst[0] = TLSRecordAppData
	dst[1] = 0x03
	dst[2] = 0x03
	binary.BigEndian.PutUint16(dst[3:5], uint16(recordPayloadLen))

	// AAD = 5B TLS record header || 8B unmasked counter.
	copy(s.txAAD[0:5], dst[0:5])
	binary.BigEndian.PutUint64(s.txAAD[5:13], counter)

	fillNonce(&s.txNonce, &s.txIV, counter)
	s.txAEAD.Seal(dst[13:13], s.txNonce[:], plaintext, s.txAAD[:])

	// QUIC-style header protection: derive 8B counter mask from AES-256(hpKey, AEADTag).
	s.txHP.Encrypt(s.txMask[:], dst[needed-packet.AEADTagLen:needed])
	for i := range 8 {
		dst[5+i] = s.txAAD[5+i] ^ s.txMask[i]
	}
	s.txMu.Unlock()
	return needed, nil
}

// OpenInto checks anti-replay, verifies AEAD, decrypts directly into dst, and
// commits the counter to the replay window only on authentication success.
func (s *SessionCipher) OpenInto(dst []byte, framePayload []byte) ([]byte, error) {
	if s.tlsMode {
		return s.openTLSInto(dst, framePayload)
	}
	if len(framePayload) < packet.AEADHeaderLen+packet.AEADTagLen || framePayload[0] != FrameData {
		return nil, ErrInvalidDataFrame
	}
	plainLen := len(framePayload) - packet.AEADHeaderLen - packet.AEADTagLen
	if cap(dst) < plainLen {
		return nil, ErrDstTooSmall
	}

	counter := binary.BigEndian.Uint64(framePayload[1:9])
	s.rxMu.Lock()
	if !s.rxWindow.Check(counter) {
		s.rxMu.Unlock()
		return nil, ErrReplay
	}
	fillNonce(&s.rxNonce, &s.rxIV, counter)
	plain, err := s.rxAEAD.Open(dst[:0], s.rxNonce[:], framePayload[9:], framePayload[:9])
	if err != nil {
		s.rxMu.Unlock()
		return nil, err
	}
	s.rxWindow.Accept(counter)
	s.rxMu.Unlock()
	return plain, nil
}

func (s *SessionCipher) openTLSInto(dst []byte, framePayload []byte) ([]byte, error) {
	minLen := packet.TLSDataHeaderLen + packet.AEADTagLen // 29B
	if len(framePayload) < minLen {
		return nil, ErrInvalidDataFrame
	}
	if framePayload[0] != TLSRecordAppData || framePayload[1] != 0x03 || framePayload[2] != 0x03 {
		return nil, ErrInvalidDataFrame
	}
	recLen := int(binary.BigEndian.Uint16(framePayload[3:5]))
	if recLen != len(framePayload)-packet.TLSRecordHeaderLen {
		return nil, ErrInvalidDataFrame
	}
	plainLen := len(framePayload) - minLen
	if cap(dst) < plainLen {
		return nil, ErrDstTooSmall
	}

	s.rxMu.Lock()
	// Unmask counter using AES-256(rxHPKey, AEADTag).
	s.rxHP.Encrypt(s.rxMask[:], framePayload[len(framePayload)-packet.AEADTagLen:])
	copy(s.rxAAD[0:5], framePayload[0:5])
	for i := range 8 {
		s.rxAAD[5+i] = framePayload[5+i] ^ s.rxMask[i]
	}
	counter := binary.BigEndian.Uint64(s.rxAAD[5:13])

	if !s.rxWindow.Check(counter) {
		s.rxMu.Unlock()
		return nil, ErrReplay
	}
	fillNonce(&s.rxNonce, &s.rxIV, counter)
	plain, err := s.rxAEAD.Open(dst[:0], s.rxNonce[:], framePayload[13:], s.rxAAD[:])
	if err != nil {
		s.rxMu.Unlock()
		return nil, err
	}
	s.rxWindow.Accept(counter)
	s.rxMu.Unlock()
	return plain, nil
}
