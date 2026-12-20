//go:build linux && (with_kcp_over_tcp || with_udpx)

// Adapted from filefox/kcp-over-tcp v1.0.0 (AGPL-3.0), 2026-12-16. Local imports and build constraints.
package crypto

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

const (
	FrameClientAuth byte = 0x01
	FrameServerAuth byte = 0x02
	FrameData       byte = 0x03

	PubKeyLen    = 32
	NonceLen     = 16
	AuthTagLen   = 32
	AuthFrameLen = 1 + PubKeyLen + NonceLen + AuthTagLen // 81

	clientAuthDomain = "kcp-tcp-v1-cauth"
	serverAuthDomain = "kcp-tcp-v1-sauth"
	keyDeriveInfo    = "kcp-tcp-v1-keys"
)

var (
	ErrInvalidAuthFrame = errors.New("invalid auth frame")
	ErrAuthFailed       = errors.New("authentication tag mismatch")
)

type ClientHandshake struct {
	psk         []byte
	isnC        uint32
	isnS        uint32
	priv        *ecdh.PrivateKey
	clientPub   [PubKeyLen]byte
	clientNonce [NonceLen]byte
}

func computeClientTag(psk []byte, isnC, isnS uint32, clientPub, clientNonce []byte) [AuthTagLen]byte {
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte(clientAuthDomain))
	var isns [8]byte
	binary.BigEndian.PutUint32(isns[0:4], isnC)
	binary.BigEndian.PutUint32(isns[4:8], isnS)
	mac.Write(isns[:])
	mac.Write(clientPub)
	mac.Write(clientNonce)
	var out [AuthTagLen]byte
	mac.Sum(out[:0])
	return out
}

func computeServerTag(psk []byte, isnC, isnS uint32, clientPub, clientNonce, serverPub, serverNonce []byte) [AuthTagLen]byte {
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte(serverAuthDomain))
	var isns [8]byte
	binary.BigEndian.PutUint32(isns[0:4], isnC)
	binary.BigEndian.PutUint32(isns[4:8], isnS)
	mac.Write(isns[:])
	mac.Write(clientPub)
	mac.Write(clientNonce)
	mac.Write(serverPub)
	mac.Write(serverNonce)
	var out [AuthTagLen]byte
	mac.Sum(out[:0])
	return out
}

func deriveKeyMaterial(sharedSecret, psk, clientNonce, serverNonce []byte) (keyC2S [32]byte, ivC2S [12]byte, keyS2C [32]byte, ivS2C [12]byte, err error) {
	ikm := make([]byte, 0, len(sharedSecret)+len(psk))
	ikm = append(ikm, sharedSecret...)
	ikm = append(ikm, psk...)

	salt := make([]byte, 0, len(clientNonce)+len(serverNonce))
	salt = append(salt, clientNonce...)
	salt = append(salt, serverNonce...)

	r := hkdf.New(sha256.New, ikm, salt, []byte(keyDeriveInfo))
	var raw [88]byte
	if _, err = io.ReadFull(r, raw[:]); err != nil {
		return keyC2S, ivC2S, keyS2C, ivS2C, fmt.Errorf("hkdf read: %w", err)
	}
	copy(keyC2S[:], raw[0:32])
	copy(ivC2S[:], raw[32:44])
	copy(keyS2C[:], raw[44:76])
	copy(ivS2C[:], raw[76:88])
	return keyC2S, ivC2S, keyS2C, ivS2C, nil
}

// NewClientHandshake generates an ephemeral X25519 key pair, 16-byte nonce, and
// returns the 81-byte ClientAuth frame bound to (isnC, isnS).
func NewClientHandshake(psk []byte, isnC, isnS uint32) (*ClientHandshake, []byte, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("x25519 keygen: %w", err)
	}
	h := &ClientHandshake{
		psk:  append([]byte(nil), psk...),
		isnC: isnC,
		isnS: isnS,
		priv: priv,
	}
	copy(h.clientPub[:], priv.PublicKey().Bytes())
	if _, err := io.ReadFull(rand.Reader, h.clientNonce[:]); err != nil {
		return nil, nil, fmt.Errorf("nonce rand: %w", err)
	}

	tag := computeClientTag(h.psk, isnC, isnS, h.clientPub[:], h.clientNonce[:])
	frame := make([]byte, AuthFrameLen)
	frame[0] = FrameClientAuth
	copy(frame[1:33], h.clientPub[:])
	copy(frame[33:49], h.clientNonce[:])
	copy(frame[49:81], tag[:])
	return h, frame, nil
}

// Complete verifies the ServerAuth frame and derives the client-side SessionCipher.
func (h *ClientHandshake) Complete(serverAuth []byte, cipherName string) (*SessionCipher, error) {
	if len(serverAuth) != AuthFrameLen || serverAuth[0] != FrameServerAuth {
		return nil, ErrInvalidAuthFrame
	}
	serverPubBytes := serverAuth[1:33]
	serverNonce := serverAuth[33:49]
	gotTag := serverAuth[49:81]

	wantTag := computeServerTag(h.psk, h.isnC, h.isnS, h.clientPub[:], h.clientNonce[:], serverPubBytes, serverNonce)
	if !hmac.Equal(gotTag, wantTag[:]) {
		return nil, ErrAuthFailed
	}

	serverPub, err := ecdh.X25519().NewPublicKey(serverPubBytes)
	if err != nil {
		return nil, fmt.Errorf("parse server x25519 pub: %w", err)
	}
	shared, err := h.priv.ECDH(serverPub)
	if err != nil {
		return nil, fmt.Errorf("x25519 ecdh: %w", err)
	}

	keyC2S, ivC2S, keyS2C, ivS2C, err := deriveKeyMaterial(shared, h.psk, h.clientNonce[:], serverNonce)
	if err != nil {
		return nil, err
	}
	return NewSessionCipher(cipherName, keyC2S, ivC2S, keyS2C, ivS2C)
}

// ServerHandleClientAuth verifies ClientAuth against (psk, isnC, isnS), generates
// server ephemeral X25519 key + nonce, and returns (ServerAuth frame, server SessionCipher).
func ServerHandleClientAuth(psk []byte, isnC, isnS uint32, clientAuth []byte, cipherName string) ([]byte, *SessionCipher, error) {
	if len(clientAuth) != AuthFrameLen || clientAuth[0] != FrameClientAuth {
		return nil, nil, ErrInvalidAuthFrame
	}
	clientPubBytes := clientAuth[1:33]
	clientNonce := clientAuth[33:49]
	gotTag := clientAuth[49:81]

	wantTag := computeClientTag(psk, isnC, isnS, clientPubBytes, clientNonce)
	if !hmac.Equal(gotTag, wantTag[:]) {
		return nil, nil, ErrAuthFailed
	}

	clientPub, err := ecdh.X25519().NewPublicKey(clientPubBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse client x25519 pub: %w", err)
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("x25519 keygen: %w", err)
	}
	shared, err := priv.ECDH(clientPub)
	if err != nil {
		return nil, nil, fmt.Errorf("x25519 ecdh: %w", err)
	}

	var serverNonce [NonceLen]byte
	if _, err := io.ReadFull(rand.Reader, serverNonce[:]); err != nil {
		return nil, nil, fmt.Errorf("nonce rand: %w", err)
	}
	serverPubBytes := priv.PublicKey().Bytes()

	keyC2S, ivC2S, keyS2C, ivS2C, err := deriveKeyMaterial(shared, psk, clientNonce, serverNonce[:])
	if err != nil {
		return nil, nil, err
	}
	// Server TX uses s2c, Server RX uses c2s.
	sessCipher, err := NewSessionCipher(cipherName, keyS2C, ivS2C, keyC2S, ivC2S)
	if err != nil {
		return nil, nil, err
	}

	tag := computeServerTag(psk, isnC, isnS, clientPubBytes, clientNonce, serverPubBytes, serverNonce[:])
	frame := make([]byte, AuthFrameLen)
	frame[0] = FrameServerAuth
	copy(frame[1:33], serverPubBytes)
	copy(frame[33:49], serverNonce[:])
	copy(frame[49:81], tag[:])
	return frame, sessCipher, nil
}
