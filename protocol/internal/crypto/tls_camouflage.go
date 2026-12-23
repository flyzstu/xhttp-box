//go:build linux && (with_kcp_over_tcp || with_udpx)

// Adapted from filefox/kcp-over-tcp v1.0.0 (AGPL-3.0), 2026-12-16. Local imports and build constraints.
package crypto

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/hkdf"
)

const (
	TLSRecordChangeCipherSpec byte = 0x14
	TLSRecordHandshake        byte = 0x16
	TLSRecordAppData          byte = 0x17

	TLSHandshakeClientHello byte = 0x01
	TLSHandshakeServerHello byte = 0x02

	TLSVersion10 uint16 = 0x0301
	TLSVersion12 uint16 = 0x0303
	TLSVersion13 uint16 = 0x0304

	tlsExtServerName           uint16 = 0x0000
	tlsExtStatusRequest        uint16 = 0x0005
	tlsExtSupportedGroups      uint16 = 0x000a
	tlsExtECPointFormats       uint16 = 0x000b
	tlsExtSignatureAlgorithms  uint16 = 0x000d
	tlsExtALPN                 uint16 = 0x0010
	tlsExtSCT                  uint16 = 0x0012
	tlsExtPadding              uint16 = 0x0015
	tlsExtExtendedMasterSecret uint16 = 0x0017
	tlsExtCompressCertificate  uint16 = 0x001b
	tlsExtSessionTicket        uint16 = 0x0023
	tlsExtSupportedVersions    uint16 = 0x002b
	tlsExtPSKKeyExchangeModes  uint16 = 0x002d
	tlsExtKeyShare             uint16 = 0x0033
	tlsExtALPS                 uint16 = 0x4469 // legacy ALPS codepoint (17513)
	tlsExtALPSNew              uint16 = 0x44cd // Chrome 133+ / 155 application_settings_new (17613)
	tlsExtTrustAnchors         uint16 = 0xca34 // draft-ietf-tls-trust-anchor-ids (Chrome 155)
	tlsExtEncryptedClientHello uint16 = 0xfe0d // GREASE ECH (BoringSSL)
	tlsExtRenegotiationInfo    uint16 = 0xff01

	tlsGroupX25519         uint16 = 0x001d
	tlsGroupSecp256r1      uint16 = 0x0017
	tlsGroupSecp384r1      uint16 = 0x0018
	tlsGroupX25519MLKEM768 uint16 = 0x11ec

	tlsSigMLDSA44 uint16 = 0x0904
	tlsSigMLDSA65 uint16 = 0x0905
	tlsSigMLDSA87 uint16 = 0x0906

	tlsCipherAES128GCM        uint16 = 0x1301
	tlsCipherAES256GCM        uint16 = 0x1302
	tlsCipherChaCha20Poly1305 uint16 = 0x1303

	tlsClientAuthDomain = "kcp-tcp-v1-tls-cauth"
	tlsServerAuthDomain = "kcp-tcp-v1-tls-sauth"
	tlsKeyDeriveInfo    = "kcp-tcp-v1-tls-keys"
)

// RFC 8701 GREASE values used by Chrome/Safari ClientHello fingerprints.
var greaseValues = [...]uint16{
	0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
	0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa,
}

var (
	ErrInvalidTLSRecord = errors.New("invalid TLS record")
	ErrSNINotAllowed    = errors.New("TLS SNI not in server allowlist")
)

type TLSOptions struct {
	Enabled     bool
	SNI         string
	ServerNames []string
	ALPN        []string
	Fingerprint string          // chrome, firefox, safari
	Flights     *TLSFlightStore // optional sampled real-site ServerHello flight profiles
}

type TLSClientHandshake struct {
	psk         []byte
	isnC        uint32
	isnS        uint32
	sni         string
	priv        *ecdh.PrivateKey
	clientPub   [PubKeyLen]byte
	clientNonce [NonceLen]byte
	clientTag   [AuthTagLen]byte
}

func randomGreasePair() (uint16, uint16) {
	var b [2]byte
	_, _ = rand.Read(b[:])
	g1 := greaseValues[int(b[0])%len(greaseValues)]
	idx2 := int(b[1]) % len(greaseValues)
	if greaseValues[idx2] == g1 {
		idx2 = (idx2 + 1) % len(greaseValues)
	}
	return g1, greaseValues[idx2]
}

func computeTLSClientTag(psk []byte, isnC, isnS uint32, clientPub, clientNonce []byte, sni string) [AuthTagLen]byte {
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte(tlsClientAuthDomain))
	var isns [8]byte
	binary.BigEndian.PutUint32(isns[0:4], isnC)
	binary.BigEndian.PutUint32(isns[4:8], isnS)
	mac.Write(isns[:])
	mac.Write(clientPub)
	mac.Write(clientNonce)
	mac.Write([]byte(strings.ToLower(sni)))
	var out [AuthTagLen]byte
	mac.Sum(out[:0])
	return out
}

func computeTLSServerTag(psk []byte, isnC, isnS uint32, clientPub, clientNonce, serverPub, serverNonce []byte, sni string) [AuthTagLen]byte {
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte(tlsServerAuthDomain))
	var isns [8]byte
	binary.BigEndian.PutUint32(isns[0:4], isnC)
	binary.BigEndian.PutUint32(isns[4:8], isnS)
	mac.Write(isns[:])
	mac.Write(clientPub)
	mac.Write(clientNonce)
	mac.Write(serverPub)
	mac.Write(serverNonce)
	mac.Write([]byte(strings.ToLower(sni)))
	var out [AuthTagLen]byte
	mac.Sum(out[:0])
	return out
}

func deriveTLSKeyMaterial(sharedSecret, psk, clientNonce, serverNonce []byte) (
	keyC2S [32]byte, ivC2S [12]byte, hpC2S [32]byte,
	keyS2C [32]byte, ivS2C [12]byte, hpS2C [32]byte,
	err error,
) {
	ikm := make([]byte, 0, len(sharedSecret)+len(psk))
	ikm = append(ikm, sharedSecret...)
	ikm = append(ikm, psk...)

	salt := make([]byte, 0, len(clientNonce)+len(serverNonce))
	salt = append(salt, clientNonce...)
	salt = append(salt, serverNonce...)

	r := hkdf.New(sha256.New, ikm, salt, []byte(tlsKeyDeriveInfo))
	var raw [152]byte // (32+12+32)*2
	if _, err = io.ReadFull(r, raw[:]); err != nil {
		return keyC2S, ivC2S, hpC2S, keyS2C, ivS2C, hpS2C, fmt.Errorf("tls hkdf read: %w", err)
	}
	copy(keyC2S[:], raw[0:32])
	copy(ivC2S[:], raw[32:44])
	copy(hpC2S[:], raw[44:76])
	copy(keyS2C[:], raw[76:108])
	copy(ivS2C[:], raw[108:120])
	copy(hpS2C[:], raw[120:152])
	return keyC2S, ivC2S, hpC2S, keyS2C, ivS2C, hpS2C, nil
}

func appendU16(dst []byte, v uint16) []byte {
	return append(dst, byte(v>>8), byte(v))
}

func appendTLSExt(dst []byte, extType uint16, body []byte) []byte {
	dst = appendU16(dst, extType)
	dst = appendU16(dst, uint16(len(body)))
	return append(dst, body...)
}

func buildSNIExtBody(sni string) []byte {
	// server_name_list: [2B listLen][1B host_name=0][2B nameLen][name]
	nameLen := len(sni)
	body := make([]byte, 0, 5+nameLen)
	body = appendU16(body, uint16(3+nameLen))
	body = append(body, 0x00)
	body = appendU16(body, uint16(nameLen))
	body = append(body, sni...)
	return body
}

func buildALPNExtBody(alpn []string) []byte {
	var list []byte
	for _, p := range alpn {
		if len(p) == 0 || len(p) > 255 {
			continue
		}
		list = append(list, byte(len(p)))
		list = append(list, p...)
	}
	body := make([]byte, 0, 2+len(list))
	body = appendU16(body, uint16(len(list)))
	return append(body, list...)
}

// chrome155TrustAnchorIDs mirrors the Chrome Root Store trust_anchor_ids snapshot
// advertised by Google Chrome 155.0.8059.40 (refraction-networking/utls HelloChrome_155,
// adopted as default by XTLS/Xray-core in #7135).
var chrome155TrustAnchorIDs = [...][]byte{
	{0x82, 0xdf, 0x13, 0x02, 0x01},
	{0x82, 0xdf, 0x13, 0x02, 0x06},
	{0x82, 0xdf, 0x13, 0x02, 0x0d},
	{0x82, 0xdf, 0x13, 0x02, 0x0e},
	{0x82, 0xdf, 0x13, 0x02, 0x0f},
	{0x82, 0xdf, 0x13, 0x02, 0x12},
	{0x82, 0xdf, 0x13, 0x02, 0x13},
	{0x82, 0xdf, 0x13, 0x02, 0x14},
	{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07},
	{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x08},
	{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09},
	{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a},
	{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b},
	{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c},
	{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0d},
	{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12},
	{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x13},
	{0xd6, 0x79, 0x09, 0x01},
	{0xd6, 0x79, 0x09, 0x04},
	{0xd6, 0x79, 0x09, 0x05},
	{0xd6, 0x79, 0x09, 0x06},
	{0xd6, 0x79, 0x09, 0x07},
	{0xd6, 0x79, 0x09, 0x08},
	{0xd6, 0x79, 0x09, 0x0a},
	{0xd6, 0x79, 0x09, 0x0b},
	{0xd6, 0x79, 0x09, 0x0c},
	{0xd6, 0x79, 0x09, 0x0d},
	{0xd6, 0x79, 0x09, 0x0f},
}

var greaseECHPayloadLens = [...]int{144, 176, 208, 240} // BoringSSL {128,160,192,224}+16

func buildTrustAnchorsExtBody() []byte {
	listLen := 0
	for _, id := range chrome155TrustAnchorIDs {
		listLen += 1 + len(id)
	}
	body := make([]byte, 0, 2+listLen)
	body = appendU16(body, uint16(listLen))
	for _, id := range chrome155TrustAnchorIDs {
		body = append(body, byte(len(id)))
		body = append(body, id...)
	}
	return body
}

// buildGREASEECHExtBody emits a BoringSSL-style GREASE encrypted_client_hello
// (0xfe0d) outer extension matching uTLS BoringGREASEECH().
func buildGREASEECHExtBody() []byte {
	var rnd [2]byte
	_, _ = rand.Read(rnd[:])
	payloadLen := greaseECHPayloadLens[int(rnd[0])%len(greaseECHPayloadLens)]
	configID := rnd[1]
	body := make([]byte, 0, 1+2+2+1+2+32+2+payloadLen)
	body = append(body, 0x00)      // type = outer
	body = appendU16(body, 0x0001) // KDF: HKDF-SHA256
	body = appendU16(body, 0x0001) // AEAD: AES-128-GCM
	body = append(body, configID)  // random config_id
	body = appendU16(body, 32)     // encapsulated key length
	encStart := len(body)
	body = append(body, make([]byte, 32)...)
	_, _ = rand.Read(body[encStart:])
	body = appendU16(body, uint16(payloadLen))
	payStart := len(body)
	body = append(body, make([]byte, payloadLen)...)
	_, _ = rand.Read(body[payStart:])
	return body
}

// buildX25519MLKEM768Share builds a 1216-byte hybrid key share:
// valid 1184B ML-KEM-768 encapsulation key || independent 32B X25519 public key.
func buildX25519MLKEM768Share() []byte {
	share := make([]byte, 0, 1184+32)
	if dk, err := mlkem.GenerateKey768(); err == nil {
		share = append(share, dk.EncapsulationKey().Bytes()...)
	} else {
		var tmp [1184]byte
		_, _ = rand.Read(tmp[:])
		share = append(share, tmp[:]...)
	}
	if priv, err := ecdh.X25519().GenerateKey(rand.Reader); err == nil {
		share = append(share, priv.PublicKey().Bytes()...)
	} else {
		var tmp [32]byte
		_, _ = rand.Read(tmp[:])
		share = append(share, tmp[:]...)
	}
	return share
}

func randomGreaseValues() (gCipher, gExt1, gExt2, gGroup, gVer, gSig uint16) {
	var b [6]byte
	_, _ = rand.Read(b[:])
	pick := func(v byte) uint16 { return greaseValues[int(v)%len(greaseValues)] }
	gCipher = pick(b[0])
	gExt1 = pick(b[1])
	gExt2 = pick(b[2])
	if gExt2 == gExt1 {
		gExt2 = greaseValues[(int(b[2])+1)%len(greaseValues)]
	}
	gGroup = pick(b[3])
	gVer = pick(b[4])
	gSig = pick(b[5])
	return gCipher, gExt1, gExt2, gGroup, gVer, gSig
}

func buildClientHelloRecord(clientRandom [32]byte, sessionID [32]byte, clientPub [32]byte, opts TLSOptions) []byte {
	fp := strings.ToLower(opts.Fingerprint)
	if fp == "" {
		fp = "chrome"
	}
	sni := opts.SNI
	if sni == "" {
		sni = "www.microsoft.com"
	}
	alpn := opts.ALPN
	if len(alpn) == 0 {
		alpn = []string{"h2", "http/1.1"}
	}

	gCipher, gExt1, gExt2, gGroup, gVer, gSig := randomGreaseValues()
	useGrease := fp == "chrome" || fp == "safari"

	var suites []uint16
	switch fp {
	case "firefox":
		suites = []uint16{
			tlsCipherAES128GCM, tlsCipherChaCha20Poly1305, tlsCipherAES256GCM,
			0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc013, 0xc014,
		}
	case "safari":
		suites = []uint16{
			gCipher, tlsCipherAES128GCM, tlsCipherAES256GCM, tlsCipherChaCha20Poly1305,
			0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8,
		}
	default: // chrome (HelloChrome_155 / Xray hellochrome_155)
		suites = []uint16{
			gCipher, tlsCipherAES128GCM, tlsCipherAES256GCM, tlsCipherChaCha20Poly1305,
			0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
			0x009c, 0x009d, 0x002f, 0x0035,
		}
	}

	type extItem struct {
		typ  uint16
		body []byte
	}
	var midExts []extItem
	addMid := func(typ uint16, body []byte) {
		midExts = append(midExts, extItem{typ: typ, body: body})
	}

	addMid(tlsExtServerName, buildSNIExtBody(sni))
	addMid(tlsExtExtendedMasterSecret, nil)
	addMid(tlsExtRenegotiationInfo, []byte{0x00})

	// supported_groups
	var groups []uint16
	switch fp {
	case "chrome":
		groups = []uint16{gGroup, tlsGroupX25519MLKEM768, tlsGroupX25519, tlsGroupSecp256r1, tlsGroupSecp384r1}
	case "safari":
		groups = []uint16{gGroup, tlsGroupX25519, tlsGroupSecp256r1, tlsGroupSecp384r1}
	default:
		groups = []uint16{tlsGroupX25519, tlsGroupSecp256r1, tlsGroupSecp384r1}
	}
	grpBody := make([]byte, 0, 2+len(groups)*2)
	grpBody = appendU16(grpBody, uint16(len(groups)*2))
	for _, g := range groups {
		grpBody = appendU16(grpBody, g)
	}
	addMid(tlsExtSupportedGroups, grpBody)

	// ec_point_formats
	addMid(tlsExtECPointFormats, []byte{0x01, 0x00})
	// session_ticket
	addMid(tlsExtSessionTicket, nil)
	// alpn
	if alpnBody := buildALPNExtBody(alpn); len(alpnBody) > 2 {
		addMid(tlsExtALPN, alpnBody)
	}
	// status_request (OCSP)
	addMid(tlsExtStatusRequest, []byte{0x01, 0x00, 0x00, 0x00, 0x00})
	// signature_algorithms
	var sigAlgs []uint16
	if fp == "chrome" {
		sigAlgs = []uint16{
			gSig, tlsSigMLDSA44, tlsSigMLDSA65, tlsSigMLDSA87,
			0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
		}
	} else {
		sigAlgs = []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601}
	}
	sigBody := make([]byte, 0, 2+len(sigAlgs)*2)
	sigBody = appendU16(sigBody, uint16(len(sigAlgs)*2))
	for _, sa := range sigAlgs {
		sigBody = appendU16(sigBody, sa)
	}
	addMid(tlsExtSignatureAlgorithms, sigBody)
	// Chrome 155 extensions: SCT, Brotli compress_certificate, ALPS new (0x44cd),
	// Chrome Root Store trust_anchors (0xca34), and BoringGREASEECH (0xfe0d).
	if fp == "chrome" {
		addMid(tlsExtSCT, nil)
		addMid(tlsExtCompressCertificate, []byte{0x02, 0x00, 0x02}) // brotli (2)
		// Per Xray-core #7539, Chrome omits ALPS when outer ALPN is solely "http/1.1".
		if !(len(alpn) == 1 && alpn[0] == "http/1.1") {
			addMid(tlsExtALPSNew, []byte{0x00, 0x03, 0x02, 'h', '2'})
		}
		addMid(tlsExtTrustAnchors, buildTrustAnchorsExtBody())
		addMid(tlsExtEncryptedClientHello, buildGREASEECHExtBody())
	}
	// psk_key_exchange_modes (psk_dhe_ke = 1)
	addMid(tlsExtPSKKeyExchangeModes, []byte{0x01, 0x01})
	// supported_versions (TLS 1.3 + TLS 1.2)
	var svBody []byte
	if fp == "chrome" {
		svBody = []byte{0x06, byte(gVer >> 8), byte(gVer), 0x03, 0x04, 0x03, 0x03}
	} else {
		svBody = []byte{0x04, 0x03, 0x04, 0x03, 0x03}
	}
	addMid(tlsExtSupportedVersions, svBody)

	// key_share (embeds our real ephemeral X25519 public key; Chrome 155 also includes X25519MLKEM768)
	var ksEntries []byte
	if useGrease {
		ksEntries = appendU16(ksEntries, gGroup)
		ksEntries = appendU16(ksEntries, 1)
		ksEntries = append(ksEntries, 0x00)
	}
	if fp == "chrome" {
		hybridShare := buildX25519MLKEM768Share()
		ksEntries = appendU16(ksEntries, tlsGroupX25519MLKEM768)
		ksEntries = appendU16(ksEntries, uint16(len(hybridShare)))
		ksEntries = append(ksEntries, hybridShare...)
	}
	ksEntries = appendU16(ksEntries, tlsGroupX25519)
	ksEntries = appendU16(ksEntries, PubKeyLen)
	ksEntries = append(ksEntries, clientPub[:]...)
	ksBody := make([]byte, 0, 2+len(ksEntries))
	ksBody = appendU16(ksBody, uint16(len(ksEntries)))
	ksBody = append(ksBody, ksEntries...)
	addMid(tlsExtKeyShare, ksBody)

	// Chrome 106+ randomly permutes ClientHello extensions per handshake (GREASE stays pinned).
	if fp == "chrome" && len(midExts) > 1 {
		var rnd [32]byte
		_, _ = rand.Read(rnd[:])
		for i := len(midExts) - 1; i > 0; i-- {
			j := int(rnd[i%len(rnd)]) % (i + 1)
			midExts[i], midExts[j] = midExts[j], midExts[i]
		}
	}

	var exts []byte
	if useGrease {
		exts = appendTLSExt(exts, gExt1, nil)
	}
	for _, it := range midExts {
		exts = appendTLSExt(exts, it.typ, it.body)
	}
	if useGrease {
		exts = appendTLSExt(exts, gExt2, []byte{0x00})
	}

	// Build ClientHello handshake body
	chBody := make([]byte, 0, 2+32+1+32+2+len(suites)*2+2+2+len(exts))
	chBody = appendU16(chBody, TLSVersion12)
	chBody = append(chBody, clientRandom[:]...)
	chBody = append(chBody, 32)
	chBody = append(chBody, sessionID[:]...)
	chBody = appendU16(chBody, uint16(len(suites)*2))
	for _, cs := range suites {
		chBody = appendU16(chBody, cs)
	}
	chBody = append(chBody, 0x01, 0x00) // compression methods: null
	chBody = appendU16(chBody, uint16(len(exts)))
	chBody = append(chBody, exts...)

	// Wrap in Handshake header (4B) + TLS Record header (5B, version 0x0301)
	hsLen := 4 + len(chBody)
	record := make([]byte, 0, 5+hsLen)
	record = append(record, TLSRecordHandshake, byte(TLSVersion10>>8), byte(TLSVersion10&0xFF))
	record = appendU16(record, uint16(hsLen))
	record = append(record, TLSHandshakeClientHello, byte(len(chBody)>>16), byte(len(chBody)>>8), byte(len(chBody)))
	record = append(record, chBody...)
	return record
}

type parsedClientHello struct {
	sni         string
	clientNonce [NonceLen]byte
	sessionID   [AuthTagLen]byte
	clientPub   [PubKeyLen]byte
}

func parseClientHelloRecord(raw []byte) (*parsedClientHello, error) {
	if len(raw) < 5+4+2+32+1 {
		return nil, ErrInvalidTLSRecord
	}
	if raw[0] != TLSRecordHandshake {
		return nil, ErrInvalidTLSRecord
	}
	recVer := binary.BigEndian.Uint16(raw[1:3])
	if recVer != TLSVersion10 && recVer != TLSVersion12 {
		return nil, ErrInvalidTLSRecord
	}
	recLen := int(binary.BigEndian.Uint16(raw[3:5]))
	if recLen < 4 || 5+recLen > len(raw) {
		return nil, ErrInvalidTLSRecord
	}

	hs := raw[5 : 5+recLen]
	if hs[0] != TLSHandshakeClientHello {
		return nil, ErrInvalidTLSRecord
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if 4+hsLen > len(hs) {
		return nil, ErrInvalidTLSRecord
	}
	body := hs[4 : 4+hsLen]
	if len(body) < 2+32+1 {
		return nil, ErrInvalidTLSRecord
	}

	off := 2 // skip legacy_version
	out := &parsedClientHello{}
	copy(out.clientNonce[:], body[off:off+NonceLen])
	off += 32

	sidLen := int(body[off])
	off++
	if sidLen != AuthTagLen || off+sidLen+2 > len(body) {
		return nil, ErrInvalidTLSRecord
	}
	copy(out.sessionID[:], body[off:off+sidLen])
	off += sidLen

	csLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if csLen == 0 || csLen%2 != 0 || off+csLen+1 > len(body) {
		return nil, ErrInvalidTLSRecord
	}
	off += csLen

	compLen := int(body[off])
	off++
	if off+compLen+2 > len(body) {
		return nil, ErrInvalidTLSRecord
	}
	off += compLen

	extTotalLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if off+extTotalLen > len(body) {
		return nil, ErrInvalidTLSRecord
	}
	exts := body[off : off+extTotalLen]

	foundKeyShare := false
	for len(exts) >= 4 {
		extType := binary.BigEndian.Uint16(exts[0:2])
		extLen := int(binary.BigEndian.Uint16(exts[2:4]))
		exts = exts[4:]
		if extLen > len(exts) {
			return nil, ErrInvalidTLSRecord
		}
		extBody := exts[:extLen]
		exts = exts[extLen:]

		switch extType {
		case tlsExtServerName:
			if len(extBody) >= 5 {
				listLen := int(binary.BigEndian.Uint16(extBody[0:2]))
				if 2+listLen <= len(extBody) && extBody[2] == 0x00 {
					nameLen := int(binary.BigEndian.Uint16(extBody[3:5]))
					if 5+nameLen <= len(extBody) {
						out.sni = string(extBody[5 : 5+nameLen])
					}
				}
			}
		case tlsExtKeyShare:
			if len(extBody) < 2 {
				continue
			}
			ksLen := int(binary.BigEndian.Uint16(extBody[0:2]))
			if 2+ksLen > len(extBody) {
				return nil, ErrInvalidTLSRecord
			}
			ks := extBody[2 : 2+ksLen]
			for len(ks) >= 4 {
				grp := binary.BigEndian.Uint16(ks[0:2])
				klen := int(binary.BigEndian.Uint16(ks[2:4]))
				ks = ks[4:]
				if klen > len(ks) {
					return nil, ErrInvalidTLSRecord
				}
				if grp == tlsGroupX25519 && klen == PubKeyLen {
					copy(out.clientPub[:], ks[:klen])
					foundKeyShare = true
				}
				ks = ks[klen:]
			}
		}
	}
	if !foundKeyShare {
		return nil, ErrInvalidTLSRecord
	}
	return out, nil
}

func buildServerHelloFlight(serverRandom [32]byte, echoedSessionID [32]byte, serverPub [32]byte, serverTag [32]byte, cipherName string, profile *TLSFlightProfile) []byte {
	selectedCipher := tlsCipherAES256GCM
	switch cipherName {
	case "aes-128-gcm":
		selectedCipher = tlsCipherAES128GCM
	case "chacha20-poly1305":
		selectedCipher = tlsCipherChaCha20Poly1305
	}
	hasCCS := true
	var recSizes []int
	if profile != nil && isValidTLS13Cipher(profile.CipherSuite) && len(profile.RecordSizes) > 0 && profile.RecordSizes[0] >= AuthTagLen {
		selectedCipher = profile.CipherSuite
		hasCCS = profile.HasCCS
		recSizes = profile.RecordSizes
	}

	var exts []byte
	exts = appendTLSExt(exts, tlsExtSupportedVersions, []byte{0x03, 0x04})
	ksBody := make([]byte, 0, 4+PubKeyLen)
	ksBody = appendU16(ksBody, tlsGroupX25519)
	ksBody = appendU16(ksBody, PubKeyLen)
	ksBody = append(ksBody, serverPub[:]...)
	exts = appendTLSExt(exts, tlsExtKeyShare, ksBody)

	shBody := make([]byte, 0, 2+32+1+32+2+1+2+len(exts))
	shBody = appendU16(shBody, TLSVersion12)
	shBody = append(shBody, serverRandom[:]...)
	shBody = append(shBody, 32)
	shBody = append(shBody, echoedSessionID[:]...)
	shBody = appendU16(shBody, selectedCipher)
	shBody = append(shBody, 0x00) // compression: null
	shBody = appendU16(shBody, uint16(len(exts)))
	shBody = append(shBody, exts...)

	if len(recSizes) == 0 {
		// Built-in realistic fallback: ServerHello + CCS + a single encrypted
		// ApplicationData record carrying ServerTag + randomized padding, sized
		// to fit inside one TCP segment for immediate 1-RTT authentication.
		var padLenByte [1]byte
		_, _ = rand.Read(padLenByte[:])
		padLen := 32 + int(padLenByte[0]%64)
		recSizes = []int{AuthTagLen + padLen}
	}

	hsLen := 4 + len(shBody)
	totalCap := 5 + hsLen
	if hasCCS {
		totalCap += 6
	}
	for _, sz := range recSizes {
		totalCap += 5 + sz
	}
	out := make([]byte, 0, totalCap)

	// Record 1: ServerHello
	out = append(out, TLSRecordHandshake, 0x03, 0x03)
	out = appendU16(out, uint16(hsLen))
	out = append(out, TLSHandshakeServerHello, byte(len(shBody)>>16), byte(len(shBody)>>8), byte(len(shBody)))
	out = append(out, shBody...)

	// Record 2: ChangeCipherSpec (RFC 8446 middlebox compatibility)
	if hasCCS {
		out = append(out, TLSRecordChangeCipherSpec, 0x03, 0x03, 0x00, 0x01, 0x01)
	}

	// Encrypted handshake records (first carries serverTag in [:32] for 1-RTT auth).
	for i, sz := range recSizes {
		out = append(out, TLSRecordAppData, 0x03, 0x03)
		out = appendU16(out, uint16(sz))
		start := len(out)
		out = append(out, make([]byte, sz)...)
		if i == 0 {
			copy(out[start:start+AuthTagLen], serverTag[:])
			if sz > AuthTagLen {
				_, _ = rand.Read(out[start+AuthTagLen:])
			}
		} else {
			_, _ = rand.Read(out[start:])
		}
	}
	return out
}

// SplitTLSRecordsForTCP packs complete TLS records from flight into TCP-sized segments (<=maxSeg)
// so Segment 1 contains complete ServerHello+CCS+AppData(serverTag) for instant 1-RTT auth.
func SplitTLSRecordsForTCP(flight []byte, maxSeg int) [][]byte {
	if maxSeg <= 0 || len(flight) <= maxSeg {
		return [][]byte{flight}
	}
	var segs [][]byte
	cur := flight
	for len(cur) > 0 {
		if len(cur) <= maxSeg {
			segs = append(segs, cur)
			break
		}
		// Accumulate whole TLS records that fit in maxSeg.
		take := 0
		for take+5 <= len(cur) {
			recLen := int(binary.BigEndian.Uint16(cur[take+3 : take+5]))
			next := take + 5 + recLen
			if next > len(cur) {
				break
			}
			if next > maxSeg {
				break
			}
			take = next
		}
		if take == 0 {
			take = maxSeg
		}
		segs = append(segs, cur[:take])
		cur = cur[take:]
	}
	return segs
}

type parsedServerHelloFlight struct {
	serverNonce [NonceLen]byte
	sessionID   [AuthTagLen]byte
	serverPub   [PubKeyLen]byte
	serverTag   [AuthTagLen]byte
}

func parseServerHelloFlight(raw []byte) (*parsedServerHelloFlight, error) {
	out := &parsedServerHelloFlight{}
	cur := raw
	gotSH := false
	gotApp := false

	for len(cur) >= 5 {
		recType := cur[0]
		recLen := int(binary.BigEndian.Uint16(cur[3:5]))
		if 5+recLen > len(cur) {
			return nil, ErrInvalidTLSRecord
		}
		payload := cur[5 : 5+recLen]
		cur = cur[5+recLen:]

		switch recType {
		case TLSRecordHandshake:
			if len(payload) < 4+2+32+1 || payload[0] != TLSHandshakeServerHello {
				return nil, ErrInvalidTLSRecord
			}
			hsLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
			if 4+hsLen > len(payload) {
				return nil, ErrInvalidTLSRecord
			}
			body := payload[4 : 4+hsLen]
			if len(body) < 2+NonceLen+1 {
				return nil, ErrInvalidTLSRecord
			}
			off := 2
			copy(out.serverNonce[:], body[off:off+NonceLen])
			off += 32
			sidLen := int(body[off])
			off++
			if sidLen != AuthTagLen || off+sidLen+3+2 > len(body) {
				return nil, ErrInvalidTLSRecord
			}
			copy(out.sessionID[:], body[off:off+sidLen])
			off += sidLen
			off += 3 // cipher_suite (2B) + compression (1B)
			extLenTotal := int(binary.BigEndian.Uint16(body[off : off+2]))
			off += 2
			if off+extLenTotal > len(body) {
				return nil, ErrInvalidTLSRecord
			}
			exts := body[off : off+extLenTotal]
			foundKeyShare := false
			for len(exts) >= 4 {
				et := binary.BigEndian.Uint16(exts[0:2])
				el := int(binary.BigEndian.Uint16(exts[2:4]))
				exts = exts[4:]
				if el > len(exts) {
					return nil, ErrInvalidTLSRecord
				}
				eb := exts[:el]
				exts = exts[el:]
				if et == tlsExtKeyShare && len(eb) == 4+PubKeyLen {
					grp := binary.BigEndian.Uint16(eb[0:2])
					kl := int(binary.BigEndian.Uint16(eb[2:4]))
					if grp == tlsGroupX25519 && kl == PubKeyLen {
						copy(out.serverPub[:], eb[4:4+PubKeyLen])
						foundKeyShare = true
					}
				}
			}
			if !foundKeyShare {
				return nil, ErrInvalidTLSRecord
			}
			gotSH = true

		case TLSRecordChangeCipherSpec:
			// Expected middlebox-compat record; ignore content.

		case TLSRecordAppData:
			if len(payload) < AuthTagLen {
				return nil, ErrInvalidTLSRecord
			}
			// First ApplicationData record carries serverTag; subsequent records mimic cert chain.
			if !gotApp {
				copy(out.serverTag[:], payload[:AuthTagLen])
				gotApp = true
			}
		}
	}

	if !gotSH || !gotApp {
		return nil, ErrInvalidTLSRecord
	}
	return out, nil
}

// NewTLSClientHandshake builds a realistic TLS 1.3 ClientHello carrying ephemeral X25519
// in key_share, ClientNonce in Random, and HMAC-SHA256 ClientTag in 32-byte SessionID.
func NewTLSClientHandshake(psk []byte, isnC, isnS uint32, opts TLSOptions) (*TLSClientHandshake, []byte, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("x25519 keygen: %w", err)
	}
	sni := opts.SNI
	if sni == "" {
		sni = "www.microsoft.com"
	}

	h := &TLSClientHandshake{
		psk:  append([]byte(nil), psk...),
		isnC: isnC,
		isnS: isnS,
		sni:  sni,
		priv: priv,
	}
	copy(h.clientPub[:], priv.PublicKey().Bytes())

	var clientRandom [32]byte
	if _, err := io.ReadFull(rand.Reader, clientRandom[:]); err != nil {
		return nil, nil, fmt.Errorf("random rand: %w", err)
	}
	copy(h.clientNonce[:], clientRandom[:NonceLen])
	h.clientTag = computeTLSClientTag(h.psk, isnC, isnS, h.clientPub[:], h.clientNonce[:], sni)

	record := buildClientHelloRecord(clientRandom, h.clientTag, h.clientPub, opts)
	return h, record, nil
}

// Complete verifies the ServerHello+CCS+AppData response and returns a TLS-record-framed SessionCipher.
func (h *TLSClientHandshake) Complete(serverFlight []byte, cipherName string) (*SessionCipher, error) {
	parsed, err := parseServerHelloFlight(serverFlight)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(parsed.sessionID[:], h.clientTag[:]) {
		return nil, ErrAuthFailed
	}
	wantTag := computeTLSServerTag(h.psk, h.isnC, h.isnS, h.clientPub[:], h.clientNonce[:], parsed.serverPub[:], parsed.serverNonce[:], h.sni)
	if !hmac.Equal(parsed.serverTag[:], wantTag[:]) {
		return nil, ErrAuthFailed
	}

	serverPub, err := ecdh.X25519().NewPublicKey(parsed.serverPub[:])
	if err != nil {
		return nil, fmt.Errorf("parse server x25519 pub: %w", err)
	}
	shared, err := h.priv.ECDH(serverPub)
	if err != nil {
		return nil, fmt.Errorf("x25519 ecdh: %w", err)
	}

	keyC2S, ivC2S, hpC2S, keyS2C, ivS2C, hpS2C, err := deriveTLSKeyMaterial(shared, h.psk, h.clientNonce[:], parsed.serverNonce[:])
	if err != nil {
		return nil, err
	}
	return NewTLSSessionCipher(cipherName, keyC2S, ivC2S, hpC2S, keyS2C, ivS2C, hpS2C)
}

func sniAllowed(sni string, allowlist []string) bool {
	if len(allowlist) == 0 {
		return true
	}
	for _, allowed := range allowlist {
		if strings.EqualFold(strings.TrimSpace(allowed), sni) {
			return true
		}
	}
	return false
}

// ServerHandleTLSClientHello authenticates a camouflaged TLS 1.3 ClientHello, checks
// optional SNI allowlist (like Xray REALITY serverNames), and returns a TLS 1.3
// ServerHello+CCS+AppData flight together with the server-side TLS-framed SessionCipher.
func ServerHandleTLSClientHello(psk []byte, isnC, isnS uint32, clientHello []byte, cipherName string, opts TLSOptions) ([]byte, *SessionCipher, error) {
	parsed, err := parseClientHelloRecord(clientHello)
	if err != nil {
		return nil, nil, err
	}
	if !sniAllowed(parsed.sni, opts.ServerNames) {
		return nil, nil, ErrSNINotAllowed
	}

	wantTag := computeTLSClientTag(psk, isnC, isnS, parsed.clientPub[:], parsed.clientNonce[:], parsed.sni)
	if !hmac.Equal(parsed.sessionID[:], wantTag[:]) {
		return nil, nil, ErrAuthFailed
	}

	clientPub, err := ecdh.X25519().NewPublicKey(parsed.clientPub[:])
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

	var serverRandom [32]byte
	if _, err := io.ReadFull(rand.Reader, serverRandom[:]); err != nil {
		return nil, nil, fmt.Errorf("server random: %w", err)
	}
	var serverNonce [NonceLen]byte
	copy(serverNonce[:], serverRandom[:NonceLen])

	var serverPub [PubKeyLen]byte
	copy(serverPub[:], priv.PublicKey().Bytes())

	keyC2S, ivC2S, hpC2S, keyS2C, ivS2C, hpS2C, err := deriveTLSKeyMaterial(shared, psk, parsed.clientNonce[:], serverNonce[:])
	if err != nil {
		return nil, nil, err
	}
	// Server TX uses s2c, Server RX uses c2s.
	sessCipher, err := NewTLSSessionCipher(cipherName, keyS2C, ivS2C, hpS2C, keyC2S, ivC2S, hpC2S)
	if err != nil {
		return nil, nil, err
	}

	serverTag := computeTLSServerTag(psk, isnC, isnS, parsed.clientPub[:], parsed.clientNonce[:], serverPub[:], serverNonce[:], parsed.sni)
	var prof *TLSFlightProfile
	if opts.Flights != nil {
		if p, ok := opts.Flights.Pick(); ok {
			prof = &p
		}
	}
	flight := buildServerHelloFlight(serverRandom, parsed.sessionID, serverPub, serverTag, cipherName, prof)
	return flight, sessCipher, nil
}
