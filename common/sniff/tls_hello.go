package sniff

import (
	"bytes"
	"io"
)

// Lightweight TLS ClientHello parsing: extracts the SNI without running a
// crypto/tls handshake. The fast path is only taken when the input is
// certainly parsed exactly like crypto/tls parses it - same accept/reject
// decision and the same ServerName. Every other input reports
// helloUncertain and the caller falls back to the complete crypto/tls
// parser, which stays the authority on acceptance.

type helloOutcome int

const (
	helloComplete  helloOutcome = iota // a full ClientHello was parsed
	helloNeedMore                      // the input is a valid prefix of a ClientHello
	helloUncertain                     // consult the full crypto/tls parser
)

const (
	maxHelloRecordLen    = 18432 // crypto/tls rejects larger records (record overflow)
	maxHelloHandshakeLen = 65535 // realistic ClientHello bound; larger defers to crypto/tls
)

// ClientHello extension types whose content crypto/tls validates. Everything
// else (GREASE, padding, session tickets, unknown types) is ignored by
// crypto/tls and needs no mirroring here. The accepted shapes were
// calibrated against crypto/tls itself (see the differential tests).
const (
	extensionServerName              = 0x0000
	extensionStatusRequest           = 0x0005
	extensionSupportedCurves         = 0x000a
	extensionECPointFormats          = 0x000b
	extensionSignatureAlgorithms     = 0x000d
	extensionALPN                    = 0x0010
	extensionSCT                     = 0x0012
	extensionExtendedMasterSecret    = 0x0017
	extensionPreSharedKey            = 0x0029
	extensionEarlyData               = 0x002a
	extensionSupportedVersions       = 0x002b
	extensionCookie                  = 0x002c
	extensionPSKModes                = 0x002d
	extensionSignatureAlgorithmsCert = 0x0032
	extensionKeyShare                = 0x0033
	extensionEncryptedClientHello    = 0xfe0d
	// extensionRenegotiationInfo is declared in quic_blacklist.go
)

// parseClientHelloSNI reads ClientHello records from reader and returns the
// SNI host name. capture accumulates every consumed byte so the caller can
// replay them into the full parser after helloUncertain.
func parseClientHelloSNI(reader io.Reader, capture *bytes.Buffer) (sni string, outcome helloOutcome) {
	t := io.TeeReader(reader, capture)
	var handshake bytes.Buffer
	for {
		var header [5]byte
		if _, err := io.ReadFull(t, header[:]); err != nil {
			return "", helloNeedMore // truncated record header
		}
		recordVersion := int(header[1])<<8 | int(header[2])
		if header[0] != 0x16 || recordVersion < 0x0301 || recordVersion > 0x0303 {
			return "", helloUncertain // not a plain TLS 1.x handshake record
		}
		recordLen := int(header[3])<<8 | int(header[4])
		if recordLen == 0 || recordLen > maxHelloRecordLen {
			return "", helloUncertain
		}
		record := make([]byte, recordLen)
		if _, err := io.ReadFull(t, record); err != nil {
			return "", helloNeedMore // truncated record body
		}
		handshake.Write(record)
		if handshake.Len() < 4 {
			continue
		}
		msg := handshake.Bytes()
		msgLen := int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])
		if msgLen > maxHelloHandshakeLen {
			return "", helloUncertain
		}
		if msgLen+4 <= handshake.Len() {
			return parseClientHelloBody(msg[:msgLen+4])
		}
	}
}

// parseClientHelloBody walks one complete handshake message with the same
// strictness as the crypto/tls ClientHello parser. Structural doubts defer to
// helloUncertain instead of deciding.
func parseClientHelloBody(msg []byte) (string, helloOutcome) {
	if msg[0] != 0x01 {
		return "", helloUncertain // not a ClientHello handshake message
	}
	body := msg[4:]
	if len(body) < 2+32+1 {
		return "", helloUncertain // structurally short
	}
	legacyVersion := int(body[0])<<8 | int(body[1])
	if legacyVersion < 0x0301 || legacyVersion > 0x0303 {
		return "", helloUncertain
	}
	b := body[2+32:] // skip legacy_version and random
	sessionIDLen := int(b[0])
	b = b[1:]
	if sessionIDLen > 32 || len(b) < sessionIDLen {
		return "", helloUncertain
	}
	b = b[sessionIDLen:]
	if len(b) < 2 {
		return "", helloUncertain
	}
	cipherSuitesLen := int(b[0])<<8 | int(b[1])
	b = b[2:]
	if cipherSuitesLen == 0 || cipherSuitesLen%2 != 0 || len(b) < cipherSuitesLen {
		return "", helloUncertain
	}
	b = b[cipherSuitesLen:]
	if len(b) < 1 {
		return "", helloUncertain
	}
	compressionMethodsLen := int(b[0])
	b = b[1:]
	if compressionMethodsLen == 0 || len(b) < compressionMethodsLen {
		return "", helloUncertain
	}
	b = b[compressionMethodsLen:]
	if len(b) < 2 {
		return "", helloUncertain // extensions section required by the fast path
	}
	extensionsLen := int(b[0])<<8 | int(b[1])
	b = b[2:]
	if extensionsLen != len(b) {
		// trailing data inside the message: not mirrored, fall back
		return "", helloUncertain
	}
	extensions := b
	var sni string
	sniSeen := false
	var seenTypes [32]uint16
	seenCount := 0
	for len(extensions) > 0 {
		if len(extensions) < 4 {
			return "", helloUncertain
		}
		extensionType := uint16(extensions[0])<<8 | uint16(extensions[1])
		extensionLen := int(extensions[2])<<8 | int(extensions[3])
		extensions = extensions[4:]
		if len(extensions) < extensionLen {
			return "", helloUncertain
		}
		if seenCount == len(seenTypes) {
			return "", helloUncertain
		}
		for i := range seenCount {
			if seenTypes[i] == extensionType {
				// crypto/tls rejects duplicate extensions
				return "", helloUncertain
			}
		}
		seenTypes[seenCount] = extensionType
		seenCount++
		data := extensions[:extensionLen]
		extensions = extensions[extensionLen:]
		if extensionType == extensionServerName {
			if sniSeen {
				return "", helloUncertain
			}
			name, ok := parseServerNameExtension(data)
			if !ok {
				return "", helloUncertain
			}
			sni, sniSeen = name, true
		} else if !extensionAcceptable(extensionType, data) {
			return "", helloUncertain
		}
	}
	return sni, helloComplete
}

// extensionAcceptable mirrors crypto/tls' structural acceptance of a
// ClientHello extension. False means "not proven acceptable": the hello goes
// to the full parser, which reproduces the baseline behavior exactly. The
// mirrors may be stricter than crypto/tls (uncertain is always safe) but must
// never be looser.
func extensionAcceptable(extensionType uint16, extension []byte) bool {
	switch extensionType {
	case extensionEncryptedClientHello, extensionPreSharedKey:
		// crypto/tls processes these beyond the wire structure (ECH retry
		// policy, PSK binders); never fast-path them.
		return false
	case extensionSupportedCurves, extensionSignatureAlgorithms, extensionSignatureAlgorithmsCert:
		// uint16 length + at least one 16 bit entry, consumed exactly
		if len(extension) < 4 {
			return false
		}
		listLen := int(extension[0])<<8 | int(extension[1])
		return listLen == len(extension)-2 && listLen >= 2 && listLen%2 == 0
	case extensionSupportedVersions:
		// uint8 length + even entries, non-empty
		if len(extension) < 3 {
			return false
		}
		listLen := int(extension[0])
		return listLen == len(extension)-1 && listLen >= 2 && listLen%2 == 0
	case extensionECPointFormats:
		return byteListOK(extension, 1)
	case extensionPSKModes, extensionRenegotiationInfo:
		return byteListOK(extension, 0)
	case extensionALPN:
		return alpnOK(extension)
	case extensionKeyShare:
		return keyShareOK(extension)
	case extensionStatusRequest:
		return statusRequestOK(extension)
	case extensionSCT, extensionExtendedMasterSecret, extensionEarlyData:
		return len(extension) == 0
	case extensionCookie:
		// uint16 length + non-empty cookie, consumed exactly
		if len(extension) < 3 {
			return false
		}
		return int(extension[0])<<8|int(extension[1]) == len(extension)-2
	default:
		// crypto/tls ignores the content of unknown extension types
		return true
	}
}

func byteListOK(extension []byte, minLen int) bool {
	if len(extension) < 1 {
		return false
	}
	listLen := int(extension[0])
	return listLen == len(extension)-1 && listLen >= minLen
}

func alpnOK(extension []byte) bool {
	if len(extension) < 2 {
		return false
	}
	listLen := int(extension[0])<<8 | int(extension[1])
	b := extension[2:]
	if listLen != len(b) {
		return false
	}
	for len(b) > 0 {
		nameLen := int(b[0])
		if nameLen == 0 || nameLen > len(b)-1 {
			return false
		}
		b = b[1+nameLen:]
	}
	return true
}

func keyShareOK(extension []byte) bool {
	if len(extension) < 2 {
		return false
	}
	listLen := int(extension[0])<<8 | int(extension[1])
	b := extension[2:]
	if listLen != len(b) {
		return false
	}
	for len(b) > 0 {
		if len(b) < 4 {
			return false
		}
		keyLen := int(b[2])<<8 | int(b[3])
		if keyLen > len(b)-4 {
			return false
		}
		b = b[4+keyLen:]
	}
	return true
}

func statusRequestOK(extension []byte) bool {
	// CertificateStatusRequest: status_type(1), responder_id_list and
	// request_extensions, each uint16 length prefixed and consumed exactly.
	if len(extension) < 5 {
		return false
	}
	b := extension[1:]
	listLen := int(b[0])<<8 | int(b[1])
	b = b[2:]
	if listLen > len(b) {
		return false
	}
	if !entriesOK(b[:listLen], 2) {
		return false
	}
	b = b[listLen:]
	if len(b) < 2 {
		return false
	}
	extLen := int(b[0])<<8 | int(b[1])
	b = b[2:]
	return extLen == len(b) && entriesOK(b, 4)
}

// entriesOK consumes a list of uint16 length prefixed entries of at least
// headerLen bytes each.
func entriesOK(list []byte, headerLen int) bool {
	for len(list) > 0 {
		if len(list) < 2 {
			return false
		}
		entryLen := int(list[0])<<8 | int(list[1])
		if entryLen < headerLen-2 || entryLen > len(list)-2 {
			return false
		}
		list = list[2+entryLen:]
	}
	return true
}

// parseServerNameExtension extracts the single host_name entry of a
// server_name extension. Anything else defers to the full parser.
func parseServerNameExtension(data []byte) (string, bool) {
	if len(data) < 2 {
		return "", false
	}
	listLen := int(data[0])<<8 | int(data[1])
	if listLen == 0 || listLen != len(data)-2 {
		return "", false
	}
	list := data[2:]
	var name string
	nameSeen := false
	for len(list) > 0 {
		if len(list) < 3 {
			return "", false
		}
		nameType := list[0]
		nameLen := int(list[1])<<8 | int(list[2])
		list = list[3:]
		if nameLen == 0 || len(list) < nameLen {
			return "", false
		}
		if nameType != 0 {
			// crypto/tls rejects unknown name types
			return "", false
		}
		if nameSeen {
			return "", false
		}
		if list[nameLen-1] == '.' {
			// crypto/tls rejects SNI names with a trailing dot (RFC 6066)
			return "", false
		}
		name, nameSeen = string(list[:nameLen]), true
		list = list[nameLen:]
	}
	if !nameSeen {
		return "", false
	}
	return name, true
}
