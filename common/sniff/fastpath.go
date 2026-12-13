package sniff

import (
	"bytes"
	"os"
	"reflect"

	"github.com/sagernet/sing/common/buf"
)

// First-packet classification gates.
//
// A gate proves from the first bytes of the stream that a sniffer cannot
// match, and only then is the sniffer skipped without parsing. A skip is
// exclusively allowed when the real sniffer would return a definitive error
// (never ErrNeedMoreData), so identification, cross-read retry and the error
// aggregate stay identical while failing parsers - notably the crypto/tls
// handshake setup - are not run at all. Sniffers keep their user-defined
// order: gates only remove provable non-matches. Anything a gate cannot prove
// (short heads, custom sniffers) falls back to running the sniffer unchanged.

const gateHeadLen = 256

// streamHead fills dst with the first bytes of the stream described by
// buffers (already consumed input) followed by last (the bytes read from the
// connection so far) and returns the filled slice.
func streamHead(dst []byte, buffers []*buf.Buffer, last []byte) []byte {
	n := 0
	for _, b := range buffers {
		if n == len(dst) {
			break
		}
		n += copy(dst[n:], b.Bytes())
	}
	if n < len(dst) {
		n += copy(dst[n:], last)
	}
	return dst[:n]
}

// snifferSkip reports whether sniffer provably cannot match head (the first
// bytes of the stream) and may be skipped without parsing, together with the
// error the real sniffer would contribute to the error aggregate. Sniffers
// are identified by code pointer; wrapped or custom sniffers are never
// skipped. The contribution is os.ErrInvalid, exactly like the real
// sniffer's own non-match.
func snifferSkip(sniffer StreamSniffer, head []byte) (bool, error) {
	switch reflect.ValueOf(sniffer).Pointer() {
	case reflect.ValueOf(TLSClientHello).Pointer():
		if tlsImpossible(head) {
			return true, os.ErrInvalid
		}
	case reflect.ValueOf(HTTPHost).Pointer():
		if httpImpossible(head) {
			// HTTPHost maps some malformed-input errors to ErrNeedMoreData
			// for the cross-read retry; a provably invalid request can never
			// grow into a valid one, so skipping restores the fail-fast
			// behavior without losing identification.
			return true, os.ErrInvalid
		}
	case reflect.ValueOf(StreamDomainNameQuery).Pointer():
		if dnsStreamImpossible(head) {
			return true, os.ErrInvalid
		}
	case reflect.ValueOf(BitTorrent).Pointer():
		if bitTorrentImpossible(head) {
			return true, os.ErrInvalid
		}
	case reflect.ValueOf(SSH).Pointer():
		if sshImpossible(head) {
			return true, os.ErrInvalid
		}
	case reflect.ValueOf(RDP).Pointer():
		if rdpImpossible(head) {
			return true, os.ErrInvalid
		}
	}
	return false, nil
}

// tlsImpossible mirrors the crypto/tls record framing: the first record must
// be a handshake record (0x16); 0x80 is kept possible for legacy SSLv2-style
// hellos. crypto/tls only decides after reading the full 5-byte record
// header, so shorter heads cannot be rejected yet.
func tlsImpossible(head []byte) bool {
	return len(head) >= 5 && head[0] != 0x16 && head[0] != 0x80
}

// httpImpossible mirrors the HTTP request grammar via httpPrefixState.
func httpImpossible(head []byte) bool {
	return httpPrefixState(head) == httpInvalid
}

// dnsStreamImpossible mirrors the early rejections in StreamDomainNameQuery:
// messages shorter than 12 bytes, responses (QR set), empty question sections
// and non-empty answer/authority sections are rejected before unpacking.
func dnsStreamImpossible(head []byte) bool {
	if len(head) < 2 {
		return false
	}
	length := int(head[0])<<8 | int(head[1])
	if length < 12 {
		return true
	}
	packet := head[2:]
	if len(packet) > 2 && packet[2]&0x80 != 0 {
		return true
	}
	if len(packet) > 5 && packet[4] == 0 && packet[5] == 0 {
		return true
	}
	for i := 6; i < 10; i++ {
		if len(packet) > i && packet[i] != 0 {
			return true
		}
	}
	return false
}

// sshImpossible mirrors the "SSH-" prefix check in SSH.
func sshImpossible(head []byte) bool {
	const sshPrefix = "SSH-"
	n := min(len(head), len(sshPrefix))
	return string(head[:n]) != sshPrefix[:n]
}

// bitTorrentImpossible mirrors the pstrlen and "BitTorrent protocol" header
// check in BitTorrent.
func bitTorrentImpossible(head []byte) bool {
	if len(head) == 0 {
		return false
	}
	if head[0] != 19 {
		return true
	}
	const header = "BitTorrent protocol"
	n := min(len(head)-1, len(header))
	return string(head[1:1+n]) != header[:n]
}

// rdpImpossible mirrors the fixed TPKT/COTP/X.224 RDP negotiation sequence in
// RDP.
func rdpImpossible(head []byte) bool {
	if len(head) > 0 && head[0] != 0x03 {
		return true
	}
	if len(head) > 1 && head[1] != 0x00 {
		return true
	}
	if len(head) > 3 && (int(head[2])<<8|int(head[3])) != 19 {
		return true
	}
	if len(head) > 4 && head[4] != 14 {
		return true
	}
	if len(head) > 5 && head[5] != 0xE0 {
		return true
	}
	if len(head) > 11 && head[11] != 0x01 {
		return true
	}
	if len(head) > 13 && head[13] != 8 {
		return true
	}
	return false
}

type httpState int

const (
	httpIncomplete httpState = iota // may still grow into a valid request
	httpComplete                    // a complete request is present
	httpInvalid                     // cannot grow into a valid request
)

// httpPrefixState classifies a byte prefix of a client HTTP request stream
// the way net/http parses it: terminated lines must already be valid and the
// trailing unterminated fragment may still grow. It is intentionally
// permissive wherever net/http's exact acceptance is not certain - a
// conservative "incomplete" keeps the sniffer running and preserves
// identification.
func httpPrefixState(prefix []byte) httpState {
	requestLineSeen := false
	for len(prefix) > 0 {
		var line []byte
		terminated := false
		if before, after, ok := bytes.Cut(prefix, []byte{'\n'}); ok {
			line, prefix, terminated = before, after, true
			if n := len(line); n > 0 && line[n-1] == '\r' {
				line = line[:n-1]
			}
		} else {
			line, prefix = prefix, nil
		}
		if !requestLineSeen {
			if len(line) == 0 && terminated {
				continue // net/http skips blank lines before the request line
			}
			if !terminated {
				return httpRequestLineTail(line)
			}
			if !httpRequestLineValid(line) {
				return httpInvalid
			}
			requestLineSeen = true
			continue
		}
		if !terminated {
			return httpIncomplete // an unterminated header line can still grow
		}
		if len(line) == 0 {
			return httpComplete // blank line ends the header section
		}
		if line[0] != ' ' && line[0] != '\t' && !bytes.ContainsRune(line, ':') {
			// not a valid header line (no colon) and not a continuation line
			return httpInvalid
		}
	}
	return httpIncomplete
}

// httpRequestLineValid checks a terminated request line. It only rejects what
// net/http certainly rejects: a non-empty token method, a non-empty request
// target without control characters and a version starting with "HTTP/".
func httpRequestLineValid(line []byte) bool {
	method, rest, ok := cutByte(line, ' ')
	if !ok || len(method) == 0 || !httpToken(method) {
		return false
	}
	target, proto, ok := cutByte(rest, ' ')
	if !ok || len(target) == 0 || len(proto) == 0 {
		return false
	}
	if bytes.ContainsFunc(target, isCTL) {
		return false
	}
	return bytes.HasPrefix(proto, []byte("HTTP/"))
}

// httpRequestLineTail checks whether an unterminated request line may still
// grow into a valid one.
func httpRequestLineTail(tail []byte) httpState {
	method, rest, ok := cutByte(tail, ' ')
	if !ok {
		if len(tail) == 0 || httpToken(tail) {
			return httpIncomplete
		}
		return httpInvalid
	}
	if len(method) == 0 || !httpToken(method) {
		return httpInvalid
	}
	target, proto, ok := cutByte(rest, ' ')
	if !ok {
		if !bytes.ContainsFunc(rest, isCTL) {
			return httpIncomplete
		}
		return httpInvalid
	}
	if len(target) == 0 || bytes.ContainsFunc(target, isCTL) {
		return httpInvalid
	}
	if bytes.HasPrefix([]byte("HTTP/"), proto) || bytes.HasPrefix(proto, []byte("HTTP/")) {
		return httpIncomplete
	}
	return httpInvalid
}

// httpToken reports whether b is a valid RFC 7230 token (method name).
func httpToken(b []byte) bool {
	for _, c := range b {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '!' || c == '#' || c == '$' || c == '%' || c == '&' || c == '\'' ||
			c == '*' || c == '+' || c == '-' || c == '.' || c == '^' || c == '_' ||
			c == '`' || c == '|' || c == '~':
		default:
			return false
		}
	}
	return true
}

func isCTL(c rune) bool {
	return c < 0x20 || c == 0x7F
}

func cutByte(b []byte, c byte) (before, after []byte, found bool) {
	if i := bytes.IndexByte(b, c); i >= 0 {
		return b[:i], b[i+1:], true
	}
	return b, nil, false
}
