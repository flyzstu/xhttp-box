//go:build with_udpx

package wire

import (
	"encoding/binary"

	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
)

const (
	VersionM2        = 3
	TypeData    Type = 0x10
	TypeParity  Type = 0x11
	TypeAbandon Type = 0x12
	ShardSize        = HeaderSize + 11 + 1152
)

type (
	Member  contract.Shard
	Abandon struct {
		Group uint64
		Used  byte
	}
)

func ValidTier(k, r byte) bool {
	return k == 8 && r == 1 || k == 6 && r == 2 || k == 4 && r == 2 || k == 3 && r == 3
}

func (m *Member) frameType() Type {
	if m.Index < m.K {
		return TypeData
	}
	return TypeParity
}

func (m *Member) encode(b []byte) {
	binary.BigEndian.PutUint64(b, m.Group)
	b[8], b[9], b[10] = m.Index, m.K, m.R
	copy(b[11:], m.Data[:])
}
func (a *Abandon) frameType() Type { return TypeAbandon }
func (a *Abandon) encode(b []byte) { binary.BigEndian.PutUint64(b, a.Group); b[8] = a.Used }
func decodeExtension(t Type, b []byte) (Body, error) {
	if t == TypeAbandon && len(b) == 9 {
		a := &Abandon{binary.BigEndian.Uint64(b), b[8]}
		_, err := bodySize(a)
		return a, err
	}
	if len(b) != 1163 {
		return nil, ErrLength
	}
	m := &Member{Group: binary.BigEndian.Uint64(b), Index: b[8], K: b[9], R: b[10]}
	if m.frameType() != t {
		return nil, ErrMalformed
	}
	copy(m.Data[:], b[11:])
	_, err := bodySize(m)
	return m, err
}
func StreamBytes(b *StreamBody) []byte { p := make([]byte, 13+len(b.Data)); b.encode(p); return p }
func ParseStream(b []byte) (*StreamBody, error) {
	v, e := decodeStream(b)
	if e != nil {
		return nil, e
	}
	return v.(*StreamBody), nil
}
