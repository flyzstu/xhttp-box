//go:build with_udpx

package session

import (
	"encoding/binary"
	"time"

	"github.com/sagernet/sing-box/protocol/udpx/internal/contract"
	"github.com/sagernet/sing-box/protocol/udpx/internal/wire"

	"github.com/klauspost/reedsolomon"
)

type encoder struct {
	k, r       byte
	group      uint64
	data       [][]byte
	staged     *contract.Shard
	rs         reedsolomon.Encoder
	rsK, rsR   byte
}

var _ contract.FECEncoder = (*encoder)(nil)

func (e *encoder) Prepare(g uint64, b []byte) (contract.Shard, error) {
	if !wire.ValidTier(e.k, e.r) || g == 0 || e.group != 0 && e.group != g || e.staged != nil || len(b) > 1150 {
		return contract.Shard{}, wire.ErrMalformed
	}
	if _, err := wire.ParseStream(b); err != nil {
		return contract.Shard{}, err
	}
	e.group = g
	m := contract.Shard{Group: g, K: e.k, R: e.r, Index: byte(len(e.data))}
	binary.BigEndian.PutUint16(m.Data[:], uint16(len(b)))
	copy(m.Data[2:], b)
	e.staged = &m
	return m, nil
}
func (e *encoder) Cancel() { e.staged = nil }
func (e *encoder) Abandon() (uint64, byte, bool) {
	g, n := e.group, len(e.data)
	e.group = 0
	for i := range e.data {
		e.data[i] = nil
	}
	e.data = e.data[:0]
	e.Cancel()
	return g, byte(n), n > 0
}

func (e *encoder) Commit() ([]contract.Shard, error) {
	if e.staged == nil {
		return nil, wire.ErrMalformed
	}
	e.data = append(e.data, e.staged.Data[:])
	e.Cancel()
	if len(e.data) < int(e.k) {
		return nil, nil
	}
	defer e.Abandon()
	if e.rs == nil || e.rsK != e.k || e.rsR != e.r {
		rs, err := reedsolomon.New(int(e.k), int(e.r))
		if err != nil {
			return nil, err
		}
		e.rs, e.rsK, e.rsR = rs, e.k, e.r
	}
	rs := e.rs
	out := make([]contract.Shard, e.r)
	for i := range out {
		out[i] = contract.Shard{Group: e.group, Index: e.k + byte(i), K: e.k, R: e.r}
		e.data = append(e.data, out[i].Data[:])
	}
	return out, rs.Encode(e.data)
}

type group struct {
	k, r           byte
	parts          [][]byte
	count          int
	created, until time.Time
}
type decoder struct {
	high     uint64
	live     map[uint64]*group
	done     [128]uint64
	rs       reedsolomon.Encoder
	rsK, rsR byte
}

var _ contract.FECDecoder = (*decoder)(nil)

func (d *decoder) finish(id uint64) {
	delete(d.live, id)
	d.high = max(d.high, id)
	i := id % 128
	d.done[i] = max(d.done[i], id)
}

func (d *decoder) Abandon(id uint64, n byte) error {
	if id == 0 || n == 0 || n >= 8 {
		return wire.ErrMalformed
	}
	d.finish(id)
	return nil
}

func (d *decoder) Expire(now time.Time) {
	for id, g := range d.live {
		if !now.Before(g.until) || d.high-id >= 128 {
			d.finish(id)
		}
	}
}

func unpack(p []byte) ([]byte, error) {
	if len(p) != 1152 {
		return nil, wire.ErrLength
	}
	end := 2 + int(binary.BigEndian.Uint16(p))
	if end > len(p) {
		return nil, wire.ErrLength
	}
	for _, b := range p[end:] {
		if b != 0 {
			return nil, wire.ErrMalformed
		}
	}
	_, err := wire.ParseStream(p[2:end])
	return p[2:end], err
}

func (d *decoder) Add(now time.Time, rtt time.Duration, m contract.Shard) ([][]byte, error) {
	id := m.Group
	if id == 0 || !wire.ValidTier(m.K, m.R) || m.Index >= m.K+m.R {
		return nil, wire.ErrMalformed
	}
	d.high = max(d.high, id)
	d.Expire(now)
	if d.high-id >= 128 || d.done[id%128] == id {
		return nil, nil
	}
	if d.live == nil {
		d.live = make(map[uint64]*group)
	}
	g := d.live[id]
	if g == nil {
		if len(d.live) >= 32 {
			var oldest uint64
			for i, v := range d.live {
				if oldest == 0 || v.created.Before(d.live[oldest].created) || v.created.Equal(d.live[oldest].created) && i < oldest {
					oldest = i
				}
			}
			d.finish(oldest)
		}
		g = &group{m.K, m.R, make([][]byte, m.K+m.R), 0, now, now.Add(2*rtt + 200*time.Millisecond)}
		d.live[id] = g
	}
	if g.k != m.K || g.r != m.R {
		d.finish(id)
		return nil, wire.ErrMalformed
	}
	if g.parts[m.Index] != nil {
		return nil, nil
	}
	g.parts[m.Index] = m.Data[:]
	g.count++
	if g.count < int(m.K) {
		return nil, nil
	}
	defer d.finish(id)
	var missing []int
	for i, p := range g.parts[:m.K] {
		if p == nil {
			missing = append(missing, i)
		}
	}
	if len(missing) == 0 {
		return nil, nil
	}
	if d.rs == nil || d.rsK != m.K || d.rsR != m.R {
		rs, err := reedsolomon.New(int(m.K), int(m.R))
		if err != nil {
			return nil, err
		}
		d.rs, d.rsK, d.rsR = rs, m.K, m.R
	}
	rs := d.rs
	if err := rs.ReconstructData(g.parts); err != nil {
		return nil, err
	}
	var out [][]byte
	for _, i := range missing {
		b, err := unpack(g.parts[i])
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}
