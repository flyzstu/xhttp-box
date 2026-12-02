// UDP NAT：tproxy UDP 入站 → shadowsocks PacketConn 中继。
//
// 按 client src 建会话，每 (client, dest) 一条流：ss PacketConn 出隧道 +
// 绑定在原始目的地址上的透明回包 socket（TPROXY 语义要求回包源地址 =
// 原始目的地址，否则客户端 socket 匹配不上会丢包）。空闲超时由 gcLoop
// 回收；relay goroutine 退出时拆除对应流，下一个包自动重建。
package main

import (
	"context"
	"log"
	"net"
	"sync"
	"time"

	boxredir "github.com/sagernet/sing-box/common/redir"
	shadowsocks "github.com/sagernet/sing-shadowsocks2"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	udpTimeout = 60 * time.Second
	udpBufSize = 65535
	// AEAD salt(32) + socksaddr 头部上限（域名形式最长），写隧道前预留的前置空间。
	udpHeaderReserve = 320
)

// provider 返回当前生效的 ss 方法与服务器（SIGHUP 热更后可能变化）。
type provider func() (shadowsocks.Method, string)

// udpFlow 一条 (client, dest) 流。
type udpFlow struct {
	ss N.NetPacketConn // ss 隧道，按 dest 封装 UDP 包
	wb *net.UDPConn    // 绑定 dest 的透明 socket，回包给 client
}

// udpSession 一条 client 会话。
type udpSession struct {
	mu       sync.Mutex
	flows    map[M.Socksaddr]*udpFlow
	lastSeen time.Time
}

// udpNAT 管理所有 client 会话。
type udpNAT struct {
	mu      sync.Mutex
	table   map[M.Socksaddr]*udpSession
	get     provider
	timeout time.Duration
}

func newUDPNAT(get provider) *udpNAT {
	return &udpNAT{
		table:   make(map[M.Socksaddr]*udpSession),
		get:     get,
		timeout: udpTimeout,
	}
}

func (nat *udpNAT) session(src M.Socksaddr) *udpSession {
	nat.mu.Lock()
	defer nat.mu.Unlock()
	sess, ok := nat.table[src]
	if !ok {
		sess = &udpSession{flows: make(map[M.Socksaddr]*udpFlow), lastSeen: time.Now()}
		nat.table[src] = sess
	}
	return sess
}

// relay 把一个入站包送进 ss 隧道（按需建流）。
func (nat *udpNAT) relay(client, dest M.Socksaddr, payload []byte) error {
	sess := nat.session(client)
	f, err := sess.flow(nat.get, dest, client)
	if err != nil {
		return err
	}
	buffer := buf.NewPacket()
	defer buffer.Release()
	// shadowsocks2 的 WritePacket 会 ExtendHeader 前置 salt+目的地址头部，
	// payload 必须自带前置余量（NewPacket 起始 offset 为 0，直接写必溢出）。
	buffer.Resize(udpHeaderReserve, 0)
	if _, err := buffer.Write(payload); err != nil {
		return err
	}
	return f.ss.WritePacket(buffer, dest)
}

// flow 取（或建）(client, dest) 的流并启动回包 goroutine。
func (s *udpSession) flow(get provider, dest, client M.Socksaddr) (*udpFlow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastSeen = time.Now()
	if f, ok := s.flows[dest]; ok {
		return f, nil
	}
	method, server := get()
	outConn, err := net.Dial("udp", server)
	if err != nil {
		return nil, err
	}
	ssConn := method.DialPacketConn(outConn)
	lc := net.ListenConfig{Control: boxredir.TProxyWriteBack()}
	wb, err := lc.ListenPacket(context.Background(), "udp", dest.String())
	if err != nil {
		_ = ssConn.Close()
		return nil, err
	}
	f := &udpFlow{ss: ssConn, wb: wb.(*net.UDPConn)}
	s.flows[dest] = f
	go relayBack(f, s, dest, client)
	log.Println("udp nat new flow: ", client, "->", dest)
	return f, nil
}

// relayBack 从 ss 隧道读回复，经绑定 dest 的透明 socket 写回 client。
// 退出时从会话拆除本流，下一个包自动重建。
func relayBack(f *udpFlow, sess *udpSession, dest, client M.Socksaddr) {
	// 单流异常不拖垮整个进程：记录并退出本 goroutine，下个包自动重建流。
	defer func() {
		if r := recover(); r != nil {
			log.Println("udp relayBack panic: ", r)
		}
	}()
	defer func() {
		sess.mu.Lock()
		if cur, ok := sess.flows[dest]; ok && cur == f {
			delete(sess.flows, dest)
		}
		sess.mu.Unlock()
		_ = f.ss.Close()
		_ = f.wb.Close()
	}()
	for {
		buffer := buf.NewPacket()
		_, err := f.ss.ReadPacket(buffer)
		if err != nil {
			buffer.Release()
			return
		}
		_, err = f.wb.WriteToUDP(buffer.Bytes(), client.UDPAddr())
		buffer.Release()
		if err != nil {
			return
		}
	}
}

// gcLoop 定期回收空闲会话。
func (nat *udpNAT) gcLoop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		now := time.Now()
		nat.mu.Lock()
		for src, sess := range nat.table {
			sess.mu.Lock()
			if now.Sub(sess.lastSeen) > nat.timeout {
				for dest, f := range sess.flows {
					_ = f.ss.Close()
					_ = f.wb.Close()
					delete(sess.flows, dest)
				}
				delete(nat.table, src)
				log.Println("udp nat expired: ", src)
			}
			sess.mu.Unlock()
		}
		nat.mu.Unlock()
	}
}
