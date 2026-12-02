// P1 UDP NAT：tproxy UDP 入站 → shadowsocks PacketConn 中继。
// 语义与 sing-box tun.UDPNat 一致：按 client src 建会话，
// 每会话按目的地址分 ss PacketConn，空闲超时回收。
package main

import (
	"syscall"
	"log"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing-shadowsocks2"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	udpTimeout = 60 * time.Second
	udpBufSize = 65535
)

// udpSession 一条 client 会话；内部按目的地址分 ss PacketConn。
type udpSession struct {
	mu         sync.Mutex
	packetConn map[M.Socksaddr]N.NetPacketConn
	lastSeen   time.Time
}

// udpNAT 管理所有 client 会话。
type udpNAT struct {
	mu      sync.Mutex
	table   map[M.Socksaddr]*udpSession
	method  shadowsocks.Method
	server  string
	timeout time.Duration
}

func newUDPNAT(method shadowsocks.Method, server string, timeout time.Duration) *udpNAT {
	return &udpNAT{
		table:   make(map[M.Socksaddr]*udpSession),
		method:  method,
		server:  server,
		timeout: timeout,
	}
}

// getOrCreate 取（或建）(client,dest) 的 ss PacketConn。
func (nat *udpNAT) getOrCreate(src M.Socksaddr, dest M.Socksaddr) (N.NetPacketConn, error) {
	nat.mu.Lock()
	session, ok := nat.table[src]
	if !ok {
		session = &udpSession{packetConn: make(map[M.Socksaddr]N.NetPacketConn), lastSeen: time.Now()}
		nat.table[src] = session
	}
	nat.mu.Unlock()

	session.mu.Lock()
	defer session.mu.Unlock()
	session.lastSeen = time.Now()
	if conn, ok := session.packetConn[dest]; ok {
		return conn, nil
	}
	outConn, err := net.Dial("udp", nat.server)
	if err != nil {
		return nil, err
	}
	packetConn := nat.method.DialPacketConn(outConn)
	session.packetConn[dest] = packetConn
	log.Println("udp nat new session:", src, "->", dest)
	return packetConn, nil
}

// relayBack 从 ss PacketConn 读回复，写回 client 源地址。
func (nat *udpNAT) relayBack(clientSrc M.Socksaddr, socket *net.UDPConn, packetConn N.NetPacketConn) {
	buffer := buf.NewSize(udpBufSize)
	defer buffer.Release()
	for {
		destination, err := packetConn.ReadPacket(buffer)
		if err != nil {
			return
		}
		udpAddr := &net.UDPAddr{IP: clientSrc.Addr.AsSlice(), Port: int(clientSrc.Port)}
		if _, err := socket.WriteToUDP(buffer.Bytes(), udpAddr); err != nil {
			return
		}
		_ = destination
	}
}

// gcLoop 定期回收空闲会话。
func (nat *udpNAT) gcLoop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		nat.mu.Lock()
		for src, session := range nat.table {
			session.mu.Lock()
			idle := time.Since(session.lastSeen)
			if idle > nat.timeout {
				for _, conn := range session.packetConn {
					conn.Close()
				}
				delete(nat.table, src)
				log.Println("udp nat expired:", src)
			}
			session.mu.Unlock()
		}
		nat.mu.Unlock()
	}
}

// isPermanentErr 判断错误是否为 socket 永久关闭。
func isPermanentErr(err error) bool {
	if err == nil {
		return false
	}
	return err == syscall.EBADF || err == syscall.EINVAL
}
