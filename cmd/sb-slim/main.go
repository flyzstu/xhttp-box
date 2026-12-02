// sb-slim: 精简透明代理（tproxy TCP/UDP 入站 → shadowsocks 出站直通）。
//
// 基于 xhttp-box 仓库裁剪：无路由规则、无 DNS 模块、无缓存。原始目的地址
// 由内核 TPROXY 保留：TCP 取连接 LocalAddr，UDP 取 IP_RECVORIGDSTADDR
// 辅助数据（common/redir.GetOriginalDestinationFromOOB）。
// SIGHUP 重读配置并原子替换加密方法；监听地址由 nft tproxy 规则固定，
// 配置里改 listen 需重启容器生效。
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	boxredir "github.com/sagernet/sing-box/common/redir"
	shadowsocks "github.com/sagernet/sing-shadowsocks2"
	M "github.com/sagernet/sing/common/metadata"
)

// Config 最小配置面：监听地址 + ss 服务器三元组。
type Config struct {
	Listen   string `json:"listen"`   // tproxy 监听地址，如 ":7890"
	Server   string `json:"server"`   // ss 服务器地址
	Method   string `json:"method"`   // 加密方法，如 aes-256-gcm
	Password string `json:"password"` // ss 密码
}

// state 当前生效的配置与加密方法；SIGHUP 时原子替换。
type state struct {
	cfg    Config
	method shadowsocks.Method
}

var cur atomic.Pointer[state]

func loadState(path string) (*state, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	if cfg.Listen == "" || cfg.Server == "" || cfg.Method == "" || cfg.Password == "" {
		return nil, fmt.Errorf("listen/server/method/password 均为必填")
	}
	method, err := shadowsocks.CreateMethod(context.Background(), cfg.Method,
		shadowsocks.MethodOptions{Password: cfg.Password})
	if err != nil {
		return nil, err
	}
	return &state{cfg: cfg, method: method}, nil
}

func main() {
	configPath := flag.String("c", "sb-slim.json", "config file path")
	flag.Parse()

	// 控制器容器与 sb-slim 并行启动，配置文件可能尚未渲染：轮询等待。
	var st *state
	var err error
	for i := 0; ; i++ {
		st, err = loadState(*configPath)
		if err == nil {
			break
		}
		if i == 0 {
			log.Println("waiting for config: ", err)
		}
		if i >= 60 {
			log.Fatal("config not ready after 30s: ", err)
		}
		time.Sleep(500 * time.Millisecond)
	}
	cur.Store(st)

	tcpLC := net.ListenConfig{Control: controlTProxy(false)}
	ln, err := tcpLC.Listen(context.Background(), "tcp", st.cfg.Listen)
	if err != nil {
		log.Fatal("listen tcp: ", err)
	}
	udpLC := net.ListenConfig{Control: controlTProxy(true)}
	pc, err := udpLC.ListenPacket(context.Background(), "udp", st.cfg.Listen)
	if err != nil {
		log.Fatal("listen udp: ", err)
	}
	udpConn := pc.(*net.UDPConn)

	nat := newUDPNAT(func() (shadowsocks.Method, string) {
		s := cur.Load()
		return s.method, s.cfg.Server
	})
	go nat.gcLoop()
	go acceptLoop(ln)
	go udpLoop(udpConn, nat)

	log.Printf("sb-slim listening on %s (tproxy tcp+udp) -> ss %s", st.cfg.Listen, st.cfg.Server)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	for s := range sig {
		if s != syscall.SIGHUP {
			log.Println("exit on ", s)
			return
		}
		newSt, err := loadState(*configPath)
		if err != nil {
			log.Println("reload failed, keep old config: ", err)
			continue
		}
		old := cur.Swap(newSt)
		if newSt.cfg.Listen != old.cfg.Listen {
			log.Println("reload: listen change requires restart, keeping ", old.cfg.Listen)
		}
		log.Println("reloaded: method=", newSt.cfg.Method, " server=", newSt.cfg.Server)
	}
}

func acceptLoop(ln net.Listener) {
	for {
		client, err := ln.Accept()
		if err != nil {
			log.Println("accept: ", err)
			return
		}
		go handleTCP(client)
	}
}

func handleTCP(client net.Conn) {
	defer func() {
		if r := recover(); r != nil {
			log.Println("tcp relay panic: ", r)
		}
	}()
	defer client.Close()
	st := cur.Load()
	// TPROXY 下 LocalAddr 即原始目的地址（内核保留，未被改写）。
	destination := M.SocksaddrFromNet(client.LocalAddr())
	upstream, err := net.Dial("tcp", st.cfg.Server)
	if err != nil {
		log.Println("dial ss server: ", err)
		return
	}
	defer upstream.Close()
	ssConn := st.method.DialEarlyConn(upstream, destination)
	pipe(client, ssConn)
}

func udpLoop(conn *net.UDPConn, nat *udpNAT) {
	oob := make([]byte, 1024)
	data := make([]byte, udpBufSize)
	for {
		n, oobn, _, srcAddrPort, err := conn.ReadMsgUDPAddrPort(data, oob)
		if err != nil {
			log.Println("udp read: ", err)
			return
		}
		origDst, err := boxredir.GetOriginalDestinationFromOOB(oob[:oobn])
		if err != nil {
			log.Println("udp orig dst: ", err)
			continue
		}
		client := M.SocksaddrFromNetIP(srcAddrPort)
		dest := M.SocksaddrFromNetIP(origDst)
		func() {
			defer func() {
				if r := recover(); r != nil {
					log.Println("udp relay panic ", client, "->", dest, ": ", r)
				}
			}()
			if err := nat.relay(client, dest, data[:n]); err != nil {
				log.Println("udp relay ", client, "->", dest, ": ", err)
			}
		}()
	}
}

// pipe 双向转发；任一侧断开即关闭两侧。
func pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(a, b); _ = a.Close(); _ = b.Close(); done <- struct{}{} }()
	go func() { _, _ = io.Copy(b, a); _ = a.Close(); _ = b.Close(); done <- struct{}{} }()
	<-done
	<-done
}

// controlTProxy 让监听 socket 具备 TPROXY 能力；UDP 额外订阅原始目的地址。
func controlTProxy(isUDP bool) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) {
			if err := boxredir.TProxy(fd, strings.Contains(network, "6"), isUDP); err != nil {
				log.Println("tproxy control: ", err)
			}
		})
	}
}
