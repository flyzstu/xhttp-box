// sb-slim: 精简版透明代理（P0 PoC）。
//
// 基于 xhttp-box 仓库裁剪：只保留 tproxy TCP 入站 → shadowsocks 出站直通，
// 无路由规则、无 DNS 劫持、无缓存。原始目的地址取自 TPROXY 拦截后连接的
// LocalAddr（内核保留原始目的地址）。
package main

import (
	"context"
	"encoding/json"
	"flag"
	"io"
	"log"

	shadowsocks "github.com/sagernet/sing-shadowsocks2"
	M "github.com/sagernet/sing/common/metadata"
	"net"
	"os"
	"os/signal"
	"syscall"
)

// Config 最小配置面：监听地址 + ss 服务器三元组。
type Config struct {
	Listen   string `json:"listen"`   // tproxy 监听地址，如 ":7890"
	Server   string `json:"server"`   // ss 服务器地址
	Method   string `json:"method"`   // 加密方法，如 2022-blake3-aes-128-gcm
	Password string `json:"password"` // ss 密码
}

func main() {
	configPath := flag.String("c", "sb-slim.json", "config file path")
	flag.Parse()

	raw, err := os.ReadFile(*configPath)
	if err != nil {
		log.Fatal("read config: ", err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		log.Fatal("parse config: ", err)
	}

	method, err := shadowsocks.CreateMethod(context.Background(), cfg.Method,
		shadowsocks.MethodOptions{Password: cfg.Password})
	if err != nil {
		log.Fatal("create method: ", err)
	}

	lc := net.ListenConfig{Control: controlTransparent}
	ln, err := lc.Listen(context.Background(), "tcp", cfg.Listen)
	if err != nil {
		log.Fatal("listen: ", err)
	}
	log.Printf("sb-slim listening on %s (tproxy tcp) -> ss %s", cfg.Listen, cfg.Server)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	for {
		client, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Println("accept: ", err)
			continue
		}
		// TPROXY 下 LocalAddr 即原始目的地址（内核保留，未被改写）。
		destination := M.SocksaddrFromNet(client.LocalAddr())
		log.Printf("conn %s -> %s", client.RemoteAddr(), destination)
		go func() {
			defer client.Close()
			upstream, err := net.Dial("tcp", cfg.Server)
			if err != nil {
				log.Println("dial ss server: ", err)
				return
			}
			ssConn := method.DialEarlyConn(upstream, destination)
			pipe(client, ssConn)
		}()
	}
}

// pipe 双向转发；任一侧断开即关闭两侧。
func pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { io.Copy(a, b); a.Close(); b.Close(); done <- struct{}{} }()
	go func() { io.Copy(b, a); a.Close(); b.Close(); done <- struct{}{} }()
	<-done
	<-done
}

// controlTransparent 让监听 socket 具备 TPROXY 能力。
func controlTransparent(network, address string, c syscall.RawConn) error {
	return c.Control(func(fd uintptr) {
		syscall.SetsockoptInt(int(fd), syscall.SOL_IP, syscall.IP_TRANSPARENT, 1)
	})
}
