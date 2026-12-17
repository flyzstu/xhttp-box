//go:build linux && with_kcp_over_tcp

// Adapted from filefox/kcp-over-tcp v1.0.0 (AGPL-3.0), 2026-12-16. Local imports and build constraints.
package config

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	DefaultCipher            = "aes-256-gcm"
	DefaultKCPMode           = "fast2"
	DefaultKCPMTU            = 1350
	MinKCPMTU                = 256
	MaxPlaintextMTU          = 1435
	TLSExtraOverhead         = 4 // TLS 1.3 Record (5B) vs native FrameType (1B)
	FECHeaderOverhead        = 8
	DefaultTLSSNI            = "www.microsoft.com"
	DefaultTLSFingerprint    = "chrome"
	DefaultSndWnd            = 1024
	DefaultRcvWnd            = 1024
	DefaultConnNum           = 1
	DefaultKeepaliveInterval = 20 * time.Second
	DefaultSessionTimeout    = 90 * time.Second
	DefaultPendingLimit      = 4096
	DefaultPendingTimeout    = 5 * time.Second
	DefaultSOCKS5Listen      = "127.0.0.1:1080"
)

type Config struct {
	Name              string              `yaml:"name"`
	Mode              string              `yaml:"mode"`
	PSK               string              `yaml:"psk"`
	Cipher            string              `yaml:"cipher"`
	Interface         string              `yaml:"interface"`
	LocalIP           string              `yaml:"local_ip"`
	GatewayMAC        string              `yaml:"gateway_mac"`
	ServerAddr        string              `yaml:"server_addr"`
	ListenAddr        string              `yaml:"listen_addr"`
	VerifyChecksum    *bool               `yaml:"verify_checksum"`
	KeepaliveInterval time.Duration       `yaml:"keepalive_interval"`
	SessionTimeout    time.Duration       `yaml:"session_timeout"`
	PendingLimit      int                 `yaml:"pending_limit"`
	PendingTimeout    time.Duration       `yaml:"pending_timeout"`
	ConnNum           int                 `yaml:"conn_num"`
	TLS               TLSConfig           `yaml:"tls"`
	KCP               KCPConfig           `yaml:"kcp"`
	SOCKS5            SOCKS5Config        `yaml:"socks5"`
	VLESS             VLESSConfig         `yaml:"vless"`
	Forward           ForwardConfig       `yaml:"forward"`
	ClashProvider     ClashProviderConfig `yaml:"clash_provider"`
	Endpoints         []EndpointConfig    `yaml:"endpoints"`
}

type TLSConfig struct {
	Enabled     bool     `yaml:"enabled"`
	SNI         string   `yaml:"sni"`
	ServerNames []string `yaml:"server_names"`
	ALPN        []string `yaml:"alpn"`
	Fingerprint string   `yaml:"fingerprint"`
}

type KCPConfig struct {
	Mode         string `yaml:"mode"`
	MTU          int    `yaml:"mtu"`
	SndWnd       int    `yaml:"sndwnd"`
	RcvWnd       int    `yaml:"rcvwnd"`
	DataShards   int    `yaml:"data_shards"`
	ParityShards int    `yaml:"parity_shards"`
}

type SOCKS5Config struct {
	Listen   string `yaml:"listen"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
}

type VLESSConfig struct {
	Listen string `yaml:"listen"`
	UUID   string `yaml:"uuid"`
}

type ForwardConfig struct {
	Listen string `yaml:"listen"`
	Target string `yaml:"target"`
}

type ClashProviderConfig struct {
	Listen     string `yaml:"listen"`
	PublicHost string `yaml:"public_host"`
}

type EndpointConfig struct {
	Name       string         `yaml:"name"`
	ServerAddr string         `yaml:"server_addr"`
	PSK        string         `yaml:"psk"`
	Cipher     string         `yaml:"cipher"`
	ConnNum    int            `yaml:"conn_num"`
	TLS        *TLSConfig     `yaml:"tls"`
	KCP        *KCPConfig     `yaml:"kcp"`
	SOCKS5     *SOCKS5Config  `yaml:"socks5"`
	VLESS      *VLESSConfig   `yaml:"vless"`
	Forward    *ForwardConfig `yaml:"forward"`
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	return Parse(data)
}

func Parse(data []byte) (*Config, error) {
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse yaml: %w", err)
	}
	cfg.ApplyDefaults()
	return &cfg, nil
}

func (c *Config) ApplyDefaults() {
	if c.Cipher == "" {
		c.Cipher = DefaultCipher
	}
	if c.VerifyChecksum == nil {
		v := true
		c.VerifyChecksum = &v
	}
	if c.KeepaliveInterval == 0 {
		c.KeepaliveInterval = DefaultKeepaliveInterval
	}
	if c.SessionTimeout == 0 {
		c.SessionTimeout = DefaultSessionTimeout
	}
	if c.PendingLimit == 0 {
		c.PendingLimit = DefaultPendingLimit
	}
	if c.PendingTimeout == 0 {
		c.PendingTimeout = DefaultPendingTimeout
	}
	if c.ConnNum == 0 {
		c.ConnNum = DefaultConnNum
	}
	if c.KCP.Mode == "" {
		c.KCP.Mode = DefaultKCPMode
	}
	if c.KCP.MTU == 0 {
		c.KCP.MTU = DefaultKCPMTU
	}
	if c.KCP.SndWnd == 0 {
		c.KCP.SndWnd = DefaultSndWnd
	}
	if c.KCP.RcvWnd == 0 {
		c.KCP.RcvWnd = DefaultRcvWnd
	}
	// Only default SOCKS5 listen in single-endpoint mode when no other inbound is specified.
	if len(c.Endpoints) == 0 && c.SOCKS5.Listen == "" && c.VLESS.Listen == "" && c.Forward.Listen == "" {
		c.SOCKS5.Listen = DefaultSOCKS5Listen
	}
	if c.TLS.SNI == "" {
		c.TLS.SNI = DefaultTLSSNI
	}
	if c.TLS.Fingerprint == "" {
		c.TLS.Fingerprint = DefaultTLSFingerprint
	}
	if len(c.TLS.ALPN) == 0 {
		c.TLS.ALPN = []string{"h2", "http/1.1"}
	}
}

func (c *Config) VerifyChecksumEnabled() bool {
	if c.VerifyChecksum == nil {
		return true
	}
	return *c.VerifyChecksum
}

// ResolvedEndpoints expands multi-endpoint client configurations into fully
// populated per-endpoint Config instances inheriting top-level defaults.
// For single-endpoint configs, it returns a slice containing a copy of c.
func (c *Config) ResolvedEndpoints() []*Config {
	if len(c.Endpoints) == 0 {
		cp := *c
		if cp.Name == "" {
			cp.Name = "kcp-over-tcp"
		}
		return []*Config{&cp}
	}

	out := make([]*Config, 0, len(c.Endpoints))
	for i, ep := range c.Endpoints {
		ec := *c
		ec.Endpoints = nil
		ec.SOCKS5 = SOCKS5Config{}
		ec.VLESS = VLESSConfig{}
		ec.Forward = ForwardConfig{}
		ec.Name = ep.Name
		if ec.Name == "" {
			ec.Name = fmt.Sprintf("endpoint-%d", i+1)
		}
		ec.ServerAddr = ep.ServerAddr
		if ep.PSK != "" {
			ec.PSK = ep.PSK
		}
		if ep.Cipher != "" {
			ec.Cipher = ep.Cipher
		}
		if ep.ConnNum > 0 {
			ec.ConnNum = ep.ConnNum
		}
		if ep.TLS != nil {
			t := *ep.TLS
			if t.SNI == "" {
				t.SNI = c.TLS.SNI
			}
			if t.Fingerprint == "" {
				t.Fingerprint = c.TLS.Fingerprint
			}
			if len(t.ALPN) == 0 {
				t.ALPN = append([]string(nil), c.TLS.ALPN...)
			}
			ec.TLS = t
		}
		if ep.KCP != nil {
			k := *ep.KCP
			if k.Mode == "" {
				k.Mode = c.KCP.Mode
			}
			if k.MTU == 0 {
				k.MTU = c.KCP.MTU
			}
			if k.SndWnd == 0 {
				k.SndWnd = c.KCP.SndWnd
			}
			if k.RcvWnd == 0 {
				k.RcvWnd = c.KCP.RcvWnd
			}
			ec.KCP = k
		}
		if ep.SOCKS5 != nil {
			ec.SOCKS5 = *ep.SOCKS5
		}
		if ep.VLESS != nil {
			ec.VLESS = *ep.VLESS
		}
		if ep.Forward != nil {
			ec.Forward = *ep.Forward
		}
		out = append(out, &ec)
	}
	return out
}

func (c *Config) Validate(mode string) error {
	if mode == "" {
		mode = c.Mode
	}
	if mode != "client" && mode != "server" {
		return fmt.Errorf("invalid mode %q: must be client or server", mode)
	}
	if c.ClashProvider.Listen != "" {
		if _, _, err := net.SplitHostPort(c.ClashProvider.Listen); err != nil {
			return fmt.Errorf("invalid clash_provider.listen %q: %w", c.ClashProvider.Listen, err)
		}
	}
	if mode == "client" && len(c.Endpoints) > 0 {
		seenListen := make(map[string]string)
		for _, ep := range c.ResolvedEndpoints() {
			if err := ep.validateSingle("client"); err != nil {
				return fmt.Errorf("endpoint %q: %w", ep.Name, err)
			}
			for _, addr := range []string{ep.SOCKS5.Listen, ep.VLESS.Listen, ep.Forward.Listen} {
				if addr == "" {
					continue
				}
				if prev, dup := seenListen[addr]; dup {
					return fmt.Errorf("duplicate inbound listen address %q shared by %q and %q", addr, prev, ep.Name)
				}
				seenListen[addr] = ep.Name
			}
		}
		return nil
	}
	return c.validateSingle(mode)
}

func (c *Config) validateSingle(mode string) error {
	if strings.TrimSpace(c.PSK) == "" {
		return errors.New("psk is required")
	}
	switch c.Cipher {
	case "aes-256-gcm", "chacha20-poly1305":
	default:
		return fmt.Errorf("unsupported cipher %q: must be aes-256-gcm or chacha20-poly1305", c.Cipher)
	}
	switch c.KCP.Mode {
	case "fast", "fast2", "fast3", "normal":
	default:
		return fmt.Errorf("unsupported kcp.mode %q: must be fast, fast2, fast3, or normal", c.KCP.Mode)
	}
	if c.KCP.DataShards < 0 || c.KCP.ParityShards < 0 {
		return errors.New("kcp.data_shards and kcp.parity_shards must be >= 0")
	}
	if (c.KCP.DataShards == 0) != (c.KCP.ParityShards == 0) {
		return errors.New("kcp.data_shards and kcp.parity_shards must both be 0 or both > 0")
	}
	maxMTU := MaxPlaintextMTU
	if c.TLS.Enabled {
		maxMTU -= TLSExtraOverhead
	}
	if c.KCP.DataShards > 0 {
		maxMTU -= FECHeaderOverhead
	}
	if c.KCP.MTU < MinKCPMTU || c.KCP.MTU > maxMTU {
		return fmt.Errorf("kcp.mtu %d out of range [%d, %d]", c.KCP.MTU, MinKCPMTU, maxMTU)
	}
	switch c.TLS.Fingerprint {
	case "chrome", "firefox", "safari":
	default:
		return fmt.Errorf("unsupported tls.fingerprint %q: must be chrome, firefox, or safari", c.TLS.Fingerprint)
	}
	if c.TLS.Enabled && mode == "client" {
		if len(c.TLS.SNI) == 0 || len(c.TLS.SNI) > 253 {
			return fmt.Errorf("invalid tls.sni %q", c.TLS.SNI)
		}
	}
	if c.KCP.SndWnd <= 0 || c.KCP.RcvWnd <= 0 {
		return errors.New("kcp.sndwnd and kcp.rcvwnd must be > 0")
	}
	if c.KeepaliveInterval <= 0 {
		return errors.New("keepalive_interval must be > 0")
	}
	if c.SessionTimeout <= 0 {
		return errors.New("session_timeout must be > 0")
	}
	if c.PendingLimit <= 0 {
		return errors.New("pending_limit must be > 0")
	}
	if c.PendingTimeout <= 0 {
		return errors.New("pending_timeout must be > 0")
	}
	if c.ConnNum <= 0 {
		return errors.New("conn_num must be > 0")
	}
	if c.LocalIP != "" {
		ip := net.ParseIP(c.LocalIP)
		if ip == nil || ip.To4() == nil {
			return fmt.Errorf("local_ip %q must be a valid IPv4 address", c.LocalIP)
		}
	}
	if c.GatewayMAC != "" {
		mac, err := net.ParseMAC(c.GatewayMAC)
		if err != nil || len(mac) != 6 {
			return fmt.Errorf("gateway_mac %q must be a valid 6-byte MAC address", c.GatewayMAC)
		}
	}
	if (c.SOCKS5.Username == "") != (c.SOCKS5.Password == "") {
		return errors.New("socks5.username and socks5.password must both be set or both be empty")
	}

	if mode == "client" {
		if _, _, err := ParseIPv4HostPort(c.ServerAddr); err != nil {
			return fmt.Errorf("invalid server_addr: %w", err)
		}
		if c.SOCKS5.Listen == "" && c.VLESS.Listen == "" && c.Forward.Listen == "" {
			return errors.New("at least one inbound (socks5.listen, vless.listen, or forward.listen) must be configured")
		}
		if c.SOCKS5.Listen != "" {
			if _, _, err := net.SplitHostPort(c.SOCKS5.Listen); err != nil {
				return fmt.Errorf("invalid socks5.listen %q: %w", c.SOCKS5.Listen, err)
			}
		}
		if c.VLESS.Listen != "" {
			if _, _, err := net.SplitHostPort(c.VLESS.Listen); err != nil {
				return fmt.Errorf("invalid vless.listen %q: %w", c.VLESS.Listen, err)
			}
			if _, err := ParseUUID(c.VLESS.UUID); err != nil {
				return fmt.Errorf("invalid vless.uuid: %w", err)
			}
		}
		if c.Forward.Listen != "" {
			if _, _, err := net.SplitHostPort(c.Forward.Listen); err != nil {
				return fmt.Errorf("invalid forward.listen %q: %w", c.Forward.Listen, err)
			}
			if _, _, err := net.SplitHostPort(c.Forward.Target); err != nil {
				return fmt.Errorf("invalid forward.target %q: %w", c.Forward.Target, err)
			}
		}
	} else {
		if _, _, err := ParseIPv4HostPort(c.ListenAddr); err != nil {
			return fmt.Errorf("invalid listen_addr: %w", err)
		}
	}
	return nil
}

// ParseUUID parses a canonical 36-char hyphenated UUID or 32-char hex string into 16 bytes.
func ParseUUID(s string) ([16]byte, error) {
	var out [16]byte
	clean := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(clean) != 32 {
		return out, fmt.Errorf("uuid %q must contain 32 hex chars", s)
	}
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) != 16 {
		return out, fmt.Errorf("invalid hex in uuid %q", s)
	}
	copy(out[:], b)
	return out, nil
}

func ParseIPv4HostPort(addr string) ([4]byte, uint16, error) {
	var ip4 [4]byte
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return ip4, 0, fmt.Errorf("split host:port %q: %w", addr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil {
		return ip4, 0, fmt.Errorf("host %q must be an IPv4 address in v1", host)
	}
	copy(ip4[:], ip.To4())
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return ip4, 0, fmt.Errorf("invalid port %q", portStr)
	}
	return ip4, uint16(portNum), nil
}
