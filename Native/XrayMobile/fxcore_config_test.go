package fxcore

import (
	"strings"
	"testing"

	"github.com/xtls/xray-core/core"
)

// Every kind of route the app builds (see XrayEngine.kt and the Windows XrayCore.cs): if the
// trimmed Xray (xray_features.go) left out something a route needs, loading this fails.
const appConfig = `{
  "log": {"loglevel": "warning", "access": "none", "dnsLog": false},
  "dns": {"servers": ["1.1.1.1", "8.8.8.8"]},
  "inbounds": [
    {"tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "socks",
     "settings": {"auth": "password", "accounts": [{"user": "u", "pass": "p"}], "udp": true, "ip": "127.0.0.1"},
     "sniffing": {"enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": true}},
    {"tag": "in-http", "listen": "127.0.0.1", "port": 0, "protocol": "http", "settings": {}}
  ],
  "outbounds": [
    {"tag": "reality", "protocol": "vless",
     "settings": {"vnext": [{"address": "example.com", "port": 443, "users": [{"id": "5783a3e7-e373-51cd-8642-c83782b807c5", "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
     "streamSettings": {"network": "raw", "security": "reality",
       "realitySettings": {"serverName": "github.com", "fingerprint": "chrome", "password": "Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw", "publicKey": "Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw", "shortId": "6ba85179e30d4fc2"},
       "finalmask": {"tcp": [{"type": "fragment", "settings": {"packets": "tlshello", "lengths": ["5-10", "100-200"], "delays": ["5-10"]}}]}}},
    {"tag": "xhttp", "protocol": "vless",
     "settings": {"vnext": [{"address": "example.com", "port": 8443, "users": [{"id": "5783a3e7-e373-51cd-8642-c83782b807c5", "encryption": "none"}]}]},
     "streamSettings": {"network": "xhttp", "security": "tls",
       "tlsSettings": {"serverName": "example.com", "fingerprint": "chrome", "alpn": ["h2", "http/1.1"]},
       "xhttpSettings": {"host": "example.com", "path": "/x", "mode": "packet-up"}}},
    {"tag": "ws", "protocol": "vless",
     "settings": {"vnext": [{"address": "example.com", "port": 2053, "users": [{"id": "5783a3e7-e373-51cd-8642-c83782b807c5", "encryption": "none"}]}]},
     "streamSettings": {"network": "ws", "security": "tls", "tlsSettings": {"serverName": "example.com", "fingerprint": "chrome"},
       "wsSettings": {"path": "/w", "host": "example.com"}}},
    {"tag": "trojan", "protocol": "trojan",
     "settings": {"servers": [{"address": "example.com", "port": 443, "password": "secret"}]},
     "streamSettings": {"network": "ws", "security": "tls", "tlsSettings": {"serverName": "example.com"}, "wsSettings": {"path": "/t"}}},
    {"tag": "hy2", "protocol": "hysteria",
     "settings": {"version": 2, "address": "example.com", "port": 443},
     "streamSettings": {"network": "hysteria", "security": "tls", "tlsSettings": {"serverName": "example.com", "alpn": ["h3"]},
       "hysteriaSettings": {"version": 2, "auth": "secret"}}},
    {"tag": "direct", "protocol": "freedom"},
    {"tag": "block", "protocol": "blackhole"}
  ],
  "observatory": {"subjectSelector": ["reality", "xhttp", "ws", "trojan", "hy2"], "probeURL": "https://www.gstatic.com/generate_204", "probeInterval": "45s", "enableConcurrency": true},
  "routing": {"domainStrategy": "AsIs",
    "balancers": [{"tag": "best", "selector": ["reality", "xhttp", "ws", "trojan", "hy2"], "strategy": {"type": "leastPing"}, "fallbackTag": "reality"}],
    "rules": [
      {"type": "field", "ip": ["10.0.0.0/8", "192.168.0.0/16"], "outboundTag": "block"},
      {"type": "field", "inboundTag": ["in", "in-http"], "balancerTag": "best"}
    ]}
}`

func TestAppConfigLoadsInTrimmedXray(t *testing.T) {
	cfg, err := core.LoadConfig("json", strings.NewReader(appConfig))
	if err != nil {
		t.Fatalf("config refused: %v", err)
	}
	inst, err := core.New(cfg)
	if err != nil {
		t.Fatalf("core refused the config: %v", err)
	}
	_ = inst.Close()
}
