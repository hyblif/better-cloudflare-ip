package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

const sampleLink = "vless://12345678-1234-4123-8123-123456789abc@192.0.2.1:443?security=tls&type=xhttp&host=example.com&sni=example.com&mode=stream-one&path=%2Ftest%3Fa%3Db&fp=chrome&alpn=h2&encryption=none"

func TestNode(t *testing.T) {
	n, err := parseNode(sampleLink + "&extra=" + url.QueryEscape(`{"xPaddingObfsMode":true,"xPaddingMethod":"tokenish","xPaddingPlacement":"queryInHeader","xPaddingHeader":"X-Test","xPaddingKey":"seed"}`))
	if err != nil || n.path != "/test?a=b" {
		t.Fatal(err)
	}
	cfg, err := n.config("2001:db8::1", 8443)
	if err != nil || !strings.Contains(string(cfg), "2001:db8::1") || strings.Contains(string(cfg), "192.0.2.1") || !strings.Contains(string(cfg), "tokenish") {
		t.Fatal("invalid outbound")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, closeNode, err := n.open(ctx, "127.0.0.1", 8443)
	if err != nil {
		t.Fatal(err)
	}
	closeNode()
	for _, line := range []string{"broken", sampleLink + "&insecure=1", sampleLink + "&extra=" + url.QueryEscape(`{"downloadSettings":{}}`), strings.Replace(sampleLink, "xhttp", "ws", 1)} {
		if _, err := parseNode(line); err == nil {
			t.Error("invalid node accepted")
		}
	}
}

// The HTTP/2 server stands in for a VLESS XHTTP peer on loopback. Verify
// that the expected UUID and target are on the wire and a reply comes back.
func TestXHTTPStream(t *testing.T) {
	seen := make(chan bool, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		head := make([]byte, 18)
		if _, err := io.ReadFull(r.Body, head); err != nil {
			return
		}
		rest := make([]byte, int(head[17])+5)
		if _, err := io.ReadFull(r.Body, rest); err != nil {
			return
		}
		dest := make([]byte, int(rest[len(rest)-1]))
		if _, err := io.ReadFull(r.Body, dest); err != nil {
			return
		}
		seen <- r.Host == "example.com" && r.URL.Path == "/test/" && fmt.Sprintf("%x", head[1:17]) == "12345678123441238123123456789abc" && string(dest) == "example.org"
		w.Write([]byte{0, 0, 'o', 'k'})
		w.(http.Flusher).Flush()
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	_, p, _ := net.SplitHostPort(server.Listener.Addr().String())
	port, _ := strconv.Atoi(p)
	n, _ := parseNode(sampleLink)
	raw, _ := n.config("127.0.0.1", port)
	var cfg obj
	json.Unmarshal(raw, &cfg)
	tls := cfg["outbounds"].([]any)[0].(obj)["streamSettings"].(obj)["tlsSettings"].(obj)
	tls["pinnedPeerCertSha256"] = fmt.Sprintf("%x", sha256.Sum256(server.Certificate().Raw))
	raw, _ = json.Marshal(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	dial, closeNode, err := startTunnel(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	defer closeNode()
	c, err := dial(ctx, "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err = c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err = io.ReadFull(c, buf); err != nil || string(buf) != "ok" || !<-seen {
		t.Fatal("XHTTP stream failed", err)
	}
}
