package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"

	"github.com/google/uuid"
	_ "github.com/xtls/xray-core/app/dispatcher"
	_ "github.com/xtls/xray-core/app/log"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/json"
	_ "github.com/xtls/xray-core/proxy/vless/outbound"
	_ "github.com/xtls/xray-core/transport/internet/splithttp"
	"golang.org/x/term"
)

type node struct {
	id, server, host, path, mode, fingerprint string
	alpn                                      []string
	extra                                     map[string]json.RawMessage
}

func readNode(scanner *bufio.Scanner, tls bool) (*node, error) {
	if !tls {
		return nil, nil
	}
	fmt.Print("粘贴本人 VLESS + XHTTP + TLS 节点链接（隐藏输入，直接回车仅测边缘网络）: ")
	var line string
	if fd := int(os.Stdin.Fd()); term.IsTerminal(fd) {
		secret, err := term.ReadPassword(fd)
		fmt.Println()
		if err != nil {
			return nil, errors.New("读取节点失败")
		}
		line = string(secret)
		clear(secret)
	} else if scanner.Scan() {
		line = scanner.Text()
	} else {
		return nil, errors.New("未读取到输入")
	}
	if strings.TrimSpace(line) == "" {
		fmt.Println("仅测边缘网络，不验证代理。")
		return nil, nil
	}
	n, err := parseNode(strings.TrimSpace(line))
	if err != nil {
		return nil, err
	}
	// Reject unsupported XHTTP settings before starting a round.
	cfg, err := n.config("192.0.2.1", 443)
	if err != nil {
		return nil, err
	}
	if _, err = core.LoadConfig("json", bytes.NewReader(cfg)); err != nil {
		return nil, errors.New("Xray 无法加载节点参数，请检查 XHTTP、TLS 和指纹设置")
	}
	fmt.Println("完整链路验证已启用，目标 proof.ovh.net，每个端口最多下载 20 MB 样本。")
	return n, nil
}

func parseNode(line string) (*node, error) {
	u, err := url.Parse(line)
	if err != nil || u.Scheme != "vless" || u.User == nil || u.Hostname() == "" {
		return nil, errors.New("需要单条 vless:// 分享链接")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || q.Get("type") != "xhttp" || q.Get("security") != "tls" {
		return nil, errors.New("只支持 VLESS + XHTTP + TLS")
	}
	id, err := uuid.Parse(u.User.Username())
	if err != nil || id == uuid.Nil {
		return nil, errors.New("节点 UUID 无效")
	}
	for k, vals := range q {
		if len(vals) != 1 {
			return nil, errors.New("节点参数重复")
		}
		if vals[0] == "" {
			continue
		}
		switch k {
		case "host", "sni", "fp", "path", "mode", "extra", "alpn", "type", "security":
		case "encryption":
			if vals[0] != "none" {
				return nil, errors.New("暂仅支持 encryption=none")
			}
		case "allowInsecure", "insecure":
			if vals[0] != "0" && vals[0] != "false" {
				return nil, errors.New("不支持跳过证书校验")
			}
		default:
			return nil, errors.New("链接含尚不支持的扩展参数，请使用标准 XHTTP 节点")
		}
	}
	n := &node{id: id.String(), server: q.Get("sni"), host: q.Get("host"), path: q.Get("path"), mode: q.Get("mode"), fingerprint: q.Get("fp")}
	if n.server == "" {
		n.server = n.host
	}
	if n.server == "" {
		n.server = u.Hostname()
	}
	if n.host == "" {
		n.host = n.server
	}
	for _, h := range []string{n.server, n.host} {
		if net.ParseIP(h) != nil || strings.ContainsAny(h, " /\\:#?@\r\n\t") || !strings.Contains(h, ".") {
			return nil, errors.New("请提供节点的有效 SNI 和 Host 域名")
		}
	}
	if n.mode == "" {
		n.mode = "auto"
	}
	if n.path == "" {
		n.path = "/"
	}
	if s := q.Get("alpn"); s != "" {
		n.alpn = strings.Split(s, ",")
	}
	if s := q.Get("extra"); s != "" {
		if json.Unmarshal([]byte(s), &n.extra) != nil {
			return nil, errors.New("XHTTP extra 格式无效")
		}
		// Do not permit a separate download destination to bypass the selected endpoint.
		for k := range n.extra {
			switch strings.ToLower(k) {
			case "downloadsettings", "extra", "host", "path", "mode":
				return nil, errors.New("不支持覆盖目标地址或分离上下行的 XHTTP 配置")
			}
		}
	}
	return n, nil
}

type obj = map[string]any

func (n *node) config(ip string, port int) ([]byte, error) {
	x := obj{"host": n.host, "path": n.path, "mode": n.mode}
	if n.extra != nil {
		x["extra"] = n.extra
	}
	t := obj{"serverName": n.server, "fingerprint": n.fingerprint}
	if len(n.alpn) > 0 {
		t["alpn"] = n.alpn
	}
	return json.Marshal(obj{"log": obj{"loglevel": "none"}, "outbounds": []obj{{
		"protocol":       "vless",
		"settings":       obj{"vnext": []obj{{"address": ip, "port": port, "users": []obj{{"id": n.id, "encryption": "none"}}}}},
		"streamSettings": obj{"network": "xhttp", "security": "tls", "tlsSettings": t, "xhttpSettings": x},
	}}})
}

type dialFunc func(context.Context, string, string) (net.Conn, error)

// Only one outbound and no listener. Never fall back to a direct download.
func (n *node) open(ctx context.Context, ip string, port int) (dialFunc, func(), error) {
	cfg, err := n.config(ip, port)
	if err != nil {
		return nil, nil, err
	}
	return startTunnel(ctx, cfg)
}

func startTunnel(ctx context.Context, cfg []byte) (dialFunc, func(), error) {
	instance, err := core.StartInstance("json", cfg)
	if err != nil {
		return nil, nil, errors.New("启动 Xray 失败")
	}
	return func(_ context.Context, network, addr string) (net.Conn, error) {
		dest, err := xnet.ParseDestination("tcp:" + addr)
		if err != nil {
			return nil, err
		}
		// The transport cancels individual dial contexts when it takes ownership
		// of the connection. Keep the Xray stream alive until this port is done.
		return core.Dial(ctx, instance, dest)
	}, func() { instance.Close() }, nil
}
