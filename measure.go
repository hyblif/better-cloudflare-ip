package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	tunnelTarget = "https://proof.ovh.net/files/100Mb.dat"
	sampleBytes  = 20_000_000
	sampleTime   = 10 * time.Second
	attempts     = 3
)

type speedResult struct {
	address, center          string
	successes                int
	tcp, latency, elapsed    time.Duration
	average, peak, variation float64 // decimal MB/s, MB/s, coefficient of variation (%)
}

func (r speedResult) show() {
	fmt.Printf("%s  TCP %.1f ms  请求延迟 %.1f ms  成功 %d/%d (%.0f%%)  平均 %.2f MB/s (%.2f Mbps)  峰值 %.2f MB/s  耗时 %.2fs",
		r.address, float64(r.tcp)/1e6, float64(r.latency)/1e6, r.successes, attempts, 100*float64(r.successes)/attempts, r.average, r.average*8, r.peak, r.elapsed.Seconds())
	if r.variation >= 0 {
		fmt.Printf("  每秒速度波动 %.1f%%", r.variation)
	} else {
		fmt.Print("  波动样本不足")
	}
	if r.center != "" {
		fmt.Printf("  入口 %s", lookupDataCenter(r.center))
	}
	fmt.Println()
}

// Each request has a separate HTTP connection. Never follow a redirect to
// a different target or accept an empty 204 as evidence of a working tunnel.
func requestSample(client *http.Client, target string, size int) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return nil, errors.New("测速地址无效")
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=0-%d", size-1))
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("连接、证书校验或请求超时，请检查节点和网络")
	}
	if err := requests.onResponse(resp, "测速目标"); err != nil {
		resp.Body.Close()
		return nil, err
	}
	if resp.StatusCode != 200 && resp.StatusCode != 206 {
		resp.Body.Close()
		return nil, fmt.Errorf("测速目标返回 HTTP %d", resp.StatusCode)
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "text/") || strings.Contains(ct, "json") ||
		(resp.ContentLength >= 0 && resp.ContentLength < int64(size)) ||
		(resp.StatusCode == 206 && !strings.HasPrefix(resp.Header.Get("Content-Range"), fmt.Sprintf("bytes 0-%d/", size-1))) {
		resp.Body.Close()
		return nil, errors.New("测速响应非预期文件或长度不足")
	}
	return resp, nil
}

func probe(client *http.Client, target string) (time.Duration, error) {
	start := time.Now()
	resp, err := requestSample(client, target, 1024)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if _, err := io.CopyN(io.Discard, resp.Body, 1024); err != nil {
		return 0, errors.New("探测响应中断")
	}
	return time.Since(start), nil
}

func (r *speedResult) summarize(total int, elapsed time.Duration, windows []int) {
	r.elapsed = elapsed
	r.average = float64(total) / 1e6 / elapsed.Seconds()
	r.variation = -1
	r.peak = r.average
	var sum, squares float64
	for _, v := range windows {
		speed := float64(v) / 1e6
		r.peak = max(r.peak, speed)
		sum += speed
		squares += speed * speed
	}
	if len(windows) >= 2 && sum > 0 {
		r.variation = 100 * math.Sqrt(max(0, float64(len(windows))*squares/(sum*sum)-1))
	}
}

func download(client *http.Client, target string, r *speedResult) error {
	start := time.Now()
	resp, err := requestSample(client, target, sampleBytes)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var seconds [sampleTime / time.Second]int
	total := 0
	buf := make([]byte, 32*1024)
	var last time.Duration
	for total < sampleBytes {
		n, readErr := resp.Body.Read(buf[:min(len(buf), sampleBytes-total)])
		elapsed := time.Since(start)
		if n > 0 {
			total += n
			last = elapsed
			seconds[min(int(elapsed/time.Second), len(seconds)-1)] += n
		}
		if total == sampleBytes {
			break
		}
		if readErr != nil {
			if errors.Is(readErr, context.DeadlineExceeded) && total >= 1024 && elapsed >= sampleTime && elapsed-last < 2*time.Second {
				break
			}
			return errors.New("下载中断、停滞或文件过小")
		}
	}
	elapsed := time.Since(start)
	r.summarize(total, elapsed, seconds[:min(int(elapsed/time.Second), len(seconds))])
	return nil
}

func (n *node) measure(ip string, port int, useTLS bool) (speedResult, error) {
	addr := endpoint(ip, port)
	r := speedResult{address: addr}
	var err error
	r.tcp, r.center, err = n.edgeProbe(addr, useTLS)
	if err != nil {
		return r, err
	}
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	target := scheme + "://" + speedTestDomain + "/" + speedTestFile
	var dial dialFunc = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", addr)
	}
	if n != nil {
		target = tunnelTarget
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second+(attempts+1)*requests.interval)
		defer cancel()
		open, closeNode, err := n.open(ctx, ip, port)
		if err != nil {
			return r, err
		}
		defer closeNode()
		dial = open
	}
	transport := &http.Transport{DialContext: dial, DisableKeepAlives: true, DisableCompression: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return measureRequests(client, target, r)
}

func measureRequests(client *http.Client, target string, r speedResult) (speedResult, error) {
	for range attempts {
		if err := requests.wait(); err != nil {
			return r, err
		}
		elapsed, err := probe(client, target)
		// A failed probe already disqualifies this port. Never retry a 429.
		if err != nil {
			return r, err
		}
		r.successes++
		r.latency += elapsed
	}
	r.latency /= attempts
	if err := requests.wait(); err != nil {
		return r, err
	}
	client.Timeout = sampleTime
	if err := download(client, target, &r); err != nil {
		return r, err
	}
	return r, nil
}
