package main

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// All ports and rounds in this process share the same cooldown. The server
// may rate-limit an entire client, even if the next request uses another IP.
type rateLimit struct {
	source string
	until  time.Time
}

func (e *rateLimit) Error() string {
	return fmt.Sprintf("%s返回 HTTP 429，已停止本轮。请在 %s 后重试。", e.source, e.until.Local().Format("2006-01-02 15:04:05"))
}

func retryTime(value string, now time.Time) time.Time {
	value = strings.TrimSpace(value)
	if seconds, err := strconv.ParseUint(value, 10, 63); err == nil && seconds > 0 && seconds <= uint64((1<<63-1)/time.Second) {
		return now.Add(time.Duration(seconds) * time.Second)
	}
	if t, err := http.ParseTime(value); err == nil && t.After(now) {
		return t
	}
	return now.Add(time.Minute)
}

type requestGate struct {
	mu       sync.Mutex
	blocked  *rateLimit
	last     time.Time
	interval time.Duration
}

var requests = &requestGate{interval: 10 * time.Second}

func (g *requestGate) onResponse(resp *http.Response, source string) error {
	if resp.StatusCode != http.StatusTooManyRequests {
		return nil
	}
	until := retryTime(resp.Header.Get("Retry-After"), time.Now())
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.blocked == nil || until.After(g.blocked.until) {
		g.blocked = &rateLimit{source, until}
	}
	return g.blocked
}

func (g *requestGate) check() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.blocked != nil {
		return g.blocked
	}
	return nil
}

// A 429 stops the entire round even when in-flight requests outlast
// Retry-After. Only a new menu selection can start another round.
func (g *requestGate) begin() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.blocked != nil && time.Now().Before(g.blocked.until) {
		return g.blocked
	}
	g.blocked = nil
	return nil
}

// The request and download timers start only after the gate opens.
func (g *requestGate) wait() error {
	for {
		g.mu.Lock()
		now := time.Now()
		if g.blocked != nil {
			err := g.blocked
			g.mu.Unlock()
			return err
		}
		delay := g.last.Add(g.interval).Sub(now)
		if delay <= 0 {
			g.last = now
			g.mu.Unlock()
			return nil
		}
		g.mu.Unlock()
		fmt.Printf("等待 %d 秒再请求测速目标…\n", (delay+time.Second-1)/time.Second)
		time.Sleep(delay)
	}
}
