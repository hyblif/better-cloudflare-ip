package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestRetryTime(t *testing.T) {
	now := time.Date(2026, 5, 1, 11, 0, 0, 0, time.UTC)
	for value, want := range map[string]time.Duration{
		" 90 ": 90 * time.Second, now.Add(3 * time.Minute).Format(http.TimeFormat): 3 * time.Minute,
		"invalid": time.Minute, "": time.Minute, "-3": time.Minute,
	} {
		if got := retryTime(value, now).Sub(now); got != want {
			t.Errorf("%q: got %s want %s", value, got, want)
		}
	}
}

func Test429StopsRound(t *testing.T) {
	for _, limitAt := range []int32{1, 2, 4} {
		t.Run(fmt.Sprint(limitAt), func(t *testing.T) {
			old := requests
			requests = &requestGate{}
			defer func() { requests = old }()
			var hits atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if hits.Add(1) >= limitAt {
					w.Header().Set("Retry-After", "120")
					w.WriteHeader(http.StatusTooManyRequests)
					return
				}
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Write(make([]byte, 1024))
			}))
			defer s.Close()
			calls := 0
			before := time.Now()
			result, ok := bestPort("192.0.2.1", true, 1, []int{443, 8443, 2053}, func(ip string, port int, _ bool) (speedResult, error) {
				calls++
				if port == 443 {
					return speedResult{address: endpoint(ip, port), average: 2, successes: 3}, nil
				}
				return measureRequests(s.Client(), s.URL, speedResult{})
			})
			if calls != 2 || ok || result.address != "192.0.2.1:443" || hits.Load() != limitAt {
				t.Fatalf("unexpected retry or lost result: %v %v %d %d", result, ok, calls, hits.Load())
			}
			if requests.begin() == nil || requests.blocked.until.Before(before.Add(120*time.Second)) {
				t.Fatal("cooldown ignored")
			}
			if _, err := measureRequests(s.Client(), s.URL, speedResult{}); err == nil || hits.Load() != limitAt {
				t.Fatal("made request during cooldown")
			}
			requests.blocked.until = time.Now().Add(-time.Second)
			if requests.check() == nil || requests.begin() != nil || requests.check() != nil {
				t.Fatal("resume only on next round")
			}
		})
	}
}

func TestPacingAcrossRequests(t *testing.T) {
	g := &requestGate{interval: 15 * time.Millisecond}
	for range 3 {
		prev := g.last
		if err := g.wait(); err != nil || g.last.Sub(prev) < g.interval {
			t.Fatal("request sent too soon", err)
		}
	}
}

func TestEdge429WithCFRay(t *testing.T) {
	old := requests
	requests = &requestGate{}
	defer func() { requests = old }()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("CF-Ray", "123-SEA")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer s.Close()
	if _, _, err := (*node)(nil).edgeProbe(s.Listener.Addr().String(), false); err == nil || requests.check() == nil {
		t.Fatal("429 treated as valid edge")
	}
}
