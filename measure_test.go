package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestResponseChecks(t *testing.T) {
	for _, status := range []int{204, 302, 403, 200, 206} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(status)
			if status == 200 {
				io.WriteString(w, "too short")
			}
		}))
		if _, err := probe(s.Client(), s.URL); err == nil {
			t.Errorf("accepted invalid response %d", status)
		}
		s.Close()
	}
}

func TestMeasurements(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var last int
		fmt.Sscanf(r.Header.Get("Range"), "bytes=0-%d", &last)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/104857600", last))
		w.WriteHeader(206)
		io.WriteString(w, strings.Repeat("a", last+1))
	}))
	defer s.Close()
	if _, err := probe(s.Client(), s.URL); err != nil {
		t.Fatal(err)
	}
	var r speedResult
	if err := download(s.Client(), s.URL, &r); err != nil || r.average <= 0 {
		t.Fatal(r, err)
	}
	r.summarize(4000000, 2*time.Second, []int{1000000, 3000000})
	if r.average != 2 || r.peak != 3 || r.variation != 50 {
		t.Fatal(r)
	}
}

func TestRejectFailedProbe(t *testing.T) {
	r, ok := bestPort("192.0.2.1", true, 1, []int{443, 8443}, func(ip string, p int, _ bool) (speedResult, error) {
		if p == 443 {
			return speedResult{successes: 2, average: 20}, errors.New("failed")
		}
		return speedResult{successes: 3, average: 1, address: endpoint(ip, p)}, nil
	})
	if !ok || r.address != "192.0.2.1:8443" {
		t.Fatal(r)
	}
}
