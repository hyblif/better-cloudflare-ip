package main

import (
	"slices"
	"testing"
)

func TestBestPort(t *testing.T) {
	for _, tc := range []struct {
		name, ip string
		tls      bool
		ports    []int
		speeds   []int
		want     speedResult
	}{
		{"below target", "192.0.2.1", true, []int{8443, 2053, 2083, 2087, 2096, 443}, []int{127, 0, 15, 0, 0, 120}, speedResult{"192.0.2.1:8443", 127, 10, "A"}},
		{"all failed", "192.0.2.1", true, []int{443, 2053, 2083, 2087, 2096, 8443}, []int{0, 0, 0, 0, 0, 0}, speedResult{}},
		{"8443 fails but 443 meets target", "192.0.2.1", true, []int{8443, 2053, 2083, 2087, 2096, 443}, []int{0, 0, 0, 0, 0, 128}, speedResult{"192.0.2.1:443", 128, 15, "F"}},
		{"443 slow but 8443 faster", "192.0.2.1", true, []int{443, 2053, 2083, 2087, 2096, 8443}, []int{80, 129, 0, 0, 0, 200}, speedResult{"192.0.2.1:8443", 200, 15, "F"}},
		{"TLS IPv6", "2001:db8::1", true, []int{8443, 2053, 2083, 2087, 2096, 443}, []int{128, 0, 130, 300, 200, 0}, speedResult{"[2001:db8::1]:2087", 300, 13, "D"}},
		{"HTTP tie", "192.0.2.1", false, []int{80, 8080, 8880, 2052, 2082, 2086, 2095}, []int{200, 200, 0, 0, 0, 0, 0}, speedResult{"192.0.2.1:80", 200, 10, "A"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []int
			ports := proxyPorts(tc.tls)
			i := slices.Index(ports, tc.ports[0])
			ports[0], ports[i] = ports[i], ports[0]
			got, ok := bestPort(tc.ip, tc.tls, 128, ports, func(ip string, port int, tls bool) (int, int, string) {
				i := len(calls)
				if ip != tc.ip || tls != tc.tls || i >= len(tc.speeds) {
					t.Fatalf("unexpected call: %s %d TLS=%v", ip, port, tls)
				}
				calls = append(calls, port)
				return tc.speeds[i], 10 + i, string(rune('A' + i))
			})
			if !slices.Equal(calls, tc.ports) || got != tc.want || ok != (tc.want.peakKB >= 128) {
				t.Fatalf("ports %v, result %+v, ok %v", calls, got, ok)
			}
		})
	}
}

func TestRoundPorts(t *testing.T) {
	for _, tls := range []bool{true, false} {
		want := proxyPorts(tls)
		slices.Sort(want)
		for range 50 {
			got := roundPorts(tls)
			slices.Sort(got)
			if !slices.Equal(got, want) {
				t.Fatalf("ports %v, want %v", got, want)
			}
		}
	}
}

func TestSpeedCandidates(t *testing.T) {
	results := []RTTResult{{IP: "192.0.2.1", LatencyMs: 30}, {IP: "192.0.2.2", LatencyMs: 8}, {IP: "192.0.2.3", LatencyMs: 12}}
	if got := speedCandidates(results, true); len(got) != 1 || got[0].IP != "192.0.2.2" {
		t.Fatalf("expected only lowest RTT for TLS, got %v", got)
	}
	if got := speedCandidates(results, false); len(got) != 3 {
		t.Fatalf("expected all three HTTP candidates, got %v", got)
	}
	if got := speedCandidates(nil, true); len(got) != 0 {
		t.Fatal(got)
	}
}
