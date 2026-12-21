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
		want     string
	}{
		{"below target", "192.0.2.1", true, []int{8443, 2053, 2083, 2087, 2096, 443}, []int{127, 0, 15, 0, 0, 120}, "192.0.2.1:8443"},
		{"all failed", "192.0.2.1", true, []int{443, 2053, 2083, 2087, 2096, 8443}, []int{0, 0, 0, 0, 0, 0}, ""},
		{"8443 fails but 443 meets target", "192.0.2.1", true, []int{8443, 2053, 2083, 2087, 2096, 443}, []int{0, 0, 0, 0, 0, 128}, "192.0.2.1:443"},
		{"443 slow but 8443 faster", "192.0.2.1", true, []int{443, 2053, 2083, 2087, 2096, 8443}, []int{80, 129, 0, 0, 0, 200}, "192.0.2.1:8443"},
		{"TLS IPv6", "2001:db8::1", true, []int{8443, 2053, 2083, 2087, 2096, 443}, []int{128, 0, 130, 300, 200, 0}, "[2001:db8::1]:2087"},
		{"HTTP tie", "192.0.2.1", false, []int{80, 8080, 8880, 2052, 2082, 2086, 2095}, []int{200, 200, 0, 0, 0, 0, 0}, "192.0.2.1:80"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []int
			ports := proxyPorts(tc.tls)
			i := slices.Index(ports, tc.ports[0])
			ports[0], ports[i] = ports[i], ports[0]
			got, ok := bestPort(tc.ip, tc.tls, 128, ports, func(ip string, port int, tls bool) (speedResult, error) {
				i := len(calls)
				if ip != tc.ip || tls != tc.tls || i >= len(tc.speeds) {
					t.Fatalf("unexpected call: %s %d TLS=%v", ip, port, tls)
				}
				calls = append(calls, port)
				return speedResult{address: endpoint(ip, port), successes: 3, average: float64(tc.speeds[i]) / 8, peak: float64(500 - i)}, nil
			})
			if !slices.Equal(calls, tc.ports) || got.address != tc.want || ok != (slices.Max(tc.speeds) >= 128) {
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
