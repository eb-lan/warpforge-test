package dns

import (
	"reflect"
	"testing"
	"time"
)

func TestFindProvider(t *testing.T) {
	p, ok := FindProvider("geohide")
	if !ok || p.Key != "geohide" || len(p.StaticIPs) < 2 {
		t.Fatalf("expected geohide provider, got ok=%v %+v", ok, p)
	}
	p, ok = FindProvider("dagami")
	if !ok || p.Key != "dagami" {
		t.Fatalf("expected dagami provider, got ok=%v %+v", ok, p)
	}
	if _, ok := FindProvider("nonexistent-dns-provider"); ok {
		t.Fatal("expected unknown provider to return false")
	}
}

func TestAggregateByServiceFiltersDeadNodes(t *testing.T) {
	providers := []ProviderSpec{
		{Key: "geohide", Label: "Geohide DNS", StaticIPs: []string{"5.175.161.3", "45.13.237.213"}},
		{Key: "cloudflare", Label: "Cloudflare", StaticIPs: []string{"1.1.1.1"}, IsStandard: true},
	}
	nodes := []ProbeResult{
		{
			IP:              "5.175.161.3",
			ProviderKey:     "geohide",
			Provider:        "Geohide DNS",
			Category:        CatSmartIPv4,
			WebLatency:      90 * time.Millisecond,
			AvgHTTPSLatency: 400 * time.Millisecond,
			StabilityOK:     4,
			StabilityTotal:  4,
			ExitLoc:         "NL",
			ExitColo:        "AMS",
			Tags:            []string{"UDP:53", "IPv4-only", "Gemini"},
		},
		{
			IP:          "45.13.237.213",
			ProviderKey: "geohide",
			Provider:    "Geohide DNS",
			Category:    CatUnavailable,
			Tags:        []string{"UDP:53-timeout"},
		},
		{
			IP:          "1.1.1.1",
			ProviderKey: "cloudflare",
			Provider:    "Cloudflare",
			Category:    CatStandard,
			WebLatency:  45 * time.Millisecond,
			Tags:        []string{"UDP:53", "no-geo-bypass"},
		},
	}

	services := AggregateByService(providers, nodes)
	if len(services) != 2 {
		t.Fatalf("expected 2 services, got %d", len(services))
	}
	if services[0].Key != "geohide" {
		t.Fatalf("expected geohide ranked first, got %s", services[0].Key)
	}
	if !reflect.DeepEqual(services[0].HealthyIPs, []string{"5.175.161.3"}) {
		t.Fatalf("unexpected healthy IPs: %v", services[0].HealthyIPs)
	}
	if !reflect.DeepEqual(services[0].DeadIPs, []string{"45.13.237.213"}) {
		t.Fatalf("unexpected dead IPs: %v", services[0].DeadIPs)
	}
}

func TestAggregateByServiceSeparatesIPv6NodesAndStats(t *testing.T) {
	providers := []ProviderSpec{
		{Key: "malw", Label: "dns.malw.link", Host: "dns.malw.link"},
	}
	nodes := []ProbeResult{
		{
			IP:                "192.0.2.10",
			ProviderKey:       "malw",
			Provider:          "dns.malw.link",
			Category:          CatSmartDualStack,
			WebLatency:        50 * time.Millisecond,
			StabilityOK:       2,
			StabilityTotal:    2,
			AvgHTTPSLatency:   120 * time.Millisecond,
			ExitLoc:           "DE",
			ExitColo:          "FRA",
			StabilityOKV6:     2,
			StabilityTotalV6:  2,
			AvgHTTPSLatencyV6: 140 * time.Millisecond,
			ExitLocV6:         "NL",
			ExitColoV6:        "AMS",
			Tags:              []string{"Gemini:v6"},
		},
		{
			IP:                "2001:db8::53",
			ProviderKey:       "malw",
			Provider:          "dns.malw.link",
			Category:          CatSmartDualStack,
			WebLatency:        60 * time.Millisecond,
			StabilityOKV6:     2,
			StabilityTotalV6:  2,
			AvgHTTPSLatencyV6: 150 * time.Millisecond,
			ExitLocV6:         "NL",
			ExitColoV6:        "AMS",
		},
		{
			IP:          "2001:db8::dead",
			ProviderKey: "malw",
			Provider:    "dns.malw.link",
			Category:    CatUnavailable,
			Tags:        []string{"UDP:53-timeout"},
		},
	}

	services := AggregateByService(providers, nodes)
	if len(services) != 1 {
		t.Fatalf("expected 1 service, got %d", len(services))
	}
	s := services[0]
	if !reflect.DeepEqual(s.HealthyIPs, []string{"192.0.2.10"}) {
		t.Fatalf("unexpected HealthyIPs: %v", s.HealthyIPs)
	}
	if !reflect.DeepEqual(s.HealthyV6IPs, []string{"2001:db8::53"}) {
		t.Fatalf("unexpected HealthyV6IPs: %v", s.HealthyV6IPs)
	}
	if !reflect.DeepEqual(s.DeadV6IPs, []string{"2001:db8::dead"}) {
		t.Fatalf("unexpected DeadV6IPs: %v", s.DeadV6IPs)
	}
	if s.StabilityOKV6 != 4 || s.StabilityTotalV6 != 4 || s.ExitSummaryV6 != "NL/AMS" {
		t.Fatalf("unexpected v6 aggregate stats: ok=%d tot=%d exit=%s", s.StabilityOKV6, s.StabilityTotalV6, s.ExitSummaryV6)
	}
}
