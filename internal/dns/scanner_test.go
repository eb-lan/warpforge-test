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
