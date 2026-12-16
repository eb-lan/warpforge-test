package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"warpforge/internal/config"
	"warpforge/internal/dns"
	"warpforge/internal/warp"
)

type apiError struct {
	Error string `json:"error"`
}

func runAPI(ctx context.Context, args []string) int {
	if len(args) == 0 {
		writeJSON(apiError{Error: "missing api subcommand (env|register|preset|scan-endpoints|scan-dns|smoke|render)"})
		return 1
	}

	readBody := func() ([]byte, error) {
		return io.ReadAll(os.Stdin)
	}

	switch args[0] {
	case "env":
		providers := dns.LoadProviders("")
		if providers == nil {
			providers = make([]dns.ProviderSpec, 0)
		}
		writeJSON(map[string]any{
			"active_vpn":      nonNilStrings(detectActiveVPNInterfaces()),
			"can_bypass_mark": warp.CanSetMark(),
			"providers":       providers,
		})
		return 0

	case "save-providers":
		raw, err := readBody()
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		var req struct {
			Path      string             `json:"path"`
			Providers []dns.ProviderSpec `json:"providers"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		if err := dns.SaveProviders(req.Path, req.Providers); err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		writeJSON(map[string]any{"saved": len(req.Providers)})
		return 0

	case "register":
		raw, err := readBody()
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		var req struct {
			AccountPath string `json:"account_path"`
			Fresh       bool   `json:"fresh"`
			Reuse       bool   `json:"reuse"`
			Proxy       string `json:"proxy"`
			BypassMark  string `json:"bypass_mark"`
		}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &req); err != nil {
				writeJSON(apiError{Error: err.Error()})
				return 1
			}
		}
		// Automatic GUI actions must not rotate a key used by an exported config.
		if req.Reuse && !req.Fresh && req.AccountPath != "" {
			acct, err := warp.LoadAccount(req.AccountPath)
			if err == nil {
				writeJSON(acct)
				return 0
			}
			if !os.IsNotExist(err) {
				writeJSON(apiError{Error: err.Error()})
				return 1
			}
		}
		mark, err := parseMarkChecked(req.BypassMark)
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		client, err := warp.NewDirectHTTPClient(req.Proxy, mark, 15*time.Second)
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		acct, err := warp.RotateOrRegister(ctx, client, req.AccountPath, req.Fresh)
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		if req.AccountPath != "" {
			if err := warp.SaveAccount(req.AccountPath, acct); err != nil {
				writeJSON(apiError{Error: err.Error()})
				return 1
			}
		}
		writeJSON(acct)
		return 0

	case "preset":
		raw, err := readBody()
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		var req struct {
			Version        string `json:"version"`
			I1Profile      string `json:"i1_profile"`
			I1Input        string `json:"i1_input"`
			RandomizeAWG30 bool   `json:"randomize_awg30"`
		}
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &req)
		}
		obf, err := warp.PresetObfuscationWithInput(req.Version, req.I1Profile, req.I1Input, req.RandomizeAWG30)
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		writeJSON(obf)
		return 0

	case "scan-endpoints":
		raw, err := readBody()
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		var req struct {
			Account       warp.Account     `json:"account"`
			Obfuscation   warp.Obfuscation `json:"obfuscation"`
			Sample        int              `json:"sample"`
			Workers       int              `json:"workers"`
			AllPorts      bool             `json:"all_ports"`
			ExtraTargets  []string         `json:"extra_targets"`
			BypassMark    string           `json:"bypass_mark"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		mark, err := parseMarkChecked(req.BypassMark)
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		res, err := warp.ScanEndpoints(ctx, req.Account, req.Obfuscation, warp.ScanOptions{
			SamplePerPool: req.Sample,
			Workers:       req.Workers,
			Timeout:       3 * time.Second,
			PingCount:     4,
			AllPorts:      req.AllPorts,
			BypassMark:    mark,
			ExtraTargets:  req.ExtraTargets,
		}, nil)
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		type epJSON struct {
			Endpoint string  `json:"endpoint"`
			Colo     string  `json:"colo"`
			Loc      string  `json:"loc"`
			ExitIP   string  `json:"exit_ip"`
			RTTMs    int64   `json:"rtt_ms"`
			Loss     float64 `json:"loss"`
		}
		out := make([]epJSON, 0, len(res))
		for _, r := range res {
			out = append(out, epJSON{
				Endpoint: r.Endpoint,
				Colo:     r.Colo,
				Loc:      r.Loc,
				ExitIP:   r.ExitIP,
				RTTMs:    r.RTT.Milliseconds(),
				Loss:     r.Loss,
			})
		}
		writeJSON(map[string]any{"endpoints": out})
		return 0

	case "scan-dns":
		raw, err := readBody()
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		var req struct {
			Account       warp.Account       `json:"account"`
			Obfuscation   warp.Obfuscation   `json:"obfuscation"`
			Endpoint      string             `json:"endpoint"`
			ServiceKeys   []string           `json:"service_keys"`
			Providers     []dns.ProviderSpec `json:"providers"`
			Probes        int                `json:"probes"`
			CompareDirect bool               `json:"compare_direct"`
			BypassMark    string             `json:"bypass_mark"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		mark, err := parseMarkChecked(req.BypassMark)
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		catalog := req.Providers
		if len(catalog) == 0 {
			catalog = dns.LoadProviders("")
		}
		var providers []dns.ProviderSpec
		if len(req.ServiceKeys) > 0 {
			for _, k := range req.ServiceKeys {
				if strings.EqualFold(k, "all") {
					providers = nil
					break
				}
				if p, ok := dns.FindProviderIn(catalog, k); ok {
					providers = append(providers, p)
				}
			}
		}
		if len(providers) == 0 {
			providers = catalog
		}

		var tun *warp.Tunnel
		if strings.TrimSpace(req.Endpoint) != "" {
			tun, err = warp.ConnectTunnel(ctx, req.Account, req.Obfuscation, req.Endpoint, mark, nil, warp.TunnelMTU)
			if err != nil {
				writeJSON(apiError{Error: err.Error()})
				return 1
			}
			defer tun.Close()
		}

		nodes, err := dns.ScanProviders(ctx, dns.ScanOptions{
			Probes:          req.Probes,
			Timeout:         3 * time.Second,
			Workers:         8,
			Tunnel:          tun,
			DirectBypassMk:  mark,
			CompareDirect:   req.CompareDirect,
			CustomProviders: providers,
		})
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		services := dns.AggregateByService(providers, nodes)
		type svcJSON struct {
			Key        string   `json:"key"`
			Label      string   `json:"label"`
			Category   string   `json:"category"`
			HealthyIPs []string `json:"healthy_ips"`
			DeadIPs    []string `json:"dead_ips"`
			TotalNodes int      `json:"total_nodes"`
			WebMs      int64    `json:"web_ms"`
			HTTPSMs    int64    `json:"https_ms"`
			StabOK     int      `json:"stab_ok"`
			StabTotal  int      `json:"stab_total"`
			Exit       string   `json:"exit"`
			Tags       []string `json:"tags"`
		}
		out := make([]svcJSON, 0, len(services))
		for _, s := range services {
			out = append(out, svcJSON{
				Key:        s.Key,
				Label:      s.Label,
				Category:   string(s.Category),
				HealthyIPs: nonNilStrings(s.HealthyIPs),
				DeadIPs:    nonNilStrings(s.DeadIPs),
				TotalNodes: len(s.HealthyIPs) + len(s.DeadIPs),
				WebMs:      s.AvgWebLatency.Milliseconds(),
				HTTPSMs:    s.AvgHTTPSLatency.Milliseconds(),
				StabOK:     s.StabilityOK,
				StabTotal:  s.StabilityTotal,
				Exit:       s.ExitSummary,
				Tags:       nonNilStrings(s.Tags),
			})
		}
		writeJSON(map[string]any{"services": out})
		return 0

	case "smoke":
		raw, err := readBody()
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		var req struct {
			Account     warp.Account     `json:"account"`
			Obfuscation warp.Obfuscation `json:"obfuscation"`
			Endpoint    string           `json:"endpoint"`
			DNS         []string         `json:"dns"`
			MTU         int              `json:"mtu"`
			BypassMark  string           `json:"bypass_mark"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		mark, err := parseMarkChecked(req.BypassMark)
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		meta, checks, err := config.RunSmokeTest(ctx, req.Account, req.Obfuscation, req.Endpoint, req.DNS, req.MTU, mark)
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		writeJSON(map[string]any{
			"meta": map[string]string{
				"exit_ip": meta.ExitIP,
				"colo":    meta.Colo,
				"loc":     meta.Loc,
			},
			"checks": checks,
		})
		return 0

	case "render":
		raw, err := readBody()
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		var req struct {
			Account     warp.Account         `json:"account"`
			Obfuscation warp.Obfuscation     `json:"obfuscation"`
			Options     config.RenderOptions `json:"options"`
			OutPath     string               `json:"out_path"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		text := config.RenderAmneziaWG(req.Account, req.Obfuscation, req.Options)
		if strings.TrimSpace(req.OutPath) != "" {
			if err := os.WriteFile(req.OutPath, []byte(text), 0600); err != nil {
				writeJSON(apiError{Error: err.Error()})
				return 1
			}
		}
		writeJSON(map[string]string{"conf": text})
		return 0

	default:
		writeJSON(apiError{Error: fmt.Sprintf("unknown api command %q", args[0])})
		return 1
	}
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return make([]string, 0)
	}
	return in
}

func writeJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
