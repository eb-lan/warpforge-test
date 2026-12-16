package dns

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"warpforge/internal/warp"
)

const DefaultProvidersFile = "dns-providers.json"

// Category classifies DNS services by behavior and compatibility instead of mixing them.
type Category string

const (
	CatStandard       Category = "Standard (no geo-bypass)"
	CatSmartIPv4      Category = "SmartDNS [IPv4-clean]"
	CatSmartDualStack Category = "SmartDNS [IPv6/AAAA]"
	CatSmartPartial   Category = "SmartDNS [Partial/Special]"
	CatUnavailable    Category = "Unavailable / DoH-only"
)

// ProviderSpec defines a DNS service and its IP pool (or hostname to resolve).
type ProviderSpec struct {
	Key        string   `json:"key"`
	Label      string   `json:"label"`
	Host       string   `json:"host,omitempty"`
	StaticIPs  []string `json:"static_ips,omitempty"`
	IsStandard bool     `json:"standard"`
	KnownNote  string   `json:"note,omitempty"`
}

// DefaultProviders lists supported SmartDNS pools and standard public resolvers.
var DefaultProviders = []ProviderSpec{
	{
		Key:   "geohide",
		Label: "Geohide DNS",
		StaticIPs: []string{
			"5.175.161.3",
			"5.175.161.40",
			"37.221.93.128",
			"37.221.93.141",
			"31.25.239.132",
			"143.20.64.192",
			"45.13.237.213",
		},
	},
	{Key: "wlrus", Label: "dns.wlrus.cfd", Host: "dns.wlrus.cfd"},
	{Key: "bezmezhau", Label: "dns.bezmezhau.com", Host: "dns.bezmezhau.com"},
	{Key: "webshift", Label: "d.webshiftvpn.ru", Host: "d.webshiftvpn.ru"},
	{Key: "dagami", Label: "dns.dagami.ru", Host: "dns.dagami.ru"},
	{Key: "malw", Label: "dns.malw.link", Host: "dns.malw.link"},
	{Key: "geodema", Label: "dns.geodema.love", Host: "dns.geodema.love"},
	{Key: "dns-ai", Label: "dns.dns-ai.ru", Host: "dns.dns-ai.ru", KnownNote: "often RU-IP only"},
	{Key: "magicdns", Label: "dns.magicdns.ru", Host: "dns.magicdns.ru"},
	{Key: "zapret", Label: "dns.zapret.moe", Host: "dns.zapret.moe", KnownNote: "often DoH-only"},
	{Key: "cloudflare", Label: "Cloudflare", StaticIPs: []string{"1.1.1.1", "1.0.0.1"}, IsStandard: true},
	{Key: "google", Label: "Google DNS", StaticIPs: []string{"8.8.8.8", "8.8.4.4"}, IsStandard: true},
	{Key: "quad9", Label: "Quad9", StaticIPs: []string{"9.9.9.9"}, IsStandard: true},
}

var directGooglePrefixes = []string{
	"142.250.", "142.251.", "172.217.", "216.58.", "64.233.", "74.125.", "192.178.",
}

// ProbeResult captures a single DNS node's behavior, coverage, exit region, and stability.
type ProbeResult struct {
	IP              string
	ProviderKey     string
	Provider        string
	Category        Category
	Tags            []string
	WebLatency      time.Duration
	ExitLoc         string
	ExitColo        string
	ExitIP          string
	HasAAAA         bool
	ProxiesGemini   bool
	ProxiesChatGPT  bool
	ProxiesClaude   bool
	ProxiesDailyAPI bool
	CloudcodeDirect bool
	StabilityOK     int
	StabilityTotal  int
	AvgHTTPSLatency time.Duration
	ReachableDirect bool
	ReachableTunnel bool
	Error           string
}

// ServiceResult aggregates all probed nodes for a single DNS service grid.
type ServiceResult struct {
	Key             string
	Label           string
	Category        Category
	HealthyIPs      []string
	DeadIPs         []string
	Nodes           []ProbeResult
	AvgWebLatency   time.Duration
	AvgHTTPSLatency time.Duration
	StabilityOK     int
	StabilityTotal  int
	ExitSummary     string
	Tags            []string
}

// DialFunc dials TCP or UDP (through netstack tunnel or host socket).
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// ScanOptions configures DNS scanning.
type ScanOptions struct {
	Probes          int
	Timeout         time.Duration
	Workers         int
	Tunnel          *warp.Tunnel
	DirectBypassMk  uint32
	CompareDirect   bool
	CustomProviders []ProviderSpec
}

// LoadProviders reads provider specs from path (or executable dir fallback), returning DefaultProviders if absent.
func LoadProviders(path string) []ProviderSpec {
	var candidates []string
	if strings.TrimSpace(path) != "" {
		candidates = append(candidates, path)
	}
	candidates = append(candidates, DefaultProvidersFile)
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), DefaultProvidersFile))
	}

	for _, c := range candidates {
		data, err := os.ReadFile(c)
		if err != nil {
			continue
		}
		var list []ProviderSpec
		if err := json.Unmarshal(data, &list); err == nil && len(list) > 0 {
			return list
		}
	}
	out := make([]ProviderSpec, len(DefaultProviders))
	copy(out, DefaultProviders)
	return out
}

// SaveProviders writes the provider list to JSON (preferring the existing file location).
func SaveProviders(path string, list []ProviderSpec) error {
	if strings.TrimSpace(path) == "" || path == DefaultProvidersFile {
		target := DefaultProvidersFile
		if _, err := os.Stat(target); err != nil {
			if exe, eerr := os.Executable(); eerr == nil {
				exeFile := filepath.Join(filepath.Dir(exe), DefaultProvidersFile)
				if _, est := os.Stat(exeFile); est == nil {
					target = exeFile
				}
			}
		}
		path = target
	}
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

// FindProvider matches a provider by key or substring in DefaultProviders.
func FindProvider(query string) (ProviderSpec, bool) {
	return FindProviderIn(LoadProviders(""), query)
}

// FindProviderIn matches a provider by key, label, or host in the supplied slice.
func FindProviderIn(list []ProviderSpec, query string) (ProviderSpec, bool) {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return ProviderSpec{}, false
	}
	for _, p := range list {
		if strings.ToLower(p.Key) == q || strings.ToLower(p.Label) == q || strings.ToLower(p.Host) == q {
			return p, true
		}
	}
	for _, p := range list {
		if strings.Contains(strings.ToLower(p.Key), q) || strings.Contains(strings.ToLower(p.Label), q) {
			return p, true
		}
	}
	return ProviderSpec{}, false
}

// ScanProviders tests standard and SmartDNS servers and returns per-node probe results.
func ScanProviders(ctx context.Context, opts ScanOptions) ([]ProbeResult, error) {
	if opts.Probes <= 0 {
		opts.Probes = 4
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 3 * time.Second
	}
	if opts.Workers <= 0 {
		opts.Workers = 8
	}

	providers := opts.CustomProviders
	if len(providers) == 0 {
		providers = DefaultProviders
	}

	tunnelDial := hostDialer(opts.DirectBypassMk)
	if opts.Tunnel != nil {
		tunnelDial = opts.Tunnel.Net().DialContext
	}
	directDial := hostDialer(opts.DirectBypassMk)

	type job struct {
		provider ProviderSpec
		ip       string
	}

	var jobs []job
	for _, p := range providers {
		ips := p.StaticIPs
		if len(ips) == 0 && p.Host != "" {
			resolved := resolveViaResolvers(ctx, tunnelDial, p.Host, opts.Timeout)
			if len(resolved) == 0 && opts.Tunnel != nil {
				resolved = resolveViaResolvers(ctx, directDial, p.Host, opts.Timeout)
			}
			ips = resolved
		}
		if len(ips) == 0 {
			jobs = append(jobs, job{provider: p, ip: ""})
			continue
		}
		for _, ip := range ips {
			jobs = append(jobs, job{provider: p, ip: ip})
		}
	}

	jobCh := make(chan job, len(jobs))
	for _, j := range jobs {
		jobCh <- j
	}
	close(jobCh)

	var (
		mu      sync.Mutex
		results []ProbeResult
		wg      sync.WaitGroup
	)

	for w := 0; w < opts.Workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobCh {
				if ctx.Err() != nil {
					return
				}
				if j.ip == "" {
					mu.Lock()
					results = append(results, ProbeResult{
						IP:          "-",
						ProviderKey: j.provider.Key,
						Provider:    j.provider.Label,
						Category:    CatUnavailable,
						Tags:        []string{"NO_A_RECORD"},
						Error:       "could not resolve provider hostname",
					})
					mu.Unlock()
					continue
				}
				res := probeSingleIP(ctx, j.provider, j.ip, tunnelDial, directDial, opts)
				mu.Lock()
				results = append(results, res)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	sortResults(results)
	return results, nil
}

// AggregateByService groups per-node probes into selectable service grids, excluding dead IPs from HealthyIPs.
func AggregateByService(providers []ProviderSpec, nodes []ProbeResult) []ServiceResult {
	if len(providers) == 0 {
		providers = DefaultProviders
	}
	byKey := make(map[string][]ProbeResult)
	for _, n := range nodes {
		k := n.ProviderKey
		if k == "" {
			k = n.Provider
		}
		byKey[k] = append(byKey[k], n)
	}

	var out []ServiceResult
	seenKeys := make(map[string]bool)
	process := func(key, label string, group []ProbeResult) {
		if len(group) == 0 {
			return
		}
		sortResults(group)
		sr := ServiceResult{
			Key:   key,
			Label: label,
			Nodes: group,
		}

		var webSum, httpsSum time.Duration
		var webCnt, httpsCnt int
		bestCat := CatUnavailable
		catRank := categoryOrder()
		exitSet := make(map[string]bool)
		tagSet := make(map[string]bool)

		for _, n := range group {
			if n.Category == CatUnavailable {
				if n.IP != "" && n.IP != "-" {
					sr.DeadIPs = append(sr.DeadIPs, n.IP)
				}
				continue
			}
			sr.HealthyIPs = append(sr.HealthyIPs, n.IP)
			if catRank[n.Category] < catRank[bestCat] {
				bestCat = n.Category
			}
			if n.WebLatency > 0 {
				webSum += n.WebLatency
				webCnt++
			}
			if n.StabilityTotal > 0 {
				sr.StabilityOK += n.StabilityOK
				sr.StabilityTotal += n.StabilityTotal
			}
			if n.AvgHTTPSLatency > 0 {
				httpsSum += n.AvgHTTPSLatency
				httpsCnt++
			}
			if n.ExitLoc != "" {
				ex := n.ExitLoc
				if n.ExitColo != "" {
					ex += "/" + n.ExitColo
				}
				exitSet[ex] = true
			}
			for _, t := range n.Tags {
				if !tagSet[t] {
					tagSet[t] = true
					sr.Tags = append(sr.Tags, t)
				}
			}
		}

		if len(sr.HealthyIPs) == 0 {
			sr.Category = CatUnavailable
			for _, n := range group {
				for _, t := range n.Tags {
					if !tagSet[t] {
						tagSet[t] = true
						sr.Tags = append(sr.Tags, t)
					}
				}
			}
		} else {
			sr.Category = bestCat
		}

		if webCnt > 0 {
			sr.AvgWebLatency = webSum / time.Duration(webCnt)
		}
		if httpsCnt > 0 {
			sr.AvgHTTPSLatency = httpsSum / time.Duration(httpsCnt)
		}
		if len(exitSet) > 0 {
			var exits []string
			for ex := range exitSet {
				exits = append(exits, ex)
			}
			sort.Strings(exits)
			sr.ExitSummary = strings.Join(exits, ",")
		} else {
			sr.ExitSummary = "-"
		}
		out = append(out, sr)
	}

	for _, p := range providers {
		seenKeys[p.Key] = true
		process(p.Key, p.Label, byKey[p.Key])
	}
	for k, group := range byKey {
		if !seenKeys[k] && len(group) > 0 {
			process(k, group[0].Provider, group)
		}
	}

	rank := categoryOrder()
	sort.Slice(out, func(i, j int) bool {
		ri, rj := rank[out[i].Category], rank[out[j].Category]
		if ri != rj {
			return ri < rj
		}
		if out[i].StabilityTotal > 0 || out[j].StabilityTotal > 0 {
			si := float64(out[i].StabilityOK) / float64(max(out[i].StabilityTotal, 1))
			sj := float64(out[j].StabilityOK) / float64(max(out[j].StabilityTotal, 1))
			if si != sj {
				return si > sj
			}
		}
		if out[i].AvgHTTPSLatency > 0 && out[j].AvgHTTPSLatency > 0 && out[i].AvgHTTPSLatency != out[j].AvgHTTPSLatency {
			return out[i].AvgHTTPSLatency < out[j].AvgHTTPSLatency
		}
		return out[i].AvgWebLatency < out[j].AvgWebLatency
	})
	return out
}

func categoryOrder() map[Category]int {
	return map[Category]int{
		CatSmartIPv4:      0,
		CatSmartDualStack: 1,
		CatSmartPartial:   2,
		CatStandard:       3,
		CatUnavailable:    4,
	}
}

func probeSingleIP(ctx context.Context, p ProviderSpec, ip string, primaryDial, directDial DialFunc, opts ScanOptions) ProbeResult {
	res := ProbeResult{
		IP:          ip,
		ProviderKey: p.Key,
		Provider:    p.Label,
	}

	ghA, ghDT, err := queryDNS(ctx, primaryDial, ip, "github.com", dnsmessage.TypeA, opts.Timeout)
	if err != nil || len(ghA) == 0 {
		if opts.CompareDirect && opts.Tunnel != nil {
			if dA, dDT, derr := queryDNS(ctx, directDial, ip, "github.com", dnsmessage.TypeA, opts.Timeout); derr == nil && len(dA) > 0 {
				res.ReachableDirect = true
				res.WebLatency = dDT
				res.Category = CatSmartPartial
				res.Tags = append(res.Tags, "UDP:53", "RU-only(direct)", "blocked-in-tunnel")
				if p.KnownNote != "" {
					res.Tags = append(res.Tags, p.KnownNote)
				}
				return res
			}
		}
		res.Category = CatUnavailable
		res.Tags = append(res.Tags, "UDP:53-timeout")
		if p.KnownNote != "" {
			res.Tags = append(res.Tags, p.KnownNote)
		}
		if err != nil {
			res.Error = err.Error()
		}
		return res
	}

	if opts.Tunnel != nil {
		res.ReachableTunnel = true
	} else {
		res.ReachableDirect = true
	}
	res.WebLatency = ghDT
	res.Tags = append(res.Tags, "UDP:53")

	if opts.CompareDirect && opts.Tunnel != nil {
		if dA, _, derr := queryDNS(ctx, directDial, ip, "github.com", dnsmessage.TypeA, opts.Timeout); derr == nil && len(dA) > 0 {
			res.ReachableDirect = true
			res.Tags = append(res.Tags, "Universal-DNS")
		} else {
			res.Tags = append(res.Tags, "Tunnel-only-DNS")
		}
	}

	if p.IsStandard {
		res.Category = CatStandard
		res.Tags = append(res.Tags, "no-geo-bypass")
		return res
	}

	gemA, _, _ := queryDNS(ctx, primaryDial, ip, "gemini.google.com", dnsmessage.TypeA, opts.Timeout)
	gemAAAA, _, _ := queryDNS(ctx, primaryDial, ip, "gemini.google.com", dnsmessage.TypeAAAA, opts.Timeout)
	dailyA, _, _ := queryDNS(ctx, primaryDial, ip, "daily-cloudcode-pa.googleapis.com", dnsmessage.TypeA, opts.Timeout)
	dailyAAAA, _, _ := queryDNS(ctx, primaryDial, ip, "daily-cloudcode-pa.googleapis.com", dnsmessage.TypeAAAA, opts.Timeout)
	ccA, _, _ := queryDNS(ctx, primaryDial, ip, "cloudcode-pa.googleapis.com", dnsmessage.TypeA, opts.Timeout)
	gptA, _, _ := queryDNS(ctx, primaryDial, ip, "chatgpt.com", dnsmessage.TypeA, opts.Timeout)
	cldA, _, _ := queryDNS(ctx, primaryDial, ip, "claude.ai", dnsmessage.TypeA, opts.Timeout)

	res.HasAAAA = len(gemAAAA) > 0 || len(dailyAAAA) > 0
	res.ProxiesGemini = len(gemA) > 0 && !isDirectGoogle(gemA[0])
	res.ProxiesDailyAPI = len(dailyA) > 0 && !isDirectGoogle(dailyA[0])
	res.CloudcodeDirect = len(ccA) > 0 && isDirectGoogle(ccA[0])
	res.ProxiesChatGPT = len(gptA) > 0
	res.ProxiesClaude = len(cldA) > 0

	if res.HasAAAA {
		res.Tags = append(res.Tags, "IPv6/AAAA")
	} else {
		res.Tags = append(res.Tags, "IPv4-only")
	}
	if res.ProxiesGemini {
		res.Tags = append(res.Tags, "Gemini")
	} else {
		res.Tags = append(res.Tags, "no-Gemini")
	}
	if res.ProxiesDailyAPI {
		if res.CloudcodeDirect {
			res.Tags = append(res.Tags, "AG:daily-only")
		} else {
			res.Tags = append(res.Tags, "AG:all-proxied")
		}
	} else {
		res.Tags = append(res.Tags, "no-AG")
	}

	if len(gptA) > 0 {
		if loc, colo, exitIP, ok := probeExitRegion(ctx, primaryDial, gptA[0], opts.Timeout); ok {
			res.ExitLoc = loc
			res.ExitColo = colo
			res.ExitIP = exitIP
		}
	}

	var okCount, totalCount int
	var sumDur time.Duration

	if res.ProxiesGemini && len(gemA) > 0 {
		ok, avg := probeHTTPSSeries(ctx, primaryDial, "https://gemini.google.com/", gemA[0], http.MethodHead, "", opts.Probes, opts.Timeout)
		okCount += ok
		totalCount += opts.Probes
		sumDur += avg * time.Duration(ok)
	}
	if res.ProxiesDailyAPI && len(dailyA) > 0 {
		ok, avg := probeHTTPSSeries(ctx, primaryDial, "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist", dailyA[0], http.MethodPost, "{}", opts.Probes, opts.Timeout)
		okCount += ok
		totalCount += opts.Probes
		sumDur += avg * time.Duration(ok)
	}
	if totalCount == 0 && len(gptA) > 0 {
		ok, avg := probeHTTPSSeries(ctx, primaryDial, "https://chatgpt.com/", gptA[0], http.MethodHead, "", opts.Probes, opts.Timeout)
		okCount += ok
		totalCount += opts.Probes
		sumDur += avg * time.Duration(ok)
	}

	res.StabilityOK = okCount
	res.StabilityTotal = totalCount
	if okCount > 0 {
		res.AvgHTTPSLatency = sumDur / time.Duration(okCount)
	}

	switch {
	case okCount == 0:
		res.Category = CatUnavailable
		res.Tags = append(res.Tags, "HTTPS-dead")
	case !res.ProxiesGemini || !res.ProxiesDailyAPI || res.ExitLoc == "RU":
		res.Category = CatSmartPartial
	case res.HasAAAA:
		res.Category = CatSmartDualStack
	default:
		res.Category = CatSmartIPv4
	}
	return res
}

func sortResults(results []ProbeResult) {
	catRank := categoryOrder()
	sort.Slice(results, func(i, j int) bool {
		ri, rj := catRank[results[i].Category], catRank[results[j].Category]
		if ri != rj {
			return ri < rj
		}
		if results[i].StabilityTotal > 0 || results[j].StabilityTotal > 0 {
			si := float64(results[i].StabilityOK) / float64(max(results[i].StabilityTotal, 1))
			sj := float64(results[j].StabilityOK) / float64(max(results[j].StabilityTotal, 1))
			if si != sj {
				return si > sj
			}
			if results[i].AvgHTTPSLatency != results[j].AvgHTTPSLatency {
				return results[i].AvgHTTPSLatency < results[j].AvgHTTPSLatency
			}
		}
		return results[i].WebLatency < results[j].WebLatency
	})
}

func isDirectGoogle(ip string) bool {
	for _, p := range directGooglePrefixes {
		if strings.HasPrefix(ip, p) {
			return true
		}
	}
	return false
}

func resolveViaResolvers(ctx context.Context, dial DialFunc, host string, timeout time.Duration) []string {
	for _, resolver := range []string{"1.1.1.1", "8.8.8.8"} {
		ips, _, err := queryDNS(ctx, dial, resolver, host, dnsmessage.TypeA, timeout)
		if err == nil && len(ips) > 0 {
			return ips
		}
	}
	return nil
}

func hostDialer(bypassMark uint32) DialFunc {
	d := &net.Dialer{
		Control: warp.SocketControl(bypassMark, 0),
	}
	return d.DialContext
}

func queryDNS(ctx context.Context, dial DialFunc, serverIP, domain string, qtype dnsmessage.Type, timeout time.Duration) ([]string, time.Duration, error) {
	if !strings.HasSuffix(domain, ".") {
		domain += "."
	}
	name, err := dnsmessage.NewName(domain)
	if err != nil {
		return nil, 0, err
	}

	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x4242, RecursionDesired: true})
	_ = b.StartQuestions()
	if err := b.Question(dnsmessage.Question{Name: name, Type: qtype, Class: dnsmessage.ClassINET}); err != nil {
		return nil, 0, err
	}
	msg, err := b.Finish()
	if err != nil {
		return nil, 0, err
	}

	qCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	t0 := time.Now()
	conn, err := dial(qCtx, "udp4", net.JoinHostPort(serverIP, "53"))
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(msg); err != nil {
		return nil, 0, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, 0, err
	}
	dt := time.Since(t0)

	var p dnsmessage.Parser
	if _, err := p.Start(buf[:n]); err != nil {
		return nil, dt, err
	}
	_ = p.SkipAllQuestions()

	var ips []string
	for {
		h, err := p.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil {
			return ips, dt, err
		}
		switch h.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err == nil {
				ips = append(ips, netip.AddrFrom4(r.A).String())
			}
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err == nil {
				ips = append(ips, netip.AddrFrom16(r.AAAA).String())
			}
		default:
			_ = p.SkipAnswer()
		}
	}
	return ips, dt, nil
}

func probeExitRegion(ctx context.Context, dial DialFunc, pinIP string, timeout time.Duration) (loc, colo, exitIP string, ok bool) {
	status, body, _, err := doPinnedHTTPS(ctx, dial, http.MethodGet, "https://chatgpt.com/cdn-cgi/trace", pinIP, "", timeout)
	if err != nil || status != http.StatusOK {
		return "", "", "", false
	}
	for _, line := range strings.Split(body, "\n") {
		k, v, found := strings.Cut(strings.TrimSpace(line), "=")
		if !found {
			continue
		}
		switch k {
		case "loc":
			loc = v
		case "colo":
			colo = v
		case "ip":
			exitIP = v
		}
	}
	return loc, colo, exitIP, loc != ""
}

func probeHTTPSSeries(ctx context.Context, dial DialFunc, urlStr, pinIP, method, body string, count int, timeout time.Duration) (int, time.Duration) {
	okCount := 0
	var total time.Duration
	for i := 0; i < count; i++ {
		code, _, dt, err := doPinnedHTTPS(ctx, dial, method, urlStr, pinIP, body, timeout)
		if err == nil && code > 0 {
			okCount++
			total += dt
		}
	}
	if okCount == 0 {
		return 0, 0
	}
	return okCount, total / time.Duration(okCount)
}

func doPinnedHTTPS(ctx context.Context, dial DialFunc, method, urlStr, pinIP, reqBody string, timeout time.Duration) (int, string, time.Duration, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var bodyReader io.Reader
	if reqBody != "" {
		bodyReader = strings.NewReader(reqBody)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, urlStr, bodyReader)
	if err != nil {
		return 0, "", 0, err
	}
	if reqBody != "" {
		req.Header.Set("Content-Type", "application/json")
	}

	tr := &http.Transport{
		DisableKeepAlives: true,
		ForceAttemptHTTP2: true,
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			_, port, _ := net.SplitHostPort(addr)
			if port == "" {
				port = "443"
			}
			return dial(dctx, "tcp4", net.JoinHostPort(pinIP, port))
		},
	}
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	t0 := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, string(data), time.Since(t0), nil
}
