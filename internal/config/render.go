package config

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"warpforge/internal/warp"
)

// RenderOptions controls AmneziaWG .conf generation.
type RenderOptions struct {
	Endpoint   string   `json:"endpoint"`
	DNS        []string `json:"dns"`
	IPv6       bool     `json:"ipv6"`
	MTU        int      `json:"mtu"`
	Keepalive  int      `json:"keepalive"` // 0 = omit, <0 = default (25)
	AllowedIPs string   `json:"allowed_ips,omitempty"`
}

// RenderAmneziaWG builds a clean AmneziaWG configuration file across 1.5 / 2.0 / 3.0 / 3.1.
func RenderAmneziaWG(acct warp.Account, obf warp.Obfuscation, opts RenderOptions) string {
	mtu := opts.MTU
	if mtu <= 0 {
		mtu = warp.TunnelMTU
	}

	addr := acct.IPv4
	if !strings.Contains(addr, "/") {
		addr += "/32"
	}
	if opts.IPv6 && acct.IPv6 != "" {
		v6 := acct.IPv6
		if !strings.Contains(v6, "/") {
			v6 += "/128"
		}
		addr += ", " + v6
	}

	allowed := strings.TrimSpace(opts.AllowedIPs)
	if allowed == "" {
		allowed = "0.0.0.0/0"
		if opts.IPv6 {
			allowed = "0.0.0.0/0, ::/0"
		}
	}

	keepalive := opts.Keepalive
	if keepalive < 0 {
		keepalive = warp.KeepaliveSec
	}

	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "Address = %s\n", addr)
	fmt.Fprintf(&b, "PrivateKey = %s\n", acct.PrivateKey)
	if len(opts.DNS) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(opts.DNS, ", "))
	}
	fmt.Fprintf(&b, "MTU = %d\n", mtu)
	fmt.Fprintf(&b, "S1 = %d\n", obf.S1)
	fmt.Fprintf(&b, "S2 = %d\n", obf.S2)
	if obf.EmitS3S4 || obf.S3 > 0 || obf.S4 > 0 {
		fmt.Fprintf(&b, "S3 = %d\n", obf.S3)
		fmt.Fprintf(&b, "S4 = %d\n", obf.S4)
	}
	fmt.Fprintf(&b, "Jc = %d\n", obf.Jc)
	fmt.Fprintf(&b, "Jmin = %d\n", obf.Jmin)
	fmt.Fprintf(&b, "Jmax = %d\n", obf.Jmax)
	fmt.Fprintf(&b, "H1 = %d\n", obf.H1)
	fmt.Fprintf(&b, "H2 = %d\n", obf.H2)
	fmt.Fprintf(&b, "H3 = %d\n", obf.H3)
	fmt.Fprintf(&b, "H4 = %d\n", obf.H4)
	if i1 := strings.TrimSpace(obf.I1); i1 != "" {
		i1 = strings.TrimPrefix(i1, "I1 = ")
		fmt.Fprintf(&b, "I1 = %s\n", i1)
	}
	if i2 := strings.TrimSpace(obf.I2); i2 != "" {
		i2 = strings.TrimPrefix(i2, "I2 = ")
		fmt.Fprintf(&b, "I2 = %s\n", i2)
	}

	if obf.AWG30 || obf.AWG31 {
		writeOpt(&b, "ContentPaddingAddition", obf.ContentPadding)
		writeOpt(&b, "RekeyAfterTime", obf.RekeyAfterTime)
		writeOpt(&b, "RekeyTimeout", obf.RekeyTimeout)
		writeOpt(&b, "RejectAfterTime", obf.RejectAfterTime)
		writeOpt(&b, "KeepaliveTimeout", obf.KeepaliveTimeout)
		writeOpt(&b, "MaxHandshakeAttempts", obf.MaxHandshakeAttempts)
	}
	if obf.AWG31 {
		if obf.RandomTrailers {
			b.WriteString("RandomTrailers = on\n")
		}
		if obf.DisableCookies {
			b.WriteString("DisableCookies = on\n")
		}
	}

	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", acct.PeerPublicKey)
	fmt.Fprintf(&b, "AllowedIPs = %s\n", allowed)
	fmt.Fprintf(&b, "Endpoint = %s\n", opts.Endpoint)
	if keepalive > 0 {
		fmt.Fprintf(&b, "PersistentKeepalive = %d\n", keepalive)
	}
	return b.String()
}

func writeOpt(b *strings.Builder, key, val string) {
	val = strings.TrimSpace(val)
	if val == "" || val == "0" {
		return
	}
	fmt.Fprintf(b, "%s = %s\n", key, val)
}

// SmokeResult records a single target check inside the isolated netstack tunnel.
type SmokeResult struct {
	Target   string `json:"target"`
	Resolved string `json:"resolved"`
	Code     int    `json:"code"`
	RTTMs    int64  `json:"rtt_ms"`
	Err      string `json:"err,omitempty"`
}

// RunSmokeTest verifies the assembled Endpoint + DNS entirely inside an in-memory netstack tunnel.
func RunSmokeTest(ctx context.Context, acct warp.Account, obf warp.Obfuscation, endpoint string, dnsIPs []string, mtu int, bypassMark uint32) (warp.TraceMeta, []SmokeResult, error) {
	var dnsAddrs []netip.Addr
	for _, s := range dnsIPs {
		if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			dnsAddrs = append(dnsAddrs, a)
		}
	}

	tun, err := warp.OpenTunnelWithMTU(acct, obf, bypassMark, dnsAddrs, mtu)
	if err != nil {
		return warp.TraceMeta{}, nil, err
	}
	defer tun.Close()

	if !tun.SetEndpointAndWait(ctx, endpoint, 5*time.Second) {
		return warp.TraceMeta{}, nil, fmt.Errorf("handshake timed out for %s", endpoint)
	}

	meta, _, err := tun.FetchTrace(ctx, 5*time.Second)
	if err != nil {
		return warp.TraceMeta{}, nil, fmt.Errorf("cdn-cgi/trace failed: %w", err)
	}

	checks := []struct {
		label  string
		host   string
		url    string
		method string
		body   string
	}{
		{"YouTube", "www.youtube.com", "https://www.youtube.com/", "HEAD", ""},
		{"Telegram", "web.telegram.org", "https://web.telegram.org/", "HEAD", ""},
		{"Gemini", "gemini.google.com", "https://gemini.google.com/", "HEAD", ""},
		{"Antigravity API", "daily-cloudcode-pa.googleapis.com", "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist", "POST", "{}"},
	}

	results := make([]SmokeResult, 0, len(checks))
	for _, c := range checks {
		tCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		ips, lerr := tun.Net().LookupContextHost(tCtx, c.host)
		if lerr != nil || len(ips) == 0 {
			cancel()
			errMsg := "no DNS answer"
			if lerr != nil {
				errMsg = lerr.Error()
			}
			results = append(results, SmokeResult{Target: c.label, Err: errMsg})
			continue
		}
		pin := ips[0]
		for _, ip := range ips {
			if a, perr := netip.ParseAddr(ip); perr == nil && a.Is4() {
				pin = ip
				break
			}
		}
		code, _, rtt, herr := tun.ProbeHTTPS(tCtx, c.method, c.url, pin, c.body, 5*time.Second)
		cancel()
		sr := SmokeResult{
			Target:   c.label,
			Resolved: pin,
			Code:     code,
			RTTMs:    rtt.Milliseconds(),
		}
		if herr != nil {
			sr.Err = herr.Error()
		}
		results = append(results, sr)
	}

	return meta, results, nil
}
