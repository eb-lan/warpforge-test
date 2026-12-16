package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"warpforge/internal/config"
	"warpforge/internal/dns"
	"warpforge/internal/i18n"
	"warpforge/internal/warp"
)

var activeLang = i18n.Detect("")

func tr(ru, en string) string {
	return i18n.T(activeLang, ru, en)
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "api" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		os.Exit(runAPI(ctx, os.Args[2:]))
	}

	var (
		langFlag       = flag.String("lang", "auto", "language / язык интерфейса: auto, ru, en")
		outPath        = flag.String("out", "awg-warp.conf", "output .conf path / путь для сохранения .conf")
		accountPath    = flag.String("account", "warp-account.json", "WARP account cache JSON (empty to disable)")
		freshReg       = flag.Bool("fresh", false, "register a fresh WARP account instead of rotating keys")
		proxyURL       = flag.String("proxy", "", "optional HTTP/SOCKS proxy for Cloudflare API registration")
		bypassMarkStr  = flag.String("bypass-mark", "", "Linux SO_MARK (e.g. 0xca6c) to bypass active VPN")
		awgVersion     = flag.String("version", "2.0", "AmneziaWG config preset: 1.5, 2.0, 3.0, 3.1")
		i1Profile      = flag.String("i1", "", "I1 obfuscation profile: quic, dns, sip, raw, none, custom")
		i1Input        = flag.String("i1-text", "", "domain or text for I1 generation (e.g. vk.com)")
		awg30Random    = flag.Bool("awg30-random", false, "randomize AWG 3.0 padding/timing ranges")
		customI1       = flag.String("custom-i1", "", "custom I1 value (overrides -i1)")
		customI2       = flag.String("custom-i2", "", "custom I2 value")
		dnsFile        = flag.String("dns-file", dns.DefaultProvidersFile, "DNS providers JSON list path")
		mtuVal         = flag.Int("mtu", warp.TunnelMTU, "interface MTU")
		keepaliveVal   = flag.Int("keepalive", warp.KeepaliveSec, "PersistentKeepalive seconds (0 to omit)")
		allowedIPs     = flag.String("allowed-ips", "", "AllowedIPs (default 0.0.0.0/0 or dual-stack with -ipv6)")
		cpaVal         = flag.String("cpa", "", "AWG 3.0 ContentPaddingAddition (e.g. 27-97)")
		rekeyAfter     = flag.String("rekey-after", "", "AWG 3.0 RekeyAfterTime")
		rekeyTimeout   = flag.String("rekey-timeout", "", "AWG 3.0 RekeyTimeout")
		rejectAfter    = flag.String("reject-after", "", "AWG 3.0 RejectAfterTime")
		keepTimeout    = flag.String("keepalive-timeout", "", "AWG 3.0 KeepaliveTimeout")
		maxHandshakes  = flag.String("max-handshakes", "", "AWG 3.0 MaxHandshakeAttempts")
		randomTrailers = flag.Bool("random-trailers", false, "AWG 3.1 RandomTrailers = on")
		disableCookies = flag.Bool("disable-cookies", false, "AWG 3.1 DisableCookies = on")
		useIPv6        = flag.Bool("ipv6", false, "include IPv6 address and ::/0 route")
		samplePerPool  = flag.Int("sample", 4, "IPs to sample per WARP /24 subnet")
		workers        = flag.Int("workers", 16, "parallel endpoint scanner workers")
		allPorts       = flag.Bool("all-ports", false, "probe extended WARP UDP ports too")
		endpointArg    = flag.String("endpoint", "", "explicit Endpoint (IP:port), skips endpoint scan")
		scanNow        = flag.Bool("scan", false, "run endpoint scan in -yes non-interactive mode")
		dnsArg         = flag.String("dns", "", "explicit comma-separated DNS IPs, skips DNS scan")
		dnsServiceArg  = flag.String("dns-service", "", "DNS service grid (geohide, wlrus, dagami, malw, webshift, bezmezhau, cloudflare, all)")
		dnsProbes      = flag.Int("dns-probes", 4, "consecutive HTTPS probes per DNS server")
		compareDirect  = flag.Bool("compare-direct", false, "also test DNS directly for RU-only/Tunnel-only tags")
		extraTargets   = flag.String("targets", "", "extra endpoint IPs or IP:port pairs (comma-separated)")
		noSmoke        = flag.Bool("no-smoke", false, "skip final in-memory smoke test")
		nonInteractive = flag.Bool("yes", false, "non-interactive mode")
	)
	flag.Parse()

	activeLang = i18n.Detect(*langFlag)

	bypassMark, err := parseMarkChecked(*bypassMarkStr)
	if err != nil {
		fatalf("%s: %v", tr("неверный --bypass-mark", "invalid --bypass-mark"), err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	reader := bufio.NewReader(os.Stdin)

	fmt.Println(tr("=== warpforge: генератор AmneziaWG WARP конфигов ===", "=== warpforge: AmneziaWG WARP Config Generator ==="))
	if bypassMark == 0 {
		if active := detectActiveVPNInterfaces(); len(active) > 0 {
			fmt.Printf("\n"+tr("[!] Обнаружен активный VPN-интерфейс (%s).\n", "[!] Active VPN interface detected (%s).\n"), strings.Join(active, ", "))
			fmt.Println(tr(
				"    Чтобы сканировать напрямую, а не поверх него, выключите VPN или передайте: sudo ./warpforge --bypass-mark 0xca6c",
				"    To scan directly instead of tunneling over it, disable VPN or run: sudo ./warpforge --bypass-mark 0xca6c",
			))
		}
	}

	// 1. Local keygen + WARP registration.
	fmt.Println("\n" + tr("[1/5] Регистрация / обновление ключей Cloudflare WARP...", "[1/5] Registering / rotating Cloudflare WARP keys..."))
	httpClient, err := warp.NewDirectHTTPClient(*proxyURL, bypassMark, 15*time.Second)
	if err != nil {
		fatalf("%s: %v", tr("ошибка HTTP-клиента", "HTTP client error"), err)
	}

	acct, err := warp.RotateOrRegister(ctx, httpClient, *accountPath, *freshReg)
	if err != nil {
		fatalf(
			tr(
				"не удалось зарегистрировать WARP (%v). Если API Cloudflare заблокирован, передайте --proxy или --bypass-mark",
				"failed to register WARP (%v). If Cloudflare API is blocked, pass --proxy or --bypass-mark",
			),
			err,
		)
	}
	if *accountPath != "" {
		if serr := warp.SaveAccount(*accountPath, acct); serr != nil {
			fmt.Printf(tr("Предупреждение: не удалось сохранить %s: %v\n", "Warning: failed to save %s: %v\n"), *accountPath, serr)
		}
	}
	fmt.Printf(tr("  Ключи сгенерированы локально | Адрес: %s | Аккаунт ID: %s\n", "  Keys generated locally | Address: %s | Account ID: %s\n"), acct.IPv4, acct.ID)

	if !*nonInteractive && !flagSet("version") {
		*awgVersion = promptAWGVersion(reader, *awgVersion)
	}
	obf, err := warp.PresetObfuscationWithInput(*awgVersion, *i1Profile, *i1Input, *awg30Random)
	if err != nil {
		fatalf("%s: %v", tr("ошибка параметров AWG", "AWG parameter error"), err)
	}
	if *customI1 != "" {
		obf.I1 = *customI1
		obf.Profile = "custom"
	}
	if *customI2 != "" {
		obf.I2 = *customI2
	}
	if *cpaVal != "" {
		obf.AWG30 = true
		obf.ContentPadding = *cpaVal
	}
	if *rekeyAfter != "" {
		obf.AWG30 = true
		obf.RekeyAfterTime = *rekeyAfter
	}
	if *rekeyTimeout != "" {
		obf.AWG30 = true
		obf.RekeyTimeout = *rekeyTimeout
	}
	if *rejectAfter != "" {
		obf.AWG30 = true
		obf.RejectAfterTime = *rejectAfter
	}
	if *keepTimeout != "" {
		obf.AWG30 = true
		obf.KeepaliveTimeout = *keepTimeout
	}
	if *maxHandshakes != "" {
		obf.AWG30 = true
		obf.MaxHandshakeAttempts = *maxHandshakes
	}
	if *randomTrailers {
		obf.AWG31 = true
		obf.RandomTrailers = true
	}
	if *disableCookies {
		obf.AWG31 = true
		obf.DisableCookies = true
	}
	fmt.Printf(tr("  Конфиг: AWG %s | profile=%s Jc=%d Jmin=%d Jmax=%d\n", "  Config: AWG %s | profile=%s Jc=%d Jmin=%d Jmax=%d\n"), obf.Version, obf.Profile, obf.Jc, obf.Jmin, obf.Jmax)

	// 2. Endpoint choice (no forced scan at startup).
	chosenEndpoint := strings.TrimSpace(*endpointArg)
	var extra []string
	if *extraTargets != "" {
		extra = strings.Split(*extraTargets, ",")
	}
	var epResults []warp.EndpointResult

	if chosenEndpoint == "" {
		doScan := *scanNow
		if !doScan && !*nonInteractive {
			choice := promptEndpointAction(reader)
			if choice == "scan" {
				doScan = true
			} else {
				chosenEndpoint = choice
			}
		} else if *nonInteractive {
			doScan = true
		}

		if doScan {
			fmt.Printf(tr("\n[2/5] Сканирование WARP-эндпоинтов (%d IP/подсеть, воркеров: %d)...\n", "\n[2/5] Scanning WARP endpoints (%d IPs/subnet, workers: %d)...\n"), *samplePerPool, *workers)
			var scanErr error
			epResults, scanErr = warp.ScanEndpoints(ctx, acct, obf, warp.ScanOptions{
				SamplePerPool: *samplePerPool,
				Workers:       *workers,
				Timeout:       3 * time.Second,
				PingCount:     5,
				AllPorts:      *allPorts,
				BypassMark:    bypassMark,
				ExtraTargets:  extra,
			}, nil)
			if scanErr != nil {
				fatalf("%s: %v", tr("скан эндпоинтов завершился с ошибкой", "endpoint scan failed"), scanErr)
			}

			printEndpointTable(epResults)
			if *nonInteractive {
				chosenEndpoint = epResults[0].Endpoint
			} else {
				chosenEndpoint = promptEndpointChoice(reader, epResults)
			}
		}
	} else {
		fmt.Printf(tr("\n[2/5] Используется указанный эндпоинт: %s\n", "\n[2/5] Using specified endpoint: %s\n"), chosenEndpoint)
	}

	// 3. DNS service grid choice & verification.
	catalog := dns.LoadProviders(*dnsFile)
	chosenEndpoint, chosenDNS := resolveDNSSelection(ctx, reader, acct, obf, chosenEndpoint, epResults, bypassMark, catalog, *dnsArg, *dnsServiceArg, *dnsProbes, *compareDirect, *nonInteractive)

	// 4. In-memory Smoke Test.
	if !*noSmoke {
		fmt.Printf(tr("\n[4/5] Финальная проверка связки (%s + DNS [%s]) в памяти...\n", "\n[4/5] In-memory smoke test (%s + DNS [%s])...\n"), chosenEndpoint, strings.Join(chosenDNS, ", "))
		meta, checks, err := config.RunSmokeTest(ctx, acct, obf, chosenEndpoint, chosenDNS, *mtuVal, bypassMark)
		if err != nil {
			fmt.Printf("  [!] Smoke test: %v\n", err)
		} else {
			fmt.Printf("  WARP exit: ip=%s colo=%s loc=%s\n", meta.ExitIP, meta.Colo, meta.Loc)
			for _, c := range checks {
				if c.Err != "" {
					fmt.Printf(tr("  - %-16s -> ОШИБКА: %s\n", "  - %-16s -> ERROR: %s\n"), c.Target, c.Err)
				} else {
					fmt.Printf("  - %-16s -> %s | HTTP %d (%dms)\n", c.Target, c.Resolved, c.Code, c.RTTMs)
				}
			}
		}
	} else {
		fmt.Println(tr("\n[4/5] Smoke test пропущен (--no-smoke).", "\n[4/5] Smoke test skipped (--no-smoke)."))
	}

	// 5. Save .conf.
	cfgText := config.RenderAmneziaWG(acct, obf, config.RenderOptions{
		Endpoint:   chosenEndpoint,
		DNS:        chosenDNS,
		IPv6:       *useIPv6,
		MTU:        *mtuVal,
		Keepalive:  *keepaliveVal,
		AllowedIPs: *allowedIPs,
	})
	if err := os.WriteFile(*outPath, []byte(cfgText), 0600); err != nil {
		fatalf("%s %s: %v", tr("ошибка записи", "failed to write"), *outPath, err)
	}
	fmt.Printf(tr("\n[5/5] Конфиг сохранён: %s\n", "\n[5/5] Config saved: %s\n"), *outPath)
	fmt.Printf("      AWG %s | Endpoint: %s | DNS: %s\n", obf.Version, chosenEndpoint, strings.Join(chosenDNS, ", "))
	if !*nonInteractive {
		pauseIfStandaloneConsole()
	}
}

func flagSet(name string) bool {
	found := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

func promptAWGVersion(r *bufio.Reader, def string) string {
	fmt.Println(tr("\nВыберите тип конфига AmneziaWG (не для обычного WireGuard!):", "\nSelect AmneziaWG config type (requires AmneziaWG, not plain WireGuard!):"))
	fmt.Println(tr("  [1] WARP 1.5 (S1/S2 + I1 | клиент AmneziaWG 1.0+)", "  [1] WARP 1.5 (S1/S2 + I1 | AmneziaWG client 1.0+)"))
	fmt.Println(tr("  [2] WARP 2.0 (S1..S4 + динамический QUIC I1 | AmneziaWG 2.0+)", "  [2] WARP 2.0 (S1..S4 + dynamic QUIC I1 | AmneziaWG 2.0+)"))
	fmt.Println(tr("  [3] WARP 3.0 (SIP I1/I2 + ContentPaddingAddition | AmneziaWG 3.0+)", "  [3] WARP 3.0 (SIP I1/I2 + ContentPaddingAddition | AmneziaWG 3.0+)"))
	fmt.Println(tr("  [4] WARP 3.1 (AWG 3.0 + RandomTrailers + DisableCookies | AmneziaWG 3.1+)", "  [4] WARP 3.1 (AWG 3.0 + RandomTrailers + DisableCookies | AmneziaWG 3.1+)"))
	for {
		fmt.Printf(tr("Тип конфига [1-4] (Enter = %s): ", "Config type [1-4] (Enter = %s): "), def)
		line, _ := r.ReadString('\n')
		line = strings.TrimSpace(line)
		switch line {
		case "":
			return def
		case "1", "1.5":
			return warp.VersionAWG15
		case "2", "2.0":
			return warp.VersionAWG20
		case "3", "3.0":
			return warp.VersionAWG30
		case "4", "3.1":
			return warp.VersionAWG31
		default:
			fmt.Println(tr("Введите 1, 2, 3 или 4.", "Enter 1, 2, 3, or 4."))
		}
	}
}

func promptEndpointAction(r *bufio.Reader) string {
	fmt.Println(tr("\n[2/5] Выбор эндпоинта:", "\n[2/5] Endpoint selection:"))
	fmt.Println(tr("  [s] Просканировать пулы WARP (по желанию)", "  [s] Scan WARP pools (optional)"))
	fmt.Println(tr("  или введите готовый Endpoint вручную (например 162.159.192.248:2408)", "  or enter an Endpoint manually (e.g. 162.159.192.248:2408)"))
	for {
		fmt.Print(tr("Действие [s / IP:port]: ", "Choice [s / IP:port]: "))
		line, _ := r.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" || strings.EqualFold(line, "s") {
			return "scan"
		}
		if strings.Contains(line, ":") {
			return line
		}
		fmt.Println(tr("Введите 's' для скана или адрес в формате IP:port.", "Enter 's' to scan or an IP:port address."))
	}
}

func resolveDNSSelection(
	ctx context.Context,
	reader *bufio.Reader,
	acct warp.Account,
	obf warp.Obfuscation,
	endpoint string,
	epResults []warp.EndpointResult,
	bypassMark uint32,
	catalog []dns.ProviderSpec,
	dnsArg, dnsServiceArg string,
	dnsProbes int,
	compareDirect, nonInteractive bool,
) (string, []string) {
	if strings.TrimSpace(dnsArg) != "" {
		var out []string
		for _, d := range strings.Split(dnsArg, ",") {
			if trimmed := strings.TrimSpace(d); trimmed != "" {
				out = append(out, trimmed)
			}
		}
		fmt.Printf(tr("\n[3/5] Используются указанные DNS: %s\n", "\n[3/5] Using specified DNS: %s\n"), strings.Join(out, ", "))
		return endpoint, out
	}

	fmt.Printf(tr("\n[3/5] Выбор DNS-сервиса (сетки) для проверки через %s:\n", "\n[3/5] Select DNS service grid to check via %s:\n"), endpoint)

	var targetProviders []dns.ProviderSpec
	svcQuery := strings.TrimSpace(dnsServiceArg)

	if svcQuery == "" && !nonInteractive {
		targetProviders = promptInitialServiceChoice(reader, catalog)
	} else if svcQuery != "" && !strings.EqualFold(svcQuery, "all") {
		for _, q := range strings.Split(svcQuery, ",") {
			p, ok := dns.FindProviderIn(catalog, q)
			if !ok {
				fatalf(tr("неизвестный DNS-сервис %q", "unknown DNS service %q"), q)
			}
			targetProviders = append(targetProviders, p)
		}
	}

	if len(targetProviders) == 0 {
		targetProviders = catalog
	}

	endpoint, dnsTun := connectWithEndpointFallback(ctx, reader, acct, obf, endpoint, epResults, bypassMark, nonInteractive)
	defer dnsTun.Close()

	nodeResults, err := dns.ScanProviders(ctx, dns.ScanOptions{
		Probes:          dnsProbes,
		Timeout:         3 * time.Second,
		Workers:         8,
		Tunnel:          dnsTun,
		DirectBypassMk:  bypassMark,
		CompareDirect:   compareDirect,
		CustomProviders: targetProviders,
	})
	if err != nil {
		fatalf("%s: %v", tr("ошибка скана DNS", "DNS scan error"), err)
	}

	services := dns.AggregateByService(targetProviders, nodeResults)
	selectable := printServiceTables(services)

	if len(selectable) == 0 {
		if nonInteractive {
			fatalf(tr("ни один из проверенных DNS-сервисов не ответил", "none of the checked DNS services responded"))
		}
		fmt.Println(tr("\n[!] Выбранный сервис сейчас недоступен. Запускаю скан по всем доступным сервисам...", "\n[!] Selected service is unreachable. Scanning all available services..."))
		allNodes, err := dns.ScanProviders(ctx, dns.ScanOptions{
			Probes:          dnsProbes,
			Timeout:         3 * time.Second,
			Workers:         8,
			Tunnel:          dnsTun,
			DirectBypassMk:  bypassMark,
			CompareDirect:   compareDirect,
			CustomProviders: catalog,
		})
		if err != nil {
			fatalf("%s: %v", tr("ошибка скана DNS", "DNS scan error"), err)
		}
		services = dns.AggregateByService(catalog, allNodes)
		selectable = printServiceTables(services)
	}

	if nonInteractive {
		return endpoint, pickDefaultServiceIPs(selectable)
	}
	if len(selectable) == 1 && len(targetProviders) == 1 {
		fmt.Printf(tr("\n  Выбрана сетка %s: %s\n", "\n  Selected grid %s: %s\n"), selectable[0].Label, strings.Join(selectable[0].HealthyIPs, ", "))
		return endpoint, selectable[0].HealthyIPs
	}
	return endpoint, promptServiceChoice(reader, selectable)
}

func connectWithEndpointFallback(
	ctx context.Context,
	reader *bufio.Reader,
	acct warp.Account,
	obf warp.Obfuscation,
	endpoint string,
	epResults []warp.EndpointResult,
	bypassMark uint32,
	nonInteractive bool,
) (string, *warp.Tunnel) {
	tried := map[string]bool{}
	nextAutoIdx := 0

	for {
		fmt.Printf(tr("  Проверка выбранных DNS внутри изолированного туннеля (%s)...\n", "  Probing selected DNS inside isolated tunnel (%s)...\n"), endpoint)
		tun, err := warp.ConnectTunnel(ctx, acct, obf, endpoint, bypassMark, nil, warp.TunnelMTU)
		if err == nil {
			return endpoint, tun
		}

		tried[endpoint] = true
		fmt.Printf(tr("\n[!] Не удалось установить handshake с %s: %v\n", "\n[!] Handshake failed with %s: %v\n"), endpoint, err)
		if strings.HasSuffix(endpoint, ":2408") {
			fmt.Println(tr(
				"    Подсказка: порт 2408 часто режется или нестабилен у провайдера — попробуйте другой эндпоинт или порт (500, 1701, 4500, --all-ports).",
				"    Tip: port 2408 is frequently throttled/filtered — try another endpoint or port (500, 1701, 4500, --all-ports).",
			))
		}

		if nonInteractive {
			foundNext := false
			for nextAutoIdx < len(epResults) {
				cand := epResults[nextAutoIdx].Endpoint
				nextAutoIdx++
				if !tried[cand] {
					endpoint = cand
					foundNext = true
					break
				}
			}
			if !foundNext {
				fatalf(tr("не удалось установить handshake ни с одним из эндпоинтов", "handshake failed with all tried endpoints"))
			}
			continue
		}

		if len(epResults) > 0 {
			endpoint = promptEndpointChoice(reader, epResults)
		} else {
			endpoint = promptManualEndpoint(reader)
		}
	}
}

func promptManualEndpoint(r *bufio.Reader) string {
	for {
		fmt.Print(tr("\nВведите другой Endpoint (IP:port): ", "\nEnter another Endpoint (IP:port): "))
		line, _ := r.ReadString('\n')
		line = strings.TrimSpace(line)
		if strings.Contains(line, ":") {
			return line
		}
		fmt.Println(tr("Укажите адрес в формате IP:port.", "Enter an address in IP:port format."))
	}
}

func promptInitialServiceChoice(r *bufio.Reader, catalog []dns.ProviderSpec) []dns.ProviderSpec {
	fmt.Println(tr("  [ 0] Просканировать ВСЕ доступные сервисы и выбрать из живых", "  [ 0] Scan ALL available services and pick from healthy ones"))
	for i, p := range catalog {
		kind := "SmartDNS"
		if p.IsStandard {
			kind = tr("Standard (без обхода геоблоков)", "Standard (no geo-bypass)")
		} else if len(p.StaticIPs) > 0 {
			kind = fmt.Sprintf(tr("SmartDNS, сетка из %d узлов", "SmartDNS, %d-node grid"), len(p.StaticIPs))
		}
		if p.KnownNote != "" {
			kind += ", " + p.KnownNote
		}
		fmt.Printf("  [%2d] %-18s (%s)\n", i+1, p.Label, kind)
	}

	for {
		fmt.Printf(tr("\nВыберите сервис [0-%d] (Enter = 0, или несколько через запятую): ", "\nSelect service [0-%d] (Enter = 0, or comma-separated): "), len(catalog))
		line, _ := r.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" || line == "0" {
			return nil
		}
		var picked []dns.ProviderSpec
		valid := true
		for _, part := range strings.Split(line, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			idx, err := strconv.Atoi(part)
			if err != nil || idx < 1 || idx > len(catalog) {
				valid = false
				break
			}
			picked = append(picked, catalog[idx-1])
		}
		if valid && len(picked) > 0 {
			return picked
		}
		fmt.Println(tr("Некорректный ввод. Укажите 0 для полного скана или номер(а) сервиса.", "Invalid input. Enter 0 for a full scan or service number(s)."))
	}
}

func printServiceTables(services []dns.ServiceResult) []dns.ServiceResult {
	order := []dns.Category{
		dns.CatSmartIPv4,
		dns.CatSmartDualStack,
		dns.CatSmartPartial,
		dns.CatStandard,
		dns.CatUnavailable,
	}

	var selectable []dns.ServiceResult
	for _, cat := range order {
		var group []dns.ServiceResult
		for _, s := range services {
			if s.Category == cat {
				group = append(group, s)
			}
		}
		if len(group) == 0 {
			continue
		}

		fmt.Printf("\n--- %s ---\n", cat)
		for _, s := range group {
			totalNodes := len(s.HealthyIPs) + len(s.DeadIPs)
			if cat == dns.CatUnavailable {
				fmt.Printf(tr("  [-] %-18s | живых: 0/%d | %s\n", "  [-] %-18s | healthy: 0/%d | %s\n"), s.Label, totalNodes, strings.Join(s.Tags, ", "))
				continue
			}
			selectable = append(selectable, s)
			idx := len(selectable)
			stab := "-"
			if s.StabilityTotal > 0 {
				stab = fmt.Sprintf("%d/%d (%dms)", s.StabilityOK, s.StabilityTotal, s.AvgHTTPSLatency.Milliseconds())
			}
			fmt.Printf(tr("  [%2d] %-18s | узлов: %d/%d | web=%4dms | stab=%-15s | exit=%-9s | %s\n", "  [%2d] %-18s | nodes: %d/%d | web=%4dms | stab=%-15s | exit=%-9s | %s\n"),
				idx,
				s.Label,
				len(s.HealthyIPs),
				totalNodes,
				s.AvgWebLatency.Milliseconds(),
				stab,
				s.ExitSummary,
				strings.Join(s.Tags, ", "),
			)
			fmt.Printf(tr("       Живая сетка: %s\n", "       Healthy grid: %s\n"), strings.Join(s.HealthyIPs, ", "))
			if len(s.DeadIPs) > 0 {
				fmt.Printf(tr("       Исключены мёртвые узлы: %s\n", "       Excluded dead nodes: %s\n"), strings.Join(s.DeadIPs, ", "))
			}
		}
	}
	return selectable
}

func pickDefaultServiceIPs(selectable []dns.ServiceResult) []string {
	for _, s := range selectable {
		if s.Category == dns.CatSmartIPv4 && len(s.HealthyIPs) > 0 {
			return s.HealthyIPs
		}
	}
	if len(selectable) > 0 && len(selectable[0].HealthyIPs) > 0 {
		return selectable[0].HealthyIPs
	}
	return []string{"1.1.1.1", "1.0.0.1"}
}

func promptServiceChoice(r *bufio.Reader, selectable []dns.ServiceResult) []string {
	if len(selectable) == 0 {
		return []string{"1.1.1.1", "1.0.0.1"}
	}
	for {
		fmt.Printf(tr("\nВыберите номер(а) сервиса через запятую [1-%d] (Enter = 1, или введите свои IP): ", "\nSelect service number(s) comma-separated [1-%d] (Enter = 1, or custom IPs): "), len(selectable))
		line, _ := r.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			return pickDefaultServiceIPs(selectable)
		}
		var out []string
		seen := make(map[string]bool)
		addIP := func(ip string) {
			if !seen[ip] {
				seen[ip] = true
				out = append(out, ip)
			}
		}
		valid := true
		for _, p := range strings.Split(line, ",") {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			if idx, err := strconv.Atoi(p); err == nil {
				if idx >= 1 && idx <= len(selectable) {
					for _, ip := range selectable[idx-1].HealthyIPs {
						addIP(ip)
					}
					continue
				}
				valid = false
				break
			}
			if strings.Count(p, ".") == 3 {
				addIP(p)
				continue
			}
			valid = false
			break
		}
		if valid && len(out) > 0 {
			return out
		}
		fmt.Println(tr("Некорректный ввод. Например: 1 или 1,2 или 1.1.1.1,1.0.0.1", "Invalid input. E.g. 1, 1,2, or 1.1.1.1,1.0.0.1"))
	}
}

func printEndpointTable(results []warp.EndpointResult) {
	fmt.Printf(tr("\nНайдено рабочих эндпоинтов: %d\n", "\nWorking endpoints found: %d\n"), len(results))
	fmt.Printf("%-4s %-22s %-8s %-7s %-6s %-6s %s\n", "#", "ENDPOINT", "PING", "LOSS", "NODE", "LOC", "EXIT IP")
	fmt.Println(strings.Repeat("-", 72))
	limit := min(len(results), 30)
	for i := 0; i < limit; i++ {
		r := results[i]
		fmt.Printf("%-4d %-22s %-8s %-7s %-6s %-6s %s\n",
			i+1,
			r.Endpoint,
			fmt.Sprintf("%dms", r.RTT.Milliseconds()),
			fmt.Sprintf("%.0f%%", r.Loss*100),
			r.Colo,
			r.Loc,
			r.ExitIP,
		)
	}
	if len(results) > limit {
		fmt.Printf(tr("... показаны первые %d из %d\n", "... showing first %d of %d\n"), limit, len(results))
	}
}

func promptEndpointChoice(r *bufio.Reader, results []warp.EndpointResult) string {
	for {
		fmt.Printf(tr("\nВыберите номер эндпоинта [1-%d] (Enter = 1, или введите IP:port вручную): ", "\nSelect endpoint number [1-%d] (Enter = 1, or enter IP:port): "), len(results))
		line, _ := r.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			return results[0].Endpoint
		}
		if idx, err := strconv.Atoi(line); err == nil && idx >= 1 && idx <= len(results) {
			return results[idx-1].Endpoint
		}
		if strings.Contains(line, ":") {
			return line
		}
		fmt.Println(tr("Некорректный ввод. Укажите номер из таблицы или IP:port.", "Invalid input. Enter a row number or IP:port."))
	}
}

func detectActiveVPNInterfaces() []string {
	active := make([]string, 0)
	ifaces, err := net.Interfaces()
	if err != nil {
		return active
	}
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 {
			continue
		}
		name := strings.ToLower(ifi.Name)
		if strings.HasPrefix(name, "awg") || strings.HasPrefix(name, "wg") || strings.HasPrefix(name, "tun") {
			active = append(active, ifi.Name)
		}
	}
	return active
}

func parseMark(s string) (uint32, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	v, err := strconv.ParseUint(s, 0, 32)
	if err != nil {
		return 0, err
	}
	return uint32(v), nil
}

func parseMarkChecked(s string) (uint32, error) {
	mark, err := parseMark(s)
	if err != nil {
		return 0, err
	}
	if mark != 0 && !warp.CanSetMark() {
		return 0, fmt.Errorf("%s", tr(
			"нет прав на SO_MARK (CAP_NET_ADMIN): снимите «Обход через SO_MARK» или запустите через sudo -E",
			"missing SO_MARK permission (CAP_NET_ADMIN): disable SO_MARK bypass or run with sudo -E",
		))
	}
	return mark, nil
}

func fatalf(format string, args ...any) {
	prefix := tr("Ошибка: ", "Error: ")
	fmt.Fprintf(os.Stderr, prefix+format+"\n", args...)
	pauseIfStandaloneConsole()
	os.Exit(1)
}
