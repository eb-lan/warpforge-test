package warp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	mrand "math/rand"
	"strings"
)

// ConfigVersion identifies the AmneziaWG generation preset.
const (
	VersionAWG15 = "1.5"
	VersionAWG20 = "2.0"
	VersionAWG30 = "3.0"
	VersionAWG31 = "3.1"
)

// Obfuscation holds AmneziaWG parameters across versions 1.5, 2.0, 3.0, and 3.1.
type Obfuscation struct {
	Version              string `json:"version"`
	Profile              string `json:"profile"`
	Jc                   int    `json:"jc"`
	Jmin                 int    `json:"jmin"`
	Jmax                 int    `json:"jmax"`
	S1                   int    `json:"s1"`
	S2                   int    `json:"s2"`
	S3                   int    `json:"s3"`
	S4                   int    `json:"s4"`
	EmitS3S4             bool   `json:"emit_s3_s4"`
	H1                   int    `json:"h1"`
	H2                   int    `json:"h2"`
	H3                   int    `json:"h3"`
	H4                   int    `json:"h4"`
	I1                   string `json:"i1"`
	I2                   string `json:"i2,omitempty"`
	AWG30                bool   `json:"awg30"`
	ContentPadding       string `json:"content_padding_addition,omitempty"`
	RekeyAfterTime       string `json:"rekey_after_time,omitempty"`
	RekeyTimeout         string `json:"rekey_timeout,omitempty"`
	RejectAfterTime      string `json:"reject_after_time,omitempty"`
	KeepaliveTimeout     string `json:"keepalive_timeout,omitempty"`
	MaxHandshakeAttempts string `json:"max_handshake_attempts,omitempty"`
	AWG31                bool   `json:"awg31"`
	RandomTrailers       bool   `json:"random_trailers"`
	DisableCookies       bool   `json:"disable_cookies"`
}

// PresetObfuscation builds AmneziaWG parameters for a version preset (1.5, 2.0, 3.0, 3.1) and I1 profile.
func PresetObfuscation(version, profile string) (Obfuscation, error) {
	return PresetObfuscationWithInput(version, profile, "", false)
}

// PresetObfuscationWithInput builds AmneziaWG parameters with optional custom domain/text for I1 and randomized AWG 3.0 timings.
func PresetObfuscationWithInput(version, profile, customInput string, randomize30 bool) (Obfuscation, error) {
	if version == "" {
		version = VersionAWG20
	}
	if profile == "" {
		if version == VersionAWG30 || version == VersionAWG31 {
			profile = "sip"
		} else {
			profile = "quic"
		}
	}

	jmin := 10 + mrand.Intn(31)
	jmax := jmin + 20 + mrand.Intn(41)
	o := Obfuscation{
		Version: version,
		Profile: profile,
		Jc:      4 + mrand.Intn(5),
		Jmin:    jmin,
		Jmax:    jmax,
		H1:      1,
		H2:      2,
		H3:      3,
		H4:      4,
	}

	switch version {
	case VersionAWG15:
		// S1/S2/H1..H4 + I1 (no S3/S4, no 3.0/3.1 fields).
	case VersionAWG20:
		o.EmitS3S4 = true
	case VersionAWG30:
		o.EmitS3S4 = true
		o.AWG30 = true
		if randomize30 {
			RandomizeAWG30(&o)
		} else {
			o.ContentPadding = "27-97"
		}
	case VersionAWG31:
		o.EmitS3S4 = true
		o.AWG30 = true
		if randomize30 {
			RandomizeAWG30(&o)
		} else {
			o.ContentPadding = "27-97"
		}
		o.AWG31 = true
		o.RandomTrailers = true
		o.DisableCookies = true
	default:
		return Obfuscation{}, fmt.Errorf("unknown AWG version %q (expected 1.5, 2.0, 3.0, 3.1)", version)
	}

	i1, i2, err := GenerateI1Pair(profile, customInput)
	if err != nil {
		return Obfuscation{}, err
	}
	o.I1 = i1
	o.I2 = i2
	return o, nil
}

// RandomizeAWG30 fills AWG 3.0 padding and timing ranges with randomized values.
func RandomizeAWG30(o *Obfuscation) {
	randRange := func(loMin, loMax, hiMin, hiMax int) string {
		lo := loMin + mrand.Intn(loMax-loMin+1)
		hi := hiMin + mrand.Intn(hiMax-hiMin+1)
		return fmt.Sprintf("%d-%d", lo, hi)
	}
	o.AWG30 = true
	o.ContentPadding = randRange(5, 49, 50, 110)
	o.MaxHandshakeAttempts = randRange(5, 24, 25, 40)
	o.KeepaliveTimeout = randRange(5, 10, 11, 25)
	o.RejectAfterTime = randRange(50, 99, 100, 200)
	o.RekeyAfterTime = randRange(50, 99, 100, 150)
	o.RekeyTimeout = randRange(3, 9, 10, 15)
}

// DefaultObfuscation preserves backwards-compatible signature for callers/tests.
func DefaultObfuscation(profile string, awg31 bool) (Obfuscation, error) {
	version := VersionAWG20
	if awg31 {
		version = VersionAWG31
	}
	if profile == "" {
		profile = "quic"
	}
	return PresetObfuscation(version, profile)
}

// GenerateI1Pair generates I1 (and optional I2 for SIP) from a profile and optional domain/text input.
func GenerateI1Pair(profile, customInput string) (string, string, error) {
	input := strings.TrimSpace(customInput)
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "quic":
		host := input
		if host == "" {
			hosts := []string{"www.apple.com", "www.google.com", "www.microsoft.com", "cdn.jsdelivr.net"}
			host = hosts[mrand.Intn(len(hosts))]
		}
		i1, err := genQUICI1(host)
		return i1, "", err
	case "dns":
		host := input
		if host == "" {
			hosts := []string{"www.google.com", "www.apple.com", "cdn.jsdelivr.net"}
			host = hosts[mrand.Intn(len(hosts))]
		}
		return genDNSI1(host), "", nil
	case "sip":
		i1, i2 := genSIPI1Pair(input)
		return i1, i2, nil
	case "raw", "text":
		if input == "" {
			return "", "", nil
		}
		if strings.HasPrefix(input, "<b ") || strings.HasPrefix(input, "<r ") || strings.HasPrefix(input, "<c ") || strings.HasPrefix(input, "<t>") {
			return input, "", nil
		}
		c := &cpsChain{}
		c.addBytes([]byte(input))
		return c.String(), "", nil
	case "none", "custom":
		return "", "", nil
	default:
		return "", "", fmt.Errorf("unknown I1 profile %q (expected quic, dns, sip, raw, none, custom)", profile)
	}
}

type cpsChain struct {
	b strings.Builder
}

func (c *cpsChain) addBytes(data []byte) {
	if len(data) == 0 {
		return
	}
	c.b.WriteString("<b 0x")
	c.b.WriteString(hex.EncodeToString(data))
	c.b.WriteByte('>')
}

func (c *cpsChain) addTag(tag string, count int) {
	if count <= 0 {
		return
	}
	fmt.Fprintf(&c.b, "<%s %d>", tag, count)
}

func (c *cpsChain) String() string { return c.b.String() }

var quicInitialSalt = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
}

func genQUICI1(sni string) (string, error) {
	dcid := randBytes(1)
	pkn := []byte{0}
	hello := buildTLSClientHello(sni)

	frame := []byte{0x06}
	frame = append(frame, quicVarint(0)...)
	frame = append(frame, quicVarint(len(hello))...)
	frameHeaderLen := len(frame)
	payload := append(frame, hello...)

	header := []byte{0xC0 | byte(len(pkn)-1)}
	header = binary.BigEndian.AppendUint32(header, 1) // QUIC v1
	header = append(header, byte(len(dcid)))
	header = append(header, dcid...)
	header = append(header, 0, 0) // empty SCID, empty token
	header = append(header, quicVarint(len(pkn)+len(payload)+16)...)
	header = append(header, pkn...)
	headerLen := len(header)

	key, iv, hp := quicInitialKeys(dcid)
	iv[len(iv)-1] ^= pkn[0]

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	ciphertext := gcm.Seal(nil, iv, payload, header)

	hpBlock, err := aes.NewCipher(hp)
	if err != nil {
		return "", err
	}
	mask := make([]byte, aes.BlockSize)
	hpBlock.Encrypt(mask, ciphertext[4-len(pkn):20-len(pkn)])

	header[0] ^= mask[0] & 0x0f
	header[headerLen-1] ^= mask[1]
	packet := append(header, ciphertext...)

	const tlsHandshakeHead = 6
	const quicHelloRandLen = 32
	keep := frameHeaderLen + tlsHandshakeHead
	randomized := quicHelloRandLen
	if short := 20 - len(pkn) - keep; short > 0 {
		keep += short
		randomized -= short
	}

	parts := []int{headerLen + keep, randomized, len(hello) - tlsHandshakeHead - quicHelloRandLen, 16}
	c := &cpsChain{}
	offset, isKeep := 0, true
	for _, n := range parts {
		if n > 0 && isKeep {
			c.addBytes(packet[offset : offset+n])
		} else if n > 0 {
			c.addTag("r", n)
		}
		offset += n
		isKeep = !isKeep
	}
	return c.String(), nil
}

func quicInitialKeys(dcid []byte) (key, iv, hp []byte) {
	initial := quicHMAC(quicInitialSalt, dcid)
	client := quicExpandLabel(initial, "client in", sha256.Size)
	return quicExpandLabel(client, "quic key", 16),
		quicExpandLabel(client, "quic iv", 12),
		quicExpandLabel(client, "quic hp", 16)
}

func quicExpandLabel(secret []byte, label string, length int) []byte {
	full := []byte("tls13 " + label)
	info := binary.BigEndian.AppendUint16(nil, uint16(length))
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, 0, 1)
	return quicHMAC(secret, info)[:length]
}

func quicHMAC(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

func buildTLSClientHello(sni string) []byte {
	name := []byte(sni)
	serverName := binary.BigEndian.AppendUint16(nil, uint16(len(name)+3))
	serverName = append(serverName, 0)
	serverName = binary.BigEndian.AppendUint16(serverName, uint16(len(name)))
	serverName = append(serverName, name...)

	ext := binary.BigEndian.AppendUint16(nil, 0) // SNI extension
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(serverName)))
	ext = append(ext, serverName...)

	body := []byte{0x03, 0x03}
	body = append(body, randBytes(32)...)
	body = append(body, 0, 0, 0, 0)
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)

	hello := []byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(hello, body...)
}

func quicVarint(x int) []byte {
	switch {
	case x < 0x40:
		return []byte{byte(x)}
	case x < 0x4000:
		b := binary.BigEndian.AppendUint16(nil, uint16(x))
		b[0] |= 0x40
		return b
	default:
		b := binary.BigEndian.AppendUint32(nil, uint32(x))
		b[0] |= 0x80
		return b
	}
}

func genDNSI1(host string) string {
	c := &cpsChain{}
	c.addTag("r", 2)
	c.addBytes([]byte{0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	var qname []byte
	for _, part := range strings.Split(host, ".") {
		qname = append(qname, byte(len(part)))
		qname = append(qname, part...)
	}
	qname = append(qname, 0x00, 0x00, 0x01, 0x00, 0x01)
	c.addBytes(qname)
	return c.String()
}

func genSIPI1Pair(domain string) (string, string) {
	if domain == "" {
		domains := []string{"biloxi.com", "atlanta.com", "sip.example.org", "voip.example.net"}
		domain = domains[mrand.Intn(len(domains))]
	}
	callers := []string{"alice", "bob", "carol", "dave", "erin", "user"}
	callees := []string{"support", "conference", "gateway", "media", "bob", "office"}
	caller := callers[mrand.Intn(len(callers))]
	callee := callees[mrand.Intn(len(callees))]
	pcHost := fmt.Sprintf("pc%d.%s", 10+mrand.Intn(89), domain)
	branch := "z9hG4bK" + hex.EncodeToString(randBytes(5))
	tag := fmt.Sprintf("%d", 1000000000+mrand.Intn(900000000))
	callID := fmt.Sprintf("%s@%s", hex.EncodeToString(randBytes(7)), pcHost)
	cseq := 100000 + mrand.Intn(899999)

	i1Payload := fmt.Sprintf(
		"INVITE sip:%s@%s SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=%s\r\nMax-Forwards: 70\r\nTo: <sip:%s@%s>\r\nFrom: <sip:%s@%s>;tag=%s\r\nCall-ID: %s\r\nCSeq: %d INVITE\r\nContact: <sip:%s@%s>\r\nContent-Type: application/sdp\r\nContent-Length: 0\r\n\r\n",
		callee, domain, pcHost, branch, callee, domain, caller, domain, tag, callID, cseq, caller, pcHost,
	)
	i2Payload := fmt.Sprintf(
		"SIP/2.0 100 Trying\r\nVia: SIP/2.0/UDP %s;branch=%s\r\nTo: <sip:%s@%s>\r\nFrom: <sip:%s@%s>;tag=%s\r\nCall-ID: %s\r\nCSeq: %d INVITE\r\nContent-Length: 0\r\n\r\n",
		pcHost, branch, callee, domain, caller, domain, tag, callID, cseq,
	)
	c1 := &cpsChain{}
	c1.addBytes([]byte(i1Payload))
	c2 := &cpsChain{}
	c2.addBytes([]byte(i2Payload))
	return c1.String(), c2.String()
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}
