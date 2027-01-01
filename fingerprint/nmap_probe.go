// Derived from Lscan's internal/fingerprint/nmap_probe.go (MIT License, Copyright (c) 2026 Lscan contributors).

package fingerprint

import (
	"context"
	"encoding/binary"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Secondary probe layer: an nmap-service-probes-style fallback.
//
// Why this layer exists: the primary pass is "passive banner + a few active
// probes", which works well for banner-first protocols (SSH/FTP/SMTP) but is
// powerless against client-speaks-first protocols (HTTP, DNS, RMI, SOCKS,
// MS-SQL) — without a protocol-conformant request the server sends nothing,
// and the port ends up "open but unidentified".
//
// This layer runs only when the primary pass produced no verdict (see
// ProbeService), so it is a fallback rather than doubled traffic: ports
// identified normally emit not one extra byte.
//
// Divergence from nmap, stated plainly: nmap-service-probes holds 188 probes
// / 11952 matches accumulated over two decades. This is a from-scratch subset
// — 14 probes covering the most common non-banner-first services — not a
// port of nmap's corpus. A full corpus port would add ~2.5MB to the binary
// for gains concentrated in the long tail.

// nmapProbe is one probe: a name and the bytes to send.
type nmapProbe struct {
	Name string
	Data []byte
}

// Probe definitions. Names align with nmap's probe names for cross-referencing.
// Several are intentionally unused: they are kept as the probe library others
// extend against.
var (
	probeGenericLines = nmapProbe{"GenericLines", []byte("\r\n\r\n")}
	probeGetRequest   = nmapProbe{"GetRequest", []byte("GET / HTTP/1.0\r\n\r\n")}
	//lint:ignore U1000 kept as part of the probe library for fingerprint extensions
	probeHTTPOptions = nmapProbe{"HTTPOptions", []byte("OPTIONS / HTTP/1.0\r\n\r\n")}
	//lint:ignore U1000 kept as part of the probe library for fingerprint extensions
	probeFourOhFour    = nmapProbe{"FourOhFourRequest", []byte("GET /nmaa-1234-nonexist HTTP/1.0\r\n\r\n")}
	probeHelp          = nmapProbe{"Help", []byte("HELP\r\n")}
	probeTLSSessionReq = nmapProbe{"TLSSessionReq", tlsClientHello()}
	//lint:ignore U1000 kept as part of the probe library for fingerprint extensions
	probeDNSVersionBindReq = nmapProbe{"DNSVersionBindReqTCP", dnsVersionBindQuery()}
	//lint:ignore U1000 kept as part of the probe library for fingerprint extensions
	probeJavaRMI = nmapProbe{"JavaRMI", []byte("JRMI\x00\x02K\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")}

	probeRPCCheck         = nmapProbe{"RPCCheck", []byte("\x80\x00\x00\x28\x72\xfe\x1d\x13\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01\x86\xa0\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")}
	probeMSSQL            = nmapProbe{"ms-sql-s", mssqlPreLogin()}
	probeOracleTNS        = nmapProbe{"oracle-tns", oracleTNSConnect()}
	probeSocks5           = nmapProbe{"Socks5", []byte("\x05\x01\x00")}
	probeMemcachedVersion = nmapProbe{"MemcachedVersion", []byte("version\r\n")}
	probeDockerVersion    = nmapProbe{"DockerVersion", []byte("GET /version HTTP/1.0\r\n\r\n")}
	//lint:ignore U1000 kept as part of the probe library for fingerprint extensions
	probeHTTPGet404 = nmapProbe{"HTTPGet404", []byte("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")}
)

// probeByPort maps port -> probe sequence (tried in order, first hit stops).
//
// Only lists ports whose server does not speak first. Banner-first protocols
// (SSH/FTP/SMTP...) are already covered by the primary passive read.
var probeByPort = map[int][]nmapProbe{
	80:    {probeGetRequest},
	81:    {probeGetRequest},
	88:    {probeGenericLines},
	111:   {probeRPCCheck},
	135:   {probeRPCCheck},
	443:   {probeTLSSessionReq},
	465:   {probeTLSSessionReq},
	502:   {probeGenericLines},
	593:   {probeGetRequest},
	636:   {probeTLSSessionReq},
	993:   {probeTLSSessionReq},
	995:   {probeTLSSessionReq},
	1080:  {probeSocks5},
	1433:  {probeMSSQL},
	1521:  {probeOracleTNS},
	1883:  {probeGenericLines},
	2049:  {probeRPCCheck},
	2375:  {probeDockerVersion},
	2376:  {probeTLSSessionReq},
	3128:  {probeGetRequest},
	3306:  {probeGenericLines},
	3389:  {probeTLSSessionReq},
	5005:  {probeHelp},
	5432:  {probeGenericLines},
	5601:  {probeGetRequest},
	5672:  {probeGenericLines},
	5900:  {probeGenericLines},
	6379:  {probeMemcachedVersion},
	6443:  {probeTLSSessionReq},
	7001:  {probeTLSSessionReq},
	7474:  {probeGetRequest},
	7687:  {probeGenericLines},
	8000:  {probeGetRequest},
	8009:  {probeGenericLines},
	8080:  {probeGetRequest},
	8081:  {probeGetRequest},
	8161:  {probeGetRequest},
	8443:  {probeTLSSessionReq},
	8888:  {probeGetRequest},
	9000:  {probeGetRequest},
	9042:  {probeGenericLines},
	9090:  {probeGetRequest},
	9092:  {probeGenericLines},
	9200:  {probeGetRequest},
	9300:  {probeTLSSessionReq},
	9443:  {probeTLSSessionReq},
	10250: {probeTLSSessionReq},
	11211: {probeMemcachedVersion},
	15672: {probeGetRequest},
	27017: {probeGenericLines},
	47808: {probeGenericLines},
}

// genericProbes is the fallback sequence for ports missing from the table.
//
// Deliberately only 3: worst-case cost here is probes x per-probe timeout,
// and every extra probe adds risk of slowing down dispatch on unknown ports.
// HTTPOptions was dropped because it overlaps heavily with GetRequest.
var genericProbes = []nmapProbe{probeGenericLines, probeGetRequest, probeTLSSessionReq}

// fallbackBudget caps the whole secondary layer.
//
// It is a separate cap rather than reusing the main budget: the main budget
// must still cover banner/TLS/HTTP/active for known services, and letting the
// fallback drain it globally would make recognized services unrecognizable.
const fallbackBudget = 600 * time.Millisecond

// fallbackPerProbe caps a single secondary probe.
const fallbackPerProbe = 250 * time.Millisecond

// matchRule is one fingerprint match rule.
type matchRule struct {
	Service string
	Product string
	re      *regexp.Regexp
	// group is the capture group holding the version (0 = no version extractable).
	group int
}

func mustRe(pattern string) *regexp.Regexp { return regexp.MustCompile(pattern) }

// matchRules is the fingerprint rule table.
//
// Every pattern needs an anchor that pins it to a product/version, otherwise
// it false-positives on unrelated ports. Order matters: more specific first
// (e.g. HTTPS-flavoured rules before bare HTTP).
//
// Result confidence from this layer uses a separate, larger numeric scale
// (55/60) carried over verbatim from upstream; it is not comparable with the
// Confidence* constants of the primary pass.
var matchRules = []matchRule{
	// ---- HTTP family (incl. middleware) ----
	{"http", "nginx", mustRe(`(?i)^HTTP/[\d.]+\s+\d+.*\r?\n(?:.*\r?\n)*?Server:\s*nginx/([\w.]+)`), 1},
	{"http", "nginx", mustRe(`(?i)Server:\s*nginx/([\w.]+)`), 1},
	{"http", "Apache", mustRe(`(?i)Server:\s*Apache/([\w.]+)`), 1},
	{"http", "IIS", mustRe(`(?i)Server:\s*Microsoft-IIS/([\w.]+)`), 1},
	{"http", "Tomcat", mustRe(`(?i)Server:\s*Apache-Coyote/1\.1`), 0},
	{"http", "Jetty", mustRe(`(?i)Server:\s*Jetty\(?([\w.]+)?`), 1},
	{"http", "OpenResty", mustRe(`(?i)Server:\s*openresty/([\w.]+)`), 1},
	{"http", "Caddy", mustRe(`(?i)Server:\s*Caddy`), 0},
	{"http", "Jetty", mustRe(`(?i)^HTTP/[\d.]+.*\r?\n.*Server:.*`), 0},
	{"http", "", mustRe(`(?i)^HTTP/[\d.]+\s+\d{3}`), 0},

	// ---- Docker ----
	{"docker", "Docker Engine", mustRe(`(?i)"ApiVersion"\s*:\s*"([\d.]+)"`), 1},
	{"docker", "Docker Engine", mustRe(`(?i)"Version"\s*:\s*"([\d.]+)"`), 1},
	{"docker", "Docker", mustRe(`(?i)Docker-Experimental`), 0},

	// ---- Memcached / Redis ----
	{"memcached", "memcached", mustRe(`(?i)^VERSION\s+([\d.]+)`), 1},
	{"redis", "Redis", mustRe(`(?i)^[-+](?:NOAUTH|ERR|PONG|WRONGTYPE).*`), 0},

	// ---- Message brokers ----
	{"amqp", "RabbitMQ", mustRe(`(?i)^AMQP\x00\x00[\x09\x08\x00]`), 0},
	{"mqtt", "MQTT", mustRe(`(?i)^\x20[\x02\x00]`), 0},
	{"stomp", "ActiveMQ", mustRe(`(?i)ActiveMQ`), 0},

	// ---- Industrial / IoT ----
	{"modbus", "Modbus", mustRe(`(?i)^\x00[\x01-\xff]\x00\x00`), 0},

	// ---- Java ----
	{"rmi", "Java RMI", mustRe(`(?i)^N\x00[\x02-\x0f]`), 0},
	{"rmi", "Java RMI", mustRe(`(?i)JRMI`), 0},
	{"jdwp", "JDWP", mustRe(`(?i)JDWP-Handshake`), 0},

	// ---- Databases ----
	{"mssql", "Microsoft SQL Server", mustRe(`(?i)^\x04\x01\x00.{0,4}\x00\x00\x00`), 0},
	{"mssql", "Microsoft SQL Server", mustRe(`(?i)Microsoft SQL Server`), 0},
	{"oracle", "Oracle TNS", mustRe(`(?i)^\(DESCRIPTION=\(CONSOLE`), 0},
	{"oracle", "Oracle TNS", mustRe(`(?i)\(VSNNUM=`), 0},
	{"postgresql", "PostgreSQL", mustRe(`(?i)^E\x00\x00\x00\x00.*SFATAL`), 0},
	{"mysql", "MySQL", mustRe(`(?i)^.{4}[\x0a\x09\xff]?[\x00-\xff]{1}\.(?:\x00|\d)`), 0},
	{"cassandra", "Cassandra", mustRe(`(?i)^\x84\x00\x00\x00`), 0},
	{"bolt", "Neo4j", mustRe(`^\x00\x00\x01\x04\x00\x00\x00[\x01-\x06]`), 0},

	// ---- Remote administration ----
	{"vnc", "VNC", mustRe(`(?i)^RFB\s+([\d.]+)`), 1},
	{"socks5", "SOCKS5", mustRe(`^\x05[\x00\xff]`), 0},
	{"telnet", "Telnet", mustRe(`(?is)\xff[\xfb-\xfe]`), 0},

	// ---- Base protocols ----
	{"dns", "BIND", mustRe(`(?is)version\.bind|BIND`), 0},
	{"dns", "DNS", mustRe(`^\x00\x00\x84\x00`), 0},
	{"nfs", "NFS", mustRe(`^\x80\x00\x00[\x00-\xff]`), 0},
	{"rpcbind", "rpcbind", mustRe(`^\x80\x00\x00[\x00-\xff]`), 0},
	{"ldap", "OpenLDAP", mustRe(`(?i)^0\x84\x00\x00\x00`), 0},
	{"smb", "SMB", mustRe(`(?i)^\x00\x00\x00[\x80-\xff]SMB`), 0},
}

// probeVersionFallback is the secondary pass, called only when the primary
// pass had no verdict. nil means this layer failed too; the caller keeps the
// primary conclusion (do not overwrite it with "unknown").
//
// All sockets go through the injected Dialer (p.d); none may open their own.
func (p *Prober) probeVersionFallback(ctx context.Context, host string, port int) *Result {
	if p == nil || p.d == nil {
		return nil
	}
	candidates := probeByPort[port]
	if len(candidates) == 0 {
		candidates = genericProbes
	}

	// Independent deadline: start + fallbackBudget, capped by the earlier of it
	// and the caller's ctx deadline, so unknown ports cannot exceed the
	// per-port budget of the layer above.
	fbDeadline := time.Now().Add(fallbackBudget)
	if t, ok := ctx.Deadline(); ok && t.Before(fbDeadline) {
		fbDeadline = t
	}

	for _, pr := range candidates {
		if ctx.Err() != nil {
			return nil
		}
		w := p.step(fbDeadline, fallbackPerProbe)
		if w <= 0 {
			return nil // fallback budget spent
		}
		res := p.runOneProbe(ctx, host, port, pr, w)
		if res != nil {
			return res
		}
	}
	return nil
}

// runOneProbe sends a single probe and matches the response against the rules.
func (p *Prober) runOneProbe(ctx context.Context, host string, port int, pr nmapProbe, timeout time.Duration) *Result {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// The only socket open in this file: the injected Dialer, with the
	// per-probe context deadline applied.
	conn, err := p.d.DialContext(cctx, "tcp", addr)
	if err != nil {
		return nil
	}
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil
	}
	if _, err := conn.Write(pr.Data); err != nil {
		return nil
	}

	// The TLS probe's reply is a ServerHello (a larger handshake record), so it
	// gets a bigger read cap than the banner size.
	bufSize := p.opt.MaxBanner
	if bufSize <= 0 {
		bufSize = 512
	}
	if pr.Name == "TLSSessionReq" {
		bufSize = 1024
	}
	buf := make([]byte, bufSize)
	n, _ := conn.Read(buf)
	if n <= 0 {
		return nil
	}
	raw := buf[:n]

	if pr.Name == "TLSSessionReq" {
		// A successful TLS handshake means this is a TLS endpoint. Service is
		// recorded as "https" with the product left empty; web-server naming
		// is delegated to higher layers.
		if looksLikeServerHello(raw) {
			return &Result{
				Service:    "https",
				TLS:        true,
				Banner:     sanitizeBanner(raw),
				Confidence: 60,
				Probes:     []string{pr.Name},
			}
		}
		return nil
	}

	for _, rule := range matchRules {
		m := rule.re.FindSubmatch(raw)
		if m == nil {
			continue
		}
		version := ""
		if rule.group > 0 && rule.group < len(m) {
			version = string(m[rule.group])
		}
		return &Result{
			Service:    rule.Service,
			Product:    rule.Product,
			Version:    cleanVersion(version),
			Banner:     sanitizeBanner(raw),
			Confidence: 55,
			Probes:     []string{pr.Name},
		}
	}
	// Bytes came back but no rule matched: not a hit. Reporting a service
	// inferred merely from "we got a response" would route follow-up work to
	// the wrong analysis path.
	return nil
}

// looksLikeServerHello checks the TLS record layer only: 0x16 (Handshake) +
// 0x03 0x0X (version) + sane length. The ServerHello handshake type is 0x02,
// but implementations vary on fragmentation; reaching the record layer is
// enough to conclude the peer speaks TLS.
func looksLikeServerHello(b []byte) bool {
	if len(b) < 5 {
		return false
	}
	if b[0] != 0x16 {
		return false
	}
	if b[1] != 0x03 {
		return false
	}
	l := int(binary.BigEndian.Uint16(b[3:5]))
	return l > 0 && l <= 16384
}

// cleanVersion trims trailing punctuation, strips brackets, and caps length.
func cleanVersion(v string) string {
	v = strings.TrimSpace(v)
	// Trim set includes U+3002 (ideographic full stop), written escaped so the source stays ASCII.
	v = strings.TrimRight(v, ".\u3002,;:)]}")
	v = strings.TrimLeft(v, "([{")
	if len(v) > 40 {
		v = v[:40]
	}
	return v
}

// ---- probe payload builders ----

// tlsClientHello builds a minimal TLS 1.0 ClientHello.
//
// TLS 1.0 is deliberate: many legacy devices on internal networks reject a
// TLS 1.3 ClientHello but always answer TLS 1.0. We only need the fact that
// the peer starts handshaking, not an established session.
func tlsClientHello() []byte {
	// No SNI: sending one would route virtual hosts to their default site;
	// we only want a protocol-level answer.
	hello := []byte{
		0x03, 0x01, // client_version TLS 1.0
		0x00, 0x00, 0x00, 0x00, // random (placeholder; servers do not validate it)
		0x00,                   // session_id length
		0x00, 0x02, 0x00, 0x2f, // cipher_suites: TLS_RSA_WITH_AES_128_CBC_SHA
		0x01, 0x00, // compression: null
	}
	// Handshake header: type=1 (ClientHello) + 3-byte length.
	hs := append([]byte{0x01, 0x00, 0x00, byte(len(hello))}, hello...)
	// Record header: type=0x16 + version + 2-byte length.
	rec := append([]byte{0x16, 0x03, 0x01, 0x00, byte(len(hs))}, hs...)
	return rec
}

// dnsVersionBindQuery builds a CHAOS TXT query for version.bind (TCP DNS
// carries a 2-byte length prefix).
//
//lint:ignore U1000 kept as part of the probe library for fingerprint extensions
func dnsVersionBindQuery() []byte {
	q := []byte{
		0x12, 0x34, // txid
		0x01, 0x00, // flags: RD
		0x00, 0x01, // qdcount
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
	// QNAME: 7"version" 4"bind" 0
	q = append(q, 0x07)
	q = append(q, []byte("version")...)
	q = append(q, 0x04)
	q = append(q, []byte("bind")...)
	q = append(q, 0x00)
	// QTYPE=TXT(16) QCLASS=CH(3)
	q = append(q, 0x00, 0x10, 0x00, 0x03)
	return append([]byte{byte(len(q) >> 8), byte(len(q))}, q...)
}

// mssqlPreLogin builds a TDS Pre-Login packet (a simplified nmap ms-sql-s probe).
func mssqlPreLogin() []byte {
	// Pre-Login option table: VERSION(0), ENCRYPTION(1), INSTOPT(2), terminator.
	opts := []byte{
		0x00, 0x00, 0x12, 0x00, // token VERSION, offset 0x12
		0x01, 0x00, 0x1a, 0x00, // ENCRYPTION, offset 0x1a
		0x02, 0x00, 0x1b, 0x00, // INSTOPT, offset 0x1b
		0xff, // terminator
	}
	// VERSION field (6 bytes) + ENCRYPTION (1) + INSTOPT (1).
	data := append([]byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 0x00, 0x00)
	body := append(opts, data...)
	// 8-byte TDS header: type=0x12 (prelogin) + status + len + spid + packetid + window.
	hdr := []byte{
		0x12, 0x01,
		byte((len(body) + 8) >> 8), byte(len(body) + 8),
		0x00, 0x00, 0x01, 0x00,
	}
	return append(hdr, body...)
}

// oracleTNSConnect builds a minimal TNS CONNECT packet.
func oracleTNSConnect() []byte {
	connectData := []byte{
		0x01, 0x34, 0x00, 0x00, 0x08, 0x00, 0x7f, 0xff,
		0x7f, 0x08, 0x00, 0x00, 0x01, 0x00, 0x00, 0x20,
		0x00, 0x3a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
	// 8-byte TNS header: length(2) + packet_checksum(2) + type(1) + reserved(1) + header_checksum(2).
	total := len(connectData) + 8
	hdr := []byte{
		byte(total >> 8), byte(total),
		0x00, 0x00,
		0x01, // CONNECT
		0x00,
		0x00, 0x00,
	}
	return append(hdr, connectData...)
}
