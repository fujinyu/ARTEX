package poc

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/wire"
)

// MaxRedirectHops bounds how far one template request may chase a Location
// header. Redirect targets are dialed through the same injected dialer, so the
// proxy arbitrates every hop; this bound only stops a cyclic redirect chain
// from consuming the per-template budget.
const MaxRedirectHops = 5

// ErrUnsupportedTransport is returned for a request the worker's egress face
// cannot express. It is reported as a skip, never as a negative answer about the
// target.
var ErrUnsupportedTransport = errors.New("poc: transport not supported by the worker egress face")

// ScopeError marks a transport failure that says something about the caller's
// authorisation rather than about the target. A task proxy that refuses a
// connection on policy grounds produces this, and the runner must record an
// inconclusive result rather than "no vulnerability".
//
// It is defined here, not derived from a proxy package, so that poc keeps its
// dependency direction: whoever supplies the dialer decides what counts as a
// scope decision and wraps the error accordingly.
type ScopeError struct {
	Reason string
}

func (e *ScopeError) Error() string {
	if e.Reason == "" {
		return "poc: outbound request was not permitted"
	}
	return "poc: outbound request was not permitted (" + e.Reason + ")"
}

// IsScopeError reports whether err is, or wraps, a scope decision.
func IsScopeError(err error) bool {
	var se *ScopeError
	return errors.As(err, &se)
}

// SendRequest is one fully rendered request: no template placeholders remain and
// the URL is absolute. It is transport-agnostic so that the caller does not have
// to know which of the template's five request shapes produced it.
type SendRequest struct {
	// Type is the template's transport token, already lowercased: "", http,
	// https, raw, tcp, ssl, udp.
	Type string
	// URL is the absolute target for the HTTP shapes. It selects and authorises
	// the peer; for the raw shape the request line may name a different path but
	// never a different host.
	URL string
	// Method is empty when RawWire carries the request line.
	Method  string
	Headers []Header
	Body    []byte
	// HostOverride is sent as the Host header while the connection still goes to
	// URL's authority. Templates use it for virtual-host discovery.
	HostOverride    string
	FollowRedirects bool

	// RawWire is the byte-for-byte request for Type raw.
	RawWire []byte
	// AmbiguousFraming keeps header bytes the strict writer would reject exactly as
	// the template wrote them.
	AmbiguousFraming bool

	// Peer is host:port for the tcp and ssl shapes.
	Peer string
	// Steps is the write/read script for the tcp and ssl shapes. When empty, Data
	// is written once and the connection is read.
	Steps []SendStep
	// Data is the single payload for a stepless tcp request, already decoded.
	Data []byte
	// ReadSize bounds the stepless tcp read.
	ReadSize int

	Timeout time.Duration
	// MaxBody caps the response body handed to the matcher.
	MaxBody int
}

// SendStep is one rendered step of a tcp or ssl interaction.
type SendStep struct {
	Write []byte
	// Read is nil when the step only writes.
	Read *ReadSpec
	// SaveAs names the variable the read payload lands in; empty discards it.
	SaveAs string
	// ReadAsString asks for the saved value as text rather than bytes.
	ReadAsString bool
}

// ReadSpec bounds one read within a step.
type ReadSpec struct {
	Size    int
	Until   string
	Timeout time.Duration
}

// SavedValue is one read step's payload, keyed by the variable the template asked
// to store it in.
type SavedValue struct {
	Key      string
	Data     []byte
	AsString bool
}

// SendResult is what one exchange produced, in the shape the variable layer
// needs. Bytes are the wire bytes; Body is the decoded payload.
type SendResult struct {
	Status      int
	Proto       string
	Headers     []Header
	Body        []byte
	HeadBytes   []byte
	ResponseRaw []byte
	FinalURL    string
	Latency     time.Duration
	// Truncated means the capture hit MaxBody and later bytes were dropped.
	Truncated bool
	// RequestRaw is what crossed the wire, for evidence.
	RequestRaw []byte
	// Saved holds read-step payloads for the tcp and ssl shapes.
	Saved []SavedValue
}

// SendFunc performs one exchange. The dialer is a parameter rather than a package
// dependency so that this layer never chooses its own route to the target: the
// caller supplies the task proxy dialer, and tests supply a plain net.Dialer.
type SendFunc func(ctx context.Context, req SendRequest, dial wire.DialContext) (*SendResult, error)

// DefaultSend implements the transport matrix: HTTP through the raw request
// writer, raw as byte-for-byte wire text, tcp and ssl as a step script, and
// nothing at all for udp.
func DefaultSend(ctx context.Context, req SendRequest, dial wire.DialContext) (*SendResult, error) {
	if dial == nil {
		return nil, errors.New("poc: a dialer is required, there is no default route")
	}
	switch {
	case len(req.RawWire) > 0 || req.Type == "raw":
		return sendRaw(ctx, req, dial)
	case req.Type == "tcp" || req.Type == "ssl":
		return sendNet(ctx, req, dial)
	case req.Type == "udp":
		// The task proxy tunnels CONNECT only. There is no datagram path, so a
		// silent empty read would be reported as a negative answer.
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedTransport, "udp")
	default:
		return sendHTTP(ctx, req, dial)
	}
}

func sendHTTP(ctx context.Context, req SendRequest, dial wire.DialContext) (*SendResult, error) {
	var res *SendResult
	for hop := 0; ; hop++ {
		next, err := exchangeHTTP(ctx, req, dial)
		if err != nil {
			return next, err
		}
		res = next
		loc := next.header("Location")
		if !req.FollowRedirects || loc == "" || hop >= MaxRedirectHops {
			return res, nil
		}
		target, err := resolveRedirect(req.URL, loc)
		if err != nil {
			return res, nil
		}
		req.URL = target
		// A 303 is answered with a bodyless GET whatever the original method was;
		// 307 and 308 repeat the request unchanged. 301 and 302 keep the method
		// too, which is what the corpus templates expect from a login redirect.
		if next.Status == 303 {
			req.Method = "GET"
			req.Body = nil
		}
		// The Host override belonged to the peer we asked, not to whoever answered.
		req.HostOverride = ""
	}
}

// exchangeHTTP performs one HTTP exchange and converts it into the variable
// shape. It does not follow redirects.
func exchangeHTTP(ctx context.Context, req SendRequest, dial wire.DialContext) (*SendResult, error) {
	wireReq := wire.RawHTTPRequest{
		Method:  req.Method,
		URL:     req.URL,
		Body:    req.Body,
		Headers: toWireHeaders(req),
		// Template traffic collects evidence about what a service answers; it does
		// not act as a browser and has no reason to reject a self-signed test
		// instance. This is the same stance fingerprint takes for its probes.
		TLSInsecure: true,
		// An override that equals the URL host is the common case; one that differs
		// is the virtual-host probe the template asked for. The connected peer is
		// still URL's host:port, so scope is unaffected.
		AllowArbitraryHost:    true,
		AllowAmbiguousFraming: req.AmbiguousFraming || headersNeedAmbiguous(req),
		TimeoutMS:             int(req.Timeout.Milliseconds()),
	}
	if req.HostOverride != "" && !hasHostHeader(wireReq.Headers) {
		wireReq.Headers = append(wireReq.Headers, wire.Header{Name: "Host", Value: req.HostOverride})
	}
	raw, err := wire.DoRawHTTP(ctx, wireReq, dial)
	if err != nil && raw.StatusCode == 0 {
		return nil, err
	}
	res := &SendResult{
		Status:     raw.StatusCode,
		Proto:      protoFromStatusLine(raw.StatusLine),
		Headers:    fromWireHeaders(raw.Headers),
		FinalURL:   req.URL,
		Latency:    time.Duration(raw.DurationMS) * time.Millisecond,
		HeadBytes:  append([]byte(nil), raw.ResponseHead...),
		RequestRaw: append(append([]byte(nil), raw.RequestHead...), raw.RequestBody...),
		Truncated:  raw.Truncated,
	}
	capCaptures(res, raw.Body, req.MaxBody)
	return res, nil
}

func sendRaw(ctx context.Context, req SendRequest, dial wire.DialContext) (*SendResult, error) {
	wireReq := wire.RawHTTPRequest{
		URL:                   req.URL,
		RawWire:               req.RawWire,
		TLSInsecure:           true,
		AllowArbitraryHost:    true,
		AllowAmbiguousFraming: true,
		TimeoutMS:             int(req.Timeout.Milliseconds()),
	}
	raw, err := wire.DoRawHTTP(ctx, wireReq, dial)
	if err != nil && raw.StatusCode == 0 {
		return nil, err
	}
	res := &SendResult{
		Status:     raw.StatusCode,
		Proto:      protoFromStatusLine(raw.StatusLine),
		Headers:    fromWireHeaders(raw.Headers),
		FinalURL:   req.URL,
		Latency:    time.Duration(raw.DurationMS) * time.Millisecond,
		HeadBytes:  append([]byte(nil), raw.ResponseHead...),
		RequestRaw: append([]byte(nil), req.RawWire...),
		Truncated:  raw.Truncated,
	}
	capCaptures(res, raw.Body, req.MaxBody)
	return res, nil
}

// sendNet runs the tcp and ssl shapes: connect, walk the step script, and present
// everything read as an HTTP-less response. Templates read it through
// response.raw and through the save-as variables their steps declared.
func sendNet(ctx context.Context, req SendRequest, dial wire.DialContext) (*SendResult, error) {
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := dial(dctx, "tcp", req.Peer)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if req.Type == "ssl" {
		host, _, splitErr := net.SplitHostPort(req.Peer)
		if splitErr != nil {
			host = req.Peer
		}
		tconn := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true,
			MinVersion: tls.VersionTLS12})
		if err := tconn.HandshakeContext(dctx); err != nil {
			return nil, err
		}
		conn = tconn
	}

	start := time.Now()
	steps := req.Steps
	if len(steps) == 0 {
		steps = []SendStep{{Write: req.Data, Read: &ReadSpec{Size: req.ReadSize}}}
	}
	var (
		read     []byte
		saved    []SavedValue
		lastSend []byte
	)
	for _, st := range steps {
		if len(st.Write) > 0 {
			if err := writeAll(conn, st.Write, deadlineOf(dctx)); err != nil {
				return nil, err
			}
			lastSend = st.Write
		}
		if st.Read == nil {
			continue
		}
		data, err := readSome(conn, st.Read, deadlineOf(dctx))
		if err != nil && len(data) == 0 {
			return nil, err
		}
		read = append(read, data...)
		if st.SaveAs != "" {
			saved = append(saved, SavedValue{Key: st.SaveAs, Data: data, AsString: st.ReadAsString})
		}
	}
	truncated := false
	if req.MaxBody > 0 && len(read) > req.MaxBody {
		read = read[:req.MaxBody]
		truncated = true
	}
	return &SendResult{
		// A raw protocol exchange has no status code. Zero is what the templates
		// expect: they match these rules on response.raw, never on response.status.
		Status:      0,
		Body:        read,
		ResponseRaw: read,
		FinalURL:    req.Peer,
		Latency:     time.Since(start),
		Truncated:   truncated,
		RequestRaw:  netEvidence(req.Peer, lastSend),
		Saved:       saved,
	}, nil
}

func writeAll(conn net.Conn, data []byte, deadline time.Time) error {
	if !deadline.IsZero() {
		_ = conn.SetWriteDeadline(deadline)
	}
	off := 0
	for off < len(data) {
		n, err := conn.Write(data[off:])
		off += n
		if err != nil {
			return err
		}
	}
	return nil
}

// readSome fills up to Size bytes, stopping early at Until or at end of stream.
// A read that produced bytes but then failed still counts: service banners often
// arrive before the peer closes.
func readSome(conn net.Conn, spec *ReadSpec, deadline time.Time) ([]byte, error) {
	size := spec.Size
	if size <= 0 || size > 1<<20 {
		size = 1 << 16
	}
	if !deadline.IsZero() {
		_ = conn.SetReadDeadline(deadline)
	}
	if spec.Timeout > 0 {
		step := time.Now().Add(spec.Timeout)
		if deadline.IsZero() || step.Before(deadline) {
			_ = conn.SetReadDeadline(step)
		}
	}
	var out []byte
	tmp := make([]byte, 2048)
	for len(out) < size {
		n, err := conn.Read(tmp)
		if n > 0 {
			out = append(out, tmp[:n]...)
			if spec.Until != "" && strings.Contains(string(out), spec.Until) {
				return out, nil
			}
		}
		if err != nil {
			if len(out) > 0 {
				return out, nil
			}
			return out, err
		}
	}
	return out, nil
}

func deadlineOf(ctx context.Context) time.Time {
	d, ok := ctx.Deadline()
	if !ok {
		return time.Time{}
	}
	return d
}

func netEvidence(peer string, sent []byte) []byte {
	head := append([]byte("CONNECT "+peer+"\r\n"), sent...)
	return head
}

// toWireHeaders keeps template order and casing, which matters to several
// fingerprinting templates that read a response back out of a header sequence.
func toWireHeaders(req SendRequest) []wire.Header {
	if len(req.Headers) == 0 {
		return nil
	}
	out := make([]wire.Header, 0, len(req.Headers))
	for _, h := range req.Headers {
		out = append(out, wire.Header{Name: h.Key, Value: h.Value})
	}
	return out
}

func fromWireHeaders(in []wire.Header) []Header {
	out := make([]Header, 0, len(in))
	for _, h := range in {
		out = append(out, Header{Key: h.Name, Value: h.Value})
	}
	return out
}

func hasHostHeader(hs []wire.Header) bool {
	for _, h := range hs {
		if strings.EqualFold(strings.TrimSpace(h.Name), "Host") {
			return true
		}
	}
	return false
}

const tokenChars = "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			continue
		}
		if strings.IndexByte(tokenChars, c) < 0 {
			return false
		}
	}
	return true
}

// headersNeedAmbiguous detects the case where a template wrote something the
// strict writer would refuse: a header name that is not a token, or a value
// carrying a line break. Relaxing only then keeps ordinary requests on the strict
// path while the padded and split-header probes still go out as written.
func headersNeedAmbiguous(req SendRequest) bool {
	for _, h := range req.Headers {
		if !isToken(strings.TrimSpace(h.Key)) || !isToken(h.Key) {
			return true
		}
		if strings.ContainsAny(h.Value, "\r\n") {
			return true
		}
	}
	return false
}

func (r *SendResult) header(name string) string {
	var found string
	for _, h := range r.Headers {
		if strings.EqualFold(strings.TrimSpace(h.Key), name) {
			if found == "" {
				found = h.Value
			} else {
				found += ", " + h.Value
			}
		}
	}
	return strings.TrimSpace(found)
}

func protoFromStatusLine(line string) string {
	f := strings.Fields(line)
	if len(f) == 0 {
		return ""
	}
	return f[0]
}

func joinRaw(head, body []byte) []byte {
	if len(body) == 0 {
		return append([]byte(nil), head...)
	}
	out := make([]byte, 0, len(head)+len(body))
	out = append(out, head...)
	return append(out, body...)
}

// capCaptures applies the caller's byte ceiling to the two shapes a template reads: the
// decoded body the matchers see, and the whole wire response the raw matchers see. The
// transport hands back both under its own, much larger limit, and an unbounded capture
// would let one template hold a whole response in the variable table.
func capCaptures(res *SendResult, wireBody []byte, max int) {
	res.Body = decodeBody(res.Headers, wireBody)
	res.ResponseRaw = joinRaw(res.HeadBytes, wireBody)
	if max <= 0 {
		return
	}
	if len(res.Body) > max {
		res.Body = res.Body[:max]
		res.Truncated = true
	}
	if len(res.ResponseRaw) > max {
		res.ResponseRaw = res.ResponseRaw[:max]
		res.Truncated = true
	}
}

// decodeBody turns the wire payload into what a template expects in
// response.body. The raw writer deliberately hands back undecoded bytes, so a
// chunked response still carries its size prefixes here, and every match
// expression written against a decoded body would miss them.
func decodeBody(headers []Header, raw []byte) []byte {
	for _, h := range headers {
		if !strings.EqualFold(strings.TrimSpace(h.Key), "Transfer-Encoding") {
			continue
		}
		if !strings.Contains(strings.ToLower(h.Value), "chunked") {
			continue
		}
		return dechunk(raw)
	}
	return raw
}

// dechunk walks chunk-size lines. An unterminated final chunk yields what was
// recovered rather than nothing: templates match on evidence, and the truncation
// flag records that the capture was incomplete.
func dechunk(raw []byte) []byte {
	var out []byte
	i := 0
	for i < len(raw) {
		eol := indexEOL(raw[i:])
		if eol < 0 {
			break
		}
		line := strings.TrimSpace(string(raw[i : i+eol]))
		if semi := strings.IndexByte(line, ';'); semi >= 0 {
			line = line[:semi]
		}
		size, err := strconv.ParseUint(strings.TrimSpace(line), 16, 64)
		if err != nil {
			break
		}
		if size == 0 {
			return out
		}
		start := i + eol
		// Skip the CRLF that terminates the size line.
		if start < len(raw) && raw[start] == '\r' {
			start++
		}
		if start < len(raw) && raw[start] == '\n' {
			start++
		}
		end := start + int(size)
		if end > len(raw) {
			end = len(raw)
		}
		out = append(out, raw[start:end]...)
		i = end
		// Chunks are separated by CRLF.
		if i < len(raw) && raw[i] == '\r' {
			i++
		}
		if i < len(raw) && raw[i] == '\n' {
			i++
		}
	}
	return out
}

func indexEOL(b []byte) int {
	if i := strings.Index(string(b), "\r\n"); i >= 0 {
		return i
	}
	return strings.Index(string(b), "\n")
}

func resolveRedirect(base, loc string) (string, error) {
	bu, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	lu, err := url.Parse(strings.TrimSpace(loc))
	if err != nil {
		return "", err
	}
	return bu.ResolveReference(lu).String(), nil
}

// DecodeData turns a template payload into bytes. data-type hex accepts the
// spaced and 0x-prefixed forms the corpus writes.
func DecodeData(data, typ string) []byte {
	if !strings.EqualFold(typ, "hex") {
		return []byte(data)
	}
	cleaned := strings.NewReplacer("0x", "", " ", "", "\n", "", "\r", "", "\t", "").Replace(data)
	if len(cleaned)%2 != 0 {
		cleaned = "0" + cleaned
	}
	if b, err := hex.DecodeString(cleaned); err == nil {
		return b
	}
	return []byte(data)
}
