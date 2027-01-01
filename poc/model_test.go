package poc

import (
	"os"
	"testing"
)

// OOBRefs decides whether a template that needs a callback can ever be verified with
// the collector that is configured, so a missed spelling is not a cosmetic bug: the
// template loads, sends its request, waits for a DNS callback an HTTP-only collector
// cannot receive, and reports a negative that never happened.
//
// The corpus writes the channel in two places and neither form contains the other. A
// payload names it as a variable ({{oob.DNS}}) and the verdict names it as an argument
// to the check (oobCheck(oob.ProtocolDNS, 5)).
func TestOOBRefs(t *testing.T) {
	cases := []struct {
		name     string
		p        Poc
		wantHTTP bool
		wantDNS  bool
	}{
		{name: "nothing"},
		{
			name:     "http variable in a payload",
			p:        Poc{Rules: []Rule{{Request: Request{Body: "curl {{oob.HTTP}}"}}}},
			wantHTTP: true,
		},
		{
			name:    "dns variable in a payload",
			p:       Poc{Rules: []Rule{{Request: Request{Body: "nslookup {{oob.DNS}}"}}}},
			wantDNS: true,
		},
		{
			// The dominant spelling in the vendored corpus, and the one the needle list
			// missed before: neither "oob.dns" nor "oob.http" is a substring of it.
			name:    "dns protocol argument",
			p:       Poc{Rules: []Rule{{Expression: "oobCheck(oob.ProtocolDNS, 5)"}}, Expression: "r0()"},
			wantDNS: true,
		},
		{
			name:     "http protocol argument",
			p:        Poc{Rules: []Rule{{Expression: "oobCheck(oob.ProtocolHTTP, 3)"}}, Expression: "r0()"},
			wantHTTP: true,
		},
		{
			name:     "both channels",
			p:        Poc{Rules: []Rule{{Expression: `oobCheck(oob.ProtocolDNS, 5) || response.body.bcontains(b"{{oob.HTTP}}")`}}},
			wantHTTP: true,
			wantDNS:  true,
		},
		{
			name:     "url and host aliases",
			p:        Poc{Rules: []Rule{{Request: Request{Path: "/?u={{oob.URL}}&h={{oob.Host}}"}}}},
			wantHTTP: true,
		},
		{
			name:    "channel named in a set variable",
			p:       Poc{Set: []SetVar{{Key: "probe", Value: "{{oob.DNS}}"}}},
			wantDNS: true,
		},
		{
			name:    "channel named in a header",
			p:       Poc{Rules: []Rule{{Request: Request{Headers: []Header{{Key: "X-Link", Value: "http://{{oob.HTTP}}/x"}}}}}},
			wantDNS: false, wantHTTP: true,
		},
		{
			// A bare "http" argument to the check is not attributable to a channel: it is
			// the same word every URL in the corpus contains. Counting it would make almost
			// every template look http-capable.
			name: "bare protocol string is not a channel",
			p:    Poc{Rules: []Rule{{Expression: `oobCheck("http", 5)`}}},
		},
		{
			name: "an unrelated oob word",
			p:    Poc{Rules: []Rule{{Request: Request{Body: "out of band"}}}},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gotHTTP, gotDNS := c.p.OOBRefs()
			if gotHTTP != c.wantHTTP || gotDNS != c.wantDNS {
				t.Fatalf("OOBRefs() = (http %v, dns %v), want (http %v, dns %v)", gotHTTP, gotDNS, c.wantHTTP, c.wantDNS)
			}
		})
	}
	var nilPoc *Poc
	if h, d := nilPoc.OOBRefs(); h || d {
		t.Error("a nil template reports channels")
	}
}

// TestCorpusOOBChannelSplit measures what the loader's DNS gate is actually deciding
// over the vendored corpus. It reports rather than gates, because the corpus is
// upstream content that moves on refresh.
//
// The number that matters is dns-only: those templates can never close with an
// HTTP-only collector, so they must be skipped with a reason instead of scanned
// emptily. http-only templates are the ones an out-of-band platform can confirm.
func TestCorpusOOBChannelSplit(t *testing.T) {
	dir := "../pocs"
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("corpus %s is missing; it is vendored, so this measurement may not be skipped: %v", dir, err)
	}
	col, err := LoadPath(dir, LoadOptions{AllowOOB: true, AllowDNSOOB: true})
	if err != nil {
		t.Fatalf("failed to load the PoC corpus: %v", err)
	}
	var oob, httpOnly, dnsOnly, both int
	for _, p := range col.Pocs {
		if !p.NeedsOOB() {
			continue
		}
		oob++
		h, d := p.OOBRefs()
		switch {
		case h && d:
			both++
		case h:
			httpOnly++
		case d:
			dnsOnly++
		default:
			// NeedsOOB fired on a spelling OOBRefs does not attribute to a channel, so
			// the template loads and can never be confirmed. Worth counting: it is the
			// exact shape the missing needle used to hide.
			t.Errorf("%s needs a callback but names no channel; the needles in OOBRefs are incomplete", p.ID)
		}
	}
	t.Logf("%d of %d templates need a callback: %d name only the HTTP channel, %d only DNS, %d both",
		oob, len(col.Pocs), httpOnly, dnsOnly, both)
	if oob == 0 {
		t.Fatal("no template in the corpus needs a callback; either the corpus changed shape or NeedsOOB stopped matching")
	}
}
