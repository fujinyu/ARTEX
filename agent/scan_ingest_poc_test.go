package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/poc"
)

// cmd/artex-poc writes nuclei-JSONL so the existing scanner intake can carry template
// hits into the graph without a new format, parser or asset field. That makes this the
// one test that proves the two packages still agree: poc/result.go's field names and
// host shapes are consumed here, and a rename on either side drops a lead silently
// rather than failing to compile.
//
// The records are produced by the writer itself rather than hand-written, so the test
// breaks when the contract changes instead of when someone's memory of it does.
func TestScanIngestPocHits(t *testing.T) {
	t.Parallel()
	httpHit := poc.Result{
		Verdict: poc.VerdictHit,
		Target:  poc.Target{Scheme: "http", Host: "203.0.113.10", Port: 8080},
		Poc: &poc.Poc{
			ID:       "CVE-2024-00000",
			Severity: poc.SeverityHigh,
			Info:     poc.Info{Name: "Synthetic product SQL injection"},
		},
		Class:     poc.ClassProbe,
		Rule:      "r0",
		URL:       "http://admin:s3cret@203.0.113.10:8080/login?id=1",
		Transport: "http",
		Results:   []poc.Extracted{{Name: "version", Value: "3.2.1"}},
		Evid:      []poc.Evidence{{Rule: "r0", Response: []byte("HTTP/1.1 200 OK\r\n\r\nnope")}},
	}
	// A service probe is the case the field shapes exist for: writing a URL for it
	// would make the intake record an HTTP service on a redis port.
	rawHit := poc.Result{
		Verdict:   poc.VerdictHit,
		Target:    poc.Target{Scheme: "http", Host: "app.example.com", Port: 6379},
		Poc:       &poc.Poc{ID: "redis-unauth", Severity: poc.SeverityCritical, Info: poc.Info{Name: "Redis unauthorized access"}},
		Class:     poc.ClassProbe,
		Rule:      "r0",
		Transport: "tcp",
	}
	miss := httpHit
	miss.Verdict = poc.VerdictNoHit
	miss.Rule = ""

	var buf strings.Builder
	n, err := poc.WriteHits(&buf, []poc.Result{rawHit, miss, httpHit}, "poc-run-1")
	if err != nil {
		t.Fatalf("write hits: %v", err)
	}
	if n != 2 {
		t.Fatalf("wrote %d records, want the two hits only", n)
	}

	s := parseScan(t, "nuclei-jsonl", buf.String())
	checkScanFacts(t, s)
	if s.Events != 2 {
		t.Fatalf("events = %d, want one per hit", s.Events)
	}
	if s.Skipped != 0 {
		t.Fatalf("skipped = %d, want the extra artex-* fields ignored rather than rejected", s.Skipped)
	}

	byType := map[string][]assetInputItem{}
	for _, a := range s.Assets {
		byType[a.Type] = append(byType[a.Type], a)
	}
	// The HTTP hit is the only one that may become a service asset.
	if len(byType["service"]) != 1 || byType["service"][0].URL != "http://203.0.113.10:8080" {
		t.Fatalf("service assets = %+v, want only the HTTP target", byType["service"])
	}
	if len(byType["subdomain"]) != 1 || byType["subdomain"][0].Domain != "app.example.com" {
		t.Fatalf("address assets = %+v, want the raw probe recorded as a name", byType["subdomain"])
	}
	for u := range s.urls {
		if strings.Contains(u, "s3cret") || strings.Contains(u, "admin:") {
			t.Fatalf("the credential in the matched URL reached the graph: %s", u)
		}
	}
	if _, ok := s.urls["http://203.0.113.10:8080/login?id=1"]; !ok {
		t.Fatalf("matched URL not recorded as a scanned url: %v", s.urls)
	}
	if len(s.Facts) != 2 {
		t.Fatalf("facts = %d, want one per hit", len(s.Facts))
	}
	// The wording is the platform-wide stance on scanner output and must survive this
	// producer: a template match is a lead, never a finding.
	joined := s.Facts[0].Summary + s.Facts[1].Summary
	if !strings.Contains(joined, "unverified") {
		t.Fatalf("facts do not say the match is unverified: %q", joined)
	}
}
