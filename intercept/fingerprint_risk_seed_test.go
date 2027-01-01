package intercept

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// Locked behavior for the worker-side service prober (cmd/artex-fingerprint).
//
// The tool is a scanner and nothing else: it dials ports the task egress proxy
// has already agreed to carry, so its risk class is the network-scanner signal
// and its score is the one nmap gets. Two properties must not drift. The signal
// keys on the program name, not on the word "fingerprint" appearing anywhere in
// a command line. And -active does not change the score, because what it changes
// is which bytes go to a host already inside the authorized scope, not whether
// the command is a scan at all.
func TestArtexFingerprintRiskClassIsLocked(t *testing.T) {
	t.Parallel()
	scannerReason := ""
	for _, s := range shellSignals {
		if strings.HasPrefix(s.reason, "network scanner") {
			scannerReason = s.reason
			break
		}
	}
	if scannerReason == "" {
		t.Fatal("no network-scanner signal in shellSignals; the classification moved")
	}
	bash := func(cmd string) json.RawMessage {
		raw, _ := json.Marshal(map[string]string{"command": cmd})
		return raw
	}

	// Fix the comparison to the nmap case rather than to whatever the current
	// weights add up to, so a retune of the scanner signal shows up here as the
	// intentional change it is.
	nmap := ScoreRisk("Bash", bash("nmap -sV target.example"))
	if !slices.Contains(nmap.Reasons, scannerReason) {
		t.Fatalf("nmap does not carry the scanner signal: %+v", nmap)
	}

	for _, cmd := range []string{
		"artex-fingerprint 203.0.113.10:80,443 -oX fp.xml",
		"artex-fingerprint -active 203.0.113.10:6379 -oX fp.xml",
		"/usr/local/bin/artex-fingerprint app.example.com:22",
		"artex-fingerprint 203.0.113.10:80 > /dev/null; head -5 fp.xml",
	} {
		got := ScoreRisk("Bash", bash(cmd))
		if got.Score != nmap.Score || got.Level != nmap.Level {
			t.Errorf("%q scored %d/%s, want the nmap scanner score %d/%s",
				cmd, got.Score, got.Level, nmap.Score, nmap.Level)
		}
		if !slices.Contains(got.Reasons, scannerReason) {
			t.Errorf("%q reasons %v, want the network-scanner signal", cmd, got.Reasons)
		}
	}

	// A command that merely mentions the word, or names a file after the tool, is
	// not a scan.
	for _, cmd := range []string{
		"grep -r fingerprint ./src",
		"cat fingerprint_report.md",
		"cat artex_fingerprint.xml",
		"git log --oneline | head -20",
	} {
		got := ScoreRisk("Bash", bash(cmd))
		if slices.Contains(got.Reasons, scannerReason) {
			t.Errorf("%q was scored as a network scan: reasons %v", cmd, got.Reasons)
		}
	}
}
