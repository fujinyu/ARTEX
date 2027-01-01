package intercept

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// Locked behavior for the worker-side PoC template runner (cmd/artex-poc).
//
// The runner is scored separately from the network scanner signal on purpose. A prober
// sends what the command line asks for; a template runner sends what a corpus file says,
// and part of that corpus writes to the target behind an unlock flag. Three properties
// must not drift:
//
//   - The signal keys on the program name. A command that merely talks about proof of
//     concept, or names a file after the tool, is not a PoC run.
//   - A plain run scores above the scanner it sits next to, and stays below the
//     state-changing one.
//   - -allow-exploit lifts it past the high threshold. That flag is the
//     line where the run stops being read-only, so the approval surface has to move.
func TestArtexPocRiskClassIsLocked(t *testing.T) {
	t.Parallel()
	reasonFor := func(prefix string) string {
		t.Helper()
		for _, s := range shellSignals {
			if strings.HasPrefix(s.reason, prefix) {
				return s.reason
			}
		}
		t.Fatalf("no shell signal starting with %q; the classification moved", prefix)
		return ""
	}
	scannerReason := reasonFor("network scanner")
	runnerReason := reasonFor("PoC template runner")
	unlockReason := reasonFor("PoC runner unlocked")

	bash := func(cmd string) json.RawMessage {
		raw, _ := json.Marshal(map[string]string{"command": cmd})
		return raw
	}

	// Anchored to the nmap case rather than to whatever the current weights add up to,
	// so a retune of the scanner signal shows up here as the intentional change it is.
	nmap := ScoreRisk("Bash", bash("nmap -sV target.example"))
	if !slices.Contains(nmap.Reasons, scannerReason) {
		t.Fatalf("nmap does not carry the scanner signal: %+v", nmap)
	}

	plain := []string{
		"artex-poc -poc /opt/pocs -o hits.jsonl http://203.0.113.10:8080",
		"/usr/local/bin/artex-poc app.example.com",
		"artex-poc -poc pocs/CVE -evidence ev http://203.0.113.10 > /dev/null",
		// A callback address is not an unlock: it names the platform's own listener, and
		// the template that uses it is still classified probe by the manifest.
		"artex-poc -poc /opt/pocs -oob http://192.0.2.10:8788/c/0123456789abcdef http://203.0.113.10:8080",
	}
	for _, cmd := range plain {
		got := ScoreRisk("Bash", bash(cmd))
		if !slices.Contains(got.Reasons, runnerReason) {
			t.Errorf("%q reasons %v, want the PoC runner signal", cmd, got.Reasons)
		}
		if slices.Contains(got.Reasons, unlockReason) {
			t.Errorf("%q was scored as unlocked: reasons %v", cmd, got.Reasons)
		}
		if got.Score <= nmap.Score {
			t.Errorf("%q scored %d, want above the scanner score %d", cmd, got.Score, nmap.Score)
		}
	}

	// The unlock has to change the tier, not just the number. An unlocked run reads as
	// high so the operator sees it; the same command without the flag does not. The
	// second row is the retired one: `-allow-brute` now fails in the runner before a
	// byte goes out, so the approval surface must not describe it as an unlock.
	for _, unlock := range []struct {
		flag   string
		raised bool
	}{
		{"-allow-exploit", true},
		{"-allow-brute", false},
	} {
		locked := ScoreRisk("Bash", bash("artex-poc -poc /opt/pocs http://203.0.113.10"))
		got := ScoreRisk("Bash", bash("artex-poc -poc /opt/pocs "+unlock.flag+" http://203.0.113.10"))
		raised := slices.Contains(got.Reasons, unlockReason)
		if raised != unlock.raised {
			t.Errorf("%s unlock signal = %v, want %v (reasons %v)", unlock.flag, raised, unlock.raised, got.Reasons)
		}
		if !unlock.raised {
			continue
		}
		if got.Score <= locked.Score {
			t.Errorf("%s scored %d, want above the locked run at %d", unlock.flag, got.Score, locked.Score)
		}
		if got.Level != "high" {
			t.Errorf("%s level = %q (score %d), want high", unlock.flag, got.Level, got.Score)
		}
		if locked.Level == "high" {
			t.Errorf("a default-surface run already reads as high (%d); the tiers no longer separate", locked.Score)
		}
	}

	// A flag name in some other command is not an unlocked PoC run.
	other := ScoreRisk("Bash", bash("grep -r allow-exploit docs/"))
	if slices.Contains(other.Reasons, unlockReason) || slices.Contains(other.Reasons, runnerReason) {
		t.Errorf("mentioning the flag was scored as a PoC run: reasons %v", other.Reasons)
	}

	// Mentioning proof of concept, or a file named after the tool, is not a run.
	for _, cmd := range []string{
		"grep -rn poc ./src",
		"cat poc_report.md",
		"cat artex_poc.xml",
		"git log --oneline | head -20",
	} {
		got := ScoreRisk("Bash", bash(cmd))
		if slices.Contains(got.Reasons, runnerReason) {
			t.Errorf("%q was scored as a PoC run: reasons %v", cmd, got.Reasons)
		}
	}
}
