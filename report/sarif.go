package report

// SARIF 2.1.0 rendering of the findings export.
//
// Derived from Lscan's internal/report/sarif.go (MIT License, Copyright (c)
// 2026 Lscan contributors): the document shape, the level mapping and the
// partialFingerprints idea are theirs. What is ARTEX's own is the rule
// identity, the CWE relationship, the CVSS property, the location resolution
// and the triage handling, because an ARTEX finding carries an asset graph, a
// CVSS vector and an operator triage decision that a scan result does not.
// The source's fixed `region.startLine` is dropped: the artifact here is an
// endpoint, not a file, so a line region would be a claim about nothing.
//
// Minimal usable subset only: tool.driver + rules + results. The point is to
// hand the findings to a CI or vulnerability-management platform (GitHub Code
// Scanning, DefectDojo, SonarQube), which read SARIF rather than a private
// JSON shape.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/cvss"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/knowledge"
)

const (
	sarifSchemaURL      = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion        = "2.1.0"
	sarifDriverName     = "ARTEX"
	sarifInformationURI = "https://github.com/Autumn-27/artex"
	sarifCWETaxonomy    = "CWE"
	sarifFingerprintKey = "artex/v1"

	// sarifRuleIDMaxRunes bounds a slug built from a finding class or title,
	// both of which the agent derives from the target's own output.
	sarifRuleIDMaxRunes = 96
	// sarifSummaryMaxBytes bounds the summary folded into a result message.
	sarifSummaryMaxBytes = 500
	// sarifUncategorizedRule is the rule of a finding with neither class nor title.
	sarifUncategorizedRule = "artex/uncategorized"
)

type sarifDoc struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID               string          `json:"id"`
	Name             string          `json:"name,omitempty"`
	ShortDescription sarifMessage    `json:"shortDescription"`
	DefaultConfig    sarifRuleConfig `json:"defaultConfiguration"`
	Relationships    []sarifRelation `json:"relationships,omitempty"`
	Properties       sarifRuleProps  `json:"properties,omitempty"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

// sarifRuleProps carries the CVSS score a platform reads for its own severity
// column. GitHub Code Scanning reads the "security-severity" key here.
type sarifRuleProps struct {
	SecuritySeverity string `json:"security-severity,omitempty"`
}

type sarifRelation struct {
	Target           string             `json:"target"`
	ToolComponentRef sarifToolComponent `json:"toolComponent"`
	Kinds            []string           `json:"kinds,omitempty"`
}

type sarifToolComponent struct {
	Name string `json:"name"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Kind                string            `json:"kind,omitempty"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          sarifResultProps  `json:"properties,omitempty"`
}

// sarifResultProps keeps the platform record this result came from, so an
// imported alert can be traced back to the finding row it was rendered from.
type sarifResultProps struct {
	FindingID  int64  `json:"artexFindingId"`
	CVSSVector string `json:"artexCvssVector,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

// sarifUnsafe keeps letters, digits and a few separators; a space, a control
// character or a BiDi override in the target's own text becomes a dash, so the
// id stays a usable slug in a platform's rule list.
var sarifUnsafe = regexp.MustCompile(`[^\p{L}\p{N}._/-]+`)

// sarifRuleID builds a stable rule id from the vulnerability class, falling
// back to the title and then to the uncategorized rule. Stability across
// exports is what lets a platform tell a new alert from a repeat of one it
// already has, so a class that carries no usable label must not mint an id of
// its own: it hands over to the title instead.
func sarifRuleID(class, title string) string {
	for _, base := range []string{class, title} {
		if id := sarifSlug(base); id != "" {
			return "artex/" + id
		}
	}
	return sarifUncategorizedRule
}

// sarifSlug turns one untrusted label into a rule id body. Both the class and
// the title come from the agent and are derived from what the target returned,
// so combining marks and format controls (a BiDi override among them) are
// dropped first, whatever is left that is not a letter, a digit or a separator
// becomes a dash, and a leading or trailing separator is cut. An overlong label
// is cut at a rune boundary, since a rule id is a label and not the place for
// the finding's text.
func sarifSlug(s string) string {
	id := sarifUnsafe.ReplaceAllString(stripCombiningAndFormat(s), "-")
	id = strings.Trim(id, "-._/ ")
	if r := []rune(id); len(r) > sarifRuleIDMaxRunes {
		id = strings.TrimRight(string(r[:sarifRuleIDMaxRunes]), "-._/ ")
	}
	return id
}

// sarifLevel maps a normalized severity onto the three SARIF levels. Anything
// the agent wrote that is not one of the four ratings lands on "note", the same
// way the Markdown report puts it in its "Other / unrated" row.
func sarifLevel(severity string) string {
	switch db.NormalizeSeverity(severity) {
	case db.SeverityCritical, db.SeverityHigh:
		return "error"
	case db.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

// sarifArtifactURI resolves the endpoint a finding was proven at. The traffic
// binding is the strongest location available; the asset graph is the fallback.
// A finding with neither still gets a URI keyed to its own row, because several
// platforms drop a result that has no location at all.
func sarifArtifactURI(f *db.DBFinding, assets map[int64]*db.Asset) string {
	for i := range f.TrafficBindings {
		if u := strings.TrimSpace(f.TrafficBindings[i].Snapshot.URL); u != "" {
			return u
		}
	}
	for _, id := range f.AssetIDs {
		a, ok := assets[id]
		if !ok || a == nil {
			continue
		}
		if u := strings.TrimSpace(a.URL); u != "" {
			return u
		}
		host := strings.TrimSpace(a.Domain)
		if host == "" {
			host = strings.TrimSpace(a.IP)
		}
		if host == "" {
			continue
		}
		if a.Port != nil && *a.Port > 0 {
			return fmt.Sprintf("%s:%d", host, *a.Port)
		}
		return host
	}
	return fmt.Sprintf("artex://finding/%d", f.ID)
}

// sarifFingerprint is the cross-export identity of one issue: the same rule at
// the same location with the same title keeps the same alert when the export is
// repeated. The finding's own id is deliberately not part of it, since a re-run
// of the same assessment mints a new id for the same issue.
func sarifFingerprint(ruleID, uri, title string) string {
	h := sha256.New()
	for _, part := range []string{ruleID, uri, title} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// sarifMessageText folds the summary into the message, collapsed and cut like
// every other free-text export field: it comes from the agent and is derived
// from what the target returned.
func sarifMessageText(f *db.DBFinding, title string) string {
	msg := title
	if s := strings.TrimSpace(f.Summary); s != "" {
		msg += ": " + truncateUTF8Bytes(strings.Join(strings.Fields(s), " "), sarifSummaryMaxBytes)
	}
	return msg
}

// FindingsSARIF renders a batch of findings as a SARIF 2.1.0 document. The
// selection is sorted the way every other export sorts it (severity, then
// newest first) so that two exports of the same data diff cleanly.
func FindingsSARIF(fs []*db.DBFinding, assets map[int64]*db.Asset, version string) []byte {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	driver := sarifDriver{
		Name:           sarifDriverName,
		Version:        strings.TrimSpace(version),
		InformationURI: sarifInformationURI,
	}
	rules := map[string]*sarifRule{}
	results := make([]sarifResult, 0, len(items))
	for _, f := range items {
		title := findingTitle(f)
		id := sarifRuleID(f.VulnClass, title)
		severity := db.NormalizeSeverity(f.Severity)
		level := sarifLevel(severity)
		uri := sarifArtifactURI(f, assets)

		if _, ok := rules[id]; !ok {
			rule := &sarifRule{
				ID:               id,
				Name:             title,
				ShortDescription: sarifMessage{Text: title},
				DefaultConfig:    sarifRuleConfig{Level: level},
			}
			if cwe := knowledge.CanonicalCWE(f.VulnClass); cwe != "" {
				rule.Relationships = []sarifRelation{{
					Target:           cwe,
					ToolComponentRef: sarifToolComponent{Name: sarifCWETaxonomy},
					Kinds:            []string{"superset"},
				}}
			}
			if v, err := cvss.Parse(f.CVSSVector); f.CVSSVector != "" && err == nil {
				rule.Properties.SecuritySeverity = fmt.Sprintf("%.1f", v.Score())
			}
			rules[id] = rule
		}

		res := sarifResult{
			RuleID:  id,
			Level:   level,
			Message: sarifMessage{Text: sarifMessageText(f, title)},
			Locations: []sarifLocation{{
				PhysicalLocation: sarifPhysical{ArtifactLocation: sarifArtifact{URI: uri}},
			}},
			PartialFingerprints: map[string]string{sarifFingerprintKey: sarifFingerprint(id, uri, title)},
			Properties:          sarifResultProps{FindingID: f.ID, CVSSVector: f.CVSSVector},
		}
		// The same rule as the deliverable report: a finding triaged as false
		// positive, duplicate or ignored is not a vulnerability of this task, so
		// it is emitted as notApplicable rather than as a live error a CI gate
		// would fail on.
		if db.FindingStatusInvalidatesGoal(f.Status) {
			res.Kind = "notApplicable"
		}
		results = append(results, res)
	}

	ids := make([]string, 0, len(rules))
	for id := range rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		driver.Rules = append(driver.Rules, *rules[id])
	}

	doc := sarifDoc{
		Schema:  sarifSchemaURL,
		Version: sarifVersion,
		Runs:    []sarifRun{{Tool: sarifTool{Driver: driver}, Results: results}},
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		// Every field is a string, an int or a struct of those, so marshalling
		// cannot fail; an empty document is still valid SARIF and keeps the
		// export from turning into a 500.
		return []byte(`{"$schema":"` + sarifSchemaURL + `","version":"` + sarifVersion + `","runs":[]}` + "\n")
	}
	return append(data, '\n')
}
