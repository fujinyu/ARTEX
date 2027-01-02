// Package report renders a deliverable Markdown report from the exploration
// graph: confirmed findings (with severity/evidence) (docs §15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Input bundles what the report needs.
type Input struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	Findings    []*db.Node
	Coverage    *db.CoverageLedger // nil when the task's coverage feature is off

	Residual *db.CoverageResidual // the open cells of a coverage-mode task, nil otherwise

	// PotAlerts are the task's suspected-honeypot intel facts (anti-pot mode);
	// nil or empty omits the chapter.
	PotAlerts []db.PotAlert

	// Quality carries the standalone findings-row data (poe level, verification
	// state, the two attestations, both evidence versions and the reporter-written
	// body) keyed by finding node id, from the report's single quality lookup. The
	// exploration node payload has none of it; without this map every finding would
	// render as an unqualified claim.
	//
	// Three states, deliberately distinct: an empty but non-nil map means the task
	// has no standalone rows (nothing was assessed); a nil map means the lookup
	// failed, which says nothing about the findings themselves; an entry means the
	// row exists. Collapsing failure into absence would turn a database error into a
	// statement about the finding.
	Quality map[int64]db.FindingQuality
}

// reportMaxGaps caps the coverage gap list of the report; the rest is counted.
const reportMaxGaps = 200

// notRecordedLabel is the status fallback both renderers print for a finding
// that was never triaged.
const notRecordedLabel = "Not recorded"

// residualDispositions maps the report-facing coverage dispositions to what
// they mean. Both renderers range over this table so the wording can never
// drift apart.
var residualDispositions = []struct{ name, means string }{
	{db.DispositionBlockedMissingAuth, "needs an account or a session that the task did not have"},
	{db.DispositionUntestedAtFinish, "not tested; not clean"},
}

// gapsOverflowLine is the counted-remainder line of a gap list cut at
// reportMaxGaps: the same text both renderers print after their items.
func gapsOverflowLine(total int) string {
	return fmt.Sprintf("and %d more (see the coverage API)", total-reportMaxGaps)
}

// residualCellsOverflowLine is the counted-remainder line of the untested-cell
// list cut at db.MaxFrontierCellsPerTask, shared by both renderers.
func residualCellsOverflowLine(total int) string {
	return fmt.Sprintf("and %d more (capped at %d)", total-db.MaxFrontierCellsPerTask, db.MaxFrontierCellsPerTask)
}

type findingView struct {
	VulnClass  string
	CVSSVector string // from the node payload; the standalone row (Q) wins when present
	Name       string
	Severity   string
	Summary    string
	PoC        string
	Status     string  // triage label mirrored onto the node ("" when never triaged)
	Q          Quality // proof-strength fields grafted from the standalone row
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass  string `json:"vulnclass"`
		CVSSVector string `json:"cvss_vector"`
		Name       string `json:"name"`
		Severity   string `json:"severity"`
		Summary    string `json:"summary"`
		Status     string `json:"status"`
		Evidence   struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return findingView{VulnClass: p.VulnClass, CVSSVector: p.CVSSVector, Name: p.Name, Severity: p.Severity, Summary: p.Summary, PoC: p.Evidence.PoC, Status: p.Status}
}

var severities = [...]string{"Critical", "High", "Medium", "Low"}

// severityRank orders a severity for the report and the exports: critical
// first, then high, medium and low. Anything else (empty, "info", a free-text
// label the model wrote) goes after low, as the findings list orders it in SQL.
func severityRank(s string) int {
	s = strings.TrimSpace(s)
	for rank, label := range severities {
		if strings.EqualFold(s, label) {
			return rank
		}
	}
	return len(severities)
}

// Count the same rows that appear in the detail section. Severity, machine
// verification and the operator's triage decision are independent.
type findingCounts struct {
	severity     [len(severities) + 1]int
	verification map[string]int
}

func (c *findingCounts) add(severity string, q Quality) {
	c.severity[severityRank(severity)]++
	if c.verification == nil {
		c.verification = make(map[string]int)
	}
	label := verificationLabel(q.Verification)
	switch {
	case q.Missing:
		label = "No record"
	case q.Unavailable:
		label = "Lookup failed"
	case q.Verification != "" && !db.ValidVerificationStatus(q.Verification):
		label = "Other"
	}
	c.verification[label]++
}

// verificationSummary renders the counts as sorted "label n" runs joined by
// " · " ("" when nothing was counted). Both deliverables print it.
func (c *findingCounts) verificationSummary() string {
	if len(c.verification) == 0 {
		return ""
	}
	var counts []string
	for label, count := range c.verification {
		counts = append(counts, fmt.Sprintf("%s %d", label, count))
	}
	sort.Strings(counts)
	return strings.Join(counts, " · ")
}

func (c *findingCounts) writeSummary(b *strings.Builder) {
	b.WriteString("| Severity | Count |\n| --- | ---: |\n")
	for i, label := range severities {
		fmt.Fprintf(b, "| %s | %d |\n", label, c.severity[i])
	}
	if other := c.severity[len(severities)]; other > 0 {
		fmt.Fprintf(b, "| Other / unrated | %d |\n", other)
	}
	b.WriteString("\n")
	if s := c.verificationSummary(); s != "" {
		fmt.Fprintf(b, "**Verification**: %s\n\n", s)
	}
}

func findingHeading(severity, name string) string {
	return fmt.Sprintf("[%s] %s", strings.ToUpper(nz(severityLabel(severity), "unrated")), headingName(name))
}

// severityLabel makes a finding's severity safe inside the heading's brackets.
// It comes from the agent, so an embedded newline ("low\n\n## Fake section")
// would otherwise end the heading and start a block of its own.
func severityLabel(severity string) string {
	return strings.Join(strings.Fields(severity), " ")
}

// headingName makes a finding's name safe to put in a Markdown heading. The name
// comes from the agent, which derives it from what the target returned, so a
// newline in it would end the heading and start a new block: a title of
// "Reflected XSS\n\n## Confirmed by operator" would add a real heading to the
// exported report above the same finding's "Verification: Unverified" line.
// Whitespace collapses to single spaces, leading heading and quote markers are
// dropped, and an overlong name is cut, since a heading is a label and not the
// place for a paragraph.
func headingName(name string) string {
	name = strings.Join(strings.Fields(name), " ")
	name = strings.TrimLeft(name, "#> ")
	if name == "" {
		return "Uncategorized"
	}
	if r := []rune(name); len(r) > headingNameMaxRunes {
		name = strings.TrimSpace(string(r[:headingNameMaxRunes])) + "…"
	}
	return name
}

// headingNameMaxRunes bounds a finding name in a heading.
const headingNameMaxRunes = 160

// A legacy record's entire summary can also be its derived display name.
// Only omit it when the heading already contains the full text.
func writeFindingSummary(b *strings.Builder, name, summary string, single bool) {
	// The heading shows headingName(name), which collapses whitespace, drops
	// markers and cuts an overlong name, so only that text is already in the
	// heading. Comparing against the raw name dropped a summary whose text the
	// heading had been forced to truncate.
	if summary == headingName(name) {
		return
	}
	if summary == name {
		// The heading shows this text with the markers headingName drops and any
		// part it had to cut, so the full text is kept here. Render its markers
		// literally: a name like "## Confirmed by operator" must not start a
		// heading of its own in the exported report.
		summary = escapeHeadingMarkers(summary)
	}
	if single {
		b.WriteString("## Summary\n\n")
	}
	fmt.Fprintf(b, "%s\n\n", nz(summary, "_No summary provided._"))
}

// escapeHeadingMarkers escapes the heading and quote markers at the start of
// each line, so text that repeats a finding's name cannot add structure to the
// report.
func escapeHeadingMarkers(s string) string {
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		trimmed := strings.TrimLeft(line, " ")
		if trimmed == "" {
			continue
		}
		if c := trimmed[0]; c == '#' || c == '>' {
			escaped := strings.ReplaceAll(trimmed, string(c), `\`+string(c))
			lines[i] = line[:len(line)-len(trimmed)] + escaped
		}
	}
	return strings.Join(lines, "\n")
}

func reportTime(t time.Time) string {
	if t.IsZero() {
		return "Unknown"
	}
	return t.Format("2006-01-02 15:04:05 -07:00")
}

// selectedFindings is one triage-passed finding set with the summary counters
// already filled and the views ordered by severity rank (stable). Both
// renderers consume it; the gate must never live inside a renderer.
type selectedFindings struct {
	views    []findingView
	counts   findingCounts
	excluded int
}

func selectFindings(in Input) selectedFindings {
	sel := selectedFindings{views: make([]findingView, 0, len(in.Findings))}
	// A finding triaged as false positive, duplicate or ignored is not a
	// vulnerability of this task (the same rule as findings_total and goal
	// proof), so the deliverable neither counts nor lists it.
	for _, n := range in.Findings {
		v := parseFinding(n)
		v.Q = qualityFromRows(n.ID, in.Quality)
		// getReport reads the standalone rows after the nodes. A triage edit
		// between those reads leaves the node snapshot's status out of date.
		if row, ok := in.Quality[n.ID]; ok && strings.TrimSpace(row.Status) != "" {
			v.Status = row.Status
		}
		if db.FindingStatusInvalidatesGoal(v.Status) {
			sel.excluded++
			continue
		}
		sel.views = append(sel.views, v)
		sel.counts.add(db.NormalizeSeverity(v.Severity), v.Q)
	}
	sort.SliceStable(sel.views, func(i, j int) bool {
		return severityRank(db.NormalizeSeverity(sel.views[i].Severity)) < severityRank(db.NormalizeSeverity(sel.views[j].Severity))
	})
	return sel
}

// effectiveCVSSVector: the standalone row wins when it is actually readable;
// a missing row or a failed lookup keeps the node payload's vector.
func effectiveCVSSVector(f findingView) string {
	if !f.Q.Missing && !f.Q.Unavailable {
		return f.Q.CVSSVector
	}
	return f.CVSSVector
}

// assetsSummary renders the asset map for the "- Assets:" line: sorted
// "type n" pairs, with the two deliberate absences spelled out.
func assetsSummary(counts map[string]int) string {
	if counts == nil {
		return "counts unavailable"
	}
	if len(counts) == 0 {
		return "none recorded"
	}
	var types []string
	for t := range counts {
		types = append(types, t)
	}
	sort.Strings(types)
	parts := make([]string, 0, len(types))
	for _, t := range types {
		parts = append(parts, fmt.Sprintf("%s %d", t, counts[t]))
	}
	return strings.Join(parts, ", ")
}

// Markdown renders the report.
func Markdown(in Input) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Penetration Test Report — %s\n\n", nz(in.Title, "Unnamed task"))
	fmt.Fprintf(&b, "- **Task goal**: %s\n", nz(in.Goal, "(unspecified)"))
	fmt.Fprintf(&b, "- **Generated at**: %s\n\n", reportTime(in.GeneratedAt))

	sel := selectFindings(in)
	fs := sel.views

	// summary
	fmt.Fprintf(&b, "## Summary\n\n")
	fmt.Fprintf(&b, "- Confirmed findings: **%d**\n", len(fs))
	if sel.excluded > 0 {
		fmt.Fprintf(&b, "- Left out after triage (false positive, duplicate or ignored): %d\n", sel.excluded)
	}
	fmt.Fprintf(&b, "- Assets: %s\n\n", assetsSummary(in.AssetCounts))
	if len(fs) > 0 {
		sel.counts.writeSummary(&b)
	}

	// findings
	fmt.Fprintf(&b, "## Findings\n\n")
	if len(fs) == 0 {
		b.WriteString("_No vulnerabilities confirmed this time._\n\n")
	} else {
		for i, f := range fs {
			if i > 0 {
				b.WriteString("---\n\n")
			}
			name := nz(f.Name, nz(f.VulnClass, "Uncategorized"))
			fmt.Fprintf(&b, "### %d. %s\n\n", i+1, findingHeading(db.NormalizeSeverity(f.Severity), name))
			writeFindingSummary(&b, name, f.Summary, false)
			fmt.Fprintf(&b, "- **Status**: %s\n", nz(f.Status, notRecordedLabel))
			writeCVSSLine(&b, effectiveCVSSVector(f), f.Severity)
			b.WriteString("\n")
			writeAssessment(&b, f.Q, f.PoC, "####", true)
			b.WriteString(staleReportNotice(f.Q.ReportStale()))
			// Reindent after the cap so the parse is bounded by reportMaxReportBytes.
			b.WriteString(detailedReportShaped(reportBody(f.Q.Report, name, db.NormalizeSeverity(f.Severity), f.Severity), "**Detailed report:**",
				reportMaxReportBytes, func(s string) string { return reindentMarkdownHeadings(s, 4) }))
		}
	}
	writePotAlerts(&b, in.PotAlerts)

	if c := in.Coverage; c != nil {
		fmt.Fprintf(&b, "## Coverage gaps\n\n")
		if c.Completeness != nil {
			fmt.Fprintf(&b, "- **Completeness**: %s. %s\n", c.Completeness.State, c.Completeness.Caveat)
		}
		fmt.Fprintf(&b, "- Ledger entries: %d, open gaps: %d\n", len(c.Entries), len(c.Gaps))
		for i, g := range c.Gaps {
			if i == reportMaxGaps {
				fmt.Fprintf(&b, "- %s\n", gapsOverflowLine(len(c.Gaps)))
				break
			}
			fmt.Fprintf(&b, "- %s\n", g)
		}
		b.WriteString("\n")
	}
	writeResidual(&b, in.Residual)

	return b.String()
}

// writePotAlerts renders the engagement-intel chapter: decoys the agent
// identified. These are not findings — no CVSS, no status — and the evidence
// quotes target-side text, so it is rendered inside a fence that hostile
// content cannot escape (same guard as the finding report body).
func writePotAlerts(b *strings.Builder, alerts []db.PotAlert) {
	if len(alerts) == 0 {
		return
	}
	fmt.Fprintf(b, "## Identified countermeasures / honeypots\n\n")
	fmt.Fprintf(b, "_Engagement intel: decoys the agent identified. These are not vulnerabilities of the target._\n\n")
	for i, a := range alerts {
		if i > 0 {
			b.WriteString("\n")
		}
		fmt.Fprintf(b, "### %d. %s\n\n", i+1, a.Signal)
		fmt.Fprintf(b, "- **Target**: %s\n", a.Target)
		if a.Summary != "" {
			fmt.Fprintf(b, "- **Summary**: %s\n", a.Summary)
		}
		// A wrapper fence longer than any backtick run inside the quote keeps
		// hostile fences inert: an inner fence can neither close nor outlast the
		// wrapper, so the chapter below stays outside the code block.
		fence := "```"
		for strings.Contains(a.Evidence, fence) {
			fence += "`"
		}
		fmt.Fprintf(b, "- **Evidence**:\n\n%s\n%s\n%s\n", fence, a.Evidence, fence)
	}
	b.WriteString("\n")
}

// writeResidual lists what a coverage-mode task did not cover and why, so that a
// finished task never reads as a fully tested one.
func writeResidual(b *strings.Builder, r *db.CoverageResidual) {
	if r == nil || len(r.Cells) == 0 && !r.Omitted {
		return
	}
	b.WriteString("## Untested surface\n\n")
	if !r.Finished {
		b.WriteString("_The task has not ended: these cells are open so far._\n\n")
	}
	for _, d := range residualDispositions {
		if n := r.Counts[d.name]; n > 0 {
			fmt.Fprintf(b, "- **%s**: %d (%s)\n", d.name, n, d.means)
		}
	}
	if r.Late > 0 {
		fmt.Fprintf(b, "- Found after coverage epoch %d was frozen: %d\n", r.Epoch, r.Late)
	}
	if r.Omitted {
		b.WriteString("- More candidates were found than the frontier can hold: this list is not complete.\n")
	}
	b.WriteString("\n")
	for i, c := range r.Cells {
		if i == db.MaxFrontierCellsPerTask {
			fmt.Fprintf(b, "- %s\n", residualCellsOverflowLine(len(r.Cells)))
			break
		}
		fmt.Fprintf(b, "- %s: %s\n", c.Disposition, c.FrontierCell)
	}
	if len(r.Cells) > 0 {
		b.WriteString("\n")
	}
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
