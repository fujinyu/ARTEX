// The .docx mirror of the Markdown deliverable: same selection, same counts,
// same caps, Word-shaped output. The go-docx import is deliberately confined
// to this file (spec §2) so a library swap never spreads.
package report

import (
	"bytes"
	"fmt"
	"strings"

	docx "github.com/fumiama/go-docx"

	"github.com/Autumn-27/artex/db"
)

// Sizes are half-points (the w:sz unit); colors are RRGGBB without '#'. The
// default template carries no heading styles, so headings are hand-formatted
// bold/size/color runs (spec §8: style surface stays minimal on purpose).
const (
	docxSizeCover   = "36" // 18pt
	docxSizeSection = "28" // 14pt
	docxSizeFinding = "24" // 12pt
	docxSizeSub     = "22" // 11pt
	docxSizeMono    = "18" // 9pt

	docxColorCritical = "C00000"
	docxColorMedium   = "E36C09"
	docxColorLow      = "0070C0"
	docxColorOther    = "808080"

	docxMonoFont = "Consolas"
)

// docxNoSummaryPlaceholder mirrors the Markdown "_No summary provided._" line
// for a finding whose summary was never written.
const docxNoSummaryPlaceholder = "No summary provided."

// docxSeverityColor groups critical with high (the report orders them first;
// both are the red band), keeps medium orange, low blue, everything else grey.
func docxSeverityColor(severity string) string {
	switch db.NormalizeSeverity(severity) {
	case db.SeverityCritical, db.SeverityHigh:
		return docxColorCritical
	case db.SeverityMedium:
		return docxColorMedium
	case db.SeverityLow:
		return docxColorLow
	default:
		return docxColorOther
	}
}

func docxSection(d *docx.Docx, text string) {
	d.AddParagraph().AddText(text).Bold().Size(docxSizeSection)
}

func docxSub(d *docx.Docx, text string) {
	d.AddParagraph().AddText(text).Bold().Size(docxSizeSub)
}

// docxLabelValue is the docx shape of a Markdown "- **Label**: value" bullet.
func docxLabelValue(d *docx.Docx, label, value string) {
	p := d.AddParagraph()
	p.AddText(label).Bold()
	p.AddText(": " + value)
}

func docxBullet(d *docx.Docx, text string) {
	d.AddParagraph().AddText("• " + text)
}

func docxMono(d *docx.Docx, text string) {
	d.AddParagraph().AddText(text).Font(docxMonoFont, docxMonoFont, docxMonoFont, "").Size(docxSizeMono)
}

// Docx renders the same deliverable as Markdown in .docx form. build is the
// server's version stamp, kept a parameter so report never imports server.
func Docx(in Input, build string) ([]byte, error) {
	d := docx.New().WithDefaultTheme()
	sel := selectFindings(in)
	writeDocxCover(d, in, build)
	writeDocxSummary(d, in, sel)
	writeDocxFindings(d, sel)
	writeDocxPotAlerts(d, in.PotAlerts)
	writeDocxCoverage(d, in.Coverage)
	writeDocxResidual(d, in.Residual)
	var buf bytes.Buffer
	if _, err := d.WriteTo(&buf); err != nil {
		return nil, fmt.Errorf("docx render: %w", err)
	}
	return buf.Bytes(), nil
}

func writeDocxCover(d *docx.Docx, in Input, build string) {
	r := d.AddParagraph().Justification("center").AddText("Penetration Test Report — " + nz(in.Title, "Unnamed task"))
	r.Bold().Size(docxSizeCover)
	d.AddParagraph()
	docxLabelValue(d, "Task goal", nz(in.Goal, "(unspecified)"))
	docxLabelValue(d, "Generated at", reportTime(in.GeneratedAt))
	docxLabelValue(d, "Version", nz(build, "dev"))
	d.AddParagraph().AddPageBreaks()
}

func writeDocxSummary(d *docx.Docx, in Input, sel selectedFindings) {
	docxSection(d, "Summary")
	docxLabelValue(d, "Confirmed findings", fmt.Sprint(len(sel.views)))
	if sel.excluded > 0 {
		docxLabelValue(d, "Left out after triage (false positive, duplicate or ignored)", fmt.Sprint(sel.excluded))
	}
	docxLabelValue(d, "Assets", assetsSummary(in.AssetCounts))
	if len(sel.views) == 0 {
		return
	}
	writeDocxSeverityTable(d, sel.counts)
}

// writeDocxSeverityTable mirrors the Markdown Summary table (same
// findingCounts data, same "Other / unrated" row rule) and the verification
// line. The table is the document's only one.
func writeDocxSeverityTable(d *docx.Docx, counts findingCounts) {
	other := counts.severity[len(severities)]
	rows := len(severities)
	if other > 0 {
		rows++
	}
	tab := d.AddTable(rows+1, 2, 0, nil)
	setCell := func(row, col int, text string, bold bool) {
		r := tab.TableRows[row].TableCells[col].AddParagraph().AddText(text)
		if bold {
			r.Bold()
		}
	}
	setCell(0, 0, "Severity", true)
	setCell(0, 1, "Count", true)
	for i, label := range severities {
		setCell(i+1, 0, label, false)
		setCell(i+1, 1, fmt.Sprint(counts.severity[i]), false)
	}
	if other > 0 {
		setCell(rows, 0, "Other / unrated", false)
		setCell(rows, 1, fmt.Sprint(other), false)
	}
	if summary := counts.verificationSummary(); summary != "" {
		docxLabelValue(d, "Verification", summary)
	}
}

func writeDocxFindings(d *docx.Docx, sel selectedFindings) {
	docxSection(d, "Findings")
	if len(sel.views) == 0 {
		d.AddParagraph().AddText("No vulnerabilities confirmed this time.").Italic()
		return
	}
	for i, f := range sel.views {
		if i > 0 {
			d.AddParagraph()
		}
		name := nz(f.Name, nz(f.VulnClass, "Uncategorized"))
		d.AddParagraph().AddText(fmt.Sprintf("%d. %s", i+1, findingHeading(db.NormalizeSeverity(f.Severity), name))).
			Bold().Size(docxSizeFinding).Color(docxSeverityColor(f.Severity))
		// Same rule as the Markdown heading-dedup: only skip the summary when
		// the heading already shows its exact text; an absent summary still
		// gets the placeholder line, italic like the Markdown underscores.
		if strings.TrimSpace(f.Summary) == "" {
			d.AddParagraph().AddText(docxNoSummaryPlaceholder).Italic()
		} else if f.Summary != headingName(name) {
			d.AddParagraph().AddText(f.Summary)
		}
		docxLabelValue(d, "Status", nz(f.Status, notRecordedLabel))
		if line := cvssLineText(effectiveCVSSVector(f), f.Severity); line != "" {
			docxLabelValue(d, "CVSS", line)
		}
		writeDocxAssessment(d, f)
		if f.Q.ReportStale() {
			p := d.AddParagraph()
			p.AddText(staleNoticeLabel).Bold().Color(docxColorMedium)
			p.AddText(" — " + staleNoticeBody)
		}
		body, notice, ok := cappedReportBody(reportBody(f.Q.Report, name, db.NormalizeSeverity(f.Severity), f.Severity), reportMaxReportBytes)
		if !ok {
			continue
		}
		d.AddParagraph().AddText("Detailed report:").Bold()
		docxMono(d, docxStripFences(body))
		if notice != "" {
			d.AddParagraph().AddText(notice).Italic()
		}
	}
}

func writeDocxAssessment(d *docx.Docx, f findingView) {
	docxSub(d, assessmentHeading)
	for _, fact := range qualityFacts(f.Q, true) {
		p := d.AddParagraph()
		p.AddText("• " + fact.Label).Bold()
		p.AddText(": " + fact.Value)
	}
	for _, blk := range narrativeBlocks(f.Q) {
		d.AddParagraph().AddText(blk.Label + ":").Bold()
		d.AddParagraph().AddText(blk.Value)
	}
	// The PoC is target-facing evidence text: monospaced like the Markdown
	// fence block, without the fence markers (docx is read by humans, the
	// injection fence guards a Markdown re-ingest, spec §5.3).
	if strings.TrimSpace(f.PoC) != "" {
		docxSub(d, evidenceHeading)
		docxMono(d, f.PoC)
	}
}

// writeDocxPotAlerts mirrors the engagement-intel chapter. Markdown wraps the
// evidence in an escape-proof fence for its re-ingest guard; the docx is a
// human deliverable, so the same text renders monospaced (spec §5.3).
func writeDocxPotAlerts(d *docx.Docx, alerts []db.PotAlert) {
	if len(alerts) == 0 {
		return
	}
	docxSection(d, "Identified countermeasures / honeypots")
	d.AddParagraph().AddText("Engagement intel: decoys the agent identified. These are not vulnerabilities of the target.").Italic()
	for i, a := range alerts {
		if i > 0 {
			d.AddParagraph()
		}
		d.AddParagraph().AddText(fmt.Sprintf("%d. %s", i+1, a.Signal)).Bold().Size(docxSizeFinding)
		docxLabelValue(d, "Target", a.Target)
		if a.Summary != "" {
			docxLabelValue(d, "Summary", a.Summary)
		}
		d.AddParagraph().AddText("Evidence:").Bold()
		docxMono(d, a.Evidence)
	}
}

// writeDocxCoverage is the ledger chapter of the mirror: same completeness
// caveat, same open-gap count, same reportMaxGaps cut with the remainder
// counted rather than listed.
func writeDocxCoverage(d *docx.Docx, c *db.CoverageLedger) {
	if c == nil {
		return
	}
	docxSection(d, "Coverage gaps")
	if c.Completeness != nil {
		docxLabelValue(d, "Completeness", fmt.Sprintf("%s. %s", c.Completeness.State, c.Completeness.Caveat))
	}
	docxLabelValue(d, "Ledger entries", fmt.Sprintf("%d, open gaps: %d", len(c.Entries), len(c.Gaps)))
	for i, g := range c.Gaps {
		if i == reportMaxGaps {
			docxBullet(d, gapsOverflowLine(len(c.Gaps)))
			break
		}
		docxBullet(d, g.String())
	}
}

// writeDocxResidual lists what the run did not cover and why, with the same
// emptiness rule as the Markdown chapter: no cells and nothing omitted means
// there is no chapter to read.
func writeDocxResidual(d *docx.Docx, r *db.CoverageResidual) {
	if r == nil || len(r.Cells) == 0 && !r.Omitted {
		return
	}
	docxSection(d, "Untested surface")
	if !r.Finished {
		d.AddParagraph().AddText("The task has not ended: these cells are open so far.").Italic()
	}
	for _, dd := range residualDispositions {
		if n := r.Counts[dd.name]; n > 0 {
			docxLabelValue(d, dd.name, fmt.Sprintf("%d (%s)", n, dd.means))
		}
	}
	if r.Late > 0 {
		docxBullet(d, fmt.Sprintf("Found after coverage epoch %d was frozen: %d", r.Epoch, r.Late))
	}
	if r.Omitted {
		docxBullet(d, "More candidates were found than the frontier can hold: this list is not complete.")
	}
	for i, c := range r.Cells {
		if i == db.MaxFrontierCellsPerTask {
			docxBullet(d, residualCellsOverflowLine(len(r.Cells)))
			break
		}
		docxBullet(d, fmt.Sprintf("%s: %s", c.Disposition, c.FrontierCell))
	}
}

// docxStripFences removes Markdown code-fence marker lines (opening fences
// with a single-word info string and closing fences). The docx body renders
// monospaced, so the markers carry no information; every other line, including
// indented content, stays verbatim.
func docxStripFences(s string) string {
	lines := strings.Split(s, "\n")
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		if docxFenceMarker(strings.TrimSpace(line)) {
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

func docxFenceMarker(t string) bool {
	if len(t) < 3 || (t[0] != '`' && t[0] != '~') {
		return false
	}
	n := 0
	for n < len(t) && t[n] == t[0] {
		n++
	}
	if n < 3 {
		return false
	}
	info := t[n:]
	if info == "" {
		return true
	}
	info = strings.TrimSpace(info)
	// An opening fence line is the marker plus one info word; anything with
	// spaces or further fence characters is prose that merely starts with
	// backticks and must survive.
	return info != "" && !strings.ContainsAny(info, " \t`~")
}
