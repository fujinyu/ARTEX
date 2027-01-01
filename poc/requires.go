package poc

import (
	"strings"
)

// Severity is the severity level declared by a template.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// ParseSeverity normalizes a severity string; anything unknown falls back to info.
//
// The CJK aliases are input-data matching, not our own prose: community templates
// written by Chinese authors carry the native severity words in their severity
// field, so dropping them would silently downgrade those templates to info.
func ParseSeverity(s string) Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "严重":
		return SeverityCritical
	case "high", "高危":
		return SeverityHigh
	case "medium", "中危":
		return SeverityMedium
	case "low", "低危":
		return SeverityLow
	default:
		return SeverityInfo
	}
}

// Weight ranks the level for ordering and filtering.
func (s Severity) Weight() int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	default:
		return 1
	}
}

// Valid reports whether the level is one of the known ones.
func (s Severity) Valid() bool {
	switch s {
	case SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical:
		return true
	}
	return false
}

// RequireContext checks the detected tech stack against info.requires.
// An empty techs means "no stack was identified", which passes conservatively.
func (p *Poc) RequireContext(techs []string) (ok bool, reason string) {
	if p == nil || len(p.Info.Requires) == 0 {
		return true, ""
	}
	if strings.EqualFold(p.Info.RequiresMode, "opportunistic") || len(techs) == 0 {
		return true, ""
	}
	for _, req := range p.Info.Requires {
		name, _, _ := SplitRequire(req)
		for _, tech := range techs {
			techName := strings.ToLower(tech)
			if i := strings.IndexAny(techName, "/ "); i > 0 {
				techName = techName[:i]
			}
			if techName == "" {
				continue
			}
			if strings.Contains(techName, name) || strings.Contains(name, techName) {
				return true, ""
			}
		}
	}
	return false, "requires not matched (need " + strings.Join(p.Info.Requires, "|") + ")"
}

// SplitRequire splits "jquery<3.5" into (jquery, <, 3.5).
func SplitRequire(req string) (name, op, version string) {
	req = strings.ToLower(strings.TrimSpace(req))
	for _, o := range []string{">=", "<=", "==", ">", "<", "="} {
		if idx := strings.Index(req, o); idx > 0 {
			return strings.TrimSpace(req[:idx]), o, strings.TrimSpace(req[idx+len(o):])
		}
	}
	return req, "", ""
}
