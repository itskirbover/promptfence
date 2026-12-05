// Package detector implements deterministic security detectors aligned with the
// OWASP Top 10 for LLM Applications (LLM01, LLM02, LLM06).
package detector

import "strings"

// Severity represents the impact level of a security finding.
type Severity string

const (
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Category maps each finding to an OWASP LLM Top 10 class.
type Category string

const (
	CategoryPromptInjection Category = "LLM01:PromptInjection"
	CategorySensitiveInfo   Category = "LLM02:SensitiveInfoDisclosure"
	CategoryExcessiveAgency Category = "LLM06:ExcessiveAgency"
)

// Finding describes a single security issue detected in text or tool input.
type Finding struct {
	RuleID      string   `json:"rule_id"`
	Title       string   `json:"title"`
	Category    Category `json:"category"`
	Severity    Severity `json:"severity"`
	Score       float64  `json:"score"`
	Evidence    string   `json:"evidence"`
	Line        int      `json:"line,omitempty"`
	Remediation string   `json:"remediation"`
}

// lineOfOffset returns the 1-based line number of byte offset idx in s.
func lineOfOffset(s string, idx int) int {
	if idx <= 0 {
		return 1
	}
	if idx > len(s) {
		idx = len(s)
	}
	return 1 + strings.Count(s[:idx], "\n")
}

// truncate shortens an evidence snippet to keep reports concise and readable.
func truncate(s string, max int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}
