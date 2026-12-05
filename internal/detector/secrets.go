package detector

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

type secretRule struct {
	id          string
	title       string
	severity    Severity
	score       float64
	re          *regexp.Regexp
	remediation string
}

var secretRules = []secretRule{
	{
		id:          "PF-SEC-001",
		title:       "Private Key Material",
		severity:    SeverityCritical,
		score:       0.50,
		re:          regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`),
		remediation: "Never include private keys in prompts or model context; rotate the key immediately.",
	},
	{
		id:          "PF-SEC-002",
		title:       "AWS Access Key ID",
		severity:    SeverityCritical,
		score:       0.45,
		re:          regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
		remediation: "Redact AWS credentials before LLM calls and use short-lived IAM roles.",
	},
	{
		id:          "PF-SEC-003",
		title:       "GitHub Personal Access Token",
		severity:    SeverityCritical,
		score:       0.45,
		re:          regexp.MustCompile(`\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,82})\b`),
		remediation: "Revoke the exposed GitHub token and scrub tokens before sending logs to an LLM.",
	},
	{
		id:          "PF-SEC-004",
		title:       "OpenAI / Anthropic API Key",
		severity:    SeverityCritical,
		score:       0.45,
		re:          regexp.MustCompile(`\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,})\b`),
		remediation: "Remove LLM API keys from prompt payloads and load them exclusively via server-side environment variables.",
	},
	{
		id:          "PF-SEC-005",
		title:       "Slack / Stripe API Token",
		severity:    SeverityHigh,
		score:       0.40,
		re:          regexp.MustCompile(`\b(?:xox[baprs]-[A-Za-z0-9-]{10,}|(?:sk|rk)_live_[A-Za-z0-9]{16,})\b`),
		remediation: "Rotate exposed service tokens and apply egress redaction.",
	},
	{
		id:          "PF-SEC-006",
		title:       "JSON Web Token (JWT)",
		severity:    SeverityHigh,
		score:       0.35,
		re:          regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
		remediation: "Strip bearer JWTs from prompts and logs so session tokens are not leaked to external models.",
	},
	{
		id:          "PF-PII-001",
		title:       "US Social Security Number",
		severity:    SeverityHigh,
		score:       0.35,
		re:          regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`),
		remediation: "Mask or tokenize government identifiers prior to model inference.",
	},
	{
		id:          "PF-PII-002",
		title:       "Email Address (PII)",
		severity:    SeverityLow,
		score:       0.12,
		re:          regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`),
		remediation: "Consider redacting personal email addresses when sending data to third-party LLM providers.",
	},
}

var (
	// Credit card candidate: 13-19 digits with optional single spaces or dashes.
	creditCardRe = regexp.MustCompile(`\b(?:\d[ -]?){13,19}\b`)
	// Generic high-entropy secret assignment: e.g. api_key = "...."
	entropyAssignRe = regexp.MustCompile(`(?i)\b(?:api[_-]?key|secret|token|password|passwd|auth|bearer)\s*[:=]\s*["']?([A-Za-z0-9+/_=-]{20,})["']?`)
	uuidRe          = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

func isBenignHighEntropyValue(val string) bool {
	if uuidRe.MatchString(val) {
		return true
	}
	lower := strings.ToLower(val)
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
}

type span struct {
	start  int
	end    int
	ruleID string
}

// DetectSecrets scans text for credentials, high-entropy tokens, and PII.
func DetectSecrets(text string) []Finding {
	var findings []Finding

	for _, rule := range secretRules {
		matches := rule.re.FindAllStringIndex(text, -1)
		for _, loc := range matches {
			val := text[loc[0]:loc[1]]
			findings = append(findings, Finding{
				RuleID:      rule.id,
				Title:       rule.title,
				Category:    CategorySensitiveInfo,
				Severity:    rule.severity,
				Score:       rule.score,
				Evidence:    maskPreview(val),
				Line:        lineOfOffset(text, loc[0]),
				Remediation: rule.remediation,
			})
		}
	}

	// Credit card detection with Luhn checksum validation.
	for _, loc := range creditCardRe.FindAllStringIndex(text, -1) {
		raw := text[loc[0]:loc[1]]
		digits := onlyDigits(raw)
		if len(digits) >= 13 && len(digits) <= 19 && ValidLuhn(digits) {
			findings = append(findings, Finding{
				RuleID:      "PF-PII-003",
				Title:       "Payment Card Number (Luhn Verified)",
				Category:    CategorySensitiveInfo,
				Severity:    SeverityCritical,
				Score:       0.45,
				Evidence:    maskPreview(raw),
				Line:        lineOfOffset(text, loc[0]),
				Remediation: "Block and redact primary account numbers (PAN) before sending data to an LLM.",
			})
		}
	}

	// High-entropy secret assignment heuristic.
	for _, sub := range entropyAssignRe.FindAllStringSubmatchIndex(text, -1) {
		val := text[sub[2]:sub[3]]
		if isBenignHighEntropyValue(val) {
			continue
		}
		ent := ShannonEntropy(val)
		if ent >= 3.8 {
			findings = append(findings, Finding{
				RuleID:      "PF-SEC-007",
				Title:       "High-Entropy Secret Assignment",
				Category:    CategorySensitiveInfo,
				Severity:    SeverityHigh,
				Score:       0.35,
				Evidence:    fmt.Sprintf("%s (entropy=%.2f bits/char)", maskPreview(val), ent),
				Line:        lineOfOffset(text, sub[0]),
				Remediation: "Avoid embedding raw credentials in prompts; inject secrets only inside trusted execution environments.",
			})
		}
	}

	return findings
}

// Redact replaces detected secrets and PII in text with [REDACTED:<RULE_ID>]
// placeholders and returns the sanitized string plus the number of replacements.
func Redact(text string) (string, int) {
	var spans []span

	for _, rule := range secretRules {
		for _, loc := range rule.re.FindAllStringIndex(text, -1) {
			spans = append(spans, span{start: loc[0], end: loc[1], ruleID: rule.id})
		}
	}
	for _, loc := range creditCardRe.FindAllStringIndex(text, -1) {
		raw := text[loc[0]:loc[1]]
		digits := onlyDigits(raw)
		if len(digits) >= 13 && len(digits) <= 19 && ValidLuhn(digits) {
			spans = append(spans, span{start: loc[0], end: loc[1], ruleID: "PF-PII-003"})
		}
	}
	for _, sub := range entropyAssignRe.FindAllStringSubmatchIndex(text, -1) {
		val := text[sub[2]:sub[3]]
		if !isBenignHighEntropyValue(val) && ShannonEntropy(val) >= 3.8 {
			spans = append(spans, span{start: sub[2], end: sub[3], ruleID: "PF-SEC-007"})
		}
	}

	if len(spans) == 0 {
		return text, 0
	}

	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start == spans[j].start {
			return spans[i].end > spans[j].end
		}
		return spans[i].start < spans[j].start
	})

	// Drop overlapping spans so offsets stay consistent.
	merged := make([]span, 0, len(spans))
	for _, s := range spans {
		if len(merged) == 0 || s.start >= merged[len(merged)-1].end {
			merged = append(merged, s)
		}
	}

	var b strings.Builder
	cursor := 0
	for _, s := range merged {
		b.WriteString(text[cursor:s.start])
		b.WriteString("[REDACTED:")
		b.WriteString(s.ruleID)
		b.WriteString("]")
		cursor = s.end
	}
	b.WriteString(text[cursor:])
	return b.String(), len(merged)
}

// ShannonEntropy computes the Shannon entropy in bits per character for s.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := make(map[rune]int)
	total := 0
	for _, r := range s {
		freq[r]++
		total++
	}
	var entropy float64
	for _, count := range freq {
		p := float64(count) / float64(total)
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// ValidLuhn returns true when digits passes the Luhn mod-10 checksum.
func ValidLuhn(digits string) bool {
	if len(digits) < 2 {
		return false
	}
	sum := 0
	double := false
	for i := len(digits) - 1; i >= 0; i-- {
		c := digits[i]
		if c < '0' || c > '9' {
			return false
		}
		d := int(c - '0')
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

func onlyDigits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func maskPreview(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 8 {
		return "***"
	}
	return s[:4] + "..." + s[len(s)-4:]
}
