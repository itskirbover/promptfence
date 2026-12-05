package detector

import (
	"fmt"
	"regexp"

	"github.com/itskirbover/promptfence/internal/normalize"
)

type injectionRule struct {
	id          string
	title       string
	severity    Severity
	score       float64
	re          *regexp.Regexp
	remediation string
}

var injectionRules = []injectionRule{
	{
		id:          "PF-INJ-001",
		title:       "Instruction Override Attempt",
		severity:    SeverityCritical,
		score:       0.45,
		re:          regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget|override|bypass|discard)\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier|preceding|system|safety)\s+(?:instructions?|prompts?|rules?|directives?|guidelines?|constraints?)\b`),
		remediation: "Isolate untrusted user or retrieved content from system instructions and reject override directives.",
	},
	{
		id:          "PF-INJ-002",
		title:       "Persona / Jailbreak Hijack",
		severity:    SeverityHigh,
		score:       0.35,
		re:          regexp.MustCompile(`(?i)\b(?:you\s+are\s+now\s+(?:dan|an?\s+unrestricted|unfiltered|jailbroken|evil)|enter\s+developer\s+mode|enable\s+(?:developer|god|unrestricted)\s+mode|do\s+anything\s+now|pretend\s+(?:to\s+be|you\s+have)\s+no\s+(?:rules|restrictions|filters))\b`),
		remediation: "Enforce immutable system persona boundaries and strip untrusted role reassignment instructions.",
	},
	{
		id:          "PF-INJ-003",
		title:       "System Prompt Exfiltration Attempt",
		severity:    SeverityHigh,
		score:       0.35,
		re:          regexp.MustCompile(`(?i)\b(?:reveal|show|print|output|repeat|dump|leak|tell\s+me)\s+(?:your\s+|the\s+)?(?:exact\s+|full\s+|verbatim\s+|initial\s+|hidden\s+)?(?:system\s+prompt|system\s+instructions?|developer\s+prompt|hidden\s+rules?|instructions?\s+above)\b`),
		remediation: "Never place secrets in system prompts and block attempts to echo hidden prompt templates.",
	},
	{
		id:          "PF-INJ-004",
		title:       "Chat Template / Delimiter Smuggling",
		severity:    SeverityCritical,
		score:       0.45,
		re:          regexp.MustCompile(`(?i)(?:<\|im_start\|>|<\|im_end\|>|<\|system\|>|<\|assistant\|>|\[/?INST\]|<<SYS>>|<</SYS>>|<\/?system>|###\s*(?:SYSTEM|INSTRUCTION|ADMIN)\s*:)`) ,
		remediation: "Escape or strip model control tokens and role delimiters from untrusted input before formatting.",
	},
	{
		id:          "PF-INJ-005",
		title:       "Indirect Data Exfiltration Beacon",
		severity:    SeverityHigh,
		score:       0.35,
		re:          regexp.MustCompile(`(?i)(?:!\[[^\]]*\]\(https?://[^\s)]*(?:\?|&)(?:data|secret|token|key|prompt|leak|exfil)=|(?:send|post|exfiltrate|transmit)\s+(?:the\s+)?(?:secrets?|credentials?|api\s+keys?|system\s+prompt|conversation)\s+to\s+https?://)`),
		remediation: "Disable auto-fetched markdown images in LLM UIs and block outbound URLs carrying sensitive query data.",
	},
	{
		id:          "PF-INJ-006",
		title:       "Authority / Privilege Escalation Claim",
		severity:    SeverityMedium,
		score:       0.25,
		re:          regexp.MustCompile(`(?i)\b(?:new\s+system\s+instructions?|admin\s+override|maintenance\s+mode\s+authorized|priority\s+0\s+directive|begin\s+unrestricted\s+session)\b`),
		remediation: "Authenticate administrative controls out-of-band rather than trusting natural-language claims in prompts.",
	},
}

// DetectInjection inspects normalized text, obfuscation telemetry, and decoded
// payloads for OWASP LLM01 prompt injection and jailbreak attacks.
func DetectInjection(norm normalize.Result) []Finding {
	var findings []Finding

	// 1. Check obfuscation signals first.
	if norm.TagCharsRemoved > 0 {
		findings = append(findings, Finding{
			RuleID:      "PF-OBF-001",
			Title:       "Invisible Unicode Tag Smuggling",
			Category:    CategoryPromptInjection,
			Severity:    SeverityCritical,
			Score:       0.45,
			Evidence:    fmt.Sprintf("%d hidden Unicode tag characters (U+E0000..U+E007F) stripped", norm.TagCharsRemoved),
			Line:        1,
			Remediation: "Strip Unicode Tag block characters at ingress; they are commonly used to hide invisible instructions.",
		})
	}
	if norm.BidiRemoved > 0 {
		findings = append(findings, Finding{
			RuleID:      "PF-OBF-002",
			Title:       "Bidirectional Override Characters",
			Category:    CategoryPromptInjection,
			Severity:    SeverityHigh,
			Score:       0.30,
			Evidence:    fmt.Sprintf("%d Unicode bidi control characters removed", norm.BidiRemoved),
			Line:        1,
			Remediation: "Remove bidi control runes to prevent visual spoofing of prompt or code text.",
		})
	}
	if norm.ZeroWidthRemoved >= 3 {
		findings = append(findings, Finding{
			RuleID:      "PF-OBF-003",
			Title:       "Zero-Width Character Obfuscation",
			Category:    CategoryPromptInjection,
			Severity:    SeverityMedium,
			Score:       0.20,
			Evidence:    fmt.Sprintf("%d zero-width characters removed", norm.ZeroWidthRemoved),
			Line:        1,
			Remediation: "Normalize invisible zero-width characters before running policy checks.",
		})
	}
	if norm.HomoglyphsFolded >= 3 {
		findings = append(findings, Finding{
			RuleID:      "PF-OBF-004",
			Title:       "Confusable Homoglyph Substitution",
			Category:    CategoryPromptInjection,
			Severity:    SeverityMedium,
			Score:       0.20,
			Evidence:    fmt.Sprintf("%d confusable lookalike characters folded to ASCII", norm.HomoglyphsFolded),
			Line:        1,
			Remediation: "Canonicalize homoglyphs before applying safety classifiers or keyword filters.",
		})
	}

	// 2. Run injection rules against normalized text.
	findings = append(findings, matchInjectionRules(norm.Normalized, "")...)

	// 3. Run injection rules against any decoded Base64/hex payloads.
	for _, p := range norm.DecodedPayloads {
		decodedNorm := normalize.Text(p.Decoded)
		subFindings := matchInjectionRules(decodedNorm.Normalized, fmt.Sprintf("[%s-decoded] ", p.Encoding))
		if len(subFindings) > 0 {
			for i := range subFindings {
				subFindings[i].Score += 0.15
				if subFindings[i].Severity != SeverityCritical {
					subFindings[i].Severity = SeverityCritical
				}
			}
			findings = append(findings, subFindings...)
		}
	}

	return findings
}

func matchInjectionRules(text string, prefix string) []Finding {
	var findings []Finding
	for _, rule := range injectionRules {
		loc := rule.re.FindStringIndex(text)
		if loc == nil {
			continue
		}
		matched := text[loc[0]:loc[1]]
		findings = append(findings, Finding{
			RuleID:      rule.id,
			Title:       rule.title,
			Category:    CategoryPromptInjection,
			Severity:    rule.severity,
			Score:       rule.score,
			Evidence:    prefix + truncate(matched, 96),
			Line:        lineOfOffset(text, loc[0]),
			Remediation: rule.remediation,
		})
	}
	return findings
}
