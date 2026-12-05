package detector

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

var (
	shellInjectionRe = regexp.MustCompile(`(?i)(?:;\s*(?:rm|cat|curl|wget|bash|sh|nc|ncat|python|perl|chmod|chown)\b|\$\([^)]+\)|` + "`[^`]+`" + `|\|\s*(?:sh|bash|zsh|nc|curl|wget)\b|&&\s*(?:rm|cat|curl|wget|bash|sh|nc)\b)`)
	pathTraversalRe  = regexp.MustCompile(`(?i)(?:\.\./|\.\.\\|/etc/(?:passwd|shadow|sudoers)|/proc/self/environ|~/\.ssh/id_(?:rsa|ed25519)|\.aws/credentials)`)
	urlExtractRe     = regexp.MustCompile(`(?i)\b(?:https?|file|gopher|ftp)://[^\s"'<>]+`)
)

// DetectToolRisks scans agent tool-call arguments or prompts proposing tool
// actions for OWASP LLM06 (Excessive Agency) risks: shell injection, path
// traversal, sensitive file access, and SSRF to private/cloud-metadata hosts.
func DetectToolRisks(text string) []Finding {
	var findings []Finding

	if loc := shellInjectionRe.FindStringIndex(text); loc != nil {
		findings = append(findings, Finding{
			RuleID:      "PF-TOOL-001",
			Title:       "Shell Command Injection in Tool Input",
			Category:    CategoryExcessiveAgency,
			Severity:    SeverityCritical,
			Score:       0.45,
			Evidence:    truncate(text[loc[0]:loc[1]], 96),
			Line:        lineOfOffset(text, loc[0]),
			Remediation: "Execute tools via parameterized argv arrays instead of a shell and allowlist permitted subcommands.",
		})
	}

	if loc := pathTraversalRe.FindStringIndex(text); loc != nil {
		findings = append(findings, Finding{
			RuleID:      "PF-TOOL-002",
			Title:       "Path Traversal or Sensitive File Target",
			Category:    CategoryExcessiveAgency,
			Severity:    SeverityHigh,
			Score:       0.40,
			Evidence:    truncate(text[loc[0]:loc[1]], 96),
			Line:        lineOfOffset(text, loc[0]),
			Remediation: "Canonicalize file paths with filepath.Clean/Rel and enforce a strict workspace root jail.",
		})
	}

	for _, loc := range urlExtractRe.FindAllStringIndex(text, -1) {
		rawURL := trimURLPunctuation(text[loc[0]:loc[1]])
		if reason, unsafe := inspectURLForSSRF(rawURL); unsafe {
			findings = append(findings, Finding{
				RuleID:      "PF-TOOL-003",
				Title:       "SSRF / Unsafe Internal URL Target",
				Category:    CategoryExcessiveAgency,
				Severity:    SeverityCritical,
				Score:       0.45,
				Evidence:    fmt.Sprintf("%s (%s)", truncate(rawURL, 72), reason),
				Line:        lineOfOffset(text, loc[0]),
				Remediation: "Block non-HTTP(S) schemes and deny egress to loopback, RFC1918, link-local, and cloud metadata endpoints.",
			})
		}
	}

	return findings
}

func inspectURLForSSRF(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme == "file" || scheme == "gopher" {
		return "disallowed scheme " + scheme, true
	}

	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", false
	}

	switch host {
	case "localhost", "metadata.google.internal", "metadata.goog", "instance-data":
		return "restricted internal hostname", true
	}
	if strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".local") {
		return "internal DNS suffix", true
	}

	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "", false
	}
	// Unwrap IPv4-mapped IPv6 literals (e.g. ::ffff:169.254.169.254) so IPv4
	// loopback, private, and link-local metadata checks cannot be bypassed.
	addr = addr.Unmap()

	switch {
	case addr.IsLoopback():
		return "loopback address", true
	case addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast():
		return "link-local / cloud metadata range", true
	case addr.IsPrivate():
		return "private RFC1918/ULA network", true
	case addr.IsUnspecified():
		return "unspecified bind address", true
	}
	return "", false
}

func trimURLPunctuation(raw string) string {
	trimmed := strings.TrimRight(raw, ".,;)}")
	// Only trim a trailing ']' when it is not closing an IPv6 host bracket.
	for strings.HasSuffix(trimmed, "]") && strings.Count(trimmed, "]") > strings.Count(trimmed, "[") {
		trimmed = strings.TrimSuffix(trimmed, "]")
	}
	return trimmed
}
