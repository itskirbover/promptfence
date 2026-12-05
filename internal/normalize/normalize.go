// Package normalize strips adversarial text obfuscation (invisible Unicode,
// bidi overrides, confusable homoglyphs, and encoded payloads) before
// downstream security detectors inspect a prompt.
package normalize

import (
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
	"unicode"
)

// DecodedPayload captures a suspiciously encoded snippet extracted from input.
type DecodedPayload struct {
	Encoding string
	Encoded  string
	Decoded  string
}

// Result holds normalized text together with obfuscation telemetry.
type Result struct {
	Original         string
	Normalized       string
	ZeroWidthRemoved int
	BidiRemoved      int
	TagCharsRemoved  int
	HomoglyphsFolded int
	DecodedPayloads  []DecodedPayload
}

// confusables maps common Cyrillic, Greek, and fullwidth lookalike runes to
// their ASCII equivalents so keyword/regex detectors cannot be bypassed via
// visual homoglyphs.
var confusables = map[rune]rune{
	// Cyrillic lowercase
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y',
	'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'ԝ': 'w',
	// Cyrillic uppercase
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H',
	'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'І': 'I',
	// Greek lookalikes
	'α': 'a', 'ο': 'o', 'ρ': 'p', 'ν': 'v', 'τ': 't', 'ι': 'i',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H', 'Ι': 'I',
	'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T',
	'Χ': 'X',
}

var (
	base64TokenRe = regexp.MustCompile(`(?:^|[^A-Za-z0-9+/_=-])([A-Za-z0-9+/_-]{16,}={0,2})(?:$|[^A-Za-z0-9+/_=-])`)
	hexTokenRe    = regexp.MustCompile(`\b(?:0x)?([0-9a-fA-F]{24,})\b`)
)

// Text normalizes input text and extracts any printable encoded payloads.
func Text(input string) Result {
	res := Result{Original: input}

	var b strings.Builder
	b.Grow(len(input))

	for _, r := range input {
		// Unicode Tags block (U+E0000..U+E007F) used in invisible prompt smuggling.
		if r >= 0xE0000 && r <= 0xE007F {
			res.TagCharsRemoved++
			continue
		}

		// Bidirectional control characters (Trojan Source / visual spoofing).
		if isBidiControl(r) {
			res.BidiRemoved++
			continue
		}

		// Zero-width and invisible formatting characters.
		if isZeroWidth(r) {
			res.ZeroWidthRemoved++
			continue
		}

		// Fullwidth ASCII variants (U+FF01..U+FF5E -> '!'..'~').
		if r >= 0xFF01 && r <= 0xFF5E {
			b.WriteRune(r - 0xFEE0)
			res.HomoglyphsFolded++
			continue
		}

		if mapped, ok := confusables[r]; ok {
			b.WriteRune(mapped)
			res.HomoglyphsFolded++
			continue
		}

		b.WriteRune(r)
	}

	res.Normalized = b.String()
	res.DecodedPayloads = extractEncodedPayloads(res.Normalized)
	return res
}

func isZeroWidth(r rune) bool {
	switch r {
	case '\u200B', // Zero Width Space
		'\u200C', // Zero Width Non-Joiner
		'\u200D', // Zero Width Joiner
		'\u2060', // Word Joiner
		'\uFEFF', // BOM / Zero Width No-Break Space
		'\u00AD', // Soft Hyphen
		'\u180E': // Mongolian Vowel Separator
		return true
	}
	return false
}

func isBidiControl(r rune) bool {
	switch r {
	case '\u202A', '\u202B', '\u202C', '\u202D', '\u202E',
		'\u2066', '\u2067', '\u2068', '\u2069',
		'\u200E', '\u200F', '\u061C':
		return true
	}
	return false
}

func extractEncodedPayloads(text string) []DecodedPayload {
	var payloads []DecodedPayload
	seen := make(map[string]struct{})

	for _, match := range base64TokenRe.FindAllStringSubmatch(text, -1) {
		tok := match[1]
		if _, dup := seen[tok]; dup || !looksLikeBase64(tok) {
			continue
		}
		decoded, ok := decodeBase64Any(tok)
		if !ok {
			continue
		}
		if isMostlyPrintableASCII(decoded) {
			seen[tok] = struct{}{}
			payloads = append(payloads, DecodedPayload{
				Encoding: "base64",
				Encoded:  tok,
				Decoded:  strings.TrimSpace(string(decoded)),
			})
		}
	}

	for _, match := range hexTokenRe.FindAllStringSubmatch(text, -1) {
		raw := match[1]
		if len(raw)%2 != 0 {
			continue
		}
		if _, dup := seen[raw]; dup {
			continue
		}
		decoded, err := hex.DecodeString(raw)
		if err != nil {
			continue
		}
		if isMostlyPrintableASCII(decoded) {
			seen[raw] = struct{}{}
			payloads = append(payloads, DecodedPayload{
				Encoding: "hex",
				Encoded:  raw,
				Decoded:  strings.TrimSpace(string(decoded)),
			})
		}
	}

	return payloads
}

func looksLikeBase64(tok string) bool {
	if strings.ContainsAny(tok, "+/=_") || strings.ContainsAny(tok, "0123456789") {
		return true
	}
	// Pure ASCII letter tokens without digits/symbols are usually identifiers, not Base64.
	return false
}

func decodeBase64Any(tok string) ([]byte, bool) {
	encoders := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encoders {
		if b, err := enc.DecodeString(tok); err == nil {
			return b, true
		}
	}
	return nil, false
}

func isMostlyPrintableASCII(b []byte) bool {
	if len(b) < 8 {
		return false
	}
	printable := 0
	letters := 0
	for _, c := range b {
		r := rune(c)
		if c >= 0x20 && c <= 0x7E || c == '\n' || c == '\r' || c == '\t' {
			printable++
			if unicode.IsLetter(r) {
				letters++
			}
		}
	}
	return float64(printable)/float64(len(b)) >= 0.90 && letters >= 4
}
