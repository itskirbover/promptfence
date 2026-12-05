// Package report renders promptfence scan results in human-readable terminal
// format, structured JSON, and SARIF 2.1.0 for GitHub Code Scanning.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/itskirbover/promptfence/internal/detector"
	"github.com/itskirbover/promptfence/internal/engine"
)

// WriteText formats one or more ScanResults for terminal inspection.
func WriteText(w io.Writer, results []engine.ScanResult) error {
	for i, res := range results {
		if i > 0 {
			if _, err := fmt.Fprintln(w, strings.Repeat("-", 64)); err != nil {
				return err
			}
		}
		target := res.Target
		if target == "" {
			target = "<stdin>"
		}
		if _, err := fmt.Fprintf(w, "Target:   %s\n", target); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "Decision: %s  (risk=%.2f, rules=%.2f, latency=%dus)\n",
			res.Decision, res.RiskScore, res.RuleScore, res.DurationMicros); err != nil {
			return err
		}
		if res.MLPrediction != nil {
			signals := make([]string, 0, len(res.MLPrediction.TopSignals))
			for _, s := range res.MLPrediction.TopSignals {
				signals = append(signals, fmt.Sprintf("%s(+%.2f)", s.Token, s.LogWeight))
			}
			sigStr := "none"
			if len(signals) > 0 {
				sigStr = strings.Join(signals, ", ")
			}
			if _, err := fmt.Fprintf(w, "ML Score: %.2f  (top signals: %s)\n",
				res.MLPrediction.MaliciousProb, sigStr); err != nil {
				return err
			}
		}

		if len(res.Findings) == 0 {
			if _, err := fmt.Fprintln(w, "Findings: none"); err != nil {
				return err
			}
			continue
		}

		if _, err := fmt.Fprintf(w, "Findings (%d):\n", len(res.Findings)); err != nil {
			return err
		}
		for _, f := range res.Findings {
			if _, err := fmt.Fprintf(w, "  [%s] %s (%s) line %d — %s\n",
				strings.ToUpper(string(f.Severity)), f.RuleID, f.Category, f.Line, f.Title); err != nil {
				return err
			}
			if _, err := fmt.Fprintf(w, "         Evidence:    %s\n", f.Evidence); err != nil {
				return err
			}
			if _, err := fmt.Fprintf(w, "         Remediation: %s\n", f.Remediation); err != nil {
				return err
			}
		}
	}
	return nil
}

// WriteJSON encodes scan results as indented JSON.
func WriteJSON(w io.Writer, results []engine.ScanResult) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if len(results) == 1 {
		return enc.Encode(results[0])
	}
	return enc.Encode(results)
}

type sarifLog struct {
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
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string           `json:"id"`
	ShortDescription sarifMessageText `json:"shortDescription"`
	Help             sarifMessageText `json:"help"`
}

type sarifMessageText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID    string           `json:"ruleId"`
	Level     string           `json:"level"`
	Message   sarifMessageText `json:"message"`
	Locations []sarifLocation  `json:"locations,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

// WriteSARIF exports findings in SARIF 2.1.0 format compatible with GitHub
// Security / Code Scanning.
func WriteSARIF(w io.Writer, results []engine.ScanResult) error {
	seenRules := make(map[string]struct{})
	var rules []sarifRule
	var sarifResults []sarifResult

	for _, res := range results {
		uri := res.Target
		if uri == "" {
			uri = "stdin"
		}
		for _, f := range res.Findings {
			if _, ok := seenRules[f.RuleID]; !ok {
				seenRules[f.RuleID] = struct{}{}
				rules = append(rules, sarifRule{
					ID:               f.RuleID,
					ShortDescription: sarifMessageText{Text: f.Title},
					Help:             sarifMessageText{Text: f.Remediation},
				})
			}
			line := f.Line
			if line < 1 {
				line = 1
			}
			sarifResults = append(sarifResults, sarifResult{
				RuleID:  f.RuleID,
				Level:   sarifLevel(f.Severity),
				Message: sarifMessageText{Text: fmt.Sprintf("[%s] %s: %s", f.Category, f.Title, f.Evidence)},
				Locations: []sarifLocation{
					{
						PhysicalLocation: sarifPhysicalLocation{
							ArtifactLocation: sarifArtifactLocation{URI: uri},
							Region:           sarifRegion{StartLine: line},
						},
					},
				},
			})
		}
	}

	if rules == nil {
		rules = []sarifRule{}
	}
	if sarifResults == nil {
		sarifResults = []sarifResult{}
	}

	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "promptfence",
						InformationURI: "https://github.com/itskirbover/promptfence",
						Rules:          rules,
					},
				},
				Results: sarifResults,
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}

func sarifLevel(sev detector.Severity) string {
	switch sev {
	case detector.SeverityCritical, detector.SeverityHigh:
		return "error"
	case detector.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}
