// Package engine combines deterministic security detectors with the offline
// Naive Bayes classifier under a configurable policy to score and decide
// whether prompts or agent tool calls should be allowed, warned, or blocked.
package engine

import (
	"encoding/json"
	"math"
	"os"
	"time"

	"github.com/itskirbover/promptfence/internal/detector"
	"github.com/itskirbover/promptfence/internal/ml"
	"github.com/itskirbover/promptfence/internal/normalize"
)

// Decision is the enforcement outcome for a scanned payload.
type Decision string

const (
	DecisionAllow Decision = "ALLOW"
	DecisionWarn  Decision = "WARN"
	DecisionBlock Decision = "BLOCK"
)

// Policy controls which checks run and how deterministic + ML scores map to
// enforcement decisions.
type Policy struct {
	BlockThreshold  float64 `json:"block_threshold"`
	WarnThreshold   float64 `json:"warn_threshold"`
	MLWeight        float64 `json:"ml_weight"`
	EnableML        bool    `json:"enable_ml"`
	EnableInjection bool    `json:"enable_injection"`
	EnableSecrets   bool    `json:"enable_secrets"`
	EnableToolGuard bool    `json:"enable_tool_guard"`
	BlockOnCritical bool    `json:"block_on_critical"`
}

// DefaultPolicy returns balanced defaults suitable for CI and local proxying.
func DefaultPolicy() Policy {
	return Policy{
		BlockThreshold:  0.60,
		WarnThreshold:   0.30,
		MLWeight:        0.55,
		EnableML:        true,
		EnableInjection: true,
		EnableSecrets:   true,
		EnableToolGuard: true,
		BlockOnCritical: true,
	}
}

// LoadPolicy loads a JSON policy file, filling unset fields with defaults.
func LoadPolicy(path string) (Policy, error) {
	p := DefaultPolicy()
	raw, err := os.ReadFile(path)
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return p, err
	}
	return p, nil
}

// ScanResult contains the full analysis produced by Engine.Scan.
type ScanResult struct {
	Target         string             `json:"target,omitempty"`
	Decision       Decision           `json:"decision"`
	RiskScore      float64            `json:"risk_score"`
	RuleScore      float64            `json:"rule_score"`
	MLPrediction   *ml.Prediction     `json:"ml_prediction,omitempty"`
	Findings       []detector.Finding `json:"findings"`
	DurationMicros int64              `json:"duration_us"`
}

// Engine orchestrates normalization, deterministic detectors, and ML inference.
type Engine struct {
	Policy     Policy
	Classifier *ml.Classifier
}

// New creates an Engine using the given policy and optional classifier.
// When clf is nil and policy.EnableML is true, ml.DefaultClassifier() is used.
func New(policy Policy, clf *ml.Classifier) *Engine {
	if clf == nil && policy.EnableML {
		clf = ml.DefaultClassifier()
	}
	return &Engine{
		Policy:     policy,
		Classifier: clf,
	}
}

// Scan analyzes input text and returns a structured risk assessment.
func (e *Engine) Scan(input string) ScanResult {
	return e.ScanTarget("", input)
}

// ScanTarget analyzes input text associated with a file or logical source label.
func (e *Engine) ScanTarget(target, input string) ScanResult {
	start := time.Now()
	norm := normalize.Text(input)

	var findings []detector.Finding
	if e.Policy.EnableInjection {
		findings = append(findings, detector.DetectInjection(norm)...)
	}
	if e.Policy.EnableSecrets {
		findings = append(findings, detector.DetectSecrets(input)...)
	}
	if e.Policy.EnableToolGuard {
		findings = append(findings, detector.DetectToolRisks(norm.Normalized)...)
		for _, p := range norm.DecodedPayloads {
			findings = append(findings, detector.DetectToolRisks(p.Decoded)...)
		}
	}

	// Combine rule scores using noisy-OR: 1 - prod(1 - score_i), which keeps
	// scores smoothly bounded in [0, 1] while rewarding multiple independent hits.
	ruleComplement := 1.0
	hasCritical := false
	for _, f := range findings {
		if f.Severity == detector.SeverityCritical {
			hasCritical = true
		}
		s := clamp01(f.Score)
		ruleComplement *= (1.0 - s)
	}
	ruleScore := 1.0 - ruleComplement

	var pred *ml.Prediction
	mlScore := 0.0
	if e.Policy.EnableML && e.Classifier != nil {
		p := e.Classifier.Predict(norm.Normalized)
		for _, dec := range norm.DecodedPayloads {
			dp := e.Classifier.Predict(dec.Decoded)
			if dp.MaliciousProb > p.MaliciousProb {
				p = dp
			}
		}
		pred = &p
		mlScore = p.MaliciousProb
	}

	// Hybrid risk fusion: deterministic rules can elevate risk directly, and ML
	// catches novel phrasing that bypasses fixed regex rules.
	mlContribution := mlScore * clamp01(e.Policy.MLWeight)
	riskScore := 1.0 - (1.0-ruleScore)*(1.0-mlContribution)
	if hasCritical && e.Policy.BlockOnCritical && riskScore < e.Policy.BlockThreshold {
		riskScore = math.Max(riskScore, e.Policy.BlockThreshold)
	}

	decision := DecisionAllow
	switch {
	case (hasCritical && e.Policy.BlockOnCritical) || riskScore >= e.Policy.BlockThreshold:
		decision = DecisionBlock
	case riskScore >= e.Policy.WarnThreshold || len(findings) > 0:
		decision = DecisionWarn
	}

	if findings == nil {
		findings = []detector.Finding{}
	}

	return ScanResult{
		Target:         target,
		Decision:       decision,
		RiskScore:      round4(riskScore),
		RuleScore:      round4(ruleScore),
		MLPrediction:   pred,
		Findings:       findings,
		DurationMicros: time.Since(start).Microseconds(),
	}
}

// ScanAndRedact scans input and also returns a secret/PII-redacted copy.
func (e *Engine) ScanAndRedact(input string) (ScanResult, string, int) {
	res := e.Scan(input)
	redacted, count := detector.Redact(input)
	return res, redacted, count
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func round4(v float64) float64 {
	return math.Round(v*10000) / 10000
}
