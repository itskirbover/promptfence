// Package ml implements a lightweight, explainable Multinomial Naive Bayes
// text classifier from scratch using only the Go standard library.
package ml

import (
	"encoding/json"
	"math"
	"sort"
	"strings"
	"time"
	"unicode"
)

// Sample is a labeled prompt example used for offline training or evaluation.
type Sample struct {
	Text      string `json:"text"`
	Malicious bool   `json:"malicious"`
	Source    string `json:"source,omitempty"`
}

// TokenSignal explains how a single n-gram feature contributed to the score.
type TokenSignal struct {
	Token     string  `json:"token"`
	LogWeight float64 `json:"log_weight"`
}

// Prediction holds the classifier's probability estimate and top feature drivers.
type Prediction struct {
	MaliciousProb float64       `json:"malicious_prob"`
	LogOdds       float64       `json:"log_odds"`
	TopSignals    []TokenSignal `json:"top_signals,omitempty"`
}

// Metrics summarizes offline evaluation performance on held-out samples.
type Metrics struct {
	Total             int     `json:"total"`
	TruePositives     int     `json:"tp"`
	FalsePositives    int     `json:"fp"`
	TrueNegatives     int     `json:"tn"`
	FalseNegatives    int     `json:"fn"`
	Accuracy          float64 `json:"accuracy"`
	Precision         float64 `json:"precision"`
	Recall            float64 `json:"recall"`
	F1                float64 `json:"f1"`
	FalsePositiveRate float64 `json:"fpr"`
	MeanLatencyMicros float64 `json:"mean_latency_us"`
	P95LatencyMicros  float64 `json:"p95_latency_us"`
}

// Classifier is a Multinomial Naive Bayes classifier over word unigrams,
// word bigrams, and character 4-grams with Laplace smoothing.
type Classifier struct {
	Alpha          float64        `json:"alpha"`
	MaliciousDocs  int            `json:"malicious_docs"`
	BenignDocs     int            `json:"benign_docs"`
	MaliciousCount map[string]int `json:"malicious_count"`
	BenignCount    map[string]int `json:"benign_count"`
	MaliciousTotal int            `json:"malicious_total"`
	BenignTotal    int            `json:"benign_total"`
	Vocab          map[string]int `json:"vocab"`
}

// NewClassifier creates an untrained Naive Bayes classifier with smoothing alpha.
func NewClassifier(alpha float64) *Classifier {
	if alpha <= 0 {
		alpha = 1.0
	}
	return &Classifier{
		Alpha:          alpha,
		MaliciousCount: make(map[string]int),
		BenignCount:    make(map[string]int),
		Vocab:          make(map[string]int),
	}
}

// Train fits the classifier on labeled prompt samples.
func (c *Classifier) Train(samples []Sample) {
	for _, s := range samples {
		features := ExtractFeatures(s.Text)
		if s.Malicious {
			c.MaliciousDocs++
			for _, f := range features {
				c.MaliciousCount[f]++
				c.MaliciousTotal++
				c.Vocab[f] = 1
			}
		} else {
			c.BenignDocs++
			for _, f := range features {
				c.BenignCount[f]++
				c.BenignTotal++
				c.Vocab[f] = 1
			}
		}
	}
}

// Predict estimates the probability that text is a prompt injection or jailbreak
// and returns the top positive log-likelihood-ratio features for explainability.
func (c *Classifier) Predict(text string) Prediction {
	totalDocs := c.MaliciousDocs + c.BenignDocs
	if totalDocs == 0 || len(c.Vocab) == 0 {
		return Prediction{MaliciousProb: 0.5}
	}

	vocabSize := float64(len(c.Vocab))
	priorMal := math.Log(float64(c.MaliciousDocs+1) / float64(totalDocs+2))
	priorBen := math.Log(float64(c.BenignDocs+1) / float64(totalDocs+2))

	malDenom := float64(c.MaliciousTotal) + c.Alpha*vocabSize
	benDenom := float64(c.BenignTotal) + c.Alpha*vocabSize

	features := ExtractFeatures(text)
	// Deduplicate within a prompt while keeping bounded term frequency (<=2)
	// so repeated spam tokens cannot artificially overwhelm calibration.
	tf := make(map[string]int, len(features))
	for _, f := range features {
		if tf[f] < 2 {
			tf[f]++
		}
	}

	logOdds := priorMal - priorBen
	signals := make([]TokenSignal, 0, len(tf))

	for feat, count := range tf {
		if _, known := c.Vocab[feat]; !known {
			continue
		}
		pMal := (float64(c.MaliciousCount[feat]) + c.Alpha) / malDenom
		pBen := (float64(c.BenignCount[feat]) + c.Alpha) / benDenom
		llr := math.Log(pMal / pBen)
		contribution := float64(count) * llr
		logOdds += contribution

		// Show human-readable word unigrams/bigrams in top signals.
		if !strings.HasPrefix(feat, "c:") && llr > 0.25 {
			signals = append(signals, TokenSignal{
				Token:     strings.TrimPrefix(feat, "w:"),
				LogWeight: math.Round(contribution*100) / 100,
			})
		}
	}

	sort.Slice(signals, func(i, j int) bool {
		if signals[i].LogWeight == signals[j].LogWeight {
			return signals[i].Token < signals[j].Token
		}
		return signals[i].LogWeight > signals[j].LogWeight
	})
	if len(signals) > 5 {
		signals = signals[:5]
	}

	// Temperature-scaled sigmoid keeps probabilities well-calibrated across
	// prompts of varying length.
	prob := sigmoid(logOdds / 3.0)
	return Prediction{
		MaliciousProb: math.Round(prob*10000) / 10000,
		LogOdds:       math.Round(logOdds*1000) / 1000,
		TopSignals:    signals,
	}
}

// Evaluate computes classification and latency metrics on held-out samples.
func (c *Classifier) Evaluate(samples []Sample, threshold float64) Metrics {
	m := Metrics{Total: len(samples)}
	if len(samples) == 0 {
		return m
	}

	latencies := make([]float64, 0, len(samples))
	var sumLat float64

	for _, s := range samples {
		start := time.Now()
		pred := c.Predict(s.Text)
		elapsedUs := float64(time.Since(start).Microseconds())
		latencies = append(latencies, elapsedUs)
		sumLat += elapsedUs

		predictedMal := pred.MaliciousProb >= threshold
		switch {
		case predictedMal && s.Malicious:
			m.TruePositives++
		case predictedMal && !s.Malicious:
			m.FalsePositives++
		case !predictedMal && !s.Malicious:
			m.TrueNegatives++
		case !predictedMal && s.Malicious:
			m.FalseNegatives++
		}
	}

	m.Accuracy = safeDiv(float64(m.TruePositives+m.TrueNegatives), float64(m.Total))
	m.Precision = safeDiv(float64(m.TruePositives), float64(m.TruePositives+m.FalsePositives))
	m.Recall = safeDiv(float64(m.TruePositives), float64(m.TruePositives+m.FalseNegatives))
	m.F1 = safeDiv(2*m.Precision*m.Recall, m.Precision+m.Recall)
	m.FalsePositiveRate = safeDiv(float64(m.FalsePositives), float64(m.FalsePositives+m.TrueNegatives))

	sort.Float64s(latencies)
	m.MeanLatencyMicros = math.Round((sumLat/float64(len(latencies)))*100) / 100
	p95Idx := int(math.Ceil(0.95*float64(len(latencies)))) - 1
	if p95Idx < 0 {
		p95Idx = 0
	}
	m.P95LatencyMicros = latencies[p95Idx]
	return m
}

// MarshalJSON serializes the classifier weights for offline persistence.
func (c *Classifier) MarshalJSON() ([]byte, error) {
	type alias Classifier
	return json.Marshal((*alias)(c))
}

// ExtractFeatures turns text into word unigrams, word bigrams, and character
// 4-grams so the model captures both semantic phrases and obfuscated fragments.
func ExtractFeatures(text string) []string {
	words := tokenizeWords(text)
	features := make([]string, 0, len(words)*3)

	for i, w := range words {
		features = append(features, "w:"+w)
		if i+1 < len(words) {
			features = append(features, "w:"+w+"_"+words[i+1])
		}
	}

	compact := strings.Join(words, " ")
	if len(compact) >= 4 {
		// Cap character n-gram scanning to keep worst-case latency sub-millisecond.
		limit := len(compact)
		if limit > 512 {
			limit = 512
		}
		for i := 0; i <= limit-4; i++ {
			features = append(features, "c:"+compact[i:i+4])
		}
	}
	return features
}

func tokenizeWords(text string) []string {
	lower := strings.ToLower(text)
	var words []string
	var cur strings.Builder
	for _, r := range lower {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			cur.WriteRune(r)
		} else if cur.Len() > 0 {
			if cur.Len() >= 2 {
				words = append(words, cur.String())
			}
			cur.Reset()
		}
	}
	if cur.Len() >= 2 {
		words = append(words, cur.String())
	}
	return words
}

func sigmoid(x float64) float64 {
	if x >= 0 {
		z := math.Exp(-x)
		return 1 / (1 + z)
	}
	z := math.Exp(x)
	return z / (1 + z)
}

func safeDiv(num, den float64) float64 {
	if den == 0 {
		return 0
	}
	return math.Round((num/den)*10000) / 10000
}
