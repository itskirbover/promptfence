// Package proxy provides a self-hosted, zero-dependency local HTTP security
// reverse proxy for OpenAI-compatible and Ollama LLM endpoints.
package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/itskirbover/promptfence/internal/detector"
	"github.com/itskirbover/promptfence/internal/engine"
)

const defaultMaxBodyBytes int64 = 2 << 20 // 2 MiB

// Config controls the local security proxy behavior.
type Config struct {
	UpstreamURL   string
	RedactSecrets bool
	WarnOnly      bool
	AuditLogPath  string
	MaxBodyBytes  int64
	Engine        *engine.Engine
}

// AuditEvent is written as a single JSON line per inspected request.
type AuditEvent struct {
	Timestamp      string          `json:"timestamp"`
	Method         string          `json:"method"`
	Path           string          `json:"path"`
	Decision       engine.Decision `json:"decision"`
	RiskScore      float64         `json:"risk_score"`
	Rules          []string        `json:"rules,omitempty"`
	Redactions     int             `json:"redactions"`
	Forwarded      bool            `json:"forwarded"`
	DurationMicros int64           `json:"duration_us"`
}

// Server wraps an httputil.ReverseProxy with promptfence security middleware.
type Server struct {
	cfg      Config
	upstream *url.URL
	rp       *httputil.ReverseProxy
	auditMu  sync.Mutex
	auditOut io.WriteCloser
}

// New constructs a ready-to-serve local proxy Handler.
func New(cfg Config) (*Server, error) {
	if cfg.UpstreamURL == "" {
		return nil, fmt.Errorf("upstream URL is required")
	}
	u, err := url.Parse(cfg.UpstreamURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid upstream URL %q", cfg.UpstreamURL)
	}
	if cfg.Engine == nil {
		cfg.Engine = engine.New(engine.DefaultPolicy(), nil)
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = defaultMaxBodyBytes
	}

	var auditFile io.WriteCloser
	if cfg.AuditLogPath != "" {
		f, err := os.OpenFile(cfg.AuditLogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, fmt.Errorf("open audit log: %w", err)
		}
		auditFile = f
	}

	rp := httputil.NewSingleHostReverseProxy(u)
	origDirector := rp.Director
	rp.Director = func(req *http.Request) {
		origDirector(req)
		req.Host = u.Host
	}

	return &Server{
		cfg:      cfg,
		upstream: u,
		rp:       rp,
		auditOut: auditFile,
	}, nil
}

// Close flushes and closes the audit log file if configured.
func (s *Server) Close() error {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	if s.auditOut != nil {
		err := s.auditOut.Close()
		s.auditOut = nil
		return err
	}
	return nil
}

// ServeHTTP inspects POST requests before forwarding them upstream.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok","service":"promptfence"}` + "\n"))
		return
	}

	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		s.rp.ServeHTTP(w, r)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxBodyBytes)
	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]any{
					"type":      "promptfence_payload_too_large",
					"message":   "Request body exceeds maximum allowed size",
					"max_bytes": s.cfg.MaxBodyBytes,
				},
			})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": map[string]any{
				"type":    "promptfence_bad_request",
				"message": "Failed to read request body",
			},
		})
		return
	}
	_ = r.Body.Close()

	inspectedText := extractPromptText(bodyBytes)
	scanRes := s.cfg.Engine.ScanTarget(r.URL.Path, inspectedText)

	redactions := 0
	forwardBody := bodyBytes
	hasNonSecretBlock := false
	for _, f := range scanRes.Findings {
		if f.Category != detector.CategorySensitiveInfo && f.Severity == detector.SeverityCritical {
			hasNonSecretBlock = true
		}
	}

	// When redaction is enabled and the block was triggered purely by leaked
	// secrets/PII (not prompt injection or unsafe tool calls), sanitize in-flight
	// and allow the cleaned request to proceed.
	if s.cfg.RedactSecrets && !hasNonSecretBlock {
		redactedStr, n := detector.Redact(string(bodyBytes))
		if n > 0 {
			forwardBody = []byte(redactedStr)
			redactions = n
			reScan := s.cfg.Engine.ScanTarget(r.URL.Path, extractPromptText(forwardBody))
			scanRes.Decision = reScan.Decision
			scanRes.RiskScore = reScan.RiskScore
		}
	}

	w.Header().Set("X-PromptFence-Decision", string(scanRes.Decision))
	if redactions > 0 {
		w.Header().Set("X-PromptFence-Redacted", strconv.Itoa(redactions))
	}

	ruleIDs := make([]string, 0, len(scanRes.Findings))
	for _, f := range scanRes.Findings {
		ruleIDs = append(ruleIDs, f.RuleID)
	}

	if scanRes.Decision == engine.DecisionBlock && !s.cfg.WarnOnly {
		s.writeAudit(AuditEvent{
			Timestamp:      time.Now().UTC().Format(time.RFC3339),
			Method:         r.Method,
			Path:           r.URL.Path,
			Decision:       scanRes.Decision,
			RiskScore:      scanRes.RiskScore,
			Rules:          ruleIDs,
			Redactions:     redactions,
			Forwarded:      false,
			DurationMicros: scanRes.DurationMicros,
		})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": map[string]any{
				"type":       "promptfence_policy_violation",
				"message":    "Request blocked by promptfence security policy",
				"decision":   scanRes.Decision,
				"risk_score": scanRes.RiskScore,
				"findings":   scanRes.Findings,
			},
		})
		return
	}

	s.writeAudit(AuditEvent{
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
		Method:         r.Method,
		Path:           r.URL.Path,
		Decision:       scanRes.Decision,
		RiskScore:      scanRes.RiskScore,
		Rules:          ruleIDs,
		Redactions:     redactions,
		Forwarded:      true,
		DurationMicros: scanRes.DurationMicros,
	})

	r.Body = io.NopCloser(bytes.NewReader(forwardBody))
	r.ContentLength = int64(len(forwardBody))
	r.Header.Set("Content-Length", strconv.Itoa(len(forwardBody)))
	s.rp.ServeHTTP(w, r)
}

func (s *Server) writeAudit(ev AuditEvent) {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	if s.auditOut == nil {
		return
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return
	}
	_, _ = s.auditOut.Write(append(line, '\n'))
}

// extractPromptText parses common OpenAI/Ollama JSON request bodies so detectors
// focus on user/system prompt content rather than JSON framing noise.
func extractPromptText(body []byte) string {
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		return string(body)
	}

	var parts []string
	if prompt, ok := payload["prompt"].(string); ok && prompt != "" {
		parts = append(parts, prompt)
	}
	if input, ok := payload["input"].(string); ok && input != "" {
		parts = append(parts, input)
	}
	if msgs, ok := payload["messages"].([]any); ok {
		for _, m := range msgs {
			obj, ok := m.(map[string]any)
			if !ok {
				continue
			}
			if content, ok := obj["content"].(string); ok && content != "" {
				parts = append(parts, content)
			}
		}
	}
	if len(parts) == 0 {
		return string(body)
	}
	return strings.Join(parts, "\n")
}
