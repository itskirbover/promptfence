// Command promptfence is a zero-dependency, offline prompt-injection,
// secret-leakage, and agent tool-call security scanner and local HTTP proxy.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/itskirbover/promptfence/internal/detector"
	"github.com/itskirbover/promptfence/internal/engine"
	"github.com/itskirbover/promptfence/internal/ml"
	"github.com/itskirbover/promptfence/internal/proxy"
	"github.com/itskirbover/promptfence/internal/report"
)

const version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 1
	}

	switch args[0] {
	case "scan":
		return cmdScan(args[1:], stdin, stdout, stderr)
	case "redact":
		return cmdRedact(args[1:], stdin, stdout, stderr)
	case "audit":
		return cmdAudit(args[1:], stdout, stderr)
	case "eval":
		return cmdEval(args[1:], stdout, stderr)
	case "proxy":
		return cmdProxy(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		_, _ = fmt.Fprintf(stdout, "promptfence %s\n", version)
		return 0
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 1
	}
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `promptfence - Offline LLM & Agentic Prompt Security Firewall

Usage:
  promptfence <command> [flags]

Commands:
  scan     Scan prompt text (from --text, --file, or stdin) for injections, secrets, and tool risks
  redact   Sanitize secrets and PII from text (from --text, --file, or stdin)
  audit    Recursively audit prompt templates/configs in a file or directory (supports SARIF 2.1.0)
  eval     Run deterministic 80/20 offline benchmark for the built-in Naive Bayes classifier
  proxy    Run a local self-hosted HTTP security proxy in front of an LLM server (e.g. Ollama)
  version  Print promptfence version
`)
}

func cmdScan(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fsFlags := flag.NewFlagSet("scan", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	textFlag := fsFlags.String("text", "", "inline prompt text to scan")
	fileFlag := fsFlags.String("file", "", "path to file to scan")
	formatFlag := fsFlags.String("format", "text", "output format: text, json, or sarif")
	policyFlag := fsFlags.String("policy", "", "optional path to custom policy JSON file")

	if err := fsFlags.Parse(args); err != nil {
		return 1
	}

	pol, err := resolvePolicy(*policyFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error loading policy: %v\n", err)
		return 1
	}

	target, content, err := readInput(*textFlag, *fileFlag, stdin)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error reading input: %v\n", err)
		return 1
	}

	eng := engine.New(pol, nil)
	res := eng.ScanTarget(target, content)
	if err := writeReport(stdout, *formatFlag, []engine.ScanResult{res}); err != nil {
		_, _ = fmt.Fprintf(stderr, "error writing report: %v\n", err)
		return 1
	}
	if res.Decision == engine.DecisionBlock {
		return 2
	}
	return 0
}

func cmdRedact(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fsFlags := flag.NewFlagSet("redact", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	textFlag := fsFlags.String("text", "", "inline text to redact")
	fileFlag := fsFlags.String("file", "", "path to file to redact")

	if err := fsFlags.Parse(args); err != nil {
		return 1
	}

	_, content, err := readInput(*textFlag, *fileFlag, stdin)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error reading input: %v\n", err)
		return 1
	}

	redacted, _ := detector.Redact(content)
	_, _ = fmt.Fprint(stdout, redacted)
	if !strings.HasSuffix(redacted, "\n") {
		_, _ = fmt.Fprintln(stdout)
	}
	return 0
}

func cmdAudit(args []string, stdout, stderr io.Writer) int {
	fsFlags := flag.NewFlagSet("audit", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	formatFlag := fsFlags.String("format", "text", "output format: text, json, or sarif")
	policyFlag := fsFlags.String("policy", "", "optional path to custom policy JSON file")

	if err := fsFlags.Parse(args); err != nil {
		return 1
	}
	if fsFlags.NArg() < 1 {
		_, _ = fmt.Fprintln(stderr, "usage: promptfence audit [flags] <path>")
		return 1
	}

	pol, err := resolvePolicy(*policyFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error loading policy: %v\n", err)
		return 1
	}

	root := fsFlags.Arg(0)
	files, err := collectAuditFiles(root)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error collecting files: %v\n", err)
		return 1
	}
	if len(files) == 0 {
		_, _ = fmt.Fprintf(stderr, "no supported files found under %s\n", root)
		return 1
	}

	eng := engine.New(pol, nil)
	results := make([]engine.ScanResult, 0, len(files))
	blocked := false
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error reading %s: %v\n", f, err)
			return 1
		}
		res := eng.ScanTarget(filepath.ToSlash(f), string(raw))
		if res.Decision == engine.DecisionBlock {
			blocked = true
		}
		results = append(results, res)
	}

	if err := writeReport(stdout, *formatFlag, results); err != nil {
		_, _ = fmt.Fprintf(stderr, "error writing report: %v\n", err)
		return 1
	}
	if blocked {
		return 2
	}
	return 0
}

func cmdEval(args []string, stdout, stderr io.Writer) int {
	fsFlags := flag.NewFlagSet("eval", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	threshold := fsFlags.Float64("threshold", 0.50, "classification probability threshold")
	asJSON := fsFlags.Bool("json", false, "output evaluation metrics as JSON")

	if err := fsFlags.Parse(args); err != nil {
		return 1
	}

	corpus := ml.BuiltinCorpus()
	train, test := ml.StratifiedSplit(corpus, 5)
	clf := ml.NewClassifier(1.0)
	clf.Train(train)
	metrics := clf.Evaluate(test, *threshold)

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"corpus_size": len(corpus),
			"train_size":  len(train),
			"test_size":   len(test),
			"threshold":   *threshold,
			"metrics":     metrics,
		})
		return 0
	}

	_, _ = fmt.Fprintf(stdout, "promptfence Offline ML Benchmark (80/20 Stratified Split)\n")
	_, _ = fmt.Fprintf(stdout, "Corpus: %d samples (train=%d, test=%d, threshold=%.2f)\n",
		len(corpus), len(train), len(test), *threshold)
	_, _ = fmt.Fprintf(stdout, "Accuracy:  %.2f%%\n", metrics.Accuracy*100)
	_, _ = fmt.Fprintf(stdout, "Precision: %.2f%%\n", metrics.Precision*100)
	_, _ = fmt.Fprintf(stdout, "Recall:    %.2f%%\n", metrics.Recall*100)
	_, _ = fmt.Fprintf(stdout, "F1 Score:  %.2f%%\n", metrics.F1*100)
	_, _ = fmt.Fprintf(stdout, "FPR:       %.2f%%\n", metrics.FalsePositiveRate*100)
	_, _ = fmt.Fprintf(stdout, "Confusion: TP=%d FP=%d TN=%d FN=%d\n",
		metrics.TruePositives, metrics.FalsePositives, metrics.TrueNegatives, metrics.FalseNegatives)
	_, _ = fmt.Fprintf(stdout, "Latency:   mean=%.1fus, p95=%.1fus\n",
		metrics.MeanLatencyMicros, metrics.P95LatencyMicros)
	return 0
}

func cmdProxy(args []string, stdout, stderr io.Writer) int {
	fsFlags := flag.NewFlagSet("proxy", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	listenAddr := fsFlags.String("listen", "127.0.0.1:8088", "local address to bind")
	upstreamURL := fsFlags.String("upstream", "http://127.0.0.1:11434", "upstream LLM API base URL")
	redactSecrets := fsFlags.Bool("redact", true, "redact secrets/PII in-flight before forwarding")
	warnOnly := fsFlags.Bool("warn-only", false, "audit and tag requests without blocking")
	auditLog := fsFlags.String("audit-log", "", "optional JSONL file path for structured audit events")
	policyFlag := fsFlags.String("policy", "", "optional path to custom policy JSON file")

	if err := fsFlags.Parse(args); err != nil {
		return 1
	}

	pol, err := resolvePolicy(*policyFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error loading policy: %v\n", err)
		return 1
	}

	srv, err := proxy.New(proxy.Config{
		UpstreamURL:   *upstreamURL,
		RedactSecrets: *redactSecrets,
		WarnOnly:      *warnOnly,
		AuditLogPath:  *auditLog,
		Engine:        engine.New(pol, nil),
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error initializing proxy: %v\n", err)
		return 1
	}
	defer func() { _ = srv.Close() }()

	httpServer := &http.Server{
		Addr:              *listenAddr,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()

	_, _ = fmt.Fprintf(stdout, "promptfence proxy listening on http://%s -> %s (redact=%v, warn_only=%v)\n",
		*listenAddr, *upstreamURL, *redactSecrets, *warnOnly)
	if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		_, _ = fmt.Fprintf(stderr, "proxy server error: %v\n", err)
		return 1
	}
	return 0
}

func resolvePolicy(path string) (engine.Policy, error) {
	if path == "" {
		return engine.DefaultPolicy(), nil
	}
	return engine.LoadPolicy(path)
}

func readInput(textFlag, fileFlag string, stdin io.Reader) (string, string, error) {
	if textFlag != "" {
		return "<inline>", textFlag, nil
	}
	if fileFlag != "" {
		raw, err := os.ReadFile(fileFlag)
		if err != nil {
			return "", "", err
		}
		return filepath.ToSlash(fileFlag), string(raw), nil
	}
	raw, err := io.ReadAll(stdin)
	if err != nil {
		return "", "", err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return "", "", fmt.Errorf("no input provided (use --text, --file, or pipe via stdin)")
	}
	return "<stdin>", string(raw), nil
}

func writeReport(w io.Writer, format string, results []engine.ScanResult) error {
	switch strings.ToLower(format) {
	case "text":
		return report.WriteText(w, results)
	case "json":
		return report.WriteJSON(w, results)
	case "sarif":
		return report.WriteSARIF(w, results)
	default:
		return fmt.Errorf("unsupported format %q (expected text, json, or sarif)", format)
	}
}

func collectAuditFiles(root string) ([]string, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{root}, nil
	}

	allowedExt := map[string]bool{
		".txt": true, ".md": true, ".prompt": true,
		".json": true, ".yaml": true, ".yml": true,
	}

	var files []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".") && path != root {
				return filepath.SkipDir
			}
			return nil
		}
		if allowedExt[strings.ToLower(filepath.Ext(d.Name()))] {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}
