package semgrep

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

const response = `{"version":"1.189.0","results":[
  {"check_id":"ZT-JAVA-002","path":"src/App.java","start":{"line":12},"extra":{"lines":"sensitive source"}},
  {"check_id":"ZT-AI-002","path":"agent.py","start":{"line":5}}
],"errors":[],"paths":{"scanned":["src/App.java","agent.py"]}}`

func TestAnalyzeReportAndLocalRules(t *testing.T) {
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "semgrep" && len(args) == 1 && args[0] == "--version" {
			return []byte(EngineVersion), nil
		}
		if name != "semgrep" || !strings.Contains(strings.Join(args, " "), "--metrics=off") ||
			!strings.Contains(strings.Join(args, " "), "--disable-version-check") {
			t.Fatalf("unexpected command: %s %v", name, args)
		}
		var configs int
		for i, arg := range args {
			if arg == "--config" {
				configs++
				data, err := os.ReadFile(args[i+1])
				if err != nil || !strings.Contains(string(data), "rules:") {
					t.Fatalf("embedded rules not available: %v", err)
				}
			}
		}
		if configs != 2 {
			t.Fatalf("expected two local rule files, got %d", configs)
		}
		return []byte(response), nil
	}
	report, err := Analyze(context.Background(), run, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if report.Version != EngineVersion || report.RulePack != RulePackVersion || len(report.Findings) != 2 ||
		report.Findings[0].Location != "agent.py:5" || report.Findings[1].Evidence != "" ||
		strings.Join(report.Scanned, ",") != "agent.py,src/App.java" {
		t.Fatalf("unexpected report: %+v", report)
	}
}

func TestAnalyzeRejectsIncompleteEvidence(t *testing.T) {
	tests := []struct {
		name, output string
		err          error
	}{
		{"missing executable", "", errors.New("not found")},
		{"bad json", "{", nil},
		{"wrong version", strings.Replace(response, "1.189.0", "0.0.0", 1), nil},
		{"errors", strings.Replace(response, `"errors":[]`, `"errors":[{}]`, 1), nil},
		{"skipped rule", strings.Replace(response, `"errors":[]`, `"errors":[],"skipped_rules":[{}]`, 1), nil},
		{"no files", strings.Replace(response, `"scanned":["src/App.java","agent.py"]`, `"scanned":[]`, 1), nil},
		{"unknown rule", strings.Replace(response, "ZT-AI-002", "unknown", 1), nil},
		{"missing result list", `{"version":"1.189.0","errors":[],"paths":{"scanned":["x.py"]}}`, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			run := func(_ context.Context, _ string, args ...string) ([]byte, error) {
				if len(args) == 1 && args[0] == "--version" && tc.err == nil {
					return []byte(EngineVersion), nil
				}
				return []byte(tc.output), tc.err
			}
			if _, err := Analyze(context.Background(), run, t.TempDir()); err == nil {
				t.Fatal("incomplete scan must be an error")
			}
		})
	}
}

func TestAnalyzeChecksVersionBeforeScanning(t *testing.T) {
	calls := 0
	run := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		calls++
		return []byte("0.0.0"), nil
	}
	if _, err := Analyze(context.Background(), run, t.TempDir()); err == nil || calls != 1 {
		t.Fatalf("version mismatch: err=%v calls=%d", err, calls)
	}
}
