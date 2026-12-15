// Package semgrep runs a pinned local Semgrep OSS engine with embedded rules.
package semgrep

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/challamani/verif0/pkg/schema"
)

const (
	EngineVersion   = "1.189.0"
	RulePackVersion = "1.0.0"
)

//go:embed rules/java.yml
var javaRules []byte

//go:embed rules/agent.yml
var agentRules []byte

type Runner func(context.Context, string, ...string) ([]byte, error)

type Report struct {
	Engine      string           `json:"engine"`
	Version     string           `json:"engine_version"`
	RulePack    string           `json:"rule_pack_version"`
	Target      string           `json:"target"`
	Scanned     []string         `json:"scanned_files"`
	Findings    []schema.Finding `json:"findings"`
	Limitations []string         `json:"limitations"`
}

var catalog = map[string]schema.Finding{
	"ZT-JAVA-002": {
		ID: "ZT-JAVA-002", Title: "Request parameter may reach a SQL statement without parameterization",
		Severity: schema.High, Pillar: schema.Device, Standard: "OWASP A05:2025 / CWE-89", CWE: "CWE-89",
	},
	"ZT-AI-002": {
		ID: "ZT-AI-002", Title: "Python REPL tool can execute code and requires restrictive authorization",
		Severity: schema.Medium, Pillar: schema.Entitlements, Standard: "OWASP Top 10 for LLM Applications:2025 / CWE-94", CWE: "CWE-94",
	},
	"ZT-AI-003": {
		ID: "ZT-AI-003", Title: "Dataframe agent explicitly enables dangerous code execution",
		Severity: schema.Medium, Pillar: schema.Entitlements, Standard: "OWASP Top 10 for LLM Applications:2025 / CWE-94", CWE: "CWE-94",
	},
	"ZT-JAVA-003": {
		ID: "ZT-JAVA-003", Title: "XML parser explicitly permits DOCTYPE declarations",
		Severity: schema.Medium, Pillar: schema.Device, Standard: "OWASP A05:2025 / CWE-611", CWE: "CWE-611",
	},
	"ZT-AI-004": {
		ID: "ZT-AI-004", Title: "Shell tool can execute operating-system commands and requires restrictive authorization",
		Severity: schema.Medium, Pillar: schema.Entitlements, Standard: "OWASP Top 10 for LLM Applications:2025 / CWE-78", CWE: "CWE-78",
	},
}

// Analyze runs Semgrep locally. Incomplete results and incompatible engine
// versions are errors, never clean reports.
func Analyze(ctx context.Context, run Runner, root string) (Report, error) {
	report := Report{
		Engine: "Semgrep OSS", Version: EngineVersion, RulePack: RulePackVersion,
		Scanned: []string{}, Findings: []schema.Finding{},
		Limitations: []string{
			"Only the embedded Java SQL/XML and Python agent-tool rules are evaluated; this is not comprehensive coverage.",
			"Semgrep OSS performs limited intrafile analysis; review aliases, framework behavior, data flow and runtime controls separately.",
			"Files excluded by Semgrep ignore or size rules are not scanned; scanned_files lists the files actually analyzed.",
			"Findings are indicators requiring review, not proof of exploitability.",
		},
	}
	target, err := filepath.Abs(root)
	if err != nil {
		return report, err
	}
	if _, err := os.Stat(target); err != nil {
		return report, fmt.Errorf("scan target: %w", err)
	}
	report.Target = target
	version, err := run(ctx, "semgrep", "--version")
	if err != nil {
		return report, fmt.Errorf("semgrep could not start: %w", err)
	}
	if strings.TrimSpace(string(version)) != EngineVersion {
		return report, fmt.Errorf("semgrep version %q is unsupported; require %s", strings.TrimSpace(string(version)), EngineVersion)
	}
	dir, err := os.MkdirTemp("", "zt-verify-semgrep-")
	if err != nil {
		return report, fmt.Errorf("create rule directory: %w", err)
	}
	defer os.RemoveAll(dir)
	javaPath, agentPath := filepath.Join(dir, "java.yml"), filepath.Join(dir, "agent.yml")
	for _, file := range []struct {
		path string
		data []byte
	}{{javaPath, javaRules}, {agentPath, agentRules}} {
		if err := os.WriteFile(file.path, file.data, 0o600); err != nil {
			return report, fmt.Errorf("write embedded rules: %w", err)
		}
	}
	output, err := run(ctx, "semgrep", "scan", "--quiet", "--config", javaPath, "--config", agentPath,
		"--json", "--metrics=off", "--disable-version-check", "--no-secrets-validation",
		"--oss-only", "--no-git-ignore", "--strict", "--no-rewrite-rule-ids", target)
	if err != nil {
		return report, fmt.Errorf("semgrep could not complete: %w", err)
	}
	var result struct {
		Version string `json:"version"`
		Results *[]struct {
			ID    string `json:"check_id"`
			Path  string `json:"path"`
			Start struct {
				Line int `json:"line"`
			} `json:"start"`
		} `json:"results"`
		Errors       *[]json.RawMessage `json:"errors"`
		SkippedRules []json.RawMessage  `json:"skipped_rules"`
		Paths        *struct {
			Scanned []string `json:"scanned"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(output, &result); err != nil {
		return report, fmt.Errorf("decode semgrep output: %w", err)
	}
	if result.Version != EngineVersion {
		return report, fmt.Errorf("semgrep version %q is unsupported; require %s", result.Version, EngineVersion)
	}
	if result.Results == nil || result.Errors == nil || result.Paths == nil || len(*result.Errors) != 0 || len(result.SkippedRules) != 0 {
		return report, fmt.Errorf("semgrep returned incomplete results")
	}
	if len(result.Paths.Scanned) == 0 {
		return report, fmt.Errorf("semgrep scanned no supported files")
	}
	report.Scanned = append(report.Scanned, result.Paths.Scanned...)
	sort.Strings(report.Scanned)
	for _, finding := range *result.Results {
		def, ok := catalog[finding.ID]
		if !ok || finding.Path == "" || finding.Start.Line < 1 {
			return Report{}, fmt.Errorf("semgrep returned an invalid or unknown finding")
		}
		def.Location = fmt.Sprintf("%s:%d", finding.Path, finding.Start.Line)
		report.Findings = append(report.Findings, def)
	}
	sort.Slice(report.Findings, func(i, j int) bool {
		if report.Findings[i].Location != report.Findings[j].Location {
			return report.Findings[i].Location < report.Findings[j].Location
		}
		return report.Findings[i].ID < report.Findings[j].ID
	})
	return report, nil
}
