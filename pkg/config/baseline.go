package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// FindingRecord represents a normalized finding with a deterministic fingerprint.
type FindingRecord struct {
	Fingerprint string `json:"fingerprint"`
	RuleID      string `json:"rule_id"`
	Pillar      string `json:"pillar"`
	Severity    string `json:"severity"`
	Resource    string `json:"resource"`
	Location    string `json:"location,omitempty"`
	Message     string `json:"message"`
}

// Suppression represents an explicit, time-bound exception in .zt-verify.yaml.
type Suppression struct {
	RuleID   string `yaml:"rule_id" json:"rule_id"`
	Resource string `yaml:"resource" json:"resource"`
	Reason   string `yaml:"reason" json:"reason"`
	Expires  string `yaml:"expires" json:"expires"` // YYYY-MM-DD
}

// BaselineFile stores a snapshot of accepted pre-existing findings.
type BaselineFile struct {
	GeneratedAt string          `json:"generated_at"`
	Findings    []FindingRecord `json:"findings"`
}

// ComputeFingerprint builds a stable SHA-256 identifier independent of line-number drift.
func ComputeFingerprint(ruleID, pillar, resource, location string) string {
	raw := fmt.Sprintf("%s|%s|%s|%s", ruleID, pillar, resource, location)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:12])
}

// FilterFindings removes findings matched by an active (non-expired) suppression
// or recorded in the baseline snapshot. Returns (netNewFindings, suppressedCount).
func FilterFindings(
	current []FindingRecord,
	baseline *BaselineFile,
	suppressions []Suppression,
	now time.Time,
) ([]FindingRecord, int) {
	baselineSet := make(map[string]bool)
	if baseline != nil {
		for _, b := range baseline.Findings {
			fp := b.Fingerprint
			if fp == "" {
				fp = ComputeFingerprint(b.RuleID, b.Pillar, b.Resource, b.Location)
			}
			baselineSet[fp] = true
		}
	}

	var netNew []FindingRecord
	suppressedCount := 0

	for _, f := range current {
		if f.Fingerprint == "" {
			f.Fingerprint = ComputeFingerprint(f.RuleID, f.Pillar, f.Resource, f.Location)
		}

		if baselineSet[f.Fingerprint] {
			suppressedCount++
			continue
		}

		if isSuppressed(f, suppressions, now) {
			suppressedCount++
			continue
		}

		netNew = append(netNew, f)
	}

	return netNew, suppressedCount
}

func isSuppressed(f FindingRecord, suppressions []Suppression, now time.Time) bool {
	for _, s := range suppressions {
		if s.RuleID != f.RuleID {
			continue
		}
		if s.Resource != "" && s.Resource != f.Resource {
			continue
		}
		if s.Expires != "" {
			exp, err := time.Parse("2006-01-02", s.Expires)
			if err == nil && now.After(exp.Add(24*time.Hour)) {
				// Expired suppression no longer hides the finding.
				continue
			}
		}
		return true
	}
	return false
}

// SaveBaseline writes current findings to disk so teams can snapshot legacy debt.
func SaveBaseline(path string, findings []FindingRecord) error {
	for i := range findings {
		if findings[i].Fingerprint == "" {
			findings[i].Fingerprint = ComputeFingerprint(
				findings[i].RuleID,
				findings[i].Pillar,
				findings[i].Resource,
				findings[i].Location,
			)
		}
	}
	bf := BaselineFile{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Findings:    findings,
	}
	data, err := json.MarshalIndent(bf, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}
