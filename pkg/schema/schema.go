// Package schema defines the normalized evidence model shared by all collectors,
// the scoring engine and the report writers.
package schema

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
)

type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = [...]string{"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}

func (s Severity) String() string { return severityNames[s] }

func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

// ParseSeverity parses a case-insensitive severity name.
func ParseSeverity(v string) (Severity, bool) {
	for i, n := range severityNames {
		if strings.EqualFold(n, v) {
			return Severity(i), true
		}
	}
	return Info, false
}

// Pillar is a Zero Trust scoring pillar.
type Pillar string

const (
	Authentication Pillar = "Authentication"
	Entitlements   Pillar = "Entitlements"
	Traffic        Pillar = "Traffic"
	Device         Pillar = "Device"
	Visibility     Pillar = "Visibility"
)

// Finding is one failed check or vulnerability, tied to an authoritative standard.
type Finding struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Severity Severity `json:"severity"`
	Pillar   Pillar   `json:"pillar"`
	Standard string   `json:"standard"`
	CWE      string   `json:"cwe,omitempty"`
	Location string   `json:"location,omitempty"`
	Evidence string   `json:"evidence,omitempty"`
	// Cap is a circuit-breaker: when > 0 the overall score cannot exceed it.
	Cap int `json:"cap,omitempty"`
}

// Evidence is the normalized output of one or more collectors.
// Measured lists pillars a collector actually evaluated, so that a clean
// pillar scores 100 while an unmeasured one is excluded from the total.
type Evidence struct {
	Findings []Finding `json:"findings"`
	Measured []Pillar  `json:"measured"`
}

// Merge combines evidence sets.
func Merge(sets ...Evidence) Evidence {
	var out Evidence
	seen := map[Pillar]bool{}
	for _, e := range sets {
		out.Findings = append(out.Findings, e.Findings...)
		for _, p := range e.Measured {
			if !seen[p] {
				seen[p] = true
				out.Measured = append(out.Measured, p)
			}
		}
	}
	return out
}

// Highest returns the highest severity among findings.
func Highest(f []Finding) (Severity, bool) {
	if len(f) == 0 {
		return Info, false
	}
	m := Info
	for _, x := range f {
		if x.Severity > m {
			m = x.Severity
		}
	}
	return m, true
}

func Sorted(f []Finding) []Finding {
	out := append([]Finding(nil), f...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Severity > out[j].Severity })
	return out
}

// WriteTable renders findings as an aligned text table.
func WriteTable(w io.Writer, f []Finding) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SEVERITY\tID\tPILLAR\tSTANDARD\tLOCATION\tTITLE")
	for _, x := range Sorted(f) {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", x.Severity, x.ID, x.Pillar, x.Standard, x.Location, x.Title)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "\n%d finding(s)\n", len(f))
	return err
}

// WriteSARIF renders findings as SARIF 2.1.0.
func WriteSARIF(w io.Writer, f []Finding) error {
	level := map[Severity]string{Critical: "error", High: "error", Medium: "warning", Low: "note", Info: "note"}
	seen := map[string]bool{}
	rules, results := []any{}, []any{}
	for _, x := range Sorted(f) {
		if !seen[x.ID] {
			seen[x.ID] = true
			rules = append(rules, map[string]any{
				"id": x.ID, "shortDescription": map[string]string{"text": x.Title},
				"properties": map[string]string{"standard": x.Standard, "cwe": x.CWE, "pillar": string(x.Pillar)},
			})
		}
		results = append(results, map[string]any{
			"ruleId": x.ID, "level": level[x.Severity],
			"message": map[string]string{"text": strings.TrimSpace(x.Title + ". " + x.Evidence)},
			"locations": []any{map[string]any{"physicalLocation": map[string]any{
				"artifactLocation": map[string]string{"uri": x.Location}}}},
		})
	}
	doc := map[string]any{
		"version": "2.1.0",
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"runs": []any{map[string]any{
			"tool":    map[string]any{"driver": map[string]any{"name": "zt-verify", "rules": rules}},
			"results": results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
