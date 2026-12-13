package schema

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestParseSeverity(t *testing.T) {
	if s, ok := ParseSeverity("hIgH"); !ok || s != High {
		t.Fatal("case-insensitive parse failed")
	}
	if _, ok := ParseSeverity("bogus"); ok {
		t.Fatal("bogus should not parse")
	}
}

func TestMergeDeduplicatesPillars(t *testing.T) {
	m := Merge(Evidence{Measured: []Pillar{Traffic}}, Evidence{Measured: []Pillar{Traffic, Device}, Findings: []Finding{{ID: "a"}}})
	if len(m.Measured) != 2 || len(m.Findings) != 1 {
		t.Fatalf("%+v", m)
	}
}

func TestSARIFIsValidAndNeverNull(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, nil); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []any `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != "2.1.0" || doc.Runs[0].Results == nil {
		t.Fatalf("bad sarif: %s", buf.String())
	}

	buf.Reset()
	WriteSARIF(&buf, []Finding{{ID: "R1", Title: "x", Severity: High, Location: "a.go:1"}})
	json.Unmarshal(buf.Bytes(), &doc)
	if len(doc.Runs[0].Results) != 1 {
		t.Fatalf("want 1 result, got %d", len(doc.Runs[0].Results))
	}
}
