package scoring

import (
	"testing"

	"github.com/challamani/verif0/pkg/schema"
)

func f(p schema.Pillar, s schema.Severity, cap int) schema.Finding {
	return schema.Finding{ID: "T", Title: "t", Pillar: p, Severity: s, Cap: cap}
}

func TestEvaluate(t *testing.T) {
	all := []schema.Pillar{schema.Authentication, schema.Entitlements, schema.Traffic, schema.Device, schema.Visibility}
	tests := []struct {
		name      string
		ev        schema.Evidence
		wantScore int
		wantStage string
	}{
		{"clean, all pillars measured", schema.Evidence{Measured: all}, 100, "Optimal"},
		{"one High in Traffic (weight 20): 100 - 20*20/100", schema.Evidence{Measured: all,
			Findings: []schema.Finding{f(schema.Traffic, schema.High, 0)}}, 96, "Optimal"},
		{"pillar floor at zero: 3 Critical in Authentication (30%)", schema.Evidence{Measured: all,
			Findings: []schema.Finding{f(schema.Authentication, schema.Critical, 0), f(schema.Authentication, schema.Critical, 0), f(schema.Authentication, schema.Critical, 0)}}, 70, "Advanced"},
		{"unmeasured pillars are excluded (renormalised)", schema.Evidence{Measured: []schema.Pillar{schema.Traffic},
			Findings: []schema.Finding{f(schema.Traffic, schema.High, 0)}}, 80, "Advanced"},
		{"finding implies its pillar is measured", schema.Evidence{
			Findings: []schema.Finding{f(schema.Device, schema.Medium, 0)}}, 90, "Optimal"},
		{"circuit breaker caps otherwise-clean score at 39", schema.Evidence{Measured: all,
			Findings: []schema.Finding{f(schema.Traffic, schema.Info, 39)}}, 39, "Traditional"},
		{"lowest cap wins", schema.Evidence{Measured: all,
			Findings: []schema.Finding{f(schema.Traffic, schema.Info, 69), f(schema.Traffic, schema.Info, 39)}}, 39, "Traditional"},
		{"cap above computed score has no effect", schema.Evidence{Measured: []pillarT{schema.Traffic},
			Findings: []schema.Finding{f(schema.Traffic, schema.Critical, 69), f(schema.Traffic, schema.Critical, 0)}}, 20, "Traditional"},
		{"nothing measured", schema.Evidence{}, 100, "Optimal"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Evaluate(tc.ev)
			if got.Score != tc.wantScore || got.Stage != tc.wantStage {
				t.Fatalf("score=%d stage=%s, want %d %s", got.Score, got.Stage, tc.wantScore, tc.wantStage)
			}
		})
	}
}

type pillarT = schema.Pillar

func TestCapReasonReported(t *testing.T) {
	r := Evaluate(schema.Evidence{Findings: []schema.Finding{{ID: "ZT-X", Title: "plaintext", Pillar: schema.Traffic, Cap: 39}}})
	if r.CapReason != "ZT-X: plaintext" {
		t.Fatalf("cap reason = %q", r.CapReason)
	}
}

func TestStageBoundaries(t *testing.T) {
	for score, want := range map[int]string{0: "Traditional", 39: "Traditional", 40: "Initial", 69: "Initial", 70: "Advanced", 89: "Advanced", 90: "Optimal", 100: "Optimal"} {
		if got := Stage(score); got != want {
			t.Errorf("Stage(%d)=%s want %s", score, got, want)
		}
	}
}
