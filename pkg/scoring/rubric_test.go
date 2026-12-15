package scoring

import (
	"math"
	"testing"
)

func TestComputeAssessment(t *testing.T) {
	cfg := DefaultRubric()

	tests := []struct {
		name            string
		inputs          []PillarInput
		wantFinal       int
		wantRawWeighted float64
		wantGrade       string
		wantCapRuleID   string
	}{
		{
			name: "all pillars clean returns 100 Grade A",
			inputs: []PillarInput{
				{Pillar: PillarIdentity, Executed: true},
				{Pillar: PillarWorkloadMesh, Executed: true},
				{Pillar: PillarEndpoint, Executed: true},
				{Pillar: PillarAuthorization, Executed: true},
				{Pillar: PillarSupplyChain, Executed: true},
			},
			wantFinal:       100,
			wantRawWeighted: 100.0,
			wantGrade:       "A",
			wantCapRuleID:   "",
		},
		{
			name: "static-only clean run is clamped to 80 unverified cap",
			inputs: []PillarInput{
				{Pillar: PillarSupplyChain, Executed: true},
			},
			wantFinal:       80,
			wantRawWeighted: 100.0,
			wantGrade:       "B",
			wantCapRuleID:   "ZT-CAP-STATIC-ONLY",
		},
		{
			name: "partial runtime run redistributes weights proportionally",
			inputs: []PillarInput{
				{
					Pillar:   PillarIdentity, // Base 0.25 -> Effective 0.50
					Executed: true,
					Findings: []Finding{
						{RuleID: "ZT-OIDC-004", Severity: SeverityHigh}, // -20 -> 80
					},
				},
				{
					Pillar:   PillarWorkloadMesh, // Base 0.25 -> Effective 0.50, clean -> 100
					Executed: true,
				},
			},
			// 80 * 0.50 + 100 * 0.50 = 90.0
			wantFinal:       90,
			wantRawWeighted: 90.0,
			wantGrade:       "A",
			wantCapRuleID:   "",
		},
		{
			name: "permissive mTLS triggers 59 cap despite high weighted average",
			inputs: []PillarInput{
				{Pillar: PillarIdentity, Executed: true},
				{
					Pillar:   PillarWorkloadMesh,
					Executed: true,
					Findings: []Finding{
						{RuleID: "ZT-MESH-001", Severity: SeverityHigh}, // -20 on 0.25 weight = -5 overall -> 95.0 raw
					},
				},
				{Pillar: PillarEndpoint, Executed: true},
				{Pillar: PillarAuthorization, Executed: true},
				{Pillar: PillarSupplyChain, Executed: true},
			},
			wantFinal:       59,
			wantRawWeighted: 95.0,
			wantGrade:       "D",
			wantCapRuleID:   "ZT-MESH-001",
		},
		{
			name: "multiple caps triggered: lowest cap wins (BOLA 39 beats mTLS 59)",
			inputs: []PillarInput{
				{Pillar: PillarIdentity, Executed: true},
				{
					Pillar:   PillarWorkloadMesh,
					Executed: true,
					Findings: []Finding{
						{RuleID: "ZT-MESH-001", Severity: SeverityHigh},
					},
				},
				{Pillar: PillarEndpoint, Executed: true},
				{
					Pillar:   PillarAuthorization,
					Executed: true,
					Findings: []Finding{
						{RuleID: "ZT-AUTHZ-001", Severity: SeverityCritical},
					},
				},
				{Pillar: PillarSupplyChain, Executed: true},
			},
			// WorkloadMesh: 80 * 0.25 = 20; Authz: 65 * 0.15 = 9.75; Others: 60 -> 89.75 raw, capped at 39
			wantFinal:       39,
			wantRawWeighted: 89.75,
			wantGrade:       "F",
			wantCapRuleID:   "ZT-AUTHZ-001",
		},
		{
			name: "custom Finding.CapOverride clamps score",
			inputs: []PillarInput{
				{
					Pillar:   PillarIdentity,
					Executed: true,
					Findings: []Finding{
						{
							RuleID:   "ZT-CUSTOM-999",
							Severity: SeverityMedium,
							CapOverride: &ScoreCap{
								RuleID:   "ZT-CUSTOM-999",
								MaxScore: 55,
								Reason:   "Signing key rotation interval exceeds 90 days",
							},
						},
					},
				},
				{Pillar: PillarEndpoint, Executed: true},
			},
			wantFinal:       55,
			wantRawWeighted: 95.56, // (92 * (0.25/0.45)) + (100 * (0.20/0.45)) = 51.111 + 44.444 = 95.56
			wantGrade:       "D",
			wantCapRuleID:   "ZT-CUSTOM-999",
		},
		{
			name:            "no executed pillars returns 0 Grade F",
			inputs:          []PillarInput{},
			wantFinal:       0,
			wantRawWeighted: 0,
			wantGrade:       "F",
			wantCapRuleID:   "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ComputeAssessment(cfg, tc.inputs)

			if got.Final != tc.wantFinal {
				t.Errorf("Final = %d, want %d", got.Final, tc.wantFinal)
			}
			if math.Abs(got.RawWeighted-tc.wantRawWeighted) > 0.01 {
				t.Errorf("RawWeighted = %.2f, want %.2f", got.RawWeighted, tc.wantRawWeighted)
			}
			if got.Grade != tc.wantGrade {
				t.Errorf("Grade = %q, want %q", got.Grade, tc.wantGrade)
			}

			gotCapID := ""
			if got.AppliedCap != nil {
				gotCapID = got.AppliedCap.RuleID
			}
			if gotCapID != tc.wantCapRuleID {
				t.Errorf("AppliedCap.RuleID = %q, want %q", gotCapID, tc.wantCapRuleID)
			}
		})
	}
}

func TestDiminishingRepeatDecay(t *testing.T) {
	cfg := DefaultRubric()

	// 4 occurrences of the same MEDIUM rule (8 pts base):
	// k=1: 8 / sqrt(1) = 8.00
	// k=2: 8 / sqrt(2) = 5.65685
	// k=3: 8 / sqrt(3) = 4.61880
	// k=4: 8 / sqrt(4) = 4.00
	// Total penalty = 22.27565 -> RawScore = 77.72
	findings := []Finding{
		{RuleID: "ZT-HDR-001", Severity: SeverityMedium},
		{RuleID: "ZT-HDR-001", Severity: SeverityMedium},
		{RuleID: "ZT-HDR-001", Severity: SeverityMedium},
		{RuleID: "ZT-HDR-001", Severity: SeverityMedium},
	}

	report := ComputeAssessment(cfg, []PillarInput{
		{
			Pillar:   PillarEndpoint,
			Executed: true,
			Findings: findings,
		},
	})

	var endpointReport PillarReport
	for _, p := range report.Pillars {
		if p.Name == PillarEndpoint {
			endpointReport = p
			break
		}
	}

	if math.Abs(endpointReport.RawScore-77.72) > 0.01 {
		t.Errorf("Endpoint RawScore with decay = %.2f, want 77.72", endpointReport.RawScore)
	}
	if len(endpointReport.Deductions) != 1 || endpointReport.Deductions[0].Count != 4 {
		t.Fatalf("expected 1 grouped deduction with count=4, got %+v", endpointReport.Deductions)
	}
}
