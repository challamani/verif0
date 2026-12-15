package scoring

import (
	"math"
	"sort"
)

const RubricVersion = "v1"

// Pillar identifies one of the five Zero Trust verification pillars.
type Pillar string

const (
	PillarIdentity      Pillar = "identity"
	PillarWorkloadMesh  Pillar = "workload_mesh"
	PillarEndpoint      Pillar = "endpoint"
	PillarAuthorization Pillar = "authorization"
	PillarSupplyChain   Pillar = "supply_chain"
)

// Severity represents the normalized finding severity level.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityInfo     Severity = "INFO"
)

// Finding represents a single normalized check failure or observation within a pillar.
type Finding struct {
	RuleID      string   `json:"rule_id"`
	Title       string   `json:"title,omitempty"`
	Severity    Severity `json:"severity"`
	Description string   `json:"description,omitempty"`
	// CapOverride optionally triggers a specific hard score cap when this finding occurs.
	CapOverride *ScoreCap `json:"cap_override,omitempty"`
}

// PillarInput captures the execution status and findings for a single pillar.
type PillarInput struct {
	Pillar     Pillar    `json:"pillar"`
	Executed   bool      `json:"executed"`
	SkipReason string    `json:"skip_reason,omitempty"`
	Findings   []Finding `json:"findings,omitempty"`
}

// ScoreCap defines an anti-theater guardrail clamping the final composite score.
type ScoreCap struct {
	RuleID   string `json:"rule_id"`
	MaxScore int    `json:"max_score"`
	Reason   string `json:"reason"`
}

// DeductionDetail explains points subtracted for a grouped rule within a pillar.
type DeductionDetail struct {
	RuleID   string   `json:"rule_id"`
	Severity Severity `json:"severity"`
	Count    int      `json:"count"`
	Points   float64  `json:"points"`
}

// PillarReport provides the transparent breakdown for a single pillar.
type PillarReport struct {
	Name            Pillar            `json:"name"`
	Executed        bool              `json:"executed"`
	SkipReason      string            `json:"skip_reason,omitempty"`
	BaseWeight      float64           `json:"base_weight"`
	EffectiveWeight float64           `json:"effective_weight"`
	RawScore        float64           `json:"raw_score"`
	Deductions      []DeductionDetail `json:"deductions,omitempty"`
}

// ScoreReport is the final explainable output contract for CLI and JSON formats.
type ScoreReport struct {
	RubricVersion string         `json:"rubric_version"`
	Final         int            `json:"final"`
	RawWeighted   float64        `json:"raw_weighted"`
	Grade         string         `json:"grade"`
	Rating        string         `json:"rating"`
	AppliedCap    *ScoreCap      `json:"applied_cap,omitempty"`
	TriggeredCaps []ScoreCap     `json:"triggered_caps,omitempty"`
	Pillars       []PillarReport `json:"pillars"`
}

// RubricConfig holds tunable weights, penalties, and built-in rule caps.
type RubricConfig struct {
	BaseWeights       map[Pillar]float64
	SeverityPenalties map[Severity]float64
	RuleCaps          map[string]ScoreCap
	StaticOnlyCap     ScoreCap
}

// DefaultRubric returns the v1 Zero Trust scoring configuration.
func DefaultRubric() RubricConfig {
	return RubricConfig{
		BaseWeights: map[Pillar]float64{
			PillarIdentity:      0.25,
			PillarWorkloadMesh:  0.25,
			PillarEndpoint:      0.20,
			PillarAuthorization: 0.15,
			PillarSupplyChain:   0.15,
		},
		SeverityPenalties: map[Severity]float64{
			SeverityCritical: 35.0,
			SeverityHigh:     20.0,
			SeverityMedium:   8.0,
			SeverityLow:      2.0,
			SeverityInfo:     0.0,
		},
		RuleCaps: map[string]ScoreCap{
			"ZT-AUTHZ-001": {
				RuleID:   "ZT-AUTHZ-001",
				MaxScore: 39,
				Reason:   "Active BOLA/IDOR cross-tenant data access detected",
			},
			"ZT-ENDP-001": {
				RuleID:   "ZT-ENDP-001",
				MaxScore: 45,
				Reason:   "Sensitive endpoint accepts unauthenticated requests",
			},
			"ZT-SCAN-001": {
				RuleID:   "ZT-SCAN-001",
				MaxScore: 49,
				Reason:   "Live hardcoded secret or private key detected in codebase",
			},
			"ZT-MESH-001": {
				RuleID:   "ZT-MESH-001",
				MaxScore: 59,
				Reason:   "mTLS enforcement missing or Istio PeerAuthentication set to PERMISSIVE",
			},
			"ZT-K8S-001": {
				RuleID:   "ZT-K8S-001",
				MaxScore: 69,
				Reason:   "Namespace lacks default-deny NetworkPolicy",
			},
		},
		StaticOnlyCap: ScoreCap{
			RuleID:   "ZT-CAP-STATIC-ONLY",
			MaxScore: 80,
			Reason:   "Static-only assessment without live runtime, identity, or cluster verification",
		},
	}
}

// ComputeAssessment calculates the weighted Zero Trust score, re-normalizes partial
// executions, applies diminishing repeat decay, and enforces hard failure caps.
func ComputeAssessment(cfg RubricConfig, inputs []PillarInput) ScoreReport {
	inputByPillar := make(map[Pillar]PillarInput, len(inputs))
	for _, in := range inputs {
		inputByPillar[in.Pillar] = in
	}

	// Canonical pillar ordering for deterministic output.
	orderedPillars := []Pillar{
		PillarIdentity,
		PillarWorkloadMesh,
		PillarEndpoint,
		PillarAuthorization,
		PillarSupplyChain,
	}

	var executedWeightSum float64
	hasRuntimeVerification := false

	for _, p := range orderedPillars {
		in, ok := inputByPillar[p]
		if ok && in.Executed {
			executedWeightSum += cfg.BaseWeights[p]
			if p != PillarSupplyChain {
				hasRuntimeVerification = true
			}
		}
	}

	var reports []PillarReport
	var rawWeightedSum float64
	var triggeredCaps []ScoreCap
	seenCapRules := make(map[string]bool)

	addCap := func(c ScoreCap) {
		if !seenCapRules[c.RuleID] {
			seenCapRules[c.RuleID] = true
			triggeredCaps = append(triggeredCaps, c)
		}
	}

	for _, p := range orderedPillars {
		in := inputByPillar[p]
		baseWeight := cfg.BaseWeights[p]

		if !in.Executed {
			reason := in.SkipReason
			if reason == "" {
				reason = "Pillar not executed; weight redistributed across active pillars"
			}
			reports = append(reports, PillarReport{
				Name:            p,
				Executed:        false,
				SkipReason:      reason,
				BaseWeight:      baseWeight,
				EffectiveWeight: 0,
				RawScore:        0,
			})
			continue
		}

		effectiveWeight := 0.0
		if executedWeightSum > 0 {
			effectiveWeight = baseWeight / executedWeightSum
		}

		rawScore, deductions := scorePillar(cfg, in.Findings, addCap)
		rawWeightedSum += rawScore * effectiveWeight

		reports = append(reports, PillarReport{
			Name:            p,
			Executed:        true,
			BaseWeight:      round2(baseWeight),
			EffectiveWeight: round4(effectiveWeight),
			RawScore:        round2(rawScore),
			Deductions:      deductions,
		})
	}

	// Enforce unverified runtime cap if only static supply-chain checks ran.
	if executedWeightSum > 0 && !hasRuntimeVerification && cfg.StaticOnlyCap.MaxScore > 0 {
		addCap(cfg.StaticOnlyCap)
	}

	rawWeightedRounded := round2(rawWeightedSum)
	finalScore := int(math.Round(rawWeightedSum))

	// Sort triggered caps lowest-first so the strictest cap wins deterministically.
	sort.Slice(triggeredCaps, func(i, j int) bool {
		if triggeredCaps[i].MaxScore == triggeredCaps[j].MaxScore {
			return triggeredCaps[i].RuleID < triggeredCaps[j].RuleID
		}
		return triggeredCaps[i].MaxScore < triggeredCaps[j].MaxScore
	})

	var appliedCap *ScoreCap
	if len(triggeredCaps) > 0 && triggeredCaps[0].MaxScore < finalScore {
		capCopy := triggeredCaps[0]
		appliedCap = &capCopy
		finalScore = capCopy.MaxScore
	}

	if executedWeightSum == 0 {
		finalScore = 0
	}

	grade, rating := gradeBand(finalScore)

	return ScoreReport{
		RubricVersion: RubricVersion,
		Final:         finalScore,
		RawWeighted:   rawWeightedRounded,
		Grade:         grade,
		Rating:        rating,
		AppliedCap:    appliedCap,
		TriggeredCaps: triggeredCaps,
		Pillars:       reports,
	}
}

// scorePillar applies base severity penalties with 1/sqrt(k) diminishing repeat decay per rule ID.
func scorePillar(cfg RubricConfig, findings []Finding, onCap func(ScoreCap)) (float64, []DeductionDetail) {
	if len(findings) == 0 {
		return 100.0, nil
	}

	type ruleGroup struct {
		ruleID   string
		severity Severity
		count    int
		penalty  float64
	}

	groups := make(map[string]*ruleGroup)
	var ruleOrder []string

	for _, f := range findings {
		if f.CapOverride != nil {
			onCap(*f.CapOverride)
		} else if capRule, exists := cfg.RuleCaps[f.RuleID]; exists {
			onCap(capRule)
		}

		g, ok := groups[f.RuleID]
		if !ok {
			g = &ruleGroup{
				ruleID:   f.RuleID,
				severity: f.Severity,
			}
			groups[f.RuleID] = g
			ruleOrder = append(ruleOrder, f.RuleID)
		}

		g.count++
		basePenalty := cfg.SeverityPenalties[f.Severity]
		// Diminishing repeat decay: 1 / sqrt(k) for the k-th instance of the same rule.
		decay := 1.0 / math.Sqrt(float64(g.count))
		g.penalty += basePenalty * decay
	}

	sort.Strings(ruleOrder)

	var totalDeduction float64
	deductions := make([]DeductionDetail, 0, len(ruleOrder))

	for _, id := range ruleOrder {
		g := groups[id]
		totalDeduction += g.penalty
		deductions = append(deductions, DeductionDetail{
			RuleID:   g.ruleID,
			Severity: g.severity,
			Count:    g.count,
			Points:   -round2(g.penalty),
		})
	}

	score := math.Max(0.0, 100.0-totalDeduction)
	return score, deductions
}

func gradeBand(score int) (string, string) {
	switch {
	case score >= 90:
		return "A", "Verified"
	case score >= 75:
		return "B", "Hardened"
	case score >= 60:
		return "C", "Partial"
	case score >= 40:
		return "D", "Exposed"
	default:
		return "F", "Critical"
	}
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func round4(v float64) float64 {
	return math.Round(v*10000) / 10000
}
