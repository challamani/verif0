// Package scoring turns normalized evidence into a deterministic 0-100 score.
//
//	pillar = max(0, 100 - sum(penalty(finding)))
//	score  = sum(weight*pillar) / sum(weight)   over measured pillars
//	final  = min(score, lowest circuit-breaker cap among findings)
package scoring

import (
	"github.com/challamani/verif0/pkg/schema"
)

var Weights = map[schema.Pillar]int{
	schema.Authentication: 30,
	schema.Entitlements:   25,
	schema.Traffic:        20,
	schema.Device:         15,
	schema.Visibility:     10,
}

var Penalty = map[schema.Severity]int{
	schema.Critical: 40,
	schema.High:     20,
	schema.Medium:   10,
	schema.Low:      3,
	schema.Info:     0,
}

type Result struct {
	Score     int                   `json:"score"`
	Stage     string                `json:"stage"`
	Pillars   map[schema.Pillar]int `json:"pillars"`
	CapReason string                `json:"cap_reason,omitempty"`
	Findings  []schema.Finding      `json:"findings"`
}

// Stage maps a score to a CISA ZTMM maturity stage.
func Stage(score int) string {
	switch {
	case score >= 90:
		return "Optimal"
	case score >= 70:
		return "Advanced"
	case score >= 40:
		return "Initial"
	}
	return "Traditional"
}

// Evaluate scores the evidence. A pillar is measured if a collector declared it
// or if any finding belongs to it.
func Evaluate(e schema.Evidence) Result {
	measured := map[schema.Pillar]bool{}
	for _, p := range e.Measured {
		measured[p] = true
	}
	lost := map[schema.Pillar]int{}
	capTo, reason := 100, ""
	for _, f := range e.Findings {
		measured[f.Pillar] = true
		lost[f.Pillar] += Penalty[f.Severity]
		if f.Cap > 0 && f.Cap < capTo {
			capTo, reason = f.Cap, f.ID+": "+f.Title
		}
	}

	res := Result{Pillars: map[schema.Pillar]int{}, Findings: e.Findings}
	var sum, wsum int
	for p := range measured {
		w, ok := Weights[p]
		if !ok {
			continue
		}
		ps := max(0, 100-lost[p])
		res.Pillars[p] = ps
		sum += w * ps
		wsum += w
	}
	if wsum > 0 {
		res.Score = sum / wsum
	} else {
		res.Score = 100
	}
	if res.Score > capTo {
		res.Score, res.CapReason = capTo, reason
	}
	res.Stage = Stage(res.Score)
	return res
}
