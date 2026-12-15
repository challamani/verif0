package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/challamani/verif0/pkg/config"
	"github.com/challamani/verif0/pkg/scoring"
)

// AssessOptions holds CLI flags and merged configuration for `zt-verify assess`.
type AssessOptions struct {
	TargetPath     string
	ConfigPath     string
	BaselinePath   string
	UpdateBaseline string

	TargetURL      string
	ProtectedPaths []string
	RequireMTLS    bool
	IssuerURL      string
	KubeContext    string
	Namespace      string

	Format       string
	ExplainScore bool
	FailOn       string
	MinScore     int
}

// AssessOutput is the top-level JSON structure returned by `zt-verify assess --format json`.
type AssessOutput struct {
	Timestamp       string                 `json:"timestamp"`
	TargetPath      string                 `json:"target_path"`
	SuppressedCount int                    `json:"suppressed_count"`
	Findings        []config.FindingRecord `json:"findings"`
	Score           scoring.ScoreReport    `json:"score"`
}

func newAssessCmd() *cobra.Command {
	opts := &AssessOptions{}

	cmd := &cobra.Command{
		Use:   "assess [path]",
		Short: "Run a unified Zero Trust assessment across code, identity, endpoints, and Kubernetes",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				opts.TargetPath = args[0]
			} else {
				opts.TargetPath = "."
			}
			return runAssess(cmd.Context(), cmd.OutOrStdout(), opts)
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&opts.ConfigPath, "config", "", "Path to .zt-verify.yaml config file")
	flags.StringVar(&opts.BaselinePath, "baseline", "", "Path to baseline JSON file to suppress pre-existing findings")
	flags.StringVar(&opts.UpdateBaseline, "update-baseline", "", "Write current findings to a new baseline JSON snapshot")

	flags.StringVar(&opts.TargetURL, "target", "", "Live endpoint URL to score")
	flags.StringSliceVar(&opts.ProtectedPaths, "protected", nil, "Protected paths that must reject unauthenticated callers")
	flags.BoolVar(&opts.RequireMTLS, "require-mtls", false, "Require client certificate authentication on target endpoint")
	flags.StringVar(&opts.IssuerURL, "issuer", "", "OIDC issuer URL to validate")
	flags.StringVar(&opts.KubeContext, "context", "", "Kubernetes context name")
	flags.StringVar(&opts.Namespace, "namespace", "", "Kubernetes namespace to inspect")

	flags.StringVar(&opts.Format, "format", "table", "Output format: table|json")
	flags.BoolVar(&opts.ExplainScore, "explain-score", false, "Print pillar weights, deductions, and active score caps")
	flags.StringVar(&opts.FailOn, "fail-on", "high", "Fail gate on severity: info|low|medium|high|critical|none")
	flags.IntVar(&opts.MinScore, "min-score", 0, "Fail if final Zero Trust score is below this threshold (0-100)")

	return cmd
}

func runAssess(ctx context.Context, out io.Writer, opts *AssessOptions) error {
	// 1. Load optional .zt-verify.yaml and merge CLI overrides.
	cfg, err := loadProjectConfig(opts.ConfigPath)
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}
	mergeCLIWithConfig(opts, cfg)

	// 2. Collect normalized findings across each pillar.
	var allRecords []config.FindingRecord
	executedPillars := make(map[scoring.Pillar]bool)
	skipReasons := make(map[scoring.Pillar]string)

	// Pillar 5: Code & Supply Chain (always runs on TargetPath)
	executedPillars[scoring.PillarSupplyChain] = true
	allRecords = append(allRecords, runStaticScan(ctx, opts.TargetPath)...)

	// Pillar 1: Identity & AuthN
	if opts.IssuerURL != "" {
		executedPillars[scoring.PillarIdentity] = true
		allRecords = append(allRecords, runIdentityCheck(ctx, opts.IssuerURL)...)
	} else {
		skipReasons[scoring.PillarIdentity] = "No --issuer configured; weight redistributed"
	}

	// Pillar 3: Endpoint & Transport
	if opts.TargetURL != "" {
		executedPillars[scoring.PillarEndpoint] = true
		allRecords = append(allRecords, runEndpointScore(ctx, opts.TargetURL, opts.ProtectedPaths, opts.RequireMTLS)...)
	} else {
		skipReasons[scoring.PillarEndpoint] = "No --target endpoint configured; weight redistributed"
	}

	// Pillar 2: Workload & Mesh Policy
	if opts.KubeContext != "" || opts.Namespace != "" {
		executedPillars[scoring.PillarWorkloadMesh] = true
		allRecords = append(allRecords, runClusterCheck(ctx, opts.KubeContext, opts.Namespace)...)
	} else {
		skipReasons[scoring.PillarWorkloadMesh] = "No --context or --namespace configured; weight redistributed"
	}

	// Pillar 4: Authorization Boundaries (probe is opt-in via dedicated probe subcommand/config)
	skipReasons[scoring.PillarAuthorization] = "Active BOLA probe skipped in default assess; run `zt-verify probe` separately"

	// 3. Optionally save baseline before filtering.
	if opts.UpdateBaseline != "" {
		if err := config.SaveBaseline(opts.UpdateBaseline, allRecords); err != nil {
			return fmt.Errorf("failed to save baseline: %w", err)
		}
	}

	// 4. Filter baseline and active time-bounded suppressions.
	var baseline *config.BaselineFile
	if opts.BaselinePath != "" {
		baseline, err = loadBaseline(opts.BaselinePath)
		if err != nil {
			return fmt.Errorf("failed to load baseline: %w", err)
		}
	}

	netNewRecords, suppressedCount := config.FilterFindings(
		allRecords,
		baseline,
		cfg.Suppressions,
		time.Now().UTC(),
	)

	// 5. Group net-new findings by pillar and compute weighted score.
	rubric := scoring.DefaultRubric()
	if len(cfg.Weights) > 0 {
		applyWeightOverrides(&rubric, cfg.Weights)
	}

	pillarInputs := buildPillarInputs(executedPillars, skipReasons, netNewRecords)
	report := scoring.ComputeAssessment(rubric, pillarInputs)

	output := AssessOutput{
		Timestamp:       time.Now().UTC().Format(time.RFC3339),
		TargetPath:      opts.TargetPath,
		SuppressedCount: suppressedCount,
		Findings:        netNewRecords,
		Score:           report,
	}

	// 6. Render output (JSON or terminal table + --explain-score).
	if strings.EqualFold(opts.Format, "json") {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(output); err != nil {
			return err
		}
	} else {
		renderAssessTable(out, output, opts.ExplainScore)
	}

	// 7. Enforce CI exit code gates (--min-score and --fail-on).
	if opts.MinScore > 0 && report.Final < opts.MinScore {
		return fmt.Errorf("zero trust score %d is below minimum threshold %d", report.Final, opts.MinScore)
	}
	if exceedsSeverityGate(netNewRecords, opts.FailOn) {
		return fmt.Errorf("findings exceeded --fail-on=%s threshold", opts.FailOn)
	}

	return nil
}

func buildPillarInputs(
	executed map[scoring.Pillar]bool,
	skipReasons map[scoring.Pillar]string,
	records []config.FindingRecord,
) []scoring.PillarInput {
	grouped := make(map[scoring.Pillar][]scoring.Finding)
	for _, r := range records {
		p := scoring.Pillar(r.Pillar)
		grouped[p] = append(grouped[p], scoring.Finding{
			RuleID:      r.RuleID,
			Severity:    scoring.Severity(strings.ToUpper(r.Severity)),
			Description: r.Message,
		})
	}

	pillars := []scoring.Pillar{
		scoring.PillarIdentity,
		scoring.PillarWorkloadMesh,
		scoring.PillarEndpoint,
		scoring.PillarAuthorization,
		scoring.PillarSupplyChain,
	}

	inputs := make([]scoring.PillarInput, 0, len(pillars))
	for _, p := range pillars {
		inputs = append(inputs, scoring.PillarInput{
			Pillar:     p,
			Executed:   executed[p],
			SkipReason: skipReasons[p],
			Findings:   grouped[p],
		})
	}
	return inputs
}

func renderAssessTable(out io.Writer, res AssessOutput, explain bool) {
	fmt.Fprintf(out, "\nZero Trust Assessment — Score: %d/100 (Grade %s: %s)\n",
		res.Score.Final, res.Score.Grade, res.Score.Rating)

	if res.SuppressedCount > 0 {
		fmt.Fprintf(out, "Baseline/Suppressions: %d pre-existing findings excluded\n", res.SuppressedCount)
	}

	if res.Score.AppliedCap != nil {
		fmt.Fprintf(out, "ACTIVE SCORE CAP [%s]: Clamped from %.1f to %d — %s\n",
			res.Score.AppliedCap.RuleID,
			res.Score.RawWeighted,
			res.Score.AppliedCap.MaxScore,
			res.Score.AppliedCap.Reason,
		)
	}

	if explain {
		fmt.Fprintln(out, "\nPillar Breakdown:")
		w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "PILLAR\tSTATUS\tBASE WT\tEFF WT\tRAW SCORE\tNOTES")
		for _, p := range res.Score.Pillars {
			if !p.Executed {
				fmt.Fprintf(w, "%s\tskipped\t%.0f%%\t0%%\t-\t%s\n",
					p.Name, p.BaseWeight*100, p.SkipReason)
				continue
			}
			fmt.Fprintf(w, "%s\texecuted\t%.0f%%\t%.1f%%\t%.1f\t%d rule deductions\n",
				p.Name, p.BaseWeight*100, p.EffectiveWeight*100, p.RawScore, len(p.Deductions))
			for _, d := range p.Deductions {
				fmt.Fprintf(w, "  └─ %s\t%s\t\t\t%.2f pts\tx%d occurrences\n",
					d.RuleID, d.Severity, d.Points, d.Count)
			}
		}
		_ = w.Flush()
	}

	if len(res.Findings) == 0 {
		fmt.Fprintln(out, "\nNo net-new Zero Trust findings detected.")
		return
	}

	fmt.Fprintln(out, "\nNet-New Findings:")
	fw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(fw, "SEVERITY\tRULE ID\tPILLAR\tRESOURCE\tMESSAGE")
	for _, f := range res.Findings {
		fmt.Fprintf(fw, "%s\t%s\t%s\t%s\t%s\n",
			f.Severity, f.RuleID, f.Pillar, f.Resource, f.Message)
	}
	_ = fw.Flush()
}

// --- Adapter Stubs: Wire these directly to your existing scan/identity/score/cluster packages ---

type ProjectConfig struct {
	Target         string               `yaml:"target"`
	ProtectedPaths []string             `yaml:"protected_paths"`
	RequireMTLS    bool                 `yaml:"require_mtls"`
	Issuer         string               `yaml:"issuer"`
	Weights        map[string]float64   `yaml:"weights"`
	Suppressions   []config.Suppression `yaml:"suppressions"`
}

func loadProjectConfig(path string) (*ProjectConfig, error) {
	if path == "" {
		if _, err := os.Stat(".zt-verify.yaml"); err == nil {
			path = ".zt-verify.yaml"
		} else {
			return &ProjectConfig{}, nil
		}
	}
	// Parse YAML into ProjectConfig using gopkg.in/yaml.v3
	return &ProjectConfig{}, nil
}

func mergeCLIWithConfig(opts *AssessOptions, cfg *ProjectConfig) {
	if opts.TargetURL == "" {
		opts.TargetURL = cfg.Target
	}
	if len(opts.ProtectedPaths) == 0 {
		opts.ProtectedPaths = cfg.ProtectedPaths
	}
	if !opts.RequireMTLS {
		opts.RequireMTLS = cfg.RequireMTLS
	}
	if opts.IssuerURL == "" {
		opts.IssuerURL = cfg.Issuer
	}
}

func loadBaseline(path string) (*config.BaselineFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var bf config.BaselineFile
	if err := json.Unmarshal(data, &bf); err != nil {
		return nil, err
	}
	return &bf, nil
}

func applyWeightOverrides(rubric *scoring.RubricConfig, weights map[string]float64) {
	for k, v := range weights {
		p := scoring.Pillar(k)
		if _, exists := rubric.BaseWeights[p]; exists && v >= 0 {
			rubric.BaseWeights[p] = v
		}
	}
}

func exceedsSeverityGate(findings []config.FindingRecord, failOn string) bool {
	rank := map[string]int{
		"info":     1,
		"low":      2,
		"medium":   3,
		"high":     4,
		"critical": 5,
	}
	threshold, ok := rank[strings.ToLower(failOn)]
	if !ok {
		return false // "none" or unrecognized disables severity gate
	}
	for _, f := range findings {
		if rank[strings.ToLower(f.Severity)] >= threshold {
			return true
		}
	}
	return false
}

func runStaticScan(ctx context.Context, path string) []config.FindingRecord {
	// Delegate to existing pkg/scanner and map results to config.FindingRecord with Pillar: "supply_chain"
	return nil
}

func runIdentityCheck(ctx context.Context, issuer string) []config.FindingRecord {
	// Delegate to existing pkg/identity and map results to config.FindingRecord with Pillar: "identity"
	return nil
}

func runEndpointScore(ctx context.Context, target string, protected []string, requireMTLS bool) []config.FindingRecord {
	// Delegate to existing pkg/endpoint and map results to config.FindingRecord with Pillar: "endpoint"
	return nil
}

func runClusterCheck(ctx context.Context, kubeCtx, ns string) []config.FindingRecord {
	// Delegate to existing pkg/k8s and map results to config.FindingRecord with Pillar: "workload_mesh"
	return nil
}
