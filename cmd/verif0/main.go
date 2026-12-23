package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"strings"

	"github.com/challamani/verif0/pkg/collectors/code"
	"github.com/challamani/verif0/pkg/collectors/env"
	"github.com/challamani/verif0/pkg/collectors/runtime"
	"github.com/challamani/verif0/pkg/collectors/vuln"
	"github.com/challamani/verif0/pkg/schema"
	"github.com/challamani/verif0/pkg/scoring"
)

const usage = `verif0 - Zero Trust posture & vulnerability verification

Usage:
  verif0 scan  [--osv] [--kev] [--fail-on SEV] [--min-score N] [--format F] <path>...
  verif0 analyze [--fail-on SEV] <path>             Semgrep Java/AI rules (JSON)
  verif0 score --target URL [--protected /a,/b] [--require-mtls] [--min-score N] [--insecure] [--format F]
  verif0 host  [--root /] [gates]                 node hardening (sysctl, sshd, kubelet, docker, boot integrity)
  verif0 device --report posture.json [gates]     MDM/EDR device trust
  verif0 identity --issuer URL [--token JWT] [gates]   OIDC/JWKS + token claims
  verif0 cluster [--context C] [--namespace N] [--cosign-key K] [gates]   live Kubernetes audit
  verif0 network-path --source NS/POD --destination NS/POD --port N [--protocol TCP] [--context C]
  verif0 identity-impact --service-account NS/NAME [--context C]
  verif0 assess [--target URL] [--host-root R] [--device-report F] [--issuer URL] [--cluster]
                [--cosign-key K] [--osv] [--kev] [gates] [paths...]   one combined Zero Trust score
  verif0 probe --target URL --path /orders/{id} --token-a A --token-b B --resource-b ID [--insecure] [--format F]

Gates: --fail-on SEV, --min-score N, --format F.
Formats: table (default), json, sarif.
Exit codes: 0 pass (analysis commands: report complete), 1 gate failed (CI), 2 usage or runtime error.
Env: VERIF0_TOKEN_A / VERIF0_TOKEN_B supply probe tokens; VERIF0_TOKEN supplies a sample identity token.
`

// set at release time via -ldflags "-X main.version=..."
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, out, errw io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(errw, usage)
		return 2
	}
	switch args[0] {
	case "scan":
		return cmdScan(ctx, args[1:], out, errw)
	case "analyze":
		return cmdAnalyze(ctx, args[1:], out, errw)
	case "score":
		return cmdScore(ctx, args[1:], out, errw)
	case "host":
		return cmdHost(ctx, args[1:], out, errw)
	case "device":
		return cmdDevice(ctx, args[1:], out, errw)
	case "identity":
		return cmdIdentity(ctx, args[1:], out, errw)
	case "cluster":
		return cmdCluster(ctx, args[1:], out, errw)
	case "network-path":
		return cmdNetworkPath(ctx, args[1:], out, errw)
	case "identity-impact":
		return cmdIdentityImpact(ctx, args[1:], out, errw)
	case "assess":
		return cmdAssess(ctx, args[1:], out, errw)
	case "probe":
		return cmdProbe(ctx, args[1:], out, errw)
	case "version", "--version":
		fmt.Fprintln(out, "verif0", version)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(out, usage)
		return 0
	}
	fmt.Fprint(errw, usage)
	return 2
}

func newFlags(name string, errw io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(errw)
	return fs
}

func fail(errw io.Writer, err error) int {
	fmt.Fprintln(errw, "error:", err)
	return 2
}

func cmdScan(ctx context.Context, args []string, out, errw io.Writer) int {
	fs := newFlags("scan", errw)
	osv := fs.Bool("osv", false, "check dependencies against OSV.dev")
	kev := fs.Bool("kev", false, "also flag actively exploited CVEs (CISA KEV); implies --osv")
	failOn := fs.String("fail-on", "high", "exit 1 on a finding at/above: info|low|medium|high|critical|none")
	minScore := fs.Int("min-score", 0, "exit 1 if the static posture score is below N")
	format := fs.String("format", "table", "table|json|sarif")
	if err := fs.Parse(args); err != nil || fs.NArg() < 1 {
		fmt.Fprint(errw, usage)
		return 2
	}
	var sets []schema.Evidence
	for _, root := range fs.Args() {
		if _, err := os.Stat(root); err != nil {
			return fail(errw, err)
		}
		c, err := code.Scan(root)
		if err != nil {
			return fail(errw, err)
		}
		e, err := env.Scan(root)
		if err != nil {
			return fail(errw, err)
		}
		sets = append(sets, c, e)
		if *osv || *kev {
			v, err := vuln.DefaultClient(*kev).Scan(ctx, root)
			if err != nil {
				return fail(errw, err)
			}
			sets = append(sets, v)
		}
	}
	res := scoring.Evaluate(schema.Merge(sets...))
	return emit(out, errw, *format, res, *failOn, *minScore)
}

func cmdScore(ctx context.Context, args []string, out, errw io.Writer) int {
	fs := newFlags("score", errw)
	target := fs.String("target", "", "running endpoint, e.g. https://app.example.com")
	protected := fs.String("protected", "", "comma-separated paths that must reject anonymous/forged credentials")
	mtls := fs.Bool("require-mtls", false, "require mutual TLS")
	insecure := fs.Bool("insecure", false, "skip server certificate verification (local demos only)")
	minScore := fs.Int("min-score", 0, "exit 1 if the score is below N")
	format := fs.String("format", "table", "table|json|sarif")
	if err := fs.Parse(args); err != nil || *target == "" {
		fmt.Fprint(errw, usage)
		return 2
	}
	var paths []string
	for _, p := range strings.Split(*protected, ",") {
		if p = strings.TrimSpace(p); p != "" {
			paths = append(paths, p)
		}
	}
	ev, err := runtime.Posture(ctx, runtime.Options{Target: *target, Protected: paths, RequireMTLS: *mtls, Insecure: *insecure})
	if err != nil {
		return fail(errw, err)
	}
	return emit(out, errw, *format, scoring.Evaluate(ev), "none", *minScore)
}

func cmdProbe(ctx context.Context, args []string, out, errw io.Writer) int {
	fs := newFlags("probe", errw)
	target := fs.String("target", "", "base URL")
	path := fs.String("path", "", "path template containing {id}")
	tokA := fs.String("token-a", os.Getenv("VERIF0_TOKEN_A"), "tenant A bearer token")
	tokB := fs.String("token-b", os.Getenv("VERIF0_TOKEN_B"), "tenant B bearer token")
	resB := fs.String("resource-b", "", "object ID owned by tenant B")
	insecure := fs.Bool("insecure", false, "skip server certificate verification (local demos only)")
	format := fs.String("format", "table", "table|json|sarif")
	if err := fs.Parse(args); err != nil || *target == "" || !strings.Contains(*path, "{id}") || *tokA == "" || *tokB == "" || *resB == "" {
		fmt.Fprint(errw, usage)
		return 2
	}
	ev, err := runtime.BOLA(ctx, runtime.BOLAOptions{Target: *target, PathTmpl: *path, TokenA: *tokA, TokenB: *tokB, ResourceB: *resB, Insecure: *insecure})
	if err != nil {
		return fail(errw, err)
	}
	return emit(out, errw, *format, scoring.Evaluate(ev), "info", 0)
}

// emit prints the result and applies CI gates.
func emit(out, errw io.Writer, format string, res scoring.Result, failOn string, minScore int) int {
	var err error
	switch format {
	case "json":
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if res.Findings == nil {
			res.Findings = []schema.Finding{}
		}
		err = enc.Encode(res)
	case "sarif":
		err = schema.WriteSARIF(out, res.Findings)
	case "table":
		if err = schema.WriteTable(out, res.Findings); err == nil {
			fmt.Fprintf(out, "Zero Trust score: %d/100 (%s)\n", res.Score, res.Stage)
			if res.CapReason != "" {
				fmt.Fprintf(out, "Capped by circuit-breaker: %s\n", res.CapReason)
			}
			pillars := make([]string, 0, len(res.Pillars))
			for p := range res.Pillars {
				pillars = append(pillars, string(p))
			}
			sort.Strings(pillars)
			for _, p := range pillars {
				fmt.Fprintf(out, "  %-15s %d\n", p, res.Pillars[schema.Pillar(p)])
			}
		}
	default:
		return fail(errw, fmt.Errorf("unknown --format %q", format))
	}
	if err != nil {
		return fail(errw, err)
	}

	if minScore > 0 && res.Score < minScore {
		fmt.Fprintf(errw, "gate failed: score %d < --min-score %d\n", res.Score, minScore)
		return 1
	}
	if !strings.EqualFold(failOn, "none") {
		th, ok := schema.ParseSeverity(failOn)
		if !ok {
			return fail(errw, fmt.Errorf("invalid --fail-on %q", failOn))
		}
		if m, any := schema.Highest(res.Findings); any && m >= th {
			fmt.Fprintf(errw, "gate failed: %s finding(s) present (--fail-on %s)\n", m, failOn)
			return 1
		}
	}
	return 0
}
