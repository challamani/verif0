package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/challamani/verif0/pkg/collectors/code"
	"github.com/challamani/verif0/pkg/collectors/device"
	"github.com/challamani/verif0/pkg/collectors/env"
	"github.com/challamani/verif0/pkg/collectors/host"
	"github.com/challamani/verif0/pkg/collectors/identity"
	"github.com/challamani/verif0/pkg/collectors/platform"
	"github.com/challamani/verif0/pkg/collectors/runtime"
	"github.com/challamani/verif0/pkg/collectors/vuln"
	"github.com/challamani/verif0/pkg/schema"
	"github.com/challamani/verif0/pkg/scoring"
)

// gateFlags are shared by every command that emits a score.
type gateFlags struct {
	failOn   *string
	minScore *int
	format   *string
}

func addGates(fs interface {
	String(string, string, string) *string
	Int(string, int, string) *int
}, defFail string) gateFlags {
	return gateFlags{
		failOn:   fs.String("fail-on", defFail, "exit 1 on a finding at/above: info|low|medium|high|critical|none"),
		minScore: fs.Int("min-score", 0, "exit 1 if the score is below N"),
		format:   fs.String("format", "table", "table|json|sarif"),
	}
}

func (g gateFlags) emit(out, errw io.Writer, ev schema.Evidence) int {
	return emit(out, errw, *g.format, scoring.Evaluate(ev), *g.failOn, *g.minScore)
}

func cmdHost(_ context.Context, args []string, out, errw io.Writer) int {
	fs := newFlags("host", errw)
	root := fs.String("root", "/", "filesystem root to audit (mounted node image or fixture)")
	g := addGates(fs, "high")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ev, err := host.Audit(host.Options{Root: *root})
	if err != nil {
		return fail(errw, err)
	}
	return g.emit(out, errw, ev)
}

func cmdDevice(_ context.Context, args []string, out, errw io.Writer) int {
	fs := newFlags("device", errw)
	report := fs.String("report", "", "device posture report JSON (MDM/EDR export)")
	g := addGates(fs, "high")
	if err := fs.Parse(args); err != nil || *report == "" {
		fmt.Fprint(errw, usage)
		return 2
	}
	r, err := device.Load(*report)
	if err != nil {
		return fail(errw, err)
	}
	return g.emit(out, errw, device.Evaluate(r, device.Options{}))
}

func cmdIdentity(ctx context.Context, args []string, out, errw io.Writer) int {
	fs := newFlags("identity", errw)
	issuer := fs.String("issuer", "", "OIDC issuer URL")
	token := fs.String("token", os.Getenv("ZT_TOKEN"), "optional sample JWT for claim analysis (env ZT_TOKEN)")
	insecure := fs.Bool("insecure", false, "skip TLS verification (local demos only)")
	g := addGates(fs, "high")
	if err := fs.Parse(args); err != nil || *issuer == "" {
		fmt.Fprint(errw, usage)
		return 2
	}
	ev, err := identity.Audit(ctx, identity.Options{Issuer: *issuer, Token: *token, Insecure: *insecure})
	if err != nil {
		return fail(errw, err)
	}
	return g.emit(out, errw, ev)
}

// clusterFlags are shared by `cluster` and `assess`.
type clusterFlags struct {
	kubeCtx, ns                    *string
	cosignKey, cosignID, cosignIss *string
}

func addClusterFlags(fs interface {
	String(string, string, string) *string
}) clusterFlags {
	return clusterFlags{
		kubeCtx:   fs.String("context", "", "kubectl context"),
		ns:        fs.String("namespace", "", "limit to one namespace; cluster-scoped objects are then out of scope (default all)"),
		cosignKey: fs.String("cosign-key", "", "cosign public key; enables image signature verification"),
		cosignID:  fs.String("cosign-identity", "", "keyless: certificate identity regexp"),
		cosignIss: fs.String("cosign-issuer", "", "keyless: OIDC issuer"),
	}
}

func (c clusterFlags) verify() bool {
	return *c.cosignKey != "" || *c.cosignID != "" || *c.cosignIss != ""
}

func (c clusterFlags) platform(ctx context.Context, images []string) (schema.Evidence, error) {
	return platform.Verify(ctx, platform.Options{Images: images, Key: *c.cosignKey, Identity: *c.cosignID, Issuer: *c.cosignIss})
}

func cmdCluster(ctx context.Context, args []string, out, errw io.Writer) int {
	fs := newFlags("cluster", errw)
	cf := addClusterFlags(fs)
	g := addGates(fs, "high")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ev, docs, err := env.Cluster(ctx, env.ExecRunner, *cf.kubeCtx, *cf.ns)
	if err != nil {
		return fail(errw, err)
	}
	if cf.verify() {
		p, err := cf.platform(ctx, env.Images(docs))
		if err != nil {
			return fail(errw, err)
		}
		ev = schema.Merge(ev, p)
	}
	return g.emit(out, errw, ev)
}

// cmdAssess merges every requested source into one Zero Trust score. At least
// one source is required; unmeasured pillars are excluded, never counted as clean.
func cmdAssess(ctx context.Context, args []string, out, errw io.Writer) int {
	fs := newFlags("assess", errw)
	osv := fs.Bool("osv", false, "check repo dependencies against OSV.dev")
	kev := fs.Bool("kev", false, "flag actively exploited CVEs (CISA KEV); implies --osv")
	target := fs.String("target", "", "running endpoint to probe")
	protected := fs.String("protected", "", "comma-separated protected paths")
	mtls := fs.Bool("require-mtls", false, "require mutual TLS on --target")
	insecure := fs.Bool("insecure", false, "skip TLS verification for --target/--issuer (local demos only)")
	hostRoot := fs.String("host-root", "", "audit node hardening under this root (use / for this host)")
	devRep := fs.String("device-report", "", "device posture report JSON")
	issuer := fs.String("issuer", "", "OIDC issuer to audit")
	token := fs.String("token", os.Getenv("ZT_TOKEN"), "sample JWT for claim analysis")
	live := fs.Bool("cluster", false, "audit the live Kubernetes cluster via kubectl")
	cf := addClusterFlags(fs)
	g := addGates(fs, "none")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	paths := fs.Args()
	if len(paths) == 0 && *target == "" && *hostRoot == "" && *devRep == "" && *issuer == "" && !*live {
		fmt.Fprint(errw, usage)
		return 2
	}

	var sets []schema.Evidence
	var images []string
	step := func(ev schema.Evidence, err error) bool {
		if err != nil {
			fail(errw, err)
			return false
		}
		sets = append(sets, ev)
		return true
	}
	for _, root := range paths {
		if _, err := os.Stat(root); err != nil {
			return fail(errw, err)
		}
		if !step(code.Scan(root)) || !step(env.Scan(root)) {
			return 2
		}
		if docs, err := env.Load(root); err == nil {
			images = append(images, env.Images(docs)...)
		}
		if *osv || *kev {
			if !step(vuln.DefaultClient(*kev).Scan(ctx, root)) {
				return 2
			}
		}
	}
	if *target != "" {
		var ps []string
		for _, p := range strings.Split(*protected, ",") {
			if p = strings.TrimSpace(p); p != "" {
				ps = append(ps, p)
			}
		}
		if !step(runtime.Posture(ctx, runtime.Options{Target: *target, Protected: ps, RequireMTLS: *mtls, Insecure: *insecure})) {
			return 2
		}
	}
	if *hostRoot != "" && !step(host.Audit(host.Options{Root: *hostRoot})) {
		return 2
	}
	if *devRep != "" {
		r, err := device.Load(*devRep)
		if err != nil {
			return fail(errw, err)
		}
		sets = append(sets, device.Evaluate(r, device.Options{Now: time.Now()}))
	}
	if *issuer != "" && !step(identity.Audit(ctx, identity.Options{Issuer: *issuer, Token: *token, Insecure: *insecure})) {
		return 2
	}
	if *live {
		ev, docs, err := env.Cluster(ctx, env.ExecRunner, *cf.kubeCtx, *cf.ns)
		if !step(ev, err) {
			return 2
		}
		images = append(images, env.Images(docs)...)
	}
	if cf.verify() {
		if !step(cf.platform(ctx, dedupe(images))) {
			return 2
		}
	}
	return g.emit(out, errw, schema.Merge(sets...))
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
