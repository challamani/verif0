// Package platform verifies workload provenance: container images must carry a
// valid Sigstore/cosign signature (NIST SP 800-204D, SLSA, CISA ZTMM Applications).
package platform

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/challamani/verif0/pkg/schema"
)

// Runner executes cosign; injectable for tests.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// Options selects the verification mode: Key for a public key, otherwise keyless
// with Identity (certificate identity regexp) and Issuer (OIDC issuer).
type Options struct {
	Images   []string
	Key      string
	Identity string
	Issuer   string
	Run      Runner
}

// Verify runs `cosign verify` for each image. A failed verification is a finding;
// a missing cosign binary or invalid options is an error, so the gate never
// silently passes because verification could not run.
func Verify(ctx context.Context, o Options) (schema.Evidence, error) {
	if o.Key == "" && (o.Identity == "" || o.Issuer == "") {
		return schema.Evidence{}, errors.New("provide --cosign-key, or both --cosign-identity and --cosign-issuer")
	}
	if o.Run == nil {
		o.Run = execRun
	}
	var out []schema.Finding
	for _, img := range o.Images {
		args := []string{"verify"}
		if o.Key != "" {
			args = append(args, "--key", o.Key)
		} else {
			args = append(args, "--certificate-identity-regexp", o.Identity, "--certificate-oidc-issuer", o.Issuer)
		}
		args = append(args, img)
		_, err := o.Run(ctx, "cosign", args...)
		var ee *exec.ExitError
		switch {
		case err == nil:
		case errors.As(err, &ee):
			out = append(out, schema.Finding{ID: "ZT-PLAT-001", Title: "Container image signature could not be verified", Severity: schema.High,
				Pillar: schema.Device, Standard: "NIST SP 800-204D / SLSA", Location: img, Evidence: strings.TrimSpace(string(ee.Stderr)), Cap: 69})
		default:
			return schema.Evidence{}, fmt.Errorf("cosign could not run: %w", err)
		}
	}
	return schema.Evidence{Findings: out, Measured: []schema.Pillar{schema.Device}}, nil
}

func execRun(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).Output()
}
