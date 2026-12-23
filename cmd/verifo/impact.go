package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/challamani/verif0/pkg/collectors/env"
)

func cmdIdentityImpact(ctx context.Context, args []string, out, errw io.Writer) int {
	return identityImpact(ctx, args, out, errw, env.ExecRunner)
}

func identityImpact(ctx context.Context, args []string, out, errw io.Writer, run env.Runner) int {
	fs := newFlags("identity-impact", errw)
	account := fs.String("service-account", "", "Kubernetes service account as namespace/name")
	kubeContext := fs.String("context", "", "kubectl context")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	parts := strings.Split(*account, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" || fs.NArg() != 0 {
		return fail(errw, fmt.Errorf("provide --service-account namespace/name"))
	}
	docs, err := env.LiveIdentityDocs(ctx, run, *kubeContext)
	if err != nil {
		return fail(errw, err)
	}
	report, err := env.ServiceAccountImpact(docs, *account)
	if err != nil {
		return fail(errw, err)
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		return fail(errw, err)
	}
	return 0
}
