package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/challamani/verif0/pkg/collectors/env"
)

func cmdNetworkPath(ctx context.Context, args []string, out, errw io.Writer) int {
	return networkPath(ctx, args, out, errw, env.ExecRunner)
}

func networkPath(ctx context.Context, args []string, out, errw io.Writer, run env.Runner) int {
	fs := newFlags("network-path", errw)
	source := fs.String("source", "", "source pod as namespace/name")
	destination := fs.String("destination", "", "destination pod as namespace/name")
	port := fs.Int("port", 0, "destination port")
	protocol := fs.String("protocol", "TCP", "TCP, UDP, or SCTP")
	kubeContext := fs.String("context", "", "kubectl context")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *source == "" || *destination == "" || fs.NArg() != 0 || *port < 1 || *port > 65535 {
		return fail(errw, fmt.Errorf("provide --source, --destination, and --port (1-65535)"))
	}
	proto := strings.ToUpper(*protocol)
	if proto != "TCP" && proto != "UDP" && proto != "SCTP" {
		return fail(errw, fmt.Errorf("invalid protocol %q", *protocol))
	}
	docs, err := env.LiveDocs(ctx, run, *kubeContext, "")
	if err != nil {
		return fail(errw, err)
	}
	report, err := env.NetworkPolicyPath(docs, *source, *destination, proto, *port)
	if err != nil {
		return fail(errw, err)
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		return fail(errw, err)
	}
	if report.Ingress == "unknown" || report.Egress == "unknown" {
		return fail(errw, fmt.Errorf("NetworkPolicy evaluation is inconclusive"))
	}
	return 0
}
