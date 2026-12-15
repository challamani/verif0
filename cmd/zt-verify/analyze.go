package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/challamani/verif0/pkg/collectors/env"
	"github.com/challamani/verif0/pkg/collectors/semgrep"
	"github.com/challamani/verif0/pkg/schema"
)

func cmdAnalyze(ctx context.Context, args []string, out, errw io.Writer) int {
	return analyze(ctx, args, out, errw, semgrep.Runner(env.ExecRunner))
}

func analyze(ctx context.Context, args []string, out, errw io.Writer, run semgrep.Runner) int {
	fs := newFlags("analyze", errw)
	failOn := fs.String("fail-on", "high", "exit 1 for findings at/above: info|low|medium|high|critical|none")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		return fail(errw, fmt.Errorf("provide one scan target"))
	}
	var threshold schema.Severity
	if !strings.EqualFold(*failOn, "none") {
		var ok bool
		threshold, ok = schema.ParseSeverity(*failOn)
		if !ok {
			return fail(errw, fmt.Errorf("invalid --fail-on %q", *failOn))
		}
	}
	report, err := semgrep.Analyze(ctx, run, fs.Arg(0))
	if err != nil {
		return fail(errw, err)
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		return fail(errw, err)
	}
	if highest, found := schema.Highest(report.Findings); found && !strings.EqualFold(*failOn, "none") && highest >= threshold {
		fmt.Fprintf(errw, "gate failed: %s finding(s) present (--fail-on %s)\n", highest, *failOn)
		return 1
	}
	return 0
}
