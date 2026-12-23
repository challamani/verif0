package main

import (
	"bytes"
	"encoding/json"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestBuiltCLI(t *testing.T) {
	name := "verifo"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	binary := filepath.Join(t.TempDir(), name)
	if output, err := osexec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v\n%s", err, output)
	}

	run := func(args ...string) (int, string, string) {
		t.Helper()
		cmd := osexec.Command(binary, args...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		if err == nil {
			return 0, stdout.String(), stderr.String()
		}
		if exit, ok := err.(*osexec.ExitError); ok {
			return exit.ExitCode(), stdout.String(), stderr.String()
		}
		t.Fatalf("run CLI: %v", err)
		return -1, "", ""
	}

	for _, args := range [][]string{{"version"}, {"--version"}} {
		code, out, stderr := run(args...)
		if code != 0 || out != "verifo dev\n" || stderr != "" {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, out, stderr)
		}
	}
	code, out, stderr := run("--help")
	if code != 0 || !strings.Contains(out, "verifo scan") || strings.Contains(out, "zt-verify") || stderr != "" {
		t.Errorf("help: exit %d, stdout %q, stderr %q", code, out, stderr)
	}

	code, out, stderr = run("scan", "--format", "sarif", "../../examples/vulnerable-app")
	var report struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Name string `json:"name"`
				} `json:"driver"`
			} `json:"tool"`
			Results []json.RawMessage `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("decode SARIF: %v\n%s", err, out)
	}
	if code != 1 || len(report.Runs) != 1 || report.Runs[0].Tool.Driver.Name != "verifo" || len(report.Runs[0].Results) == 0 || !strings.Contains(stderr, "gate failed") {
		t.Errorf("vulnerable scan: exit %d, report %+v, stderr %q", code, report, stderr)
	}

	code, out, stderr = run("scan", "--format", "json", "../../examples/secure-app")
	var clean struct {
		Score    int               `json:"score"`
		Findings []json.RawMessage `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &clean); err != nil {
		t.Fatalf("decode JSON: %v\n%s", err, out)
	}
	if code != 0 || clean.Score != 100 || clean.Findings == nil || len(clean.Findings) != 0 || stderr != "" {
		t.Errorf("secure scan: exit %d, report %+v, stderr %q", code, clean, stderr)
	}

	code, _, stderr = run("scan", filepath.Join(t.TempDir(), "missing"))
	if code != 2 || !strings.Contains(stderr, "error:") {
		t.Errorf("missing path: exit %d, stderr %q", code, stderr)
	}
}
