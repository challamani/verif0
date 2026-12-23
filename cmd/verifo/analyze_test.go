package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func TestAnalyzeCommandGate(t *testing.T) {
	run := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if len(args) == 1 && args[0] == "--version" {
			return []byte("1.189.0"), nil
		}
		return []byte(`{"version":"1.189.0","results":[{"check_id":"ZT-JAVA-002","path":"App.java","start":{"line":2}}],"errors":[],"paths":{"scanned":["App.java"]}}`), nil
	}
	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{t.TempDir()}, 1},
		{[]string{"--fail-on", "none", t.TempDir()}, 0},
		{[]string{"--fail-on", "bad", t.TempDir()}, 2},
		{nil, 2},
	} {
		var out, errw bytes.Buffer
		code := analyze(context.Background(), tc.args, &out, &errw, run)
		if code != tc.want {
			t.Fatalf("%v: exit %d, want %d: %s", tc.args, code, tc.want, errw.String())
		}
		if code != 2 {
			var report struct{ Engine string }
			if err := json.Unmarshal(out.Bytes(), &report); err != nil || report.Engine == "" {
				t.Fatalf("invalid report: %s, %v", out.String(), err)
			}
		}
	}
}

func TestAnalyzeCommandFailure(t *testing.T) {
	run := func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("missing binary") }
	var out, errw bytes.Buffer
	if code := analyze(context.Background(), []string{t.TempDir()}, &out, &errw, run); code != 2 || out.Len() != 0 {
		t.Fatalf("exit %d, output %s, error %s", code, out.String(), errw.String())
	}
}
