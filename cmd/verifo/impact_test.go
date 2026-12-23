package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestIdentityImpactCommand(t *testing.T) {
	run := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if !strings.Contains(strings.Join(args, " "), "--all-namespaces") {
			t.Fatalf("missing cluster-wide scope: %v", args)
		}
		return []byte(`{"kind":"List","items":[
			{"kind":"ServiceAccount","metadata":{"name":"app","namespace":"prod"}},
			{"kind":"Pod","metadata":{"name":"api","namespace":"prod"},"spec":{"serviceAccountName":"app"}},
			{"kind":"ClusterRole","metadata":{"name":"read"},"rules":[{"verbs":["get"],"resources":["pods"]}]},
			{"kind":"RoleBinding","metadata":{"name":"read","namespace":"other"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"read"},"subjects":[{"kind":"ServiceAccount","name":"app","namespace":"prod"}]}
		]}`), nil
	}
	var out, errw bytes.Buffer
	if code := identityImpact(context.Background(), []string{"--service-account", "prod/app"}, &out, &errw, run); code != 0 {
		t.Fatalf("exit %d: %s", code, errw.String())
	}
	var report struct {
		Pods     []string `json:"pods"`
		Bindings []struct {
			Scope string `json:"scope"`
		} `json:"bindings"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Pods) != 1 || report.Pods[0] != "prod/api" || len(report.Bindings) != 1 || report.Bindings[0].Scope != "other" {
		t.Fatalf("unexpected report: %+v", report)
	}
}

func TestIdentityImpactCommandFailures(t *testing.T) {
	failed := func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("forbidden") }
	for _, args := range [][]string{{}, {"--service-account", "app"}, {"--service-account", "prod/app"}} {
		var out, errw bytes.Buffer
		if code := identityImpact(context.Background(), args, &out, &errw, failed); code != 2 || out.Len() != 0 || errw.Len() == 0 {
			t.Errorf("%v: exit=%d output=%q error=%q", args, code, out.String(), errw.String())
		}
	}
}
