package env

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const impactFixture = `
kind: ServiceAccount
metadata: {name: agent, namespace: apps}
---
kind: Pod
metadata: {name: z, namespace: apps}
spec: {serviceAccountName: agent}
---
kind: Pod
metadata: {name: a, namespace: apps}
spec: {serviceAccountName: agent}
---
kind: Pod
metadata: {name: other, namespace: apps}
spec: {}
---
kind: Role
metadata: {name: reader, namespace: apps}
rules:
  - {apiGroups: [""], resources: [secrets], resourceNames: [one], verbs: [get]}
---
kind: ClusterRole
metadata: {name: view}
rules:
  - {apiGroups: [""], resources: [pods], verbs: [get, list]}
---
kind: RoleBinding
metadata: {name: local, namespace: apps}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: reader}
subjects:
  - {kind: ServiceAccount, name: agent}
---
kind: RoleBinding
metadata: {name: cross, namespace: kube-system}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: view}
subjects:
  - {kind: ServiceAccount, namespace: apps, name: agent}
---
kind: ClusterRoleBinding
metadata: {name: group}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: view}
subjects:
  - {kind: Group, name: "system:serviceaccounts:apps"}
---
kind: ClusterRoleBinding
metadata: {name: user}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: view}
subjects:
  - {kind: User, name: "system:serviceaccount:apps:agent"}
---
kind: ClusterRoleBinding
metadata: {name: unrelated}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: view}
subjects:
  - {kind: Group, name: "system:serviceaccounts:other"}
`

func TestServiceAccountImpactResolvesBindings(t *testing.T) {
	report, err := ServiceAccountImpact(Parse([]byte(impactFixture), "fixture"), "apps/agent")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(report.Pods, ",") != "apps/a,apps/z" || len(report.Bindings) != 4 {
		t.Fatalf("unexpected report: %+v", report)
	}
	want := map[string]string{
		"RoleBinding/apps/local":        "apps",
		"RoleBinding/kube-system/cross": "kube-system",
		"ClusterRoleBinding/group":      "*",
		"ClusterRoleBinding/user":       "*",
	}
	for _, binding := range report.Bindings {
		if binding.Scope != want[binding.Binding] || len(binding.MatchedSubjects) == 0 || len(binding.Rules) != 1 {
			t.Errorf("unexpected binding: %+v", binding)
		}
		if binding.Binding == "RoleBinding/apps/local" && strings.Join(binding.Rules[0].ResourceNames, ",") != "one" {
			t.Errorf("resourceNames missing: %+v", binding)
		}
	}
}

func TestServiceAccountImpactGroupsAndMissingEvidence(t *testing.T) {
	for _, group := range []string{"system:authenticated", "system:serviceaccounts", "system:serviceaccounts:apps"} {
		docs := Parse([]byte(strings.Replace(impactFixture, "system:serviceaccounts:apps", group, 1)), "fixture")
		report, err := ServiceAccountImpact(docs, "apps/agent")
		if err != nil || len(report.Bindings) != 4 {
			t.Errorf("%s: %+v, %v", group, report.Bindings, err)
		}
	}
	for _, tc := range []struct {
		input, account string
	}{
		{impactFixture, "bad"},
		{impactFixture, "apps/missing"},
		{strings.Replace(impactFixture, "kind: Role, name: reader", "kind: Role, name: missing", 1), "apps/agent"},
	} {
		if _, err := ServiceAccountImpact(Parse([]byte(tc.input), "fixture"), tc.account); err == nil {
			t.Errorf("expected error for %q", tc.account)
		}
	}
}

func TestLiveIdentityDocs(t *testing.T) {
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name != "kubectl" || !strings.Contains(strings.Join(args, " "), "--all-namespaces") || !strings.Contains(strings.Join(args, " "), "--context ctx") {
			t.Fatalf("unexpected command %s %v", name, args)
		}

		return []byte(`{"kind":"List","items":[{"kind":"ServiceAccount","metadata":{"name":"agent","namespace":"apps"}}]}`), nil
	}
	docs, err := LiveIdentityDocs(context.Background(), run, "ctx")
	if err != nil || len(docs) != 1 {
		t.Fatalf("docs=%v err=%v", docs, err)
	}
	broken := func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("forbidden") }
	if _, err := LiveIdentityDocs(context.Background(), broken, ""); err == nil {
		t.Fatal("collection failure must be an error")
	}
}

func TestServiceAccountImpactExamples(t *testing.T) {
	for _, tc := range []struct {
		fixture, account, verb string
	}{
		{"vulnerable-app", "default/demo-agent", "*"},
		{"secure-app", "demo/demo-agent", "get"},
	} {
		t.Run(tc.fixture, func(t *testing.T) {
			docs, err := Load("../../../examples/" + tc.fixture)
			if err != nil {
				t.Fatal(err)
			}
			report, err := ServiceAccountImpact(docs, tc.account)
			if err != nil || len(report.Bindings) != 1 || len(report.Bindings[0].Rules) != 1 ||
				strings.Join(report.Bindings[0].Rules[0].Verbs, ",") != tc.verb {
				t.Fatalf("report=%+v err=%v", report, err)
			}
		})
	}
}
