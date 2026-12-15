package env

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func scanYAML(t *testing.T, yaml string) map[string]int {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "m.yaml"), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	ev, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]int{}
	for _, f := range ev.Findings {
		ids[f.ID]++
	}
	return ids
}

// pod wraps a container spec fragment in an otherwise-hardened Pod and a default-deny policy.
func pod(extraPodSpec, container string) string {
	return `
kind: Pod
metadata: {name: p}
spec:
  automountServiceAccountToken: false
  securityContext: {seccompProfile: {type: RuntimeDefault}}
` + extraPodSpec + `
  containers:
    - name: c
      image: "app:1"
      resources: {limits: {cpu: 1}}
      securityContext: {runAsNonRoot: true, readOnlyRootFilesystem: true, allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}` + container + `}
---
kind: NetworkPolicy
metadata: {name: deny}
spec: {podSelector: {}, policyTypes: [Ingress]}
`
}

func TestHardenedPodIsClean(t *testing.T) {
	if ids := scanYAML(t, pod("", "")); len(ids) != 0 {
		t.Fatalf("expected no findings, got %v", ids)
	}
}

func TestEachWorkloadCheck(t *testing.T) {
	tests := []struct {
		name, pod, container, want string
	}{
		{"privileged", "", ", privileged: true", "ZT-ENV-001"},
		{"root uid", "", ", runAsUser: 0", "ZT-ENV-002"},
		{"hostNetwork", "  hostNetwork: true", "", "ZT-ENV-003"},
		{"hostPID", "  hostPID: true", "", "ZT-ENV-010"},
		{"docker socket", "  volumes: [{name: s, hostPath: {path: /var/run/docker.sock}}]", "", "ZT-ENV-011"},
		{"hostPath under /etc", "  volumes: [{name: s, hostPath: {path: /etc/kubernetes}}]", "", "ZT-ENV-011"},
		{"SYS_ADMIN", "", "", "ZT-ENV-012"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			y := pod(tc.pod, tc.container)
			if tc.want == "ZT-ENV-012" {
				y = strings.Replace(y, "drop: [ALL]", "drop: [ALL], add: [SYS_ADMIN]", 1)
			}
			ids := scanYAML(t, y)
			if ids[tc.want] == 0 {
				t.Fatalf("want %s, got %v", tc.want, ids)
			}
		})
	}
}

func TestWeakDefaults(t *testing.T) {
	ids := scanYAML(t, `
kind: Deployment
metadata: {name: bad}
spec:
  template:
    spec:
      containers:
        - name: app
          image: example/app:latest
          env:
            - {name: DB_PASSWORD, value: hunter2}
            - {name: API_TOKEN, valueFrom: {secretKeyRef: {name: s, key: k}}}
`)
	for _, id := range []string{"ZT-ENV-002", "ZT-ENV-004", "ZT-ENV-006", "ZT-ENV-008", "ZT-ENV-009", "ZT-ENV-013", "ZT-ENV-014", "ZT-ENV-015", "ZT-ENV-016"} {
		if ids[id] == 0 {
			t.Errorf("missing %s in %v", id, ids)
		}
	}
	if ids["ZT-ENV-017"] != 1 {
		t.Errorf("only the literal secret must be flagged, got %d", ids["ZT-ENV-017"])
	}
}

func TestPodLevelSettingsAreHonoured(t *testing.T) {
	ids := scanYAML(t, `
kind: Pod
metadata: {name: p}
spec:
  automountServiceAccountToken: false
  securityContext: {runAsNonRoot: true, seccompProfile: {type: RuntimeDefault}}
  containers:
    - {name: c, image: "app@sha256:abc", resources: {limits: {cpu: 1}}, securityContext: {readOnlyRootFilesystem: true, allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}}
---
kind: NetworkPolicy
metadata: {name: d}
spec: {podSelector: {}, policyTypes: [Ingress]}
`)
	if len(ids) != 0 {
		t.Fatalf("%v", ids)
	}
}

func TestCronJobAndInitContainers(t *testing.T) {
	ids := scanYAML(t, `
kind: CronJob
metadata: {name: j}
spec:
  jobTemplate:
    spec:
      template:
        spec:
          initContainers:
            - {name: i, image: "app:1", securityContext: {privileged: true}}
          containers:
            - {name: c, image: "app:1"}
`)
	if ids["ZT-ENV-001"] != 1 {
		t.Fatalf("privileged init container must be flagged: %v", ids)
	}
}

func TestImagePinning(t *testing.T) {
	for img, wantFlag := range map[string]bool{"nginx": true, "nginx:latest": true, "nginx:1.25": false, "reg:5000/app": true, "reg:5000/app:2": false, "app@sha256:abc": false} {
		ids := scanYAML(t, "kind: Pod\nmetadata: {name: p}\nspec:\n  containers:\n    - {name: c, image: \""+img+"\"}\n")
		if (ids["ZT-ENV-008"] > 0) != wantFlag {
			t.Errorf("image %q flagged=%v want %v", img, ids["ZT-ENV-008"] > 0, wantFlag)
		}
	}
}

func TestRBAC(t *testing.T) {
	if ids := scanYAML(t, "kind: ClusterRole\nmetadata: {name: admin}\nrules:\n  - {resources: [\"*\"], verbs: [get]}\n"); ids["ZT-ENV-005"] != 1 {
		t.Fatalf("wildcard: %v", ids)
	}
	if ids := scanYAML(t, "kind: Role\nmetadata: {name: r}\nrules:\n  - {resources: [pods], verbs: [get, list]}\n"); ids["ZT-ENV-005"] != 0 {
		t.Fatalf("false positive: %v", ids)
	}
	anon := scanYAML(t, "kind: ClusterRoleBinding\nmetadata: {name: b}\nroleRef: {name: view}\nsubjects:\n  - {kind: User, name: \"system:anonymous\"}\n")
	if anon["ZT-ENV-021"] != 1 {
		t.Fatalf("anonymous binding: %v", anon)
	}
	admin := scanYAML(t, "kind: ClusterRoleBinding\nmetadata: {name: devs}\nroleRef: {name: cluster-admin}\nsubjects:\n  - {kind: Group, name: devs}\n")
	if admin["ZT-ENV-022"] != 1 {
		t.Fatalf("cluster-admin binding: %v", admin)
	}
	sys := scanYAML(t, "kind: ClusterRoleBinding\nmetadata: {name: \"system:masters\"}\nroleRef: {name: cluster-admin}\nsubjects:\n  - {kind: Group, name: \"system:masters\"}\n")
	if len(sys) != 0 {
		t.Fatalf("system bindings are expected: %v", sys)
	}
}

func TestNetworkPolicyMustBeDefaultDeny(t *testing.T) {
	allowAll := pod("", "")
	allowAll = strings.Replace(allowAll, "policyTypes: [Ingress]}", "policyTypes: [Ingress], ingress: [{}]}", 1)
	if ids := scanYAML(t, allowAll); ids["ZT-ENV-006"] != 1 {
		t.Fatalf("allow-all must not satisfy default-deny: %v", ids)
	}
}

func TestDefaultDenyIsNamespaceScoped(t *testing.T) {
	docs := Parse([]byte(`
kind: Pod
metadata: {name: a, namespace: protected}
spec: {}
---
kind: Pod
metadata: {name: b, namespace: exposed}
spec: {}
---
kind: Pod
metadata: {name: dns, namespace: kube-system}
spec: {}
---
kind: Pod
metadata: {name: c}
spec: {}
---
kind: NetworkPolicy
metadata: {name: deny, namespace: protected}
spec: {podSelector: {}}
---
kind: NetworkPolicy
metadata: {name: deny}
spec: {podSelector: {}, policyTypes: [Ingress]}
`), "fixture")
	ev := Audit(docs, true)
	missing := map[string]bool{}
	for _, f := range ev.Findings {
		if f.ID == "ZT-ENV-006" {
			missing[f.Evidence] = true
		}
	}
	if len(missing) != 2 || !missing["namespace: exposed"] || !missing["namespace: kube-system"] {
		t.Fatalf("unexpected missing policies: %v", missing)
	}
}

func TestDefaultDenyPolicySemantics(t *testing.T) {
	tests := []struct {
		name, spec string
		want       bool
	}{
		{"default ingress type", "{podSelector: {}}", true},
		{"explicit ingress", "{podSelector: {}, policyTypes: [Ingress]}", true},
		{"egress only", "{podSelector: {}, policyTypes: [Egress]}", false},
		{"allow ingress", "{podSelector: {}, ingress: [{}]}", false},
		{"selected pods", "{podSelector: {matchLabels: {app: web}}}", false},
		{"missing selector", "{policyTypes: [Ingress]}", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			docs := Parse([]byte("kind: NetworkPolicy\nspec: "+tc.spec+"\n"), "fixture")
			if got := isDefaultDeny(docs[0].Obj); got != tc.want {
				t.Fatalf("isDefaultDeny = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestNetworkPolicyUnrestrictedPeers(t *testing.T) {
	tests := []struct {
		name, spec, want string
	}{
		{"ingress any peer", "{podSelector: {}, ingress: [{ports: [{port: 443}]}]}", "ZT-ENV-031"},
		{"egress any peer", "{podSelector: {}, egress: [{to: []}]}", "ZT-ENV-032"},
		{"restricted ingress", "{podSelector: {}, ingress: [{from: [{namespaceSelector: {}}]}]}", ""},
		{"restricted egress", "{podSelector: {}, egress: [{to: [{ipBlock: {cidr: 10.0.0.0/8}}]}]}", ""},
		{"deny all", "{podSelector: {}, policyTypes: [Ingress, Egress]}", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			docs := Parse([]byte("kind: NetworkPolicy\nmetadata: {name: p}\nspec: "+tc.spec+"\n"), "fixture")
			findings := auditNetworkPolicy(docs[0].Obj, "fixture")
			if tc.want == "" && len(findings) != 0 {
				t.Fatalf("unexpected findings: %+v", findings)
			}
			if tc.want != "" && (len(findings) != 1 || findings[0].ID != tc.want) {
				t.Fatalf("want %s, got %+v", tc.want, findings)
			}
		})
	}
}

func TestDefaultServiceAccountWithPodAutomount(t *testing.T) {
	tests := []struct {
		name, spec string
		want       bool
	}{
		{"implicit default", "{}", true},
		{"explicit default", "{serviceAccountName: default}", true},
		{"named identity", "{serviceAccountName: app}", false},
		{"legacy named identity", "{serviceAccount: app}", false},
		{"automount disabled", "{automountServiceAccountToken: false}", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ids := scanYAML(t, "kind: Pod\nmetadata: {name: p}\nspec: "+tc.spec+"\n")
			if got := ids["ZT-ENV-033"] > 0; got != tc.want {
				t.Fatalf("default ServiceAccount finding = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestIngressTLSAndNamespacePSA(t *testing.T) {
	if ids := scanYAML(t, "kind: Ingress\nmetadata: {name: i}\nspec: {rules: []}\n"); ids["ZT-ENV-019"] != 1 {
		t.Fatalf("%v", ids)
	}
	if ids := scanYAML(t, "kind: Ingress\nmetadata: {name: i}\nspec: {tls: [{secretName: s}]}\n"); ids["ZT-ENV-019"] != 0 {
		t.Fatalf("%v", ids)
	}
	if ids := scanYAML(t, "kind: Namespace\nmetadata: {name: apps}\n"); ids["ZT-ENV-020"] != 1 {
		t.Fatalf("%v", ids)
	}
	if ids := scanYAML(t, "kind: Namespace\nmetadata: {name: apps, labels: {pod-security.kubernetes.io/enforce: restricted}}\n"); ids["ZT-ENV-020"] != 0 {
		t.Fatalf("%v", ids)
	}
}

func TestMeshPermissiveMTLS(t *testing.T) {
	for mode, want := range map[string]int{"PERMISSIVE": 1, "DISABLE": 1, "STRICT": 0} {
		ids := scanYAML(t, "kind: PeerAuthentication\nmetadata: {name: default}\nspec:\n  mtls: {mode: "+mode+"}\n")
		if ids["ZT-ENV-007"] != want {
			t.Errorf("%s: %v", mode, ids)
		}
	}
}

func TestInvalidYAMLIsSkipped(t *testing.T) {
	if ids := scanYAML(t, "{{ .Values.x }}: [\n"); len(ids) != 0 {
		t.Fatalf("%v", ids)
	}
}

func TestImagesExtraction(t *testing.T) {
	docs := Parse([]byte(`
kind: Deployment
metadata: {name: d}
spec: {template: {spec: {initContainers: [{name: i, image: "a:1"}], containers: [{name: c, image: "b:2"}, {name: d, image: "a:1"}]}}}
`), "f")
	got := Images(docs)
	if len(got) != 2 || got[0] != "a:1" || got[1] != "b:2" {
		t.Fatalf("%v", got)
	}
}

// kubectlJSON is a recorded `kubectl get ... -o json` List with a bad workload and no sensor.
const kubectlJSON = `{"apiVersion":"v1","kind":"List","items":[
 {"kind":"Pod","metadata":{"name":"web","namespace":"prod"},"spec":{"containers":[{"name":"c","image":"web:latest","securityContext":{"privileged":true}}]}},
 {"kind":"Pod","metadata":{"name":"coredns","namespace":"kube-system"},"spec":{"containers":[{"name":"c","image":"coredns:1","securityContext":{"privileged":true}}]}}
]}`

func TestClusterAuditUsesLiveState(t *testing.T) {
	run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name != "kubectl" {
			t.Fatalf("unexpected command %s %v", name, args)
		}
		if args[0] == "api-resources" {
			return []byte(""), nil
		}
		return []byte(kubectlJSON), nil
	}
	ev, docs, err := Cluster(context.Background(), run, "prod-ctx", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(docs) != 2 {
		t.Fatalf("docs=%d", len(docs))
	}
	ids := map[string]int{}
	for _, f := range ev.Findings {
		ids[f.ID]++
	}
	if ids["ZT-ENV-001"] != 1 {
		t.Errorf("kube-system workloads must be skipped; privileged count=%d", ids["ZT-ENV-001"])
	}
	if ids["ZT-ENV-030"] != 1 {
		t.Errorf("missing runtime sensor must be flagged: %v", ids)
	}
	vis := false
	for _, p := range ev.Measured {
		vis = vis || p == "Visibility"
	}
	if !vis {
		t.Error("cluster mode must measure Visibility")
	}
}

func TestClusterSensorPresent(t *testing.T) {
	run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if args[0] == "api-resources" {
			return nil, nil
		}
		return []byte(`{"kind":"List","items":[{"kind":"DaemonSet","metadata":{"name":"falco","namespace":"falco"},"spec":{"template":{"spec":{"containers":[{"name":"f","image":"falcosecurity/falco:0.38"}]}}}}]}`), nil
	}
	ev, _, err := Cluster(context.Background(), run, "", "falco")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range ev.Findings {
		if f.ID == "ZT-ENV-030" {
			t.Fatal("sensor present; must not flag")
		}
	}
}

func TestLiveDocsIstioDiscoveryAndCollection(t *testing.T) {
	tests := []struct {
		name, discovery, mesh string
		discoveryErr, meshErr error
		wantErr, wantMesh     bool
	}{
		{name: "not installed"},
		{name: "installed", discovery: "peerauthentications.security.istio.io\n", mesh: `{"kind":"PeerAuthenticationList","items":[{"kind":"PeerAuthentication","metadata":{"name":"default"}}]}`, wantMesh: true},
		{name: "typed list without item kind", discovery: "peerauthentications.security.istio.io", mesh: `{"kind":"PeerAuthenticationList","items":[{"metadata":{"name":"default"}}]}`, wantMesh: true},
		{name: "empty installed list", discovery: "peerauthentications.security.istio.io", mesh: `{"kind":"PeerAuthenticationList","items":[]}`},
		{name: "discovery forbidden", discoveryErr: errors.New("forbidden"), wantErr: true},
		{name: "collection forbidden", discovery: "peerauthentications.security.istio.io", meshErr: errors.New("forbidden"), wantErr: true},
		{name: "malformed collection", discovery: "peerauthentications.security.istio.io", mesh: `{"kind":"List","items":[{}]}`, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			run := func(_ context.Context, _ string, args ...string) ([]byte, error) {
				if args[0] == "api-resources" {
					if !strings.Contains(strings.Join(args, " "), "--context ctx") {
						t.Error("discovery must use the requested context")
					}
					return []byte(tc.discovery), tc.discoveryErr
				}
				if strings.Contains(args[1], "peerauthentications") {
					return []byte(tc.mesh), tc.meshErr
				}
				return []byte(kubectlJSON), nil
			}
			docs, err := LiveDocs(context.Background(), run, "ctx", "")
			if (err != nil) != tc.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, tc.wantErr)
			}
			if err == nil && (len(docs) == 3) != tc.wantMesh {
				t.Fatalf("documents = %d, wantMesh %v", len(docs), tc.wantMesh)
			}
			if err == nil && tc.wantMesh && str(docs[2].Obj["kind"]) != "PeerAuthentication" {
				t.Fatal("expected PeerAuthentication kind on discovered object")
			}
		})
	}
}

func TestLiveDocsRejectsIncompleteLists(t *testing.T) {
	for _, data := range []string{
		`{"kind":"List","items":[{"kind":"Pod"},`,
		`{"kind":"List"}`,
		`{"kind":"Pod","items":[]}`,
		`{"kind":"List","items":[null]}`,
		`{"kind":"List","items":[{"metadata":{"name":"missing-kind"}}]}`,
	} {
		run := func(context.Context, string, ...string) ([]byte, error) { return []byte(data), nil }
		if _, err := LiveDocs(context.Background(), run, "", ""); err == nil {
			t.Errorf("expected error for %q", data)
		}
	}
}

func TestScopedClusterDoesNotClaimClusterVisibility(t *testing.T) {
	run := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if args[0] == "api-resources" {
			return nil, nil
		}
		return []byte(kubectlJSON), nil
	}
	ev, _, err := Cluster(context.Background(), run, "", "prod")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range ev.Measured {
		if p == "Visibility" {
			t.Fatal("namespace scope must not measure cluster-wide visibility")
		}
	}
	for _, f := range ev.Findings {
		if f.ID == "ZT-ENV-030" {
			t.Fatal("cannot infer absence of cluster sensor from one namespace")
		}
	}
}

func TestClusterKubectlFailureIsError(t *testing.T) {
	run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return nil, errors.New("no kubeconfig")
	}
	if _, _, err := Cluster(context.Background(), run, "", ""); err == nil {
		t.Fatal("kubectl failure must not look like a clean cluster")
	}
	empty := func(ctx context.Context, name string, args ...string) ([]byte, error) { return []byte(""), nil }
	if _, _, err := Cluster(context.Background(), empty, "", ""); err == nil {
		t.Fatal("empty response must be an error")
	}
}

func TestFixtures(t *testing.T) {
	bad, _ := Scan("../../../examples/vulnerable-app")
	if len(bad.Findings) < 8 {
		t.Fatalf("vulnerable-app: %d findings", len(bad.Findings))
	}
	for _, id := range []string{"ZT-ENV-006", "ZT-ENV-031", "ZT-ENV-032", "ZT-ENV-033"} {
		found := false
		for _, f := range bad.Findings {
			found = found || f.ID == id
		}
		if !found {
			t.Errorf("vulnerable-app must trigger %s", id)
		}
	}
	good, _ := Scan("../../../examples/secure-app")
	if len(good.Findings) != 0 {
		t.Fatalf("secure-app must be clean: %+v", good.Findings)
	}
}

func TestClusterIgnoresBuiltInRBACAndScopesNamespace(t *testing.T) {
	run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if args[0] == "api-resources" {
			return nil, nil
		}
		return []byte(`{"kind":"List","items":[
 {"kind":"ClusterRole","metadata":{"name":"cluster-admin","labels":{"kubernetes.io/bootstrapping":"rbac-defaults"}},"rules":[{"resources":["*"],"verbs":["*"]}]},
 {"kind":"ClusterRoleBinding","metadata":{"name":"system:public-info-viewer"},"roleRef":{"name":"system:public-info-viewer"},"subjects":[{"kind":"Group","name":"system:unauthenticated"}]},
 {"kind":"ClusterRoleBinding","metadata":{"name":"kubeadm:cluster-admins"},"roleRef":{"name":"cluster-admin"},"subjects":[{"kind":"Group","name":"kubeadm:cluster-admins"}]},
 {"kind":"ClusterRoleBinding","metadata":{"name":"mine"},"roleRef":{"name":"cluster-admin"},"subjects":[{"kind":"User","name":"bob"}]},
 {"kind":"Namespace","metadata":{"name":"other"}},
 {"kind":"Namespace","metadata":{"name":"mine","labels":{"pod-security.kubernetes.io/enforce":"restricted"}}}
]}`), nil
	}
	ev, _, err := Cluster(context.Background(), run, "", "")
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]int{}
	for _, f := range ev.Findings {
		ids[f.ID]++
	}
	if ids["ZT-ENV-021"] != 0 || ids["ZT-ENV-005"] != 0 || ids["ZT-ENV-022"] != 1 {
		t.Fatalf("only the user-created cluster-admin binding may be flagged: %v", ids)
	}
	ev, _, _ = Cluster(context.Background(), run, "", "mine")
	for _, f := range ev.Findings {
		if f.ID != "ZT-ENV-030" {
			t.Fatalf("namespace scope must exclude cluster-scoped objects: %+v", f)
		}
	}
}
