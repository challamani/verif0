package env

import (
	"strings"
	"testing"
)

const pathPods = `
kind: Namespace
metadata: {name: apps, labels: {team: app}}
---
kind: Namespace
metadata: {name: kube-system, labels: {team: platform}}
---
kind: Pod
metadata: {name: client, namespace: apps, labels: {app: client}}
spec: {}
---
kind: Pod
metadata: {name: server, namespace: kube-system, labels: {app: server}}
spec: {}
`

func TestNetworkPolicyPath(t *testing.T) {
	tests := []struct {
		name, policies, protocol, ingress, egress string
		port                                      int
	}{
		{"default allow", "", "TCP", "allowed", "allowed", 443},
		{"default deny ingress", `
---
kind: NetworkPolicy
metadata: {name: deny, namespace: kube-system}
spec: {podSelector: {}, policyTypes: [Ingress]}
`, "TCP", "denied", "allowed", 443},
		{"default deny egress", `
---
kind: NetworkPolicy
metadata: {name: deny, namespace: apps}
spec: {podSelector: {}, policyTypes: [Egress]}
`, "TCP", "allowed", "denied", 443},
		{"cross namespace egress allowed", `
---
kind: NetworkPolicy
metadata: {name: allow, namespace: apps}
spec:
  podSelector: {matchLabels: {app: client}}
  policyTypes: [Egress]
  egress:
    - to:
        - namespaceSelector: {matchLabels: {team: platform}}
          podSelector: {matchExpressions: [{key: app, operator: In, values: [server]}]}
      ports: [{port: 443}]
`, "TCP", "allowed", "allowed", 443},
		{"cross namespace allowed", `
---
kind: NetworkPolicy
metadata: {name: allow, namespace: kube-system}
spec:
  podSelector: {matchLabels: {app: server}}
  ingress:
    - from:
        - namespaceSelector: {matchExpressions: [{key: team, operator: In, values: [app]}]}
          podSelector: {matchLabels: {app: client}}
      ports: [{port: 440, endPort: 445}]
`, "TCP", "allowed", "allowed", 443},
		{"pod selector alone is same namespace", `
---
kind: NetworkPolicy
metadata: {name: allow, namespace: kube-system}
spec: {podSelector: {}, ingress: [{from: [{podSelector: {matchLabels: {app: client}}}]}]}
`, "TCP", "denied", "allowed", 443},
		{"wrong protocol", `
---
kind: NetworkPolicy
metadata: {name: allow, namespace: kube-system}
spec: {podSelector: {}, ingress: [{ports: [{protocol: UDP, port: 443}]}]}
`, "TCP", "denied", "allowed", 443},
		{"named port unknown", `
---
kind: NetworkPolicy
metadata: {name: named, namespace: kube-system}
spec: {podSelector: {}, ingress: [{ports: [{port: https}]}]}
`, "TCP", "unknown", "allowed", 443},
		{"ip block unknown", `
---
kind: NetworkPolicy
metadata: {name: cidr, namespace: apps}
spec: {podSelector: {}, policyTypes: [Egress], egress: [{to: [{ipBlock: {cidr: 10.0.0.0/8}}]}]}
`, "TCP", "allowed", "unknown", 443},
		{"additive allow overrides unknown", `
---
kind: NetworkPolicy
metadata: {name: named, namespace: kube-system}
spec: {podSelector: {}, ingress: [{ports: [{port: https}]}]}
---
kind: NetworkPolicy
metadata: {name: allow, namespace: kube-system}
spec: {podSelector: {}, ingress: [{ports: [{port: 443}]}]}
`, "TCP", "allowed", "allowed", 443},
		{"irrelevant named port does not cause unknown", `
---
kind: NetworkPolicy
metadata: {name: named, namespace: kube-system}
spec: {podSelector: {}, ingress: [{from: [{podSelector: {}}], ports: [{port: https}]}]}
`, "TCP", "denied", "allowed", 443},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			docs := Parse([]byte(pathPods+tc.policies), "fixture")
			got, err := NetworkPolicyPath(docs, "apps/client", "kube-system/server", tc.protocol, tc.port)
			if err != nil {
				t.Fatal(err)
			}
			if got.Ingress != tc.ingress || got.Egress != tc.egress {
				t.Fatalf("got ingress %s egress %s, want %s %s", got.Ingress, got.Egress, tc.ingress, tc.egress)
			}
		})
	}
}

func TestNetworkPolicyPathEvidenceAndErrors(t *testing.T) {
	policies := `
---
kind: NetworkPolicy
metadata: {name: z, namespace: apps}
spec: {podSelector: {}, policyTypes: [Egress], egress: [{}]}
---
kind: NetworkPolicy
metadata: {name: a, namespace: apps}
spec: {podSelector: {}, policyTypes: [Egress]}
`
	docs := Parse([]byte(pathPods+policies), "fixture")
	report, err := NetworkPolicyPath(docs, "apps/client", "kube-system/server", "TCP", 443)
	if err != nil || strings.Join(report.EgressPolicies, ",") != "apps/a,apps/z" {
		t.Fatalf("report=%+v err=%v", report, err)
	}

	for _, tc := range []struct {
		source, dest, protocol string
		port                   int
	}{
		{"client", "kube-system/server", "TCP", 443},
		{"apps/missing", "kube-system/server", "TCP", 443},
		{"apps/client", "apps/client", "TCP", 443},
		{"apps/client", "kube-system/server", "ICMP", 443},
		{"apps/client", "kube-system/server", "TCP", 0},
	} {
		if _, err := NetworkPolicyPath(docs, tc.source, tc.dest, tc.protocol, tc.port); err == nil {
			t.Errorf("expected error for %+v", tc)
		}
	}
	host := Parse([]byte(strings.Replace(pathPods, "spec: {}", "spec: {hostNetwork: true}", 1)), "fixture")
	if _, err := NetworkPolicyPath(host, "apps/client", "kube-system/server", "TCP", 443); err == nil {
		t.Fatal("host-network path must be inconclusive")
	}
}

func TestNetworkPolicyPathExamplePolicies(t *testing.T) {
	for _, tc := range []struct {
		fixture, ns, want string
	}{
		{"vulnerable-app", "default", "allowed"},
		{"secure-app", "demo", "denied"},
	} {
		t.Run(tc.fixture, func(t *testing.T) {
			docs, err := Load("../../../examples/" + tc.fixture)
			if err != nil {
				t.Fatal(err)
			}
			extra := `
kind: Pod
metadata: {name: client, namespace: ` + tc.ns + `}
spec: {}
---
kind: Pod
metadata: {name: server, namespace: ` + tc.ns + `}
spec: {}
`
			if tc.ns == "default" {
				extra += "---\nkind: Namespace\nmetadata: {name: default}\n"
			}
			docs = append(docs, Parse([]byte(extra), "fixture")...)
			report, err := NetworkPolicyPath(docs, tc.ns+"/client", tc.ns+"/server", "TCP", 443)
			if err != nil || report.Egress != tc.want || report.Ingress != tc.want {
				t.Fatalf("report=%+v err=%v, want %s", report, err, tc.want)
			}
		})
	}
}
