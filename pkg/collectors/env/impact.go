package env

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

// IdentityImpact reports RBAC bindings and pods associated with one service
// account. Rules are configuration evidence, not proof of effective access.
type IdentityImpact struct {
	ServiceAccount string        `json:"service_account"`
	Pods           []string      `json:"pods"`
	Bindings       []RBACBinding `json:"bindings"`
	Standard       string        `json:"standard"`
	Limitations    []string      `json:"limitations"`
}

type RBACBinding struct {
	Binding         string     `json:"binding"`
	Scope           string     `json:"scope"`
	Role            string     `json:"role"`
	MatchedSubjects []string   `json:"matched_subjects"`
	Rules           []RBACRule `json:"rules"`
}

type RBACRule struct {
	APIGroups       []string `json:"api_groups,omitempty"`
	Resources       []string `json:"resources,omitempty"`
	ResourceNames   []string `json:"resource_names,omitempty"`
	Verbs           []string `json:"verbs,omitempty"`
	NonResourceURLs []string `json:"non_resource_urls,omitempty"`
}

// LiveIdentityDocs collects all namespaces because RoleBindings in other
// namespaces can bind the subject service account.
func LiveIdentityDocs(ctx context.Context, run Runner, kubeContext string) ([]Doc, error) {
	args := []string{"get", "pods,serviceaccounts,roles,clusterroles,rolebindings,clusterrolebindings", "--all-namespaces", "-o", "json"}
	if kubeContext != "" {
		args = append(args, "--context", kubeContext)
	}
	data, err := run(ctx, "kubectl", args...)
	if err != nil {
		return nil, fmt.Errorf("collect identity resources: %w", err)
	}
	docs, err := parseLiveList(data)
	if err != nil {
		return nil, fmt.Errorf("decode identity resources: %w", err)
	}
	return docs, nil
}

// ServiceAccountImpact resolves direct and standard service-account group
// bindings against the roles present in a complete cluster snapshot.
func ServiceAccountImpact(docs []Doc, account string) (IdentityImpact, error) {
	report := IdentityImpact{
		ServiceAccount: account,
		Pods:           []string{},
		Bindings:       []RBACBinding{},
		Standard:       "NIST SP 800-207 Tenet 4 / CIS Kubernetes 5.1",
		Limitations: []string{
			"Potential RBAC grants only; other authorizers, admission, impersonation, escalation and actual access are not evaluated.",
			"Only standard service-account groups are modeled; custom authentication group memberships are not evaluated.",
			"RoleBinding rules are namespace-scoped; not every resource or non-resource rule applies within that scope.",
			"Pods are configured users of the account, not proof of active tokens or verified workload identity.",
			"Resources are collected at different times; aggregated ClusterRole rules reflect the observed controller state.",
			"Istio policies, network reachability, cloud IAM, external identities and transitive privilege paths are not modeled.",
		},
	}
	parts := strings.Split(account, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return report, fmt.Errorf("service account must be namespace/name")
	}
	ns, name := parts[0], parts[1]
	roles := map[string]obj{}
	found := false
	for _, d := range docs {
		kind := str(d.Obj["kind"])
		resourceName := str(get(d.Obj, "metadata", "name"))
		switch kind {
		case "ServiceAccount":
			if namespaceOf(d.Obj) == ns && resourceName == name {
				if found {
					return report, fmt.Errorf("duplicate service account %q", account)
				}
				found = true
			}
		case "Pod":
			if namespaceOf(d.Obj) != ns {
				continue
			}
			sa := str(get(d.Obj, "spec", "serviceAccountName"))
			if sa == "" {
				sa = str(get(d.Obj, "spec", "serviceAccount"))
			}
			if sa == "" {
				sa = "default"
			}
			if sa == name {
				report.Pods = append(report.Pods, ns+"/"+resourceName)
			}
		case "Role", "ClusterRole":
			key := kind + "/" + resourceName
			if kind == "Role" {
				key = kind + "/" + namespaceOf(d.Obj) + "/" + resourceName
			}
			if _, exists := roles[key]; exists {
				return report, fmt.Errorf("duplicate %s", key)
			}
			roles[key] = d.Obj
		}
	}
	if !found {
		return report, fmt.Errorf("service account %q not found", account)
	}
	for _, d := range docs {
		binding := d.Obj
		kind := str(binding["kind"])
		if kind != "RoleBinding" && kind != "ClusterRoleBinding" {
			continue
		}
		subjects := matchingSubjects(binding, kind, ns, name)
		if len(subjects) == 0 {
			continue
		}
		bindingName := str(get(binding, "metadata", "name"))
		scope := "*"
		if kind == "RoleBinding" {
			scope = namespaceOf(binding)
		}
		roleKind, roleName := str(get(binding, "roleRef", "kind")), str(get(binding, "roleRef", "name"))
		if str(get(binding, "roleRef", "apiGroup")) != "rbac.authorization.k8s.io" || roleName == "" ||
			(roleKind != "ClusterRole" && (roleKind != "Role" || kind != "RoleBinding")) {
			return report, fmt.Errorf("binding %s/%s has an invalid roleRef", kind, bindingName)
		}
		roleKey := roleKind + "/" + roleName
		if roleKind == "Role" {
			roleKey = roleKind + "/" + scope + "/" + roleName
		}
		role, exists := roles[roleKey]
		if !exists {
			return report, fmt.Errorf("binding %s/%s references missing %s", kind, bindingName, roleKey)
		}
		entry := RBACBinding{Binding: kind + "/" + bindingName, Scope: scope, Role: roleKey, MatchedSubjects: subjects, Rules: []RBACRule{}}
		if kind == "RoleBinding" {
			entry.Binding = kind + "/" + scope + "/" + bindingName
		}
		for _, raw := range list(role["rules"]) {
			rule := RBACRule{
				APIGroups: ruleStrings(get(raw, "apiGroups")), Resources: ruleStrings(get(raw, "resources")),
				ResourceNames: ruleStrings(get(raw, "resourceNames")), Verbs: ruleStrings(get(raw, "verbs")),
				NonResourceURLs: ruleStrings(get(raw, "nonResourceURLs")),
			}
			entry.Rules = append(entry.Rules, rule)
		}
		report.Bindings = append(report.Bindings, entry)
	}
	sort.Strings(report.Pods)
	sort.Slice(report.Bindings, func(i, j int) bool { return report.Bindings[i].Binding < report.Bindings[j].Binding })
	return report, nil
}

func matchingSubjects(binding obj, kind, ns, name string) []string {
	username := "system:serviceaccount:" + ns + ":" + name
	var matched []string
	for _, subject := range list(binding["subjects"]) {
		subjectName := str(get(subject, "name"))
		switch str(get(subject, "kind")) {
		case "ServiceAccount":
			subjectNS := str(get(subject, "namespace"))
			if subjectNS == "" && kind == "RoleBinding" {
				subjectNS = namespaceOf(binding)
			}
			if subjectNS == ns && subjectName == name {
				matched = append(matched, "ServiceAccount/"+subjectNS+"/"+subjectName)
			}
		case "User":
			if subjectName == username {
				matched = append(matched, "User/"+subjectName)
			}
		case "Group":
			if subjectName == "system:serviceaccounts" || subjectName == "system:serviceaccounts:"+ns || subjectName == "system:authenticated" {
				matched = append(matched, "Group/"+subjectName)
			}
		}
	}
	sort.Strings(matched)
	return matched
}

func ruleStrings(value any) []string {
	var out []string
	for _, item := range list(value) {
		out = append(out, str(item))
	}
	return out
}
