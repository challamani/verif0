// Package env audits Kubernetes / Istio resources (from manifests or a live
// cluster) against CIS Kubernetes, the NSA/CISA Kubernetes Hardening Guide and
// NIST SP 800-207 (workload hardening, microsegmentation, least privilege).
package env

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/challamani/verif0/pkg/schema"
)

type obj = map[string]any

// Doc is one parsed Kubernetes resource.
type Doc struct {
	Obj  obj
	File string
}

func get(o any, keys ...string) any {
	for _, k := range keys {
		m, ok := o.(obj)
		if !ok {
			return nil
		}
		o = m[k]
	}
	return o
}

func list(o any) []any { l, _ := o.([]any); return l }

func str(o any) string { s, _ := o.(string); return s }

// Parse decodes a multi-document YAML/JSON stream, expanding `kind: List`.
// Unparseable input (e.g. Helm templates) yields the documents read so far.
func Parse(data []byte, file string) []Doc {
	var docs []Doc
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var o obj
		if err := dec.Decode(&o); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return docs
		}
		if o == nil {
			continue
		}
		if strings.HasSuffix(str(o["kind"]), "List") {
			for _, it := range list(o["items"]) {
				if m, ok := it.(obj); ok {
					docs = append(docs, Doc{m, file})
				}
			}
			continue
		}
		docs = append(docs, Doc{o, file})
	}
	return docs
}

// Load parses every *.yaml/*.yml under root.
func Load(root string) ([]Doc, error) {
	var docs []Doc
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if (d.Name() == ".git" || d.Name() == "node_modules") && p != root {
				return filepath.SkipDir
			}
			return nil
		}
		if ext := filepath.Ext(p); ext != ".yaml" && ext != ".yml" {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		docs = append(docs, Parse(data, p)...)
		return nil
	})
	return docs, err
}

// Scan audits manifests under root.
func Scan(root string) (schema.Evidence, error) {
	docs, err := Load(root)
	if err != nil {
		return schema.Evidence{}, err
	}
	return Audit(docs, false), nil
}

var workloadKinds = map[string]bool{"Pod": true, "Deployment": true, "StatefulSet": true, "DaemonSet": true, "ReplicaSet": true, "Job": true, "CronJob": true}

var sensorImages = regexp.MustCompile(`(?i)falco|tetragon|tracee|sysdig|kubearmor`)

// Audit evaluates resources. With cluster=true the docs are the complete live
// state, which enables absence checks (runtime sensor) and skips workload
// hardening checks in kube-* namespaces.
func Audit(docs []Doc, cluster bool) schema.Evidence {
	return audit(docs, cluster, cluster)
}

func audit(docs []Doc, cluster, clusterVisibility bool) schema.Evidence {
	ev := schema.Evidence{Measured: []schema.Pillar{schema.Traffic, schema.Entitlements, schema.Device}}
	defaultDeny, firstWorkload := map[string]bool{}, map[string]string{}
	var workloadNamespaces []string
	sensor := false
	for _, d := range docs {
		kind := str(d.Obj["kind"])
		name := str(get(d.Obj, "metadata", "name"))
		ns := str(get(d.Obj, "metadata", "namespace"))
		loc := fmt.Sprintf("%s (%s/%s)", d.File, kind, name)
		if ns != "" {
			loc = fmt.Sprintf("%s (%s/%s/%s)", d.File, kind, ns, name)
		}
		system := cluster && strings.HasPrefix(ns, "kube-")
		if cluster && (kind == "Role" || kind == "ClusterRole" || kind == "RoleBinding" || kind == "ClusterRoleBinding") && isBootstrapRBAC(d.Obj, name) {
			continue
		}
		switch {
		case workloadKinds[kind]:
			policyNS := namespaceOf(d.Obj)
			if _, seen := firstWorkload[policyNS]; !seen {
				firstWorkload[policyNS] = loc
				workloadNamespaces = append(workloadNamespaces, policyNS)
			}
			for _, img := range containerImages(kind, d.Obj) {
				if sensorImages.MatchString(img) {
					sensor = true
				}
			}
			if system {
				continue
			}
			ev.Findings = append(ev.Findings, auditWorkload(kind, d.Obj, loc)...)
		case kind == "Role" || kind == "ClusterRole":
			if !system && !strings.HasPrefix(name, "system:") {
				ev.Findings = append(ev.Findings, auditRBAC(d.Obj, loc)...)
			}
		case kind == "RoleBinding" || kind == "ClusterRoleBinding":
			ev.Findings = append(ev.Findings, auditBinding(d.Obj, loc)...)
		case kind == "NetworkPolicy":
			if isDefaultDeny(d.Obj) {
				defaultDeny[namespaceOf(d.Obj)] = true
			}
			ev.Findings = append(ev.Findings, auditNetworkPolicy(d.Obj, loc)...)
		case kind == "Ingress":
			if len(list(get(d.Obj, "spec", "tls"))) == 0 {
				ev.Findings = append(ev.Findings, schema.Finding{ID: "ZT-ENV-019", Title: "Ingress has no TLS configuration", Severity: schema.High, Pillar: schema.Traffic,
					Standard: "NIST SP 800-207 Tenet 2 / OWASP A04:2025", CWE: "CWE-319", Location: loc, Cap: 39})
			}
		case kind == "Namespace":
			lvl := str(get(d.Obj, "metadata", "labels", "pod-security.kubernetes.io/enforce"))
			if lvl != "baseline" && lvl != "restricted" && !strings.HasPrefix(name, "kube-") {
				ev.Findings = append(ev.Findings, schema.Finding{ID: "ZT-ENV-020", Title: "Namespace does not enforce Pod Security Standards (baseline/restricted)", Severity: schema.Medium, Pillar: schema.Device,
					Standard: "CIS Kubernetes 5.2 / Pod Security Admission", CWE: "CWE-250", Location: loc})
			}
		case kind == "PeerAuthentication":
			if mode := str(get(d.Obj, "spec", "mtls", "mode")); mode == "PERMISSIVE" || mode == "DISABLE" {
				ev.Findings = append(ev.Findings, schema.Finding{ID: "ZT-ENV-007", Title: "Service mesh mTLS is " + mode + " (not STRICT)",
					Severity: schema.High, Pillar: schema.Traffic, Standard: "NIST SP 800-207 Tenet 2 / Istio PeerAuthentication", CWE: "CWE-319", Location: loc, Cap: 69})
			}
		}
	}
	for _, ns := range workloadNamespaces {
		if !defaultDeny[ns] {
			ev.Findings = append(ev.Findings, schema.Finding{ID: "ZT-ENV-006", Title: "No namespace-wide default-deny ingress NetworkPolicy found",
				Severity: schema.Medium, Pillar: schema.Traffic, Standard: "NIST SP 800-207 §3.1 / CIS Kubernetes 5.3.2", CWE: "CWE-668",
				Location: firstWorkload[ns], Evidence: "namespace: " + ns, Cap: 69})
		}
	}
	if clusterVisibility {
		ev.Measured = append(ev.Measured, schema.Visibility)
		if !sensor {
			ev.Findings = append(ev.Findings, schema.Finding{ID: "ZT-ENV-030", Title: "No runtime threat-detection sensor (Falco/Tetragon/Tracee) running",
				Severity: schema.Medium, Pillar: schema.Visibility, Standard: "NIST SP 800-207 Tenet 7 / CISA ZTMM Visibility & Analytics", CWE: "CWE-778", Location: "cluster"})
		}
	}
	return ev
}

func namespaceOf(o obj) string {
	if ns := str(get(o, "metadata", "namespace")); ns != "" {
		return ns
	}
	return "default"
}

func isDefaultDeny(np obj) bool {
	sel, ok := get(np, "spec", "podSelector").(obj)
	if !ok || len(sel) != 0 {
		return false
	}
	types := list(get(np, "spec", "policyTypes"))
	if len(types) == 0 {
		return len(list(get(np, "spec", "ingress"))) == 0
	}
	for _, t := range types {
		if str(t) == "Ingress" {
			// an empty ingress rule list means "deny all"
			return len(list(get(np, "spec", "ingress"))) == 0
		}
	}
	return false
}

func auditNetworkPolicy(np obj, loc string) []schema.Finding {
	var out []schema.Finding
	for _, direction := range []struct {
		field, peers, id string
	}{
		{"ingress", "from", "ZT-ENV-031"},
		{"egress", "to", "ZT-ENV-032"},
	} {
		for _, rule := range list(get(np, "spec", direction.field)) {
			peers := get(rule, direction.peers)
			peerList, isList := peers.([]any)
			if peers == nil || (isList && len(peerList) == 0) {
				out = append(out, schema.Finding{
					ID: direction.id, Title: "NetworkPolicy permits " + direction.field + " from or to any peer",
					Severity: schema.Medium, Pillar: schema.Traffic, Standard: "NIST SP 800-207 §3.1 / CIS Kubernetes 5.3.2",
					CWE: "CWE-668", Location: loc,
					Evidence: "Applies to the policy's selected pods and ports; other controls may restrict traffic.",
				})
				break
			}
		}
	}
	return out
}

func auditRBAC(o obj, loc string) []schema.Finding {
	for _, r := range list(o["rules"]) {
		for _, key := range []string{"verbs", "resources"} {
			for _, v := range list(get(r, key)) {
				if str(v) == "*" {
					return []schema.Finding{{ID: "ZT-ENV-005", Title: "RBAC rule grants wildcard " + key, Severity: schema.High, Pillar: schema.Entitlements,
						Standard: "CIS Kubernetes 5.1.3 / NIST SP 800-207 Tenet 4", CWE: "CWE-269", Location: loc}}
				}
			}
		}
	}
	return nil
}

func auditBinding(o obj, loc string) []schema.Finding {
	var out []schema.Finding
	for _, s := range list(o["subjects"]) {
		if n := str(get(s, "name")); n == "system:anonymous" || n == "system:unauthenticated" {
			out = append(out, schema.Finding{ID: "ZT-ENV-021", Title: "Role bound to anonymous/unauthenticated subjects", Severity: schema.Critical, Pillar: schema.Authentication,
				Standard: "CIS Kubernetes 5.1.1 / NIST SP 800-207 Tenet 6", CWE: "CWE-306", Location: loc, Cap: 39})
		}
	}
	if str(get(o, "roleRef", "name")) == "cluster-admin" && len(out) == 0 && !strings.HasPrefix(str(get(o, "metadata", "name")), "system:") {
		out = append(out, schema.Finding{ID: "ZT-ENV-022", Title: "cluster-admin granted to non-system subject", Severity: schema.Medium, Pillar: schema.Entitlements,
			Standard: "CIS Kubernetes 5.1.1 / NIST SP 800-207 Tenet 4", CWE: "CWE-269", Location: loc})
	}
	return out
}

func podSpec(kind string, o obj) obj {
	var p any
	switch kind {
	case "Pod":
		p = get(o, "spec")
	case "CronJob":
		p = get(o, "spec", "jobTemplate", "spec", "template", "spec")
	default:
		p = get(o, "spec", "template", "spec")
	}
	m, _ := p.(obj)
	return m
}

func containerImages(kind string, o obj) []string {
	var out []string
	if spec := podSpec(kind, o); spec != nil {
		for _, k := range []string{"initContainers", "containers"} {
			for _, c := range list(spec[k]) {
				if img := str(get(c, "image")); img != "" {
					out = append(out, img)
				}
			}
		}
	}
	return out
}

// Images returns the distinct container images referenced by workloads.
func Images(docs []Doc) []string {
	seen := map[string]bool{}
	var out []string
	for _, d := range docs {
		if k := str(d.Obj["kind"]); workloadKinds[k] {
			for _, img := range containerImages(k, d.Obj) {
				if !seen[img] {
					seen[img] = true
					out = append(out, img)
				}
			}
		}
	}
	return out
}

var sensitiveHostPaths = []string{"/", "/etc", "/proc", "/sys", "/root", "/var/run/docker.sock", "/run/containerd", "/var/run/containerd", "/var/lib/kubelet", "/var/lib/docker"}
var dangerousCaps = map[string]bool{"ALL": true, "SYS_ADMIN": true, "NET_ADMIN": true, "SYS_PTRACE": true, "SYS_MODULE": true, "DAC_READ_SEARCH": true}
var secretEnv = regexp.MustCompile(`(?i)(password|passwd|secret|token|api_?key|private_?key)`)

func auditWorkload(kind string, o obj, loc string) []schema.Finding {
	spec := podSpec(kind, o)
	if spec == nil {
		return nil
	}
	var out []schema.Finding
	pod := func(id, title string, sev schema.Severity, p schema.Pillar, std, cwe string, cap int) {
		out = append(out, schema.Finding{ID: id, Title: title, Severity: sev, Pillar: p, Standard: std, CWE: cwe, Location: loc, Cap: cap})
	}
	if get(spec, "hostNetwork") == true {
		pod("ZT-ENV-003", "hostNetwork enabled (bypasses NetworkPolicy)", schema.Medium, schema.Traffic, "CIS Kubernetes 5.2.4", "CWE-668", 0)
	}
	if get(spec, "hostPID") == true || get(spec, "hostIPC") == true {
		pod("ZT-ENV-010", "hostPID/hostIPC enabled (breaks workload isolation)", schema.High, schema.Device, "CIS Kubernetes 5.2.2-5.2.3", "CWE-653", 0)
	}
	for _, v := range list(spec["volumes"]) {
		hp := str(get(v, "hostPath", "path"))
		for _, bad := range sensitiveHostPaths {
			if hp == bad || (bad != "/" && strings.HasPrefix(hp, bad+"/")) {
				pod("ZT-ENV-011", "Sensitive hostPath mounted: "+hp, schema.High, schema.Device, "CIS Kubernetes 5.2.12 / NSA K8s Hardening Guide", "CWE-668", 69)
				break
			}
		}
	}
	if get(spec, "automountServiceAccountToken") != false {
		pod("ZT-ENV-015", "ServiceAccount token auto-mounted (ambient credential)", schema.Low, schema.Authentication, "CIS Kubernetes 5.1.6 / NIST SP 800-207 Tenet 6", "CWE-522", 0)
		sa := str(spec["serviceAccountName"])
		if sa == "" {
			sa = str(spec["serviceAccount"])
		}
		if sa == "" || sa == "default" {
			pod("ZT-ENV-033", "Workload uses the default ServiceAccount without disabling token automount at pod level", schema.Low,
				schema.Authentication, "CIS Kubernetes 5.1.5 / NIST SP 800-207 Tenet 4", "CWE-269", 0)
		}
	}
	podNonRoot := get(spec, "securityContext", "runAsNonRoot") == true
	podSeccomp := str(get(spec, "securityContext", "seccompProfile", "type"))

	containers := append(list(spec["initContainers"]), list(spec["containers"])...)
	for _, c := range containers {
		at := loc + " container=" + str(get(c, "name"))
		add := func(id, title string, sev schema.Severity, p schema.Pillar, std, cwe string, cap int) {
			out = append(out, schema.Finding{ID: id, Title: title, Severity: sev, Pillar: p, Standard: std, CWE: cwe, Location: at, Cap: cap})
		}
		sc := func(keys ...string) any { return get(c, append([]string{"securityContext"}, keys...)...) }
		if sc("privileged") == true {
			add("ZT-ENV-001", "Container runs privileged", schema.High, schema.Device, "CIS Kubernetes 5.2.1", "CWE-250", 0)
		}
		if sc("allowPrivilegeEscalation") != false {
			add("ZT-ENV-009", "allowPrivilegeEscalation not disabled", schema.Medium, schema.Device, "CIS Kubernetes 5.2.5", "CWE-250", 0)
		}
		nonRoot := sc("runAsNonRoot") == true || (sc("runAsNonRoot") == nil && podNonRoot)
		if !nonRoot || sc("runAsUser") == 0 {
			add("ZT-ENV-002", "Container may run as root (runAsNonRoot not true)", schema.Medium, schema.Device, "CIS Kubernetes 5.2.6", "CWE-250", 69)
		}
		if sc("readOnlyRootFilesystem") != true {
			add("ZT-ENV-004", "Root filesystem is writable", schema.Low, schema.Device, "CIS Kubernetes / NSA K8s Hardening Guide", "CWE-732", 0)
		}
		for _, cp := range list(get(c, "securityContext", "capabilities", "add")) {
			if dangerousCaps[strings.TrimPrefix(str(cp), "CAP_")] {
				add("ZT-ENV-012", "Dangerous Linux capability added: "+str(cp), schema.High, schema.Device, "CIS Kubernetes 5.2.7-5.2.9", "CWE-250", 0)
			}
		}
		dropAll := false
		for _, cp := range list(get(c, "securityContext", "capabilities", "drop")) {
			if str(cp) == "ALL" {
				dropAll = true
			}
		}
		if !dropAll {
			add("ZT-ENV-013", "Capabilities not dropped (drop: [ALL] missing)", schema.Low, schema.Device, "CIS Kubernetes 5.2.9 / NSA K8s Hardening Guide", "CWE-250", 0)
		}
		seccomp := str(sc("seccompProfile", "type"))
		if seccomp == "" {
			seccomp = podSeccomp
		}
		if seccomp != "RuntimeDefault" && seccomp != "Localhost" {
			add("ZT-ENV-014", "No seccomp profile (RuntimeDefault/Localhost)", schema.Low, schema.Device, "CIS Kubernetes 5.7.2", "CWE-693", 0)
		}
		if get(c, "resources", "limits") == nil {
			add("ZT-ENV-016", "No resource limits set", schema.Low, schema.Device, "CIS Kubernetes 5.4 / NSA K8s Hardening Guide", "CWE-770", 0)
		}
		for _, e := range list(get(c, "env")) {
			if secretEnv.MatchString(str(get(e, "name"))) && str(get(e, "value")) != "" {
				add("ZT-ENV-017", "Secret-like value set literally in env: "+str(get(e, "name")), schema.Medium, schema.Authentication, "OWASP A07:2025 / CIS Kubernetes 5.4.1", "CWE-798", 0)
			}
		}
		img := str(get(c, "image"))
		if i := strings.LastIndex(img, ":"); !strings.Contains(img, "@sha256:") && (i < 0 || strings.HasSuffix(img, ":latest") || strings.Contains(img[i:], "/")) {
			add("ZT-ENV-008", "Image is not pinned (no tag/digest or :latest)", schema.Low, schema.Device, "SLSA / CIS Kubernetes 5.5.1", "CWE-829", 0)
		}
	}
	return out
}

// isBootstrapRBAC reports Kubernetes' own default RBAC (system:*, kubeadm:*, and
// anything labelled rbac-defaults such as cluster-admin). These
// are expected in every cluster and are not user-introduced risk.
func isBootstrapRBAC(o obj, name string) bool {
	if strings.HasPrefix(name, "system:") || strings.HasPrefix(name, "kubeadm:") {
		return true
	}
	if str(get(o, "metadata", "labels", "kubernetes.io/bootstrapping")) == "rbac-defaults" {
		return true
	}
	return false
}
