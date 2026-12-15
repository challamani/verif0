package env

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"

	"github.com/challamani/verif0/pkg/schema"
)

// Runner executes an external command and returns its stdout. It is injectable so
// tests (and air-gapped users) can supply recorded output.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// ExecRunner runs real commands.
func ExecRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && len(ee.Stderr) > 0 {
			return nil, fmt.Errorf("%s: %w: %s", name, err, ee.Stderr)
		}
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return out, nil
}

// LiveDocs reads cluster state with read-only kubectl calls. Istio resources
// are queried only when discovery shows the CRD is installed.
func LiveDocs(ctx context.Context, run Runner, kubeContext, namespace string) ([]Doc, error) {
	query := func(resources string) ([]byte, error) {
		args := []string{"get", resources, "-o", "json"}
		if namespace == "" {
			args = append(args, "--all-namespaces")
		} else {
			args = append(args, "-n", namespace)
		}
		if kubeContext != "" {
			args = append(args, "--context", kubeContext)
		}
		return run(ctx, "kubectl", args...)
	}
	out, err := query("pods,deployments,statefulsets,daemonsets,jobs,cronjobs,networkpolicies,ingresses,roles,clusterroles,rolebindings,clusterrolebindings,namespaces")
	if err != nil {
		return nil, err
	}
	docs, err := parseLiveList(out)
	if err != nil {
		return nil, fmt.Errorf("decode Kubernetes resources: %w", err)
	}
	if len(docs) == 0 {
		return nil, fmt.Errorf("kubectl returned no resources")
	}
	args := []string{"api-resources", "--api-group=security.istio.io", "-o", "name"}
	if kubeContext != "" {
		args = append(args, "--context", kubeContext)
	}
	discovery, err := run(ctx, "kubectl", args...)
	if err != nil {
		return nil, fmt.Errorf("discover Istio resources: %w", err)
	}
	for _, resource := range strings.Fields(string(discovery)) {
		if resource != "peerauthentications.security.istio.io" {
			continue
		}
		mesh, err := query(resource)
		if err != nil {
			return nil, fmt.Errorf("collect Istio PeerAuthentications: %w", err)
		}
		meshDocs, err := parseLiveList(mesh)
		if err != nil {
			return nil, fmt.Errorf("decode Istio PeerAuthentications: %w", err)
		}
		docs = append(docs, meshDocs...)
		break
	}
	return docs, nil
}

func parseLiveList(data []byte) ([]Doc, error) {
	var result struct {
		Kind  string            `json:"kind"`
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, err
	}
	if !strings.HasSuffix(result.Kind, "List") || result.Items == nil {
		return nil, fmt.Errorf("expected a Kubernetes List with items")
	}
	docs := Parse(data, "kubectl")
	if len(docs) != len(result.Items) {
		return nil, fmt.Errorf("could not decode all Kubernetes resources")
	}
	for i, item := range result.Items {
		var resource struct {
			Kind string `json:"kind"`
		}
		if err := json.Unmarshal(item, &resource); err != nil {
			return nil, fmt.Errorf("invalid resource at index %d", i)
		}
		if resource.Kind == "" && result.Kind == "PeerAuthenticationList" {
			docs[i].Obj["kind"] = "PeerAuthentication"
		} else if resource.Kind == "" {
			return nil, fmt.Errorf("missing resource kind at index %d", i)
		}
	}
	return docs, nil
}

// Cluster audits live cluster state.
func Cluster(ctx context.Context, run Runner, kubeContext, namespace string) (schema.Evidence, []Doc, error) {
	docs, err := LiveDocs(ctx, run, kubeContext, namespace)
	if err != nil {
		return schema.Evidence{}, nil, err
	}
	if namespace != "" {
		docs = scopeToNamespace(docs, namespace)
	}
	return audit(docs, true, namespace == ""), docs, nil
}

// scopeToNamespace keeps namespaced objects of ns plus that Namespace itself;
// cluster-scoped objects (other namespaces, ClusterRoles, bindings) are out of scope.
func scopeToNamespace(docs []Doc, ns string) []Doc {
	var out []Doc
	for _, d := range docs {
		name := str(get(d.Obj, "metadata", "name"))
		if str(get(d.Obj, "kind")) == "Namespace" {
			if name == ns {
				out = append(out, d)
			}
			continue
		}
		if str(get(d.Obj, "metadata", "namespace")) == ns {
			out = append(out, d)
		}
	}
	return out
}
