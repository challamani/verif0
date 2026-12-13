package env

import (
	"context"
	"fmt"
	"os/exec"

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

// LiveDocs reads cluster state with read-only `kubectl get` calls. The Istio
// CRD is queried separately because it may not be installed.
func LiveDocs(ctx context.Context, run Runner, kubeContext, namespace string) ([]Doc, error) {
	query := func(resources string) ([]byte, error) {
		args := []string{"get", resources, "-o", "json", "--ignore-not-found"}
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
	docs := Parse(out, "kubectl")
	if len(docs) == 0 {
		return nil, fmt.Errorf("kubectl returned no resources")
	}
	if mesh, err := query("peerauthentications.security.istio.io"); err == nil {
		docs = append(docs, Parse(mesh, "kubectl")...)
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
	return Audit(docs, true), docs, nil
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
