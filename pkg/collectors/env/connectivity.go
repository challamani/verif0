package env

import (
	"fmt"
	"sort"
	"strings"
)

// PolicyPath describes only the Kubernetes NetworkPolicy configuration, not
// observed reachability or the effect of other network and mesh controls.
type PolicyPath struct {
	Source          string   `json:"source"`
	Destination     string   `json:"destination"`
	Protocol        string   `json:"protocol"`
	Port            int      `json:"port"`
	Egress          string   `json:"source_egress"`
	Ingress         string   `json:"destination_ingress"`
	EgressPolicies  []string `json:"source_egress_policies"`
	IngressPolicies []string `json:"destination_ingress_policies"`
	Limitations     []string `json:"limitations"`
}

type policyDecision int

const (
	noMatch policyDecision = iota
	unknown
	match
)

// NetworkPolicyPath evaluates a single pod-to-pod path using Kubernetes
// NetworkPolicy objects. Unsupported peer and port constructs are unknown.
func NetworkPolicyPath(docs []Doc, source, destination, protocol string, port int) (PolicyPath, error) {
	result := PolicyPath{
		Source: source, Destination: destination, Protocol: protocol, Port: port,
		Limitations: []string{
			"Configuration analysis only; CNI enforcement and actual connectivity are not verified.",
			"Istio policies, node-local traffic, service translation and other network controls are not evaluated.",
			"IP blocks and named ports are reported as unknown when relevant.",
		},
	}
	if port < 1 || port > 65535 || (protocol != "TCP" && protocol != "UDP" && protocol != "SCTP") {
		return result, fmt.Errorf("port must be 1-65535 and protocol must be TCP, UDP, or SCTP")
	}
	findPod := func(ref string) (obj, error) {
		parts := strings.Split(ref, "/")
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return nil, fmt.Errorf("pod reference %q must be namespace/name", ref)
		}
		var found obj
		for _, d := range docs {
			if str(d.Obj["kind"]) == "Pod" && namespaceOf(d.Obj) == parts[0] && str(get(d.Obj, "metadata", "name")) == parts[1] {
				if found != nil {
					return nil, fmt.Errorf("duplicate pod %q", ref)
				}
				found = d.Obj
			}
		}
		if found == nil {
			return nil, fmt.Errorf("pod %q not found", ref)
		}
		if get(found, "spec", "hostNetwork") == true {
			return nil, fmt.Errorf("host-networked pod %q cannot be modeled", ref)
		}
		return found, nil
	}
	src, err := findPod(source)
	if err != nil {
		return result, err
	}
	dst, err := findPod(destination)
	if err != nil {
		return result, err
	}
	if source == destination {
		return result, fmt.Errorf("traffic from a pod to itself is not modeled")
	}
	namespaces := map[string]obj{}
	for _, d := range docs {
		if str(d.Obj["kind"]) == "Namespace" {
			namespaces[str(get(d.Obj, "metadata", "name"))] = d.Obj
		}
	}
	for _, pod := range []obj{src, dst} {
		if namespaces[namespaceOf(pod)] == nil {
			return result, fmt.Errorf("namespace %q not found in snapshot", namespaceOf(pod))
		}
	}
	egress, egressPolicies, err := policyDirection(docs, namespaces, src, dst, "Egress", protocol, port)
	if err != nil {
		return result, err
	}
	ingress, ingressPolicies, err := policyDirection(docs, namespaces, dst, src, "Ingress", protocol, port)
	if err != nil {
		return result, err
	}
	result.Egress, result.Ingress = decisionName(egress), decisionName(ingress)
	result.EgressPolicies, result.IngressPolicies = egressPolicies, ingressPolicies
	return result, nil
}

func decisionName(d policyDecision) string {
	switch d {
	case match:
		return "allowed"
	case noMatch:
		return "denied"
	default:
		return "unknown"
	}
}

func policyDirection(docs []Doc, namespaces map[string]obj, target, peer obj, direction, protocol string, port int) (policyDecision, []string, error) {
	isolated, allowed, uncertain := false, false, false
	policies := []string{}
	for _, doc := range docs {
		np := doc.Obj
		if str(np["kind"]) != "NetworkPolicy" || namespaceOf(np) != namespaceOf(target) {
			continue
		}
		types := list(get(np, "spec", "policyTypes"))
		applies := len(types) == 0 && (direction == "Ingress" || len(list(get(np, "spec", "egress"))) > 0)
		for _, typ := range types {
			applies = applies || str(typ) == direction
		}
		if !applies {
			continue
		}
		selected, err := selectorMatches(get(np, "spec", "podSelector"), get(target, "metadata", "labels"))
		if err != nil {
			return unknown, nil, fmt.Errorf("NetworkPolicy %s/%s: %w", namespaceOf(np), str(get(np, "metadata", "name")), err)
		}
		if !selected {
			continue
		}
		isolated = true
		policies = append(policies, namespaceOf(np)+"/"+str(get(np, "metadata", "name")))
		field, peers := "ingress", "from"
		if direction == "Egress" {
			field, peers = "egress", "to"
		}
		for _, rule := range list(get(np, "spec", field)) {
			portMatch := policyPorts(get(rule, "ports"), protocol, port)
			if portMatch == noMatch {
				continue
			}
			peerMatch, err := policyPeers(get(rule, peers), namespaceOf(np), peer, namespaces)
			if err != nil {
				return unknown, nil, err
			}
			if peerMatch == noMatch {
				continue
			}
			if peerMatch == match && portMatch == match {
				allowed = true
				continue
			}
			uncertain = true
		}
	}
	sort.Strings(policies)
	if !isolated {
		return match, policies, nil
	}
	if allowed {
		return match, policies, nil
	}
	if uncertain {
		return unknown, policies, nil
	}
	return noMatch, policies, nil
}

func policyPorts(value any, protocol string, port int) policyDecision {
	ports := list(value)
	if len(ports) == 0 {
		return match
	}
	uncertain := false
	for _, p := range ports {
		proto := str(get(p, "protocol"))
		if proto == "" {
			proto = "TCP"
		}
		if proto != protocol {
			continue
		}
		value := get(p, "port")
		if value == nil {
			return match
		}
		start, ok := value.(int)
		if !ok {
			uncertain = true
			continue
		}
		end := start
		if n, ok := get(p, "endPort").(int); ok {
			end = n
		}
		if port >= start && port <= end {
			return match
		}
	}
	if uncertain {
		return unknown
	}
	return noMatch
}

func policyPeers(value any, policyNS string, peer obj, namespaces map[string]obj) (policyDecision, error) {
	peers := list(value)
	if len(peers) == 0 {
		return match, nil
	}
	uncertain := false
	for _, p := range peers {
		if get(p, "ipBlock") != nil {
			uncertain = true
			continue
		}
		peerNS := namespaceOf(peer)
		nsSelector := get(p, "namespaceSelector")
		if nsSelector == nil && peerNS != policyNS {
			continue
		}
		if nsSelector != nil {
			ok, err := selectorMatches(nsSelector, get(namespaces[peerNS], "metadata", "labels"))
			if err != nil {
				return unknown, err
			}
			if !ok {
				continue
			}
		}
		if selector := get(p, "podSelector"); selector != nil {
			ok, err := selectorMatches(selector, get(peer, "metadata", "labels"))
			if err != nil {
				return unknown, err
			}
			if !ok {
				continue
			}
		}
		return match, nil
	}
	if uncertain {
		return unknown, nil
	}
	return noMatch, nil
}

func selectorMatches(selector, rawLabels any) (bool, error) {
	sel, ok := selector.(obj)
	if !ok {
		return false, fmt.Errorf("invalid or missing label selector")
	}
	labels, _ := rawLabels.(obj)
	if raw := sel["matchLabels"]; raw != nil {
		expected, ok := raw.(obj)
		if !ok {
			return false, fmt.Errorf("invalid matchLabels")
		}
		for key, value := range expected {
			actual, exists := labels[key]
			if !exists || str(actual) != str(value) {
				return false, nil
			}
		}
	}
	for _, expression := range list(sel["matchExpressions"]) {
		key, op := str(get(expression, "key")), str(get(expression, "operator"))
		actual, exists := labels[key]
		contains := false
		for _, v := range list(get(expression, "values")) {
			contains = contains || str(actual) == str(v)
		}
		switch op {
		case "In":
			if !exists || !contains {
				return false, nil
			}
		case "NotIn":
			if exists && contains {
				return false, nil
			}
		case "Exists":
			if !exists {
				return false, nil
			}
		case "DoesNotExist":
			if exists {
				return false, nil
			}
		default:
			return false, fmt.Errorf("unsupported label selector operator %q", op)
		}
	}
	return true, nil
}
