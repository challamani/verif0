# Zero Trust scanner roadmap

This is a product plan, not a claim of coverage or compliance. The CLI currently
provides deterministic, partial checks and table, JSON and SARIF output. It does
not yet compute service reachability or prove workload identities. Java and
AI-tool checks include a small Semgrep rule pack and line-based patterns, not
comprehensive analysis. `network-path` models Kubernetes policy for a single pod pair with
explicit unknowns; it does not verify connectivity. `identity-impact` reports
direct service-account RBAC bindings and associated pods, not transitive access
or verified identity. Priorities and milestones
below are proposals, not release commitments.

## Shared acceptance criteria

Each story must define its supported inputs, evidence, standards and limitations;
be deterministic; include positive and negative tests and secure/insecure
examples; and distinguish a finding from missing or inconclusive evidence.
Read-only collection must use injectable runners and report permission, discovery,
parse and upstream errors rather than treating incomplete data as clean.
Reports must identify scope, coverage, provenance and unmeasured controls without
claiming a complete security assessment. Do not expose tokens or secrets.

## Epic 1: Kubernetes inventory and benchmark

- **K1 — Inventory and scope:** Collect complete namespaced and cluster-scoped
  resources, including system namespaces, with explicit context, namespace,
  permissions and collection errors. Namespace-restricted assessments must
  disclose cluster-scoped and cross-namespace evidence they cannot access.
- **K2 — Benchmark controls:** Implement individually versioned, applicable CIS
  Kubernetes Benchmark controls with profile/version and remediation metadata.
  Distinguish workload manifest checks from node, control-plane and managed
  provider controls; do not claim CIS certification.
- **K3 — Coverage:** Report collected, unsupported, skipped and failed checks;
  validate with fixture clusters and a real disposable cluster.

## Epic 2: Connectivity and segmentation

- **N1 — Model endpoints:** Build a deterministic inventory of pods, services,
  ports, labels, namespaces and selectors, including system namespaces and
  workloads that use host networking. Record snapshot and missing inputs.
- **N2 — Evaluate NetworkPolicy:** Model both source egress and destination
  ingress, selector semantics, policy defaulting and additive rules, named ports
  and IP blocks. Report potential paths within and across namespaces, default
  allow, explicit allows and unknowns, with policy evidence. Test isolated and
  overlapping policies, namespace label changes and system-namespace paths.
- **N3 — Istio policy:** Model effective PeerAuthentication and
  AuthorizationPolicy inheritance, selectors, ports, revisions and mesh mode;
  identify potential plaintext and unauthorized paths without assuming every
  pod is enrolled. Account for ambient/sidecar support explicitly.
- **N4 — Verify and explain:** Compare static predictions with opt-in, authorized
  probes in disposable clusters; document CNI enforcement, DNS, external
  traffic and unsupported policy extensions. Never label an unknown path as
  blocked or observed connectivity.

## Epic 3: Workload identity and blast radius

- **I1 — Identity inventory:** Associate workloads with Kubernetes service
  accounts and, where evidence permits, Istio/SPIFFE identities and trust
  domains; identify shared identities and unknown membership.
- **I2 — Effective authorization:** Resolve RBAC role bindings, cluster role
  bindings and aggregation; account for subject namespaces, wildcards,
  impersonation and privileged operations. Include evidence for each grant and
  identify unsupported authorization mechanisms.
- **I3 — Trust graph:** Combine identity, effective grants and potential
  connectivity to estimate reachable resources and cross-namespace privilege
  paths; explain assumptions and distinguish potential from observed access.
  Cover credential projection, token audience and expiry where evidence exists.

## Epic 4: Applications, devices and transport

- **A1 — Java:** Define a versioned Java rule catalog mapped to current OWASP
  Top 10 and ASVS and CWE; use syntax-aware analysis and, where justified,
  data flow rather than claiming regexes prove exploitability. Test secure and
  vulnerable Java fixtures and distinguish supported framework versions.
- **A2 — Dependencies:** Resolve Java package and lockfile formats, query
  supported advisories with version and provenance, and report unknown or failed
  feeds. Avoid claims of runtime reachability.
- **A3 — AI agents:** Define a versioned threat model against the applicable
  OWASP LLM/agent guidance. Add evidence-based checks for tool permissions,
  untrusted prompts and data, secrets, output handling and human approval.
  Never execute untrusted agent tools or prompts during a default scan.
- **A4 — Runtime and device:** Extend opt-in authentication, authorization, TLS,
  mTLS, session/token and device-posture checks with explicit inputs and
  inconclusive results. A stateless protocol or JWT alone is not proof of Zero
  Trust; signature, issuer, audience and policy evidence matter.

## Epic 5: Actionable reports and operations

- **R1 — Report contract:** Version a machine-readable report containing scope,
  inventory snapshot, findings, evidence, severity, standards, remediation,
  coverage and errors; preserve SARIF interoperability and stable finding IDs.
- **R2 — Analyst workflow:** Add safe redaction, baseline comparison and
  suppressions with reason and expiry, deterministic ordering, and accessible
  human-readable reports. Make findings traceable to affected resources.
- **R3 — Release assurance:** Add regression fixtures, permission-denied and
  partial-collection tests, performance limits and CI acceptance gates for
  each supported collector and report format.

## Suggested sequencing

First deliver K1/K3 and R1 so later results cannot appear complete when evidence
is missing. Then deliver N1/N2, I1/I2 and N3/I3, followed by application and
device stories. N4 and R3 validate the models throughout. Each story can be
split into independently reviewable changes with the acceptance criteria above.
