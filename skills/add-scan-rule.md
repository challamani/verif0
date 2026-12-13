# Skill: add a static rule

- Source/Dockerfile rule: add a `rule{...}` in `pkg/collectors/code/code.go` (ID `ZT-<AREA>-NNN`, severity, pillar, standard, CWE, optional `cap`). Add a positive and a negative row to `TestRules`, and a violating line to `examples/vulnerable-app/` only.
- Kubernetes/Istio rule: extend `pkg/collectors/env/env.go` (IDs `ZT-ENV-NNN`) and add a test in `env_test.go` with inline YAML; update the example manifests.
- Verify: `make test && make e2e`.
