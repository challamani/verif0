# AGENTS.md

Guidance for AI agents and contributors working on `zt-verify`.

## Architecture
Collectors (`pkg/collectors/*`) return `schema.Evidence` (findings + measured pillars). `pkg/scoring` is the only place that computes scores. `cmd/zt-verify` only wires flags, calls collectors, prints, and gates exit codes.

## Rules
- Deterministic only; every finding must cite a standard (OWASP/NIST/CWE/CIS/SLSA).
- Circuit-breakers are data: set `Finding.Cap` (39 or 69); never special-case IDs in scoring.
- A failed upstream feed or inconclusive probe must be an error (exit 2), never a clean result.
- Each new rule/check needs: a positive and a negative test case, a trigger in `examples/vulnerable-app` (or insecure demo mode) and a pass in `secure-app` (or secure mode).
- Dependencies: standard library plus `gopkg.in/yaml.v3` only unless clearly justified.
- Missing evidence is a failure, not a pass (device signals, cosign not installed → error).
- External tools (kubectl, cosign) go through an injectable `Runner`; tests use fakes, never real clusters.
- Host checks read files under `Root` so tests run on fixture rootfs (`examples/node-*`); copy and chmod 0640 `etc/shadow` in tests.
- Pillars: Authentication, Entitlements, Traffic, Device (incl. host, platform, supply chain), Visibility.
- Keep README short.

## Commands
- `make test` — `go vet` + unit tests
- `make e2e` — build CLI, run demo servers, assert exit codes against examples
- `make build` — `bin/zt-verify`

## Skills
Playbooks in `skills/`: `add-scan-rule.md`, `add-runtime-check.md`, `run-locally.md`.
