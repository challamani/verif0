# verifo

verifo checks selected Zero Trust and vulnerability risks in source code,
running services, devices, Linux hosts and Kubernetes. Findings cite standards
such as OWASP, NIST and CIS. Coverage is partial: a clean report or score is
not proof of security or compliance. Test only systems and accounts you are
authorized to assess.

## Contents

- [Install](#install)
- [Quick start](#quick-start)
- [Commands](#commands)
  - [Code and dependencies](#code-and-dependencies)
  - [Services and identities](#services-and-identities)
  - [Hosts, devices and Kubernetes](#hosts-devices-and-kubernetes)
  - [Combined assessment](#combined-assessment)
- [Reports and gates](#reports-and-gates)
- [Scope and limitations](#scope-and-limitations)
- [Development](#development)

## Install

Download a binary from [Releases](../../releases), or install a published Go
version containing the renamed command (ensure your Go binary directory is on
`PATH`):

```bash
go install github.com/challamani/verif0/cmd/verifo@latest
verifo version
```

For the current source, run `make build` and use `bin/verifo`. Live Kubernetes
commands require `kubectl` and read access to the relevant resources. Image
signature checks also require `cosign`; `analyze` requires Semgrep OSS 1.189.0
on `PATH` (for example, `python3 -m pip install semgrep==1.189.0` in a virtual
environment).

The former `zt-verify` command and install path have been replaced by
`verifo`; existing release binaries retain their original names.

## Quick start

From a source checkout, compare the bundled examples:

```bash
make build
bin/verifo scan examples/vulnerable-app  # findings; exit 1
bin/verifo scan examples/secure-app      # clean; exit 0
```

Flags must precede positional paths. Use `verifo <command> --help` to display
command flags. Examples below use placeholders for your own environment.

## Commands

| Command | Purpose |
| --- | --- |
| `scan` | Scan source, Dockerfiles and Kubernetes/Istio manifests; optionally check dependency advisories. |
| `analyze` | Run embedded Semgrep Java and Python agent-tool rules. |
| `score` | Check an endpoint's TLS, headers and protected paths. |
| `probe` | Test for cross-tenant object access (BOLA/IDOR). |
| `host` | Audit Linux host hardening under a filesystem root. |
| `device` | Evaluate an exported MDM/EDR posture report. |
| `identity` | Check OIDC discovery, JWKS and optional token claims. |
| `cluster` | Audit live Kubernetes resources and optionally verify image signatures. |
| `network-path` | Model NetworkPolicy for a source and destination pod. |
| `identity-impact` | Report a service account's pods and direct/standard-group RBAC bindings. |
| `assess` | Combine selected sources into one score and report. |
| `version`, `help` | Show the version or usage. |

### Code and dependencies

```bash
verifo scan --fail-on high --format sarif ./app > scan.sarif
verifo scan --osv --kev ./app  # --kev implies --osv; network access required
verifo analyze --fail-on medium ./app > analysis.json
```

The regex source scanner recognizes `zt-ignore` on a line; it does not suppress
manifest or Semgrep findings.

### Services and identities

```bash
verifo score --target https://staging.example.com --protected /admin --min-score 70
verifo score --target https://staging.example.com --require-mtls

# Supply authorized test tokens via ZT_TOKEN_A and ZT_TOKEN_B.
verifo probe --target https://staging.example.com --path '/orders/{id}' --resource-b 42

# Optionally supply a sample JWT via ZT_TOKEN.
verifo identity --issuer https://idp.example.com --format json
```

`--token-a`, `--token-b` and `--token` are alternatives, but command-line
tokens may be visible in process listings. Use `--insecure` with `score`,
`probe`, `identity` or `assess` only for local test endpoints with untrusted
certificates.

### Hosts, devices and Kubernetes

```bash
verifo host --root / --fail-on high
verifo device --report device-posture.json --format json
verifo cluster --context staging --namespace app --fail-on high
verifo cluster --context staging --cosign-key cosign.pub
verifo cluster --context staging --cosign-identity '.*@example\.com' --cosign-issuer https://issuer.example.com
verifo network-path --context staging --source app/client --destination kube-system/dns --port 53 --protocol UDP
verifo identity-impact --context staging --service-account app/backend
```

Omit `--namespace` for a cluster-wide audit; a namespace-scoped audit excludes
cluster-scoped RBAC and cluster-wide sensor coverage.

### Combined assessment

```bash
verifo assess --cluster --context staging --target https://staging.example.com \
  --protected /admin --host-root / --device-report device-posture.json \
  --issuer https://idp.example.com --fail-on high --min-score 70 --format json ./app
```

`assess` combines requested source/manifest, dependency, endpoint, host,
device, OIDC and cluster evidence. It does not run `analyze`, `probe`,
`network-path` or `identity-impact`.

## Reports and gates

`scan`, `host`, `device`, `identity`, `cluster` and `assess` support
`--format table|json|sarif`, `--fail-on info|low|medium|high|critical|none`
and `--min-score N`. The default severity gate is `high`, except `assess`
defaults to `none`. `score` supports format and score gates; `probe` supports
format and gates on findings. `analyze` emits JSON and supports `--fail-on`.
`network-path` and `identity-impact` emit JSON and are not security gates.

Exit codes: **0** for completion, **1** for a failed gate, **2** for a
reported error. Scores cover measured pillars only, with severity penalties
and finding-specific caps. Reports may contain sensitive data; restrict
access before storing or sharing them.

## Scope and limitations

- NetworkPolicy analysis models configuration, not actual connectivity or
  Istio authorization. Relevant IP blocks and named ports are inconclusive
  (exit 2); host-networked and self paths are unsupported. Policy presence
  does not prove enforcement.
- `identity-impact` reports direct and standard-group bindings, not effective
  access, transitive blast radius, cloud IAM or Istio identity.
- The Semgrep pack and regex scanner are partial. Dependency checks cover pinned
  Go and Python dependencies, not Maven or Gradle; Semgrep may omit ignored or
  oversized files.
- Malformed manifest YAML can be skipped. Some failed probes, incomplete
  dependency collection or failed advisory alias lookups may appear clean.
  Verify results independently.
- JWT signature verification, SPIFFE, effective Istio policy, complete CIS
  benchmarks and verified network reachability are not implemented. Host
  checks are Linux-only. See [ROADMAP.md](ROADMAP.md).
- `.verifo.yaml` is an example only; the CLI does not load it or apply its
  gates, weights or suppressions.

## Development

```bash
make test      # go vet, unit and CLI integration tests
make e2e       # CLI and demo fixtures
make dogfood   # scan this repository; requires OSV/KEV network access
```

CI also exercises Semgrep fixtures and a kind cluster. SARIF upload is opt-in
via repository variable `UPLOAD_SARIF=true`; the separate Go CodeQL workflow
uses `ENABLE_CODEQL=true`. Both require GitHub code scanning.
