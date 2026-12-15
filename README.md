# zt-verify

Deterministic vulnerability scanner and Zero Trust scorer (Go, standard library + `yaml.v3`).
Findings cite NIST SP 800-207, CISA ZTMM, OWASP Top 10:2025 / API Top 10:2023 / ASVS 5.0, CWE, CIS, SLSA, OSV, CISA KEV.

## Install

Download a binary from [Releases](../../releases) (checksums in `SHA256SUMS`, build provenance attested), or:

```bash
go install github.com/challamani/verif0/cmd/zt-verify@latest   # or: make build -> bin/zt-verify
```

## Commands

| Command | Checks |
| :-- | :-- |
| `scan <path>...` | Code, Dockerfile, Kubernetes/Istio manifests; `--osv`/`--kev` for dependencies |
| `analyze [--fail-on SEV] <path>` | Local Semgrep OSS Java/AI rule pack with JSON coverage report |
| `score --target URL` | Live endpoint: TLS, headers, CORS, anonymous/forged-JWT access, optional mTLS |
| `probe --target URL --path /o/{id}` | Two-tenant BOLA/IDOR proof (`ZT_TOKEN_A`/`ZT_TOKEN_B`) |
| `host [--root /]` | Linux node hardening (CIS); reads files under `--root` |
| `device --report f.json` | Device trust from MDM/EDR export |
| `identity --issuer URL [--token JWT]` | OIDC discovery/JWKS and token claims |
| `cluster [--context C]` | Live cluster via read-only `kubectl`; `--cosign-key` verifies image signatures |
| `network-path --source NS/POD --destination NS/POD --port N` | Model Kubernetes NetworkPolicy for one pod-to-pod path (JSON) |
| `identity-impact --service-account NS/NAME` | Report pods and cross-namespace RBAC bindings for one service account (JSON) |
| `assess …` | Any combination of the above, one combined score |

The namespace-wide ingress default-deny check is evaluated separately for each
namespace containing workloads, including system namespaces. It checks for a
policy object, not effective isolation or connectivity: policies are additive
and enforcement depends on the network plugin. Manifest scans assume `default`
when a namespace is omitted and only evaluate the supplied files.
Live scans discover Istio before collecting PeerAuthentication; failed
discovery or collection is an error. A namespace-scoped cluster scan excludes
cluster-wide RBAC and does not assess cluster-wide runtime-sensor coverage.

`network-path` collects all namespaces and reports source egress and destination
ingress independently. Its `allowed`/`denied` values describe Kubernetes
NetworkPolicy configuration only, not verified reachability. It evaluates
additive policies, namespace/pod selectors, numeric ports and port ranges.
Relevant IP blocks and named ports are `unknown` (exit 2); host-networked and
self paths are unsupported. CNI enforcement, Istio and other network controls,
NAT and service routing are not modeled. Exit 0 means the policy evaluation
completed, including when a direction is denied; this command is not a gate.

`identity-impact` collects service accounts, pods and RBAC objects across all
namespaces. It reports direct and standard service-account group bindings,
their roles, rules and scopes, including bindings in system namespaces. It
does not prove token use or effective access: other authorizers, admission,
cloud/Istio identities, network paths and transitive privileges are excluded.
Missing roles or collection failures are errors; exit 0 is not a security gate.

The scanner also flags NetworkPolicy rules with unrestricted peers, default
ServiceAccount use without pod-level automount disabling, Java Apache HTTP
`NoopHostnameVerifier`, and direct Python `PythonREPLTool`/
`PythonAstREPLTool` construction. These are configuration indicators, not
proof of exploitability. ServiceAccount settings may override token automount;
the finding only describes the pod setting.
Lines matching the hardcoded-secret rule are redacted in evidence, but other
evidence may still contain sensitive data and reports must be protected.

`analyze` requires Semgrep OSS 1.189.0 on `PATH` and runs embedded rule pack
1.0.0 locally with metrics and version checks disabled. It covers Java SQL/XML
and Python AI-tool patterns, not comprehensive
Java or AI-agent security. Its JSON report lists analyzed files and limitations;
missing tools, incompatible versions, skipped rules or zero scanned files are
errors. Semgrep ignore and size rules may exclude files.

```bash
python3 -m pip install semgrep==1.189.0  # use a virtual environment
zt-verify analyze ./app
```

Scan, posture and audit commands support gates: `--fail-on SEV`, `--min-score N`, `--format table|json|sarif`; `analyze` supports `--fail-on` and JSON.
Exit codes: `0` pass, `1` gate failed, `2` error (a failed feed or inconclusive probe is never a pass).
Suppress a line with a `zt-ignore` comment.

```yaml
- run: zt-verify scan --kev --fail-on high .
- run: zt-verify score --target https://staging.example.com --protected /admin --min-score 70
```

## Scoring

Pillar = 100 − penalties (Critical 40, High 20, Medium 10, Low 3). Weights: Authentication 30, Entitlements 25, Traffic 20, Device 15, Visibility 10; only measured pillars count. Findings may cap the total at 39 or 69 (e.g. plaintext transport, BOLA, KEV CVE, root containers). Stages: <40 Traditional, 40–69 Initial, 70–89 Advanced, ≥90 Optimal.

## Develop and test

Requires Go (see `go.mod`); live Kubernetes commands also require `kubectl`.

```bash
make build     # bin/zt-verify
make test      # go vet + unit tests
make e2e       # demo servers + fixtures in examples/, asserts exit codes
make dogfood   # scan this repo (needs network for OSV/KEV)
```

Fixtures: `examples/vulnerable-app` and `secure-app` (manifests), `demo-server`, `node-*` (rootfs), `device/`.
CI (`.github/workflows/ci.yml`) runs all of the above plus a live [kind](https://kind.sigs.k8s.io) cluster audit.
Adding a rule or check: see [AGENTS.md](AGENTS.md) and `skills/`.

## Release

```bash
git tag vX.Y.Z && git push origin vX.Y.Z
```

`release.yml` tests, cross-builds linux/darwin/windows (amd64/arm64), publishes `SHA256SUMS`, attests provenance (verify with `gh attestation verify <file> -R challamani/verif0`) and creates the GitHub release.

SARIF upload to code scanning is opt-in: enable code scanning, then set repository variable `UPLOAD_SARIF=true`. The SARIF is otherwise not uploaded.
An independent Go CodeQL workflow is opt-in via repository variable `ENABLE_CODEQL=true`;
code scanning must be available and enabled for the repository.

## Limitations

`host` is Linux-only; `scan` uses line-based regex, while `analyze` uses a small, separate Semgrep rule pack. Neither offers comprehensive Java or AI-agent coverage; thresholds are not configurable. Not implemented: OPA/Rego, network reachability, transitive workload identity blast-radius analysis, EPSS, SPIFFE, JWT signature verification. A score covers only the checks actually run, not all Zero Trust controls. See [ROADMAP.md](ROADMAP.md) for the planned scope and stories.
