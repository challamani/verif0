# zt-verify

A CLI for targeted Zero Trust and vulnerability checks across source code,
application endpoints, devices, Linux hosts and Kubernetes. Findings reference
standards including OWASP, NIST and CIS. Coverage is partial: a clean result or
score is not proof of security or compliance.

**Why use it?** In the development loop, scan code and manifests before a
change is merged. In pre-production, inspect a deployed endpoint and cluster
before release, and retain JSON or SARIF reports for review. Run probes only
against systems and test accounts you are authorized to test.

## Install

Download a binary from [Releases](../../releases), or install a published Go
version:

```bash
go install github.com/challamani/verif0/cmd/zt-verify@latest
zt-verify version
```

For the current source, use `make build` and run `bin/zt-verify`. Live cluster
commands require `kubectl` and read access to the requested resources.
`analyze` additionally requires Semgrep OSS 1.189.0 on `PATH`:

```bash
python3 -m pip install semgrep==1.189.0  # preferably in a virtual environment
```

## Usage

Flags must precede positional paths. Examples use placeholders for your
application, cluster and authorized test accounts.

```bash
# Source, Dockerfiles and Kubernetes/Istio YAML; write a SARIF report.
zt-verify scan --fail-on high --format sarif ./app > scan.sarif
# Optional dependency advisories: --kev implies --osv and requires network.
zt-verify scan --osv --kev --fail-on high ./app

# Local Semgrep Java and Python agent-tool rules; JSON report.
zt-verify analyze --fail-on medium ./app > analysis.json

# Endpoint TLS, headers and optional protected-path checks.
zt-verify score --target https://staging.example.com --protected /admin --min-score 70 --format json
# Check whether an endpoint accepts a client without a certificate.
zt-verify score --target https://staging.example.com --require-mtls

# Two-tenant BOLA probe: provide authorized tokens via ZT_TOKEN_A and ZT_TOKEN_B.
zt-verify probe --target https://staging.example.com --path '/orders/{id}' --resource-b 42 --format json
# Alternatively pass --token-a "$ZT_TOKEN_A" --token-b "$ZT_TOKEN_B".

# Linux host rootfs, exported device posture and OIDC issuer.
zt-verify host --root / --fail-on high
zt-verify device --report device-posture.json --format json
# Optionally supply a sample token through ZT_TOKEN (or --token).
zt-verify identity --issuer https://idp.example.com --format json

# Read-only live cluster audit; omit --namespace to inspect all namespaces.
zt-verify cluster --context staging --namespace app --fail-on high --format json
# Optional image verification; requires cosign and a public key.
zt-verify cluster --context staging --cosign-key cosign.pub
# Alternatively use keyless verification.
zt-verify cluster --context staging --cosign-identity '.*@example\.com' --cosign-issuer https://issuer.example.com

# Kubernetes NetworkPolicy configuration for a pod pair, including system namespaces.
zt-verify network-path --context staging --source app/client --destination kube-system/dns --port 53 --protocol UDP
# Direct and standard-group RBAC bindings for one service account.
zt-verify identity-impact --context staging --service-account app/backend

# Combine selected sources; flags precede the source path.
zt-verify assess --cluster --context staging --target https://staging.example.com \
  --protected /admin --host-root / --device-report device-posture.json \
  --issuer https://idp.example.com --fail-on high --min-score 70 --format json ./app
```

Use `--insecure` with `score`, `probe`, `identity` or `assess` only for local
test endpoints with untrusted certificates, for example
`zt-verify score --insecure --target https://localhost:8443`. Prefer the token
environment variables shown above: command-line tokens can be exposed in process
listings. `assess` combines source/manifest
scans, optional dependency checks, endpoint, host, device, OIDC and cluster
evidence; it does not run `analyze`, `probe`, `network-path` or
`identity-impact`.

### Reports and gates

`scan`, `host`, `device`, `identity`, `cluster` and `assess` accept
`--fail-on info|low|medium|high|critical|none`, `--min-score N` and
`--format table|json|sarif`. `score` supports `--min-score` and `--format`;
`probe` supports `--format` and gates on findings. `analyze` supports
`--fail-on` and emits JSON. `network-path` and `identity-impact` emit JSON and
are not security gates: exit 0 means the analysis completed.
The default `--fail-on` is `high` where supported, except `assess` defaults to
`none`. See `zt-verify <command> --help` for all flags.

Exit codes are 0 for completion, 1 for a failed gate and 2 for a reported
error. **Known gaps:** some failed probes or advisory lookups can still appear
clean; see [Scope and outstanding work](#scope-and-outstanding-work). Scores
cover measured pillars only, with severity penalties and finding-specific caps;
they are not compliance ratings. The regex source scanner recognizes `zt-ignore` on a line; it
does not suppress manifest or Semgrep findings. Reports may contain sensitive
data: restrict access before storing or sharing them.

## Scope and outstanding work

- **Kubernetes and Istio:** The default-deny check is per workload namespace,
  including system namespaces; policy presence does not prove enforcement.
  Namespace-scoped audits exclude cluster-scoped RBAC and cluster-wide sensor
  coverage. `network-path` models one pod pair's NetworkPolicies, not actual
  connectivity or Istio authorization; relevant IP blocks and named ports are
  unknown (exit 2). Host-networked and self paths are unsupported.
- **Workload identity:** `identity-impact` reports associated pods and direct
  RBAC bindings across namespaces, not effective access, transitive blast
  radius, cloud IAM or Istio identity.
- **Java, AI and dependencies:** `analyze` runs a small embedded Semgrep rule
  pack, not comprehensive analysis. Its report lists scanned files; ignored or
  oversized files may be omitted. `scan` uses regex rules; dependency checks
  cover pinned Go and Python dependencies, not Maven or Gradle.
- **Reliability:** Malformed manifest YAML can be skipped. Some probe failures,
  incomplete dependency collection or failed advisory alias lookups may not
  produce an error. Verify results independently.
- **Other gaps:** JWT signatures, SPIFFE, effective Istio policy, complete CIS
  benchmarks and verified network reachability are not implemented. Host
  checks are Linux-only. See [ROADMAP.md](ROADMAP.md) for planned stories.

## Development

```bash
make test      # go vet and unit tests
make e2e       # CLI and demo fixtures
make dogfood   # scan this repository; requires OSV/KEV network access
```

CI includes fixture checks and a kind cluster audit. SARIF upload is opt-in via
repository variable `UPLOAD_SARIF=true`; the separate Go CodeQL workflow uses
`ENABLE_CODEQL=true`. Both require GitHub code scanning to be available.
