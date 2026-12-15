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
| `score --target URL` | Live endpoint: TLS, headers, CORS, anonymous/forged-JWT access, optional mTLS |
| `probe --target URL --path /o/{id}` | Two-tenant BOLA/IDOR proof (`ZT_TOKEN_A`/`ZT_TOKEN_B`) |
| `host [--root /]` | Linux node hardening (CIS); reads files under `--root` |
| `device --report f.json` | Device trust from MDM/EDR export |
| `identity --issuer URL [--token JWT]` | OIDC discovery/JWKS and token claims |
| `cluster [--context C]` | Live cluster via read-only `kubectl`; `--cosign-key` verifies image signatures |
| `assess …` | Any combination of the above, one combined score |

Gates on all commands: `--fail-on SEV`, `--min-score N`, `--format table|json|sarif`.
Exit codes: `0` pass, `1` gate failed, `2` error (a failed feed or inconclusive probe is never a pass).
Suppress a line with a `zt-ignore` comment.

```yaml
- run: zt-verify scan --kev --fail-on high .
- run: zt-verify score --target https://staging.example.com --protected /admin --min-score 70
```

## Scoring

Pillar = 100 − penalties (Critical 40, High 20, Medium 10, Low 3). Weights: Authentication 30, Entitlements 25, Traffic 20, Device 15, Visibility 10; only measured pillars count. Findings may cap the total at 39 or 69 (e.g. plaintext transport, BOLA, KEV CVE, root containers). Stages: <40 Traditional, 40–69 Initial, 70–89 Advanced, ≥90 Optimal.

## Develop and test

Requires Go (see `go.mod`); `kubectl` only for `cluster`.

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

## Limitations

`host` is Linux-only; the code scanner is regex-based; thresholds are not configurable. Not implemented: OPA/Rego, Semgrep, reachability, EPSS, SPIFFE, JWT signature verification.
