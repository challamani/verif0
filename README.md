# verif0 — `zt-verify`

Deterministic Zero Trust scoring and vulnerability verification CLI (Go, Apache-2.0).
Every finding cites an authoritative source: NIST SP 800-207, CISA ZTMM, OWASP Top 10:2025 / API Security Top 10:2023 / ASVS 5.0, MITRE CWE, CIS Kubernetes/Docker, SLSA, OSV.dev, CISA KEV.

## Build & test

```bash
make build   # bin/zt-verify
make test    # vet + unit tests
make e2e     # builds CLI, starts insecure + secure demo servers, node/device fixtures, asserts results
```

## Commands

| Command | What it checks |
| :-- | :-- |
| `scan <path>...` | Source/Dockerfile rules, Kubernetes + Istio manifests (privileged, root, default-deny NetworkPolicy, RBAC wildcards, PERMISSIVE mTLS) |
| `scan --osv` / `--kev` | Dependencies (`go.mod`, `requirements.txt`) via OSV.dev; `--kev` escalates CISA-KEV exploited CVEs |
| `score --target URL` | Live endpoint: TLS version/cert, HSTS and headers, CORS, anonymous / forged-JWT (`alg=none`) access to `--protected` paths, optional `--require-mtls` |
| `host [--root /]` | Node hardening (CIS): sysctl, sshd, Secure Boot, lockdown, TPM, disk encryption, AppArmor/SELinux, auditd, kubelet config, Docker daemon/socket |
| `device --report f.json` | Device trust from an MDM/EDR export: managed, encrypted, patched, EDR alive, jailbreak, report freshness (missing signal = fail) |
| `identity --issuer URL [--token JWT]` | OIDC discovery + JWKS (HTTPS, PKCE S256, no `none`/HMAC, RSA ≥2048, implicit/password grants, DPoP/mTLS binding) and token claims (`aud`, `exp`, lifetime, `amr`/`acr`, `cnf`) |
| `cluster [--context C]` | Live Kubernetes via read-only `kubectl`: workloads, RBAC, Ingress TLS, PSA labels, NetworkPolicy, Istio mTLS, runtime sensor (Falco/Tetragon/Tracee); `--cosign-key` verifies image signatures |
| `assess [paths] --target … --host-root … --device-report … --issuer … --cluster` | Runs every requested source and emits **one** Zero Trust score |
| `probe --target URL --path /orders/{id} ...` | Two-tenant BOLA/IDOR proof (owner control request, then tenant A) |

Gates on every command: `--format table|json|sarif`, `--fail-on SEV`, `--min-score N`; also `--insecure`, `--insecure` (local demos only).
Exit codes: `0` pass · `1` gate failed · `2` error. Suppress a line with a `zt-ignore` comment.

## CI/CD

```yaml
- run: zt-verify scan --kev --fail-on high --format sarif . > zt.sarif
- run: zt-verify score --target https://staging.example.com --protected /admin --min-score 70
- run: zt-verify assess --kev --cluster --cosign-key cosign.pub --host-root / --min-score 70 .   # one combined score
- run: zt-verify probe --target https://staging.example.com --path '/orders/{id}' --resource-b "$ID_B"   # tokens via ZT_TOKEN_A / ZT_TOKEN_B
```

## Scoring

`pillar = max(0, 100 − Σ penalties)` (Critical 40, High 20, Medium 10, Low 3).
Weights: Authentication 30, Entitlements 25, Traffic 20, Device 15, Visibility 10; only pillars a collector measured count.
Circuit-breakers cap the total: **39** for plaintext transport, anonymous/forged access, BOLA, or KEV-exploited CVEs; **69** for untrusted/legacy TLS, root containers, missing default-deny NetworkPolicy, PERMISSIVE mTLS, unmanaged/unencrypted devices, unsigned images, empty passwords.
Stages: Traditional <40 · Initial 40–69 · Advanced 70–89 · Optimal ≥90.

## Layout

```
cmd/zt-verify            CLI + exit-code gating
pkg/schema               Finding/Evidence model, table + SARIF writers
pkg/scoring              pillar scoring + circuit-breakers
pkg/collectors/{code,env,vuln,runtime,host,device,identity,platform}
examples/                vulnerable-app, secure-app, demo-server (HTTP + OIDC), node-hardened/weak rootfs, device reports
scripts/e2e.sh           end-to-end check against the examples
```

## Roadmap

Not yet implemented: OPA/Rego policy engine, Semgrep taint rules, call-graph reachability, EPSS, Cilium / SPIFFE collectors, JWT signature verification, Hubble/Envoy flow ingestion, OpenAPI-driven probing, MCP AI agent. See [AGENTS.md](AGENTS.md) to contribute.
