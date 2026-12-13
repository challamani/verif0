# verif0
Zero Trust Posture & Vulnerability Verification Engine (zt-verify)
​An open-source (Apache 2.0) security posture and vulnerability verification engine that evaluates applications, hosting environments, and live runtime traffic against Zero Trust Architecture (ZTA) principles—anchored strictly to authentic, verifiable sources of truth rather than assumptions, self-reported configs, or AI hallucinations.
​The Core Problem: Why Security Posture Scores Lie
​Modern Application Security suffers from fragmented verification and unverified trust:
​1. Siloed Scanners: SAST scans Java/Python source code, CSPM audits Kubernetes/Cloud configs, and API gateways enforce tokens—yet nothing correlates whether an OAuth scope checked in code actually aligns with Kubernetes NetworkPolicy, mTLS enforcement, and real object-level entitlements.
​2. Stale & Unauthentic Data: Relying on static documentation, developer annotations, or unverified vulnerability feeds leads to alert fatigue (thousands of unreachable CVEs) and blind spots (runtime configuration drift, permissive mTLS fallbacks, and Broken Object Level Authorization).
​3. Non-Deterministic Scoring: Asking an LLM to "rate security" produces inconsistent, un-auditable results.
​zt-verify solves this by grounding every check in cryptographic, authoritative, and runtime-observed sources of truth, evaluated deterministically via Open Policy Agent (OPA) and correlated by an AI Security Agent.
​Authoritative Sources of Truth (Zero Trust & Vulnerabilities)
​Every measurement and vulnerability finding in zt-verify is backed by canonical standards and primary telemetry:

Domain Authoritative Standards & Feeds Primary Technical Evidence (Ground Truth)
Zero Trust Architecture • NIST SP 800-207 (Zero Trust Architecture)
• CISA Zero Trust Maturity Model (ZTMM v2.0)
• NSA Zero Trust Security Model • SPIFFE / SPIRE X.509 SVIDs (cryptographic workload identity)
• OIDC Discovery (.well-known/openid-configuration) & JWKS keys
• Istio / Envoy PeerAuthentication & Cilium eBPF flow logs
Application & API Vulnerabilities • OWASP ASVS v4.0 / v5.0 (Application Security Verification Standard)
• OWASP Top 10 (2021) & OWASP API Security Top 10 (2023)
• MITRE CWE (Common Weakness Enumeration) • AST & Taint Data-Flow Graphs (Source \rightarrow Guard \rightarrow Sink) via Semgrep OSS
• OpenAPI / gRPC Contracts extracted directly from bytecode/routes
• Live Multi-Tenant HTTP/gRPC Replay Probes (BOLA/IDOR proof)
Supply Chain & CVE Intelligence • OSV.dev (Open Source Vulnerabilities)
• NVD (National Vulnerability Database) & GHSA
• CISA KEV (Known Exploited Vulnerabilities Catalog)
• EPSS (Exploit Prediction Scoring System) • CycloneDX / SPDX SBOMs generated from lockfiles & JAR/Wheel artifacts
• Call-Graph Reachability (verifying vulnerable symbols are invoked)
• Runtime Loaded Libraries observed via eBPF / JVM agents
Infrastructure & Device Posture • CIS Benchmarks (Kubernetes, Docker, Linux, Cloud)
• SLSA (Supply-chain Levels for Software Artifacts) • Live Kubernetes API State (read-only cluster posture vs. IaC drift)
• Sigstore / Cosign cryptographic image signatures & attestations
• MDM / mTLS Client Cert (cnf) device posture claims

Draft 
https://share.gemini.google/6DjKDqrbjVu8