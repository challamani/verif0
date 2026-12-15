// Package runtime probes a live HTTP(S) endpoint: transport security, response
// hardening, authentication enforcement and object-level authorization.
package runtime

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/challamani/verif0/pkg/schema"
)

type Options struct {
	Target      string
	Protected   []string // paths that must reject anonymous and forged credentials
	RequireMTLS bool     // treat acceptance of anonymous TLS clients as a failure
	Insecure    bool     // do not verify the server certificate (local demos only)
}

func newClient(insecure bool) *http.Client {
	return &http.Client{
		Timeout:       10 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: insecure}}, // zt-ignore: opt-in flag
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func parse(target string) (*url.URL, error) {
	u, err := url.Parse(target)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("invalid target %q: want http(s)://host[:port]", target)
	}
	return u, nil
}

func get(ctx context.Context, c *http.Client, url string, hdr map[string]string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err == nil {
		resp.Body.Close()
	}
	return resp, err
}

func isCertError(err error) bool {
	var cv *tls.CertificateVerificationError
	return errors.As(err, &cv)
}

// Posture runs the Zero Trust posture checks against a running endpoint.
func Posture(ctx context.Context, o Options) (schema.Evidence, error) {
	u, err := parse(o.Target)
	if err != nil {
		return schema.Evidence{}, err
	}
	ev := schema.Evidence{Measured: []schema.Pillar{schema.Traffic}}
	add := func(id, title string, sev schema.Severity, p schema.Pillar, std, cwe, evidence string, cap int) {
		ev.Findings = append(ev.Findings, schema.Finding{ID: id, Title: title, Severity: sev, Pillar: p, Standard: std, CWE: cwe, Location: o.Target, Evidence: evidence, Cap: cap})
	}

	client := newClient(o.Insecure)
	resp, err := get(ctx, client, o.Target, nil)
	if err != nil && u.Scheme == "https" && !o.Insecure && isCertError(err) {
		add("ZT-RT-003", "Server certificate is not trusted", schema.High, schema.Traffic, "NIST SP 800-207 Tenet 3 / ASVS 5.0 V12", "CWE-295", err.Error(), 69)
		client = newClient(true) // continue probing the rest
		resp, err = get(ctx, client, o.Target, nil)
	}
	if err != nil {
		return ev, fmt.Errorf("target unreachable: %w", err)
	}
	h := resp.Header

	if u.Scheme != "https" {
		add("ZT-RT-001", "Endpoint served over plaintext HTTP", schema.High, schema.Traffic, "NIST SP 800-207 Tenet 2 / OWASP A04:2025", "CWE-319", u.Scheme, 39)
	} else {
		if acceptsLegacyTLS(u) {
			add("ZT-RT-002", "Server accepts deprecated TLS (<= 1.1)", schema.High, schema.Traffic, "NIST SP 800-52r2 / ASVS 5.0 V12", "CWE-326", "handshake at TLS 1.1 succeeded", 69)
		}
		if !strings.Contains(h.Get("Strict-Transport-Security"), "max-age") {
			add("ZT-RT-004", "HSTS header missing", schema.Medium, schema.Traffic, "OWASP ASVS 5.0 V3", "CWE-319", "", 0)
		}
		if o.RequireMTLS {
			ev.Measured = append(ev.Measured, schema.Authentication)
			c := newClient(true)
			if _, e := get(ctx, c, o.Target, nil); e == nil {
				add("ZT-RT-010", "Mutual TLS not enforced (anonymous client accepted)", schema.Medium, schema.Authentication, "NIST SP 800-207 Tenet 6 / CISA ZTMM Identity", "CWE-306", "", 0)
			}
		}
	}

	if !strings.Contains(h.Get("Content-Security-Policy"), "default-src") && !strings.Contains(h.Get("Content-Security-Policy"), "frame-ancestors") {
		add("ZT-RT-005", "Content-Security-Policy missing", schema.Medium, schema.Traffic, "OWASP ASVS 5.0 V3", "CWE-693", "", 0)
	}
	if !strings.EqualFold(h.Get("X-Content-Type-Options"), "nosniff") {
		add("ZT-RT-006", "X-Content-Type-Options: nosniff missing", schema.Low, schema.Traffic, "OWASP ASVS 5.0 V3", "CWE-693", "", 0)
	}
	if h.Get("X-Frame-Options") == "" && !strings.Contains(h.Get("Content-Security-Policy"), "frame-ancestors") {
		add("ZT-RT-007", "Clickjacking protection missing", schema.Low, schema.Traffic, "OWASP ASVS 5.0 V3", "CWE-1021", "", 0)
	}
	if h.Get("X-Powered-By") != "" || strings.ContainsAny(h.Get("Server"), "0123456789/") {
		add("ZT-RT-008", "Server technology/version disclosed", schema.Low, schema.Traffic, "OWASP A02:2025", "CWE-200", h.Get("Server")+h.Get("X-Powered-By"), 0)
	}
	if h.Get("Access-Control-Allow-Origin") == "*" {
		add("ZT-RT-009", "Wildcard CORS policy", schema.Medium, schema.Traffic, "OWASP A02:2025 / API8:2023", "CWE-942", "Access-Control-Allow-Origin: *", 0)
	}

	if len(o.Protected) > 0 {
		ev.Measured = append(ev.Measured, schema.Authentication)
	}
	for _, p := range o.Protected {
		pu := *u
		pu.Path = p
		for _, tc := range []struct{ id, label, auth string }{
			{"ZT-RT-011", "anonymous request", ""},
			{"ZT-RT-012", "malformed bearer token", "Bearer not.a.jwt"},
			{"ZT-RT-013", "unsigned JWT (alg=none)", "Bearer " + algNoneJWT()},
		} {
			hdr := map[string]string{}
			if tc.auth != "" {
				hdr["Authorization"] = tc.auth
			}
			r, e := get(ctx, client, pu.String(), hdr)
			if e != nil {
				continue // refused at transport level: access denied
			}
			if r.StatusCode >= 200 && r.StatusCode < 300 {
				add(tc.id, fmt.Sprintf("Protected path %s accepts %s", p, tc.label), schema.Critical, schema.Authentication,
					"OWASP A01:2025 / API2:2023 / ASVS V2", "CWE-306", fmt.Sprintf("GET %s -> %d", p, r.StatusCode), 39)
			}
		}
	}
	return ev, nil
}

func algNoneJWT() string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + enc([]byte(`{"sub":"admin","exp":4102444800}`)) + "."
}

func acceptsLegacyTLS(u *url.URL) bool {
	host := u.Host
	if u.Port() == "" {
		host += ":443"
	}
	d := &tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}} // zt-ignore: probing protocol support only
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// BOLAOptions describe a two-tenant differential probe.
type BOLAOptions struct {
	Target    string
	PathTmpl  string // e.g. /orders/{id}
	TokenA    string
	TokenB    string
	ResourceB string // an object owned by tenant B
	Insecure  bool
}

// BOLA first proves the object is reachable by its owner (control), then
// requests it as tenant A. A 2xx for tenant A is a confirmed BOLA/IDOR.
func BOLA(ctx context.Context, o BOLAOptions) (schema.Evidence, error) {
	if _, err := parse(o.Target); err != nil {
		return schema.Evidence{}, err
	}
	ev := schema.Evidence{Measured: []schema.Pillar{schema.Entitlements}}
	u := strings.TrimRight(o.Target, "/") + strings.ReplaceAll(o.PathTmpl, "{id}", url.PathEscape(o.ResourceB))
	c := newClient(o.Insecure)

	ctl, err := get(ctx, c, u, map[string]string{"Authorization": "Bearer " + o.TokenB})
	if err != nil {
		return ev, fmt.Errorf("control request failed: %w", err)
	}
	if ctl.StatusCode < 200 || ctl.StatusCode >= 300 {
		return ev, fmt.Errorf("inconclusive: owner (token-b) got HTTP %d for %s", ctl.StatusCode, u)
	}
	r, err := get(ctx, c, u, map[string]string{"Authorization": "Bearer " + o.TokenA})
	if err != nil {
		return ev, nil // connection refused for A: access denied
	}
	if r.StatusCode >= 200 && r.StatusCode < 300 {
		ev.Findings = append(ev.Findings, schema.Finding{
			ID: "ZT-RT-020", Title: "Tenant A can access Tenant B's object (BOLA/IDOR)", Severity: schema.Critical, Pillar: schema.Entitlements,
			Standard: "OWASP API1:2023 / NIST SP 800-207 Tenet 4", CWE: "CWE-639", Location: u,
			Evidence: fmt.Sprintf("HTTP %d with tenant-A token", r.StatusCode), Cap: 39,
		})
	}
	return ev, nil
}
