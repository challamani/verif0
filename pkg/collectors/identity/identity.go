// Package identity audits an OIDC/OAuth2 identity provider and, optionally, a
// sample access token. It maps to NIST SP 800-63B/C, OAuth 2.0 Security BCP
// (RFC 9700), OAuth 2.1 and OWASP ASVS 5.0 V9/V10. Token checks are claim analysis
// only; they do not validate signatures.
package identity

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/challamani/verif0/pkg/schema"
)

// Options configures the audit.
type Options struct {
	Issuer   string
	Token    string // optional JWT to analyse
	Insecure bool   // skip TLS verification (local demos only)
	Client   *http.Client
	Now      time.Time
}

const (
	bcp   = "RFC 9700 (OAuth 2.0 Security BCP)"
	n63   = "NIST SP 800-63B"
	asvs  = "OWASP ASVS 5.0 V9/V10"
	maxTL = time.Hour
)

// Audit fetches discovery + JWKS and analyses them. Fetch failures are errors.
func Audit(ctx context.Context, o Options) (schema.Evidence, error) {
	if o.Issuer == "" {
		return schema.Evidence{}, fmt.Errorf("issuer is required")
	}
	if o.Client == nil {
		o.Client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: o.Insecure, MinVersion: tls.VersionTLS12}}} // zt-ignore: opt-in demo flag
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	iss := strings.TrimRight(o.Issuer, "/")
	var out []schema.Finding
	add := func(id, title string, sev schema.Severity, p schema.Pillar, std, ev string, cap int) {
		out = append(out, schema.Finding{ID: id, Title: title, Severity: sev, Pillar: p, Standard: std, Location: iss, Evidence: ev, Cap: cap})
	}

	var disc struct {
		Issuer       string   `json:"issuer"`
		JWKSURI      string   `json:"jwks_uri"`
		PKCE         []string `json:"code_challenge_methods_supported"`
		IDTokenAlgs  []string `json:"id_token_signing_alg_values_supported"`
		GrantTypes   []string `json:"grant_types_supported"`
		RespTypes    []string `json:"response_types_supported"`
		DPoPAlgs     []string `json:"dpop_signing_alg_values_supported"`
		MTLSBound    bool     `json:"tls_client_certificate_bound_access_tokens"`
		AuthEndpoint string   `json:"authorization_endpoint"`
		TokenEnd     string   `json:"token_endpoint"`
	}
	if err := getJSON(ctx, o.Client, iss+"/.well-known/openid-configuration", &disc); err != nil {
		return schema.Evidence{}, fmt.Errorf("oidc discovery: %w", err)
	}

	if !strings.HasPrefix(iss, "https://") {
		add("ZT-ID-001", "Identity provider is not served over HTTPS", schema.Critical, schema.Authentication, bcp, "issuer "+iss, 39)
	}
	if strings.TrimRight(disc.Issuer, "/") != iss {
		add("ZT-ID-002", "Discovery issuer does not match requested issuer (mix-up risk)", schema.High, schema.Authentication, bcp+" §4.4", "got "+disc.Issuer, 0)
	}
	for _, u := range []string{disc.AuthEndpoint, disc.TokenEnd, disc.JWKSURI} {
		if strings.HasPrefix(u, "http://") {
			add("ZT-ID-003", "IdP endpoint advertised over plaintext HTTP", schema.High, schema.Traffic, bcp, u, 0)
		}
	}
	if !contains(disc.PKCE, "S256") {
		add("ZT-ID-004", "PKCE S256 not supported", schema.Medium, schema.Authentication, bcp+" §2.1.1", fmt.Sprint(disc.PKCE), 0)
	}
	if contains(disc.IDTokenAlgs, "none") {
		add("ZT-ID-005", "IdP advertises unsigned tokens (alg=none)", schema.Critical, schema.Authentication, "RFC 8725 §3.2", "none in id_token_signing_alg_values_supported", 39)
	}
	for _, a := range disc.IDTokenAlgs {
		if strings.HasPrefix(a, "HS") {
			add("ZT-ID-006", "IdP signs with shared-secret HMAC algorithm", schema.Medium, schema.Authentication, "RFC 8725 §3.1", a, 0)
			break
		}
	}
	if contains(disc.GrantTypes, "password") || contains(disc.RespTypes, "token") {
		add("ZT-ID-007", "Deprecated implicit/password grant is enabled", schema.High, schema.Authentication, bcp+" §2.1.2/§2.4", "password or implicit flow advertised", 0)
	}
	if len(disc.DPoPAlgs) == 0 && !disc.MTLSBound {
		add("ZT-ID-008", "Access tokens are not sender-constrained (no DPoP / mTLS binding)", schema.Low, schema.Authentication, "RFC 9449 / RFC 8705", "bearer-only", 0)
	}

	if disc.JWKSURI == "" {
		add("ZT-ID-009", "Discovery document has no jwks_uri", schema.Medium, schema.Authentication, "OpenID Connect Discovery 1.0", "", 0)
	} else {
		var jwks struct {
			Keys []struct {
				Kty string `json:"kty"`
				Kid string `json:"kid"`
				Alg string `json:"alg"`
				N   string `json:"n"`
			} `json:"keys"`
		}
		if err := getJSON(ctx, o.Client, disc.JWKSURI, &jwks); err != nil {
			return schema.Evidence{}, fmt.Errorf("jwks: %w", err)
		}
		if len(jwks.Keys) == 0 {
			add("ZT-ID-009", "JWKS contains no keys", schema.Medium, schema.Authentication, "RFC 7517", "", 0)
		}
		for _, k := range jwks.Keys {
			if k.Alg == "none" {
				add("ZT-ID-005", "JWKS key declares alg=none", schema.Critical, schema.Authentication, "RFC 8725 §3.2", "kid "+k.Kid, 39)
			}
			if k.Kty == "RSA" {
				if raw, err := base64.RawURLEncoding.DecodeString(k.N); err == nil {
					if bits := new(big.Int).SetBytes(raw).BitLen(); bits < 2048 {
						add("ZT-ID-010", "RSA signing key shorter than 2048 bits", schema.High, schema.Authentication, "NIST SP 800-57 / 800-131A", fmt.Sprintf("kid %s: %d bits", k.Kid, bits), 0)
					}
				}
			}
		}
	}

	if o.Token != "" {
		out = append(out, analyseToken(o.Token, iss, o.Now)...)
	}
	return schema.Evidence{Findings: out, Measured: []schema.Pillar{schema.Authentication}}, nil
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func getJSON(ctx context.Context, c *http.Client, url string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}

// analyseToken inspects JWT header and claims without verifying the signature.
func analyseToken(tok, issuer string, now time.Time) []schema.Finding {
	loc := "token"
	var out []schema.Finding
	add := func(id, title string, sev schema.Severity, ev string, cap int) {
		out = append(out, schema.Finding{ID: id, Title: title, Severity: sev, Pillar: schema.Authentication, Standard: "RFC 8725 / " + n63, Location: loc, Evidence: ev, Cap: cap})
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		add("ZT-TOK-001", "Token is not a well-formed JWT", schema.Medium, "expected 3 segments", 0)
		return out
	}
	var hdr struct{ Alg string }
	var cl struct {
		Iss string          `json:"iss"`
		Aud json.RawMessage `json:"aud"`
		Exp *int64          `json:"exp"`
		Iat *int64          `json:"iat"`
		Cnf json.RawMessage `json:"cnf"`
		AMR []string        `json:"amr"`
		ACR string          `json:"acr"`
		Dev json.RawMessage `json:"device_id"`
	}
	if decode(parts[0], &hdr) != nil || decode(parts[1], &cl) != nil {
		add("ZT-TOK-001", "Token header/claims are not valid base64url JSON", schema.Medium, "", 0)
		return out
	}
	if strings.EqualFold(hdr.Alg, "none") || hdr.Alg == "" {
		add("ZT-TOK-002", "Token is unsigned (alg=none)", schema.Critical, "alg="+hdr.Alg, 39)
	}
	if cl.Iss != issuer {
		add("ZT-TOK-003", "Token issuer does not match the configured issuer", schema.High, "iss="+cl.Iss, 0)
	}
	if len(cl.Aud) == 0 {
		add("ZT-TOK-004", "Token has no audience (confused-deputy risk)", schema.Medium, "", 0)
	}
	switch {
	case cl.Exp == nil:
		add("ZT-TOK-005", "Token has no expiry", schema.High, "", 0)
	case time.Unix(*cl.Exp, 0).Before(now):
		add("ZT-TOK-006", "Token is expired", schema.Medium, time.Unix(*cl.Exp, 0).UTC().Format(time.RFC3339), 0)
	case cl.Iat != nil && time.Duration(*cl.Exp-*cl.Iat)*time.Second > maxTL:
		add("ZT-TOK-007", "Token lifetime exceeds 1 hour", schema.Medium, (time.Duration(*cl.Exp-*cl.Iat) * time.Second).String(), 0)
	}
	if len(cl.Cnf) == 0 {
		add("ZT-TOK-008", "Token is not sender-constrained (no cnf claim)", schema.Low, "", 0)
	}
	mfa := false
	for _, a := range cl.AMR {
		mfa = mfa || a == "mfa" || a == "otp" || a == "hwk" || a == "swk"
	}
	if !mfa && cl.ACR == "" {
		add("ZT-TOK-009", "Token carries no evidence of strong authentication (amr/acr)", schema.Medium, "", 0)
	}
	if len(cl.Dev) == 0 && len(cl.Cnf) == 0 {
		add("ZT-TOK-010", "Token is not bound to a device", schema.Low, "no device_id or cnf claim", 0)
	}
	return out
}

func decode(seg string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
