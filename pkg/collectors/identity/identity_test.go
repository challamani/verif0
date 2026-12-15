package identity

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/challamani/verif0/pkg/schema"
)

var now = time.Unix(1_700_000_000, 0)

func jwt(hdr, claims map[string]any) string {
	e := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	return e(hdr) + "." + e(claims) + ".sig"
}

func idp(t *testing.T, disc func(base string) map[string]any, keyBits int) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(disc(srv.URL))
		case "/jwks":
			k, _ := rsa.GenerateKey(rand.Reader, keyBits)
			json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{"kty": "RSA", "kid": "k1", "n": base64.RawURLEncoding.EncodeToString(k.N.Bytes())}}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func ids(t *testing.T, o Options) map[string]int {
	t.Helper()
	o.Now = now
	ev, err := Audit(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]int{}
	for _, f := range ev.Findings {
		m[f.ID]++
	}
	return m
}

func weakDisc(base string) map[string]any {
	return map[string]any{"issuer": base, "jwks_uri": base + "/jwks", "id_token_signing_alg_values_supported": []string{"none", "HS256"},
		"grant_types_supported": []string{"password"}, "authorization_endpoint": base + "/auth"}
}

func TestWeakIdP(t *testing.T) {
	srv := idp(t, weakDisc, 1024)
	m := ids(t, Options{Issuer: srv.URL})
	for _, id := range []string{"ZT-ID-001", "ZT-ID-003", "ZT-ID-004", "ZT-ID-005", "ZT-ID-006", "ZT-ID-007", "ZT-ID-008", "ZT-ID-010"} {
		if m[id] == 0 {
			t.Errorf("missing %s in %v", id, m)
		}
	}
}

func TestStrongIdP(t *testing.T) {
	srv := idp(t, func(b string) map[string]any {
		return map[string]any{"issuer": b, "jwks_uri": b + "/jwks", "code_challenge_methods_supported": []string{"S256"},
			"id_token_signing_alg_values_supported": []string{"RS256", "ES256"}, "grant_types_supported": []string{"authorization_code"},
			"dpop_signing_alg_values_supported": []string{"ES256"}}
	}, 2048)
	m := ids(t, Options{Issuer: srv.URL})
	delete(m, "ZT-ID-001") // httptest is plain HTTP
	delete(m, "ZT-ID-003")
	if len(m) != 0 {
		t.Fatalf("%v", m)
	}
}

func TestIssuerMismatchAndFetchErrors(t *testing.T) {
	srv := idp(t, func(b string) map[string]any {
		return map[string]any{"issuer": "https://evil.example", "jwks_uri": b + "/jwks"}
	}, 2048)
	if m := ids(t, Options{Issuer: srv.URL}); m["ZT-ID-002"] != 1 {
		t.Fatalf("%v", m)
	}
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	if _, err := Audit(context.Background(), Options{Issuer: dead.URL}); err == nil {
		t.Fatal("unreachable IdP must error")
	}
	if _, err := Audit(context.Background(), Options{}); err == nil {
		t.Fatal("empty issuer must error")
	}
}

func TestTokenAnalysis(t *testing.T) {
	iss := "https://idp.example"
	exp := now.Add(10 * time.Minute).Unix()
	good := jwt(map[string]any{"alg": "RS256"}, map[string]any{"iss": iss, "aud": "api", "exp": exp, "iat": now.Unix(), "amr": []string{"mfa"}, "cnf": map[string]any{"jkt": "x"}})
	if f := analyseToken(good, iss, now); len(f) != 0 {
		t.Fatalf("%+v", f)
	}
	bad := jwt(map[string]any{"alg": "none"}, map[string]any{"iss": "other", "exp": now.Add(-time.Hour).Unix()})
	got := map[string]int{}
	for _, f := range analyseToken(bad, iss, now) {
		got[f.ID]++
	}
	for _, id := range []string{"ZT-TOK-002", "ZT-TOK-003", "ZT-TOK-004", "ZT-TOK-006", "ZT-TOK-008", "ZT-TOK-009", "ZT-TOK-010"} {
		if got[id] != 1 {
			t.Errorf("missing %s in %v", id, got)
		}
	}
	long := jwt(map[string]any{"alg": "RS256"}, map[string]any{"iss": iss, "aud": "a", "exp": now.Add(24 * time.Hour).Unix(), "iat": now.Unix()})
	if f := analyseToken(long, iss, now); fmt.Sprint(f) == "" || !hasID(f, "ZT-TOK-007") {
		t.Fatal("long-lived token must be flagged")
	}
	if f := analyseToken("garbage", iss, now); !hasID(f, "ZT-TOK-001") {
		t.Fatal("malformed token must be flagged")
	}
}

func hasID(fs []schema.Finding, id string) bool {
	for _, f := range fs {
		if f.ID == id {
			return true
		}
	}
	return false
}
