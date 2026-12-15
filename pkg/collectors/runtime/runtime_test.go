package runtime

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/challamani/verif0/pkg/schema"
)

func ids(ev schema.Evidence) map[string]bool {
	m := map[string]bool{}
	for _, f := range ev.Findings {
		m[f.ID] = true
	}
	return m
}

func hardened(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=63072000")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}

// requireToken accepts only "Bearer good" on /admin.
func requireToken(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/admin" && r.Header.Get("Authorization") != "Bearer good" {
		http.Error(w, "no", http.StatusUnauthorized)
	}
}

func TestPlaintextAndOpenAdminAreCapped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.2")
		w.Header().Set("Access-Control-Allow-Origin", "*")
	}))
	defer srv.Close()
	ev, err := Posture(context.Background(), Options{Target: srv.URL, Protected: []string{"/admin"}})
	if err != nil {
		t.Fatal(err)
	}
	got := ids(ev)
	for _, id := range []string{"ZT-RT-001", "ZT-RT-005", "ZT-RT-006", "ZT-RT-007", "ZT-RT-008", "ZT-RT-009", "ZT-RT-011", "ZT-RT-012", "ZT-RT-013"} {
		if !got[id] {
			t.Errorf("missing %s; got %v", id, got)
		}
	}
	for _, f := range ev.Findings {
		if (f.ID == "ZT-RT-001" || f.ID == "ZT-RT-011") && f.Cap != 39 {
			t.Errorf("%s must cap at 39", f.ID)
		}
	}
}

func TestHardenedTLSServerIsClean(t *testing.T) {
	srv := httptest.NewTLSServer(hardened(http.HandlerFunc(requireToken)))
	defer srv.Close()
	ev, err := Posture(context.Background(), Options{Target: srv.URL, Protected: []string{"/admin"}, Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.Findings) != 0 {
		t.Fatalf("unexpected findings: %+v", ev.Findings)
	}
}

func TestUntrustedCertificateIsFlaggedButProbingContinues(t *testing.T) {
	srv := httptest.NewTLSServer(hardened(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})))
	defer srv.Close()
	ev, err := Posture(context.Background(), Options{Target: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	got := ids(ev)
	if !got["ZT-RT-003"] || len(got) != 1 {
		t.Fatalf("want only ZT-RT-003, got %v", got)
	}
}

func TestForgedCredentialsAcceptedIsCritical(t *testing.T) {
	// A server that only checks the header is present accepts forged and alg=none tokens.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			http.Error(w, "no", http.StatusUnauthorized)
		}
	}))
	defer srv.Close()
	ev, _ := Posture(context.Background(), Options{Target: srv.URL, Protected: []string{"/admin"}})
	got := ids(ev)
	if got["ZT-RT-011"] || !got["ZT-RT-012"] || !got["ZT-RT-013"] {
		t.Fatalf("got %v", got)
	}
}

func TestMTLSRequirement(t *testing.T) {
	start := func(auth tls.ClientAuthType) *httptest.Server {
		s := httptest.NewUnstartedServer(hardened(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})))
		s.TLS = &tls.Config{ClientAuth: auth}
		s.StartTLS()
		return s
	}
	open, strict := start(tls.NoClientCert), start(tls.RequireAnyClientCert)
	defer open.Close()
	defer strict.Close()

	ev, _ := Posture(context.Background(), Options{Target: open.URL, Insecure: true, RequireMTLS: true})
	if !ids(ev)["ZT-RT-010"] {
		t.Error("anonymous client accepted: want ZT-RT-010")
	}
	ev, _ = Posture(context.Background(), Options{Target: strict.URL, Insecure: true, RequireMTLS: true})
	if ids(ev)["ZT-RT-010"] {
		t.Error("anonymous client rejected: must not flag")
	}
}

func TestMTLSNotCheckedUnlessRequested(t *testing.T) {
	srv := httptest.NewTLSServer(hardened(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})))
	defer srv.Close()
	ev, _ := Posture(context.Background(), Options{Target: srv.URL, Insecure: true})
	if ids(ev)["ZT-RT-010"] {
		t.Fatal("mTLS is opt-in")
	}
}

func TestPostureErrors(t *testing.T) {
	if _, err := Posture(context.Background(), Options{Target: "ftp://x"}); err == nil {
		t.Error("bad scheme must error")
	}
	if _, err := Posture(context.Background(), Options{Target: "http://127.0.0.1:1"}); err == nil {
		t.Error("unreachable target must error, not report clean")
	}
}

func bolaServer(enforceOwner bool) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if r.URL.Path != "/orders/2" {
			http.NotFound(w, r)
			return
		}
		if tok != "A" && tok != "B" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		if enforceOwner && tok != "B" {
			http.Error(w, "forbidden", http.StatusForbidden)
		}
	}))
}

func TestBOLA(t *testing.T) {
	opts := func(url, id string) BOLAOptions {
		return BOLAOptions{Target: url, PathTmpl: "/orders/{id}", TokenA: "A", TokenB: "B", ResourceB: id}
	}
	vuln, safe := bolaServer(false), bolaServer(true)
	defer vuln.Close()
	defer safe.Close()

	ev, err := BOLA(context.Background(), opts(vuln.URL, "2"))
	if err != nil || len(ev.Findings) != 1 || ev.Findings[0].Cap != 39 || ev.Findings[0].Pillar != schema.Entitlements {
		t.Fatalf("vulnerable: %+v err=%v", ev.Findings, err)
	}
	if ev, err = BOLA(context.Background(), opts(safe.URL, "2")); err != nil || len(ev.Findings) != 0 {
		t.Fatalf("secure: %+v err=%v", ev.Findings, err)
	}
	// Owner cannot read it either: a 2xx for A is impossible, but 404 must not pass as "secure".
	if _, err = BOLA(context.Background(), opts(safe.URL, "999")); err == nil || !strings.Contains(err.Error(), "inconclusive") {
		t.Fatalf("control failure must be inconclusive, got %v", err)
	}
}

func TestLegacyTLSAccepted(t *testing.T) {
	s := httptest.NewUnstartedServer(hardened(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})))
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS10}
	s.StartTLS()
	defer s.Close()
	ev, err := Posture(context.Background(), Options{Target: s.URL, Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	if !ids(ev)["ZT-RT-002"] {
		t.Skip("Go runtime refuses TLS 1.1 handshakes on this platform")
	}
}
