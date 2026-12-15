package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func exec(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var o, e bytes.Buffer
	code = run(context.Background(), args, &o, &e)
	return code, o.String(), e.String()
}

func TestScanExitCodes(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want int
	}{
		{"vulnerable app fails default gate", []string{"scan", "../../examples/vulnerable-app"}, 1},
		{"secure app passes", []string{"scan", "../../examples/secure-app"}, 0},
		{"fail-on none never fails", []string{"scan", "--fail-on", "none", "../../examples/vulnerable-app"}, 0},
		{"min-score gate", []string{"scan", "--fail-on", "none", "--min-score", "90", "../../examples/vulnerable-app"}, 1},
		{"missing path is an error", []string{"scan", "./does-not-exist"}, 2},
		{"bad severity is an error", []string{"scan", "--fail-on", "nope", "../../examples/secure-app"}, 2},
		{"bad format is an error", []string{"scan", "--format", "xml", "../../examples/secure-app"}, 2},
		{"no args is a usage error", nil, 2},
		{"unknown command", []string{"frobnicate"}, 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got, _, _ := exec(t, tc.args...); got != tc.want {
				t.Fatalf("exit %d, want %d", got, tc.want)
			}
		})
	}
}

func TestNetworkPathArgumentValidation(t *testing.T) {
	for _, args := range [][]string{
		{"network-path"},
		{"network-path", "--source", "a/b", "--destination", "c/d", "--port", "0"},
		{"network-path", "--source", "a/b", "--destination", "c/d", "--port", "443", "--protocol", "ICMP"},
	} {
		if code, _, _ := exec(t, args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}

func TestNetworkPathReportAndUnknownExit(t *testing.T) {
	const items = `{"kind":"List","items":[
		{"kind":"Namespace","metadata":{"name":"a"}},
		{"kind":"Namespace","metadata":{"name":"b"}},
		{"kind":"Pod","metadata":{"name":"src","namespace":"a"},"spec":{}},
		{"kind":"Pod","metadata":{"name":"dst","namespace":"b"},"spec":{}},
		{"kind":"NetworkPolicy","metadata":{"name":"cidr","namespace":"b"},"spec":{"podSelector":{},"ingress":[{"from":[{"ipBlock":{"cidr":"10.0.0.0/8"}}]}]}}
	]}`
	fake := func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name != "kubectl" {
			t.Fatalf("unexpected command %s", name)
		}
		if args[0] == "api-resources" {
			return nil, nil
		}
		return []byte(items), nil
	}
	var out, errw bytes.Buffer
	code := networkPath(context.Background(), []string{"--source", "a/src", "--destination", "b/dst", "--port", "443"}, &out, &errw, fake)
	var report struct {
		Ingress string `json:"destination_ingress"`
		Egress  string `json:"source_egress"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if code != 2 || report.Ingress != "unknown" || report.Egress != "allowed" || !strings.Contains(errw.String(), "inconclusive") {
		t.Fatalf("exit=%d report=%+v stderr=%s", code, report, errw.String())
	}

	out.Reset()
	errw.Reset()
	allowed := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if args[0] == "api-resources" {
			return nil, nil
		}
		return []byte(`{"kind":"List","items":[
			{"kind":"Namespace","metadata":{"name":"a"}},
			{"kind":"Namespace","metadata":{"name":"b"}},
			{"kind":"Pod","metadata":{"name":"src","namespace":"a"},"spec":{}},
			{"kind":"Pod","metadata":{"name":"dst","namespace":"b"},"spec":{}}
		]}`), nil
	}
	code = networkPath(context.Background(), []string{"--source", "a/src", "--destination", "b/dst", "--port", "443"}, &out, &errw, allowed)
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if code != 0 || report.Ingress != "allowed" || report.Egress != "allowed" || errw.Len() != 0 {
		t.Fatalf("exit=%d report=%+v stderr=%s", code, report, errw.String())
	}
}

func TestScanJSONContract(t *testing.T) {
	_, out, _ := exec(t, "scan", "--format", "json", "--fail-on", "none", "../../examples/vulnerable-app")
	var res struct {
		Score    int    `json:"score"`
		Stage    string `json:"stage"`
		Findings []struct {
			ID, Standard string
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if len(res.Findings) == 0 || res.Stage == "" {
		t.Fatalf("%+v", res)
	}
	if res.Score >= 70 {
		t.Errorf("vulnerable app must not reach Advanced, got %d (%s)", res.Score, res.Stage)
	}
	for _, f := range res.Findings {
		if f.Standard == "" {
			t.Errorf("finding %s has no authoritative standard", f.ID)
		}
	}
	_, clean, _ := exec(t, "scan", "--format", "json", "../../examples/secure-app")
	if !strings.Contains(clean, `"findings": []`) || !strings.Contains(clean, `"score": 100`) {
		t.Errorf("secure-app should score 100 with empty findings:\n%s", clean)
	}
}

func TestScoreCommand(t *testing.T) {
	open := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer open.Close()
	good := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=1")
		h.Set("Content-Security-Policy", "default-src 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		if r.URL.Path == "/admin" {
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer good.Close()

	if c, out, _ := exec(t, "score", "--target", open.URL, "--protected", "/admin", "--min-score", "70"); c != 1 || !strings.Contains(out, "Traditional") {
		t.Errorf("insecure target: exit %d\n%s", c, out)
	}
	if c, out, _ := exec(t, "score", "--target", good.URL, "--protected", "/admin", "--insecure", "--min-score", "70"); c != 0 || !strings.Contains(out, "Optimal") {
		t.Errorf("hardened target: exit %d\n%s", c, out)
	}
	if c, _, _ := exec(t, "score", "--target", "http://127.0.0.1:1"); c != 2 {
		t.Errorf("unreachable target must be exit 2, got %d", c)
	}
	if c, _, _ := exec(t, "score"); c != 2 {
		t.Errorf("missing --target must be exit 2, got %d", c)
	}
}

func TestProbeCommand(t *testing.T) {
	mk := func(enforce bool) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tok := r.Header.Get("Authorization")
			if enforce && tok != "Bearer B" {
				http.Error(w, "no", http.StatusForbidden)
			}
		}))
	}
	vuln, safe := mk(false), mk(true)
	defer vuln.Close()
	defer safe.Close()
	base := []string{"probe", "--path", "/orders/{id}", "--token-a", "A", "--token-b", "B", "--resource-b", "2", "--target"}
	if c, out, _ := exec(t, append(base, vuln.URL)...); c != 1 || !strings.Contains(out, "ZT-RT-020") {
		t.Errorf("vulnerable: exit %d\n%s", c, out)
	}
	if c, _, _ := exec(t, append(base, safe.URL)...); c != 0 {
		t.Errorf("safe: exit %d", c)
	}
	if c, _, _ := exec(t, "probe", "--target", safe.URL); c != 2 {
		t.Errorf("missing flags: exit %d", c)
	}
}

// nodeCopy copies a node fixture and tightens /etc/shadow (git cannot store 0640).
func nodeCopy(t *testing.T, name string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), name)
	if out, err := osexec.Command("cp", "-r", "../../examples/"+name, dst).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if err := os.Chmod(filepath.Join(dst, "etc/shadow"), 0o640); err != nil {
		t.Fatal(err)
	}
	return dst
}

func TestHostCommand(t *testing.T) {
	if got, _, _ := exec(t, "host", "--root", nodeCopy(t, "node-hardened")); got != 0 {
		t.Fatalf("hardened node: exit %d", got)
	}
	if got, out, _ := exec(t, "host", "--root", nodeCopy(t, "node-weak")); got != 1 || !strings.Contains(out, "ZT-HOST-061") {
		t.Fatalf("weak node: exit %d\n%s", got, out)
	}
	if got, _, _ := exec(t, "host", "--root", "/nonexistent"); got != 2 {
		t.Fatalf("bad root must be exit 2, got %d", got)
	}
}

func TestDeviceCommand(t *testing.T) {
	if got, _, _ := exec(t, "device", "--report", "../../examples/device/compliant.json"); got != 0 {
		t.Fatalf("compliant: %d", got)
	}
	if got, _, _ := exec(t, "device", "--report", "../../examples/device/risky.json"); got != 1 {
		t.Fatalf("risky: %d", got)
	}
	if got, _, _ := exec(t, "device"); got != 2 {
		t.Fatalf("missing flag: %d", got)
	}
}

func TestAssessCombinesPillars(t *testing.T) {
	code, out, _ := exec(t, "assess", "--format", "json",
		"--host-root", nodeCopy(t, "node-weak"), "--device-report", "../../examples/device/risky.json", "../../examples/vulnerable-app")
	if code != 0 {
		t.Fatalf("assess defaults to --fail-on none; got %d", code)
	}
	var res struct {
		Score   int            `json:"score"`
		Pillars map[string]int `json:"pillars"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatal(err)
	}
	if res.Score > 39 || len(res.Pillars) < 4 {
		t.Fatalf("critical findings must cap the score and cover several pillars: %+v", res)
	}
	if got, _, _ := exec(t, "assess", "--min-score", "70", "--device-report", "../../examples/device/risky.json"); got != 1 {
		t.Fatalf("min-score gate: %d", got)
	}
	if got, _, _ := exec(t, "assess"); got != 2 {
		t.Fatalf("no sources: %d", got)
	}
}

func TestIdentityCommand(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			json.NewEncoder(w).Encode(map[string]any{"issuer": srv.URL, "id_token_signing_alg_values_supported": []string{"none"}, "jwks_uri": srv.URL + "/jwks"})
			return
		}
		w.Write([]byte(`{"keys":[]}`))
	}))
	defer srv.Close()
	got, out, _ := exec(t, "identity", "--issuer", srv.URL)
	if got != 1 || !strings.Contains(out, "ZT-ID-005") {
		t.Fatalf("exit %d\n%s", got, out)
	}
	if got, _, _ := exec(t, "identity", "--issuer", "http://127.0.0.1:1"); got != 2 {
		t.Fatalf("unreachable IdP: %d", got)
	}
}
