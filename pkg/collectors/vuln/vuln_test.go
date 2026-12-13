package vuln

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/challamani/verif0/pkg/schema"
)

func TestCollect(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\n\nrequire (\n\tgithub.com/a/b v1.2.3\n\tgolang.org/x/net v0.1.0 // indirect\n)\nrequire github.com/c/d v0.0.1\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("requests==2.19.0\n# comment\nflask>=2\n"), 0o600)
	got := map[string]string{}
	for _, d := range Collect(dir) {
		got[d.Ecosystem+":"+d.Name] = d.Version
	}
	want := map[string]string{"Go:github.com/a/b": "1.2.3", "Go:golang.org/x/net": "0.1.0", "Go:github.com/c/d": "0.0.1", "PyPI:requests": "2.19.0"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("got %v want %v", got, want)
		}
	}
}

// fakeUpstream serves OSV batch results (first dep: two advisories, second: none),
// an alias lookup, and a KEV feed.
func fakeUpstream(t *testing.T) *Client {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/batch":
			json.NewEncoder(w).Encode(map[string]any{"results": []any{
				map[string]any{"vulns": []any{map[string]string{"id": "GHSA-kev"}, map[string]string{"id": "GHSA-plain"}}},
				map[string]any{},
			}})
		case r.URL.Path == "/vulns/GHSA-kev":
			json.NewEncoder(w).Encode(map[string]any{"aliases": []string{"CVE-2024-0001"}})
		case r.URL.Path == "/vulns/GHSA-plain":
			json.NewEncoder(w).Encode(map[string]any{"aliases": []string{"CVE-2024-9999"}})
		case r.URL.Path == "/kev":
			json.NewEncoder(w).Encode(map[string]any{"vulnerabilities": []any{map[string]string{"cveID": "CVE-2024-0001"}}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return &Client{HTTP: srv.Client(), OSVBatch: srv.URL + "/batch", OSVVuln: srv.URL + "/vulns/", KEVFeed: srv.URL + "/kev"}
}

func projectWithTwoDeps(t *testing.T) string {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("a==1\nb==2\n"), 0o600)
	return dir
}

func TestKEVEscalatesAndCaps(t *testing.T) {
	ev, err := fakeUpstream(t).Scan(context.Background(), projectWithTwoDeps(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.Findings) != 2 {
		t.Fatalf("%+v", ev.Findings)
	}
	byID := map[string]schema.Finding{}
	for _, f := range ev.Findings {
		byID[f.ID] = f
	}
	if k := byID["GHSA-kev"]; k.Severity != schema.Critical || k.Cap != 39 || !strings.Contains(k.Title, "CVE-2024-0001") {
		t.Errorf("KEV finding not escalated: %+v", k)
	}
	if p := byID["GHSA-plain"]; p.Severity != schema.High || p.Cap != 0 {
		t.Errorf("non-KEV finding must stay High/uncapped: %+v", p)
	}
}

func TestWithoutKEVFeedNothingEscalates(t *testing.T) {
	c := fakeUpstream(t)
	c.KEVFeed = ""
	ev, _ := c.Scan(context.Background(), projectWithTwoDeps(t))
	for _, f := range ev.Findings {
		if f.Severity != schema.High {
			t.Fatalf("%+v", f)
		}
	}
}

func TestUpstreamFailureIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	defer srv.Close()
	c := &Client{HTTP: srv.Client(), OSVBatch: srv.URL}
	if _, err := c.Scan(context.Background(), projectWithTwoDeps(t)); err == nil {
		t.Fatal("a failed feed must not look like a clean scan")
	}
}

func TestNoDepsNoNetwork(t *testing.T) {
	c := &Client{HTTP: http.DefaultClient, OSVBatch: "http://invalid.invalid"}
	if _, err := c.Scan(context.Background(), t.TempDir()); err != nil {
		t.Fatal(err)
	}
}
