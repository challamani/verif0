// Package vuln finds known-vulnerable dependencies via OSV.dev and flags those
// listed in the CISA Known Exploited Vulnerabilities (KEV) catalog.
package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/challamani/verif0/pkg/schema"
)

// Client holds the upstream endpoints; override them in tests.
type Client struct {
	HTTP     *http.Client
	OSVBatch string // POST
	OSVVuln  string // GET, id appended
	KEVFeed  string // GET; empty disables KEV enrichment
}

func DefaultClient(kev bool) *Client {
	c := &Client{
		HTTP:     &http.Client{Timeout: 30 * time.Second},
		OSVBatch: "https://api.osv.dev/v1/querybatch",
		OSVVuln:  "https://api.osv.dev/v1/vulns/",
	}
	if kev {
		c.KEVFeed = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	}
	return c
}

type Dep struct{ Ecosystem, Name, Version, File string }

var reqLine = regexp.MustCompile(`^([A-Za-z0-9_.\-]+)==([A-Za-z0-9_.\-]+)`)

// Collect extracts pinned dependencies from go.mod and requirements.txt.
func Collect(root string) []Dep {
	var deps []Dep
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "node_modules" || d.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		switch d.Name() {
		case "go.mod":
			for _, l := range strings.Split(string(data), "\n") {
				l = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(l), "// indirect"))
				f := strings.Fields(strings.TrimPrefix(l, "require "))
				if len(f) == 2 && strings.HasPrefix(f[1], "v") && strings.Contains(f[0], ".") {
					deps = append(deps, Dep{"Go", f[0], strings.TrimPrefix(f[1], "v"), p})
				}
			}
		case "requirements.txt":
			for _, l := range strings.Split(string(data), "\n") {
				if m := reqLine.FindStringSubmatch(strings.TrimSpace(l)); m != nil {
					deps = append(deps, Dep{"PyPI", m[1], m[2], p})
				}
			}
		}
		return nil
	})
	return deps
}

// Scan checks root's dependencies. Findings in the KEV catalog are Critical and cap the score.
func (c *Client) Scan(ctx context.Context, root string) (schema.Evidence, error) {
	ev := schema.Evidence{Measured: []schema.Pillar{schema.Device}}
	deps := Collect(root)
	if len(deps) == 0 {
		return ev, nil
	}
	type pkg struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	}
	type query struct {
		Version string `json:"version"`
		Package pkg    `json:"package"`
	}
	qs := make([]query, len(deps))
	for i, d := range deps {
		qs[i] = query{d.Version, pkg{d.Name, d.Ecosystem}}
	}
	var res struct {
		Results []struct {
			Vulns []struct {
				ID string `json:"id"`
			} `json:"vulns"`
		} `json:"results"`
	}
	if err := c.do(ctx, http.MethodPost, c.OSVBatch, map[string]any{"queries": qs}, &res); err != nil {
		return ev, fmt.Errorf("osv.dev: %w", err)
	}

	var kev map[string]bool
	if c.KEVFeed != "" {
		var feed struct {
			Vulnerabilities []struct {
				CVE string `json:"cveID"`
			} `json:"vulnerabilities"`
		}
		if err := c.do(ctx, http.MethodGet, c.KEVFeed, nil, &feed); err != nil {
			return ev, fmt.Errorf("cisa kev: %w", err)
		}
		kev = map[string]bool{}
		for _, v := range feed.Vulnerabilities {
			kev[v.CVE] = true
		}
	}

	for i, r := range res.Results {
		if i >= len(deps) {
			break
		}
		d := deps[i]
		for _, v := range r.Vulns {
			f := schema.Finding{
				ID: v.ID, Title: fmt.Sprintf("Known vulnerability in %s@%s", d.Name, d.Version),
				Severity: schema.High, Pillar: schema.Device,
				Standard: "OWASP A03:2025 / OSV.dev", Location: d.File, Evidence: "https://osv.dev/vulnerability/" + v.ID,
			}
			if kev != nil {
				if cve := c.kevMatch(ctx, v.ID, kev); cve != "" {
					f.Severity, f.Cap = schema.Critical, 39
					f.Standard += " / CISA KEV"
					f.Title += " (actively exploited: " + cve + ")"
				}
			}
			ev.Findings = append(ev.Findings, f)
		}
	}
	return ev, nil
}

// kevMatch returns the CVE ID (the advisory itself or one of its aliases) that is in the KEV catalog.
func (c *Client) kevMatch(ctx context.Context, id string, kev map[string]bool) string {
	if kev[id] {
		return id
	}
	var v struct {
		Aliases []string `json:"aliases"`
	}
	if c.do(ctx, http.MethodGet, c.OSVVuln+id, nil, &v) != nil {
		return ""
	}
	for _, a := range v.Aliases {
		if kev[a] {
			return a
		}
	}
	return ""
}

func (c *Client) do(ctx context.Context, method, url string, body, out any) error {
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
