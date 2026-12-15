package code

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Each case writes one file and asserts which rule IDs fire.
func TestRules(t *testing.T) {
	tests := []struct {
		name, file, content string
		want                []string
	}{
		{"hardcoded secret", "a.py", `API_KEY = "sk_live_1234567890"`, []string{"ZT-SEC-001"}},
		{"env lookup is not a secret", "a.py", `API_KEY = os.environ["API_KEY"]`, nil},
		{"tls verify off (python)", "a.py", `requests.get(u, verify=False)`, []string{"ZT-TLS-001"}},
		{"tls verify off (go)", "a.go", `&tls.Config{InsecureSkipVerify: true}`, []string{"ZT-TLS-001"}},
		{"old tls version", "a.go", `MinVersion: tls.VersionTLS10`, []string{"ZT-TLS-002"}},
		{"modern tls version ok", "a.go", `MinVersion: tls.VersionTLS13`, nil},
		{"plaintext go server", "a.go", `http.ListenAndServe(addr, h)`, []string{"ZT-NET-001"}},
		{"plaintext call", "a.js", `fetch("http://payments.internal/charge")`, []string{"ZT-NET-002"}},
		{"sql concat", "a.py", `cur.execute("SELECT * FROM t WHERE id='" + uid)`, []string{"ZT-INJ-001"}},
		{"sql percent format", "a.py", `cur.execute("SELECT * FROM t WHERE id = '%s'" % uid)`, []string{"ZT-INJ-001"}},
		{"go sprintf sql", "a.go", `db.Query(fmt.Sprintf("SELECT * FROM t WHERE id=%s", id))`, []string{"ZT-INJ-001"}},
		{"python f-string sql", "a.py", `cur.execute(f"SELECT * FROM t WHERE id={uid}")`, []string{"ZT-INJ-001"}},
		{"parameterised sql ok", "a.py", `cur.execute("SELECT * FROM t WHERE id = %s", (uid,))`, nil},
		{"shell exec", "a.py", `subprocess.run(cmd, shell=True)`, []string{"ZT-INJ-002"}},
		{"md5", "a.py", `hashlib.md5(b).hexdigest()`, []string{"ZT-CRY-001"}},
		{"sha256 ok", "a.py", `hashlib.sha256(b).hexdigest()`, nil},
		{"weak rng", "a.go", `import "math/rand"`, []string{"ZT-CRY-002"}},
		{"java noop verifier", "a.java", `builder.setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE);`, []string{"ZT-JAVA-001"}},
		{"java default verifier", "a.java", `builder.setSSLHostnameVerifier(new DefaultHostnameVerifier());`, nil},
		{"python agent repl", "a.py", `tools = [PythonREPLTool()]`, []string{"ZT-AI-001"}},
		{"python agent ast repl", "a.py", `tools = [PythonAstREPLTool()]`, []string{"ZT-AI-001"}},
		{"python agent safe tool", "a.py", `tools = [SearchTool()]`, nil},
		{"docker latest + root", "Dockerfile", "FROM python:latest\nUSER root\n", []string{"ZT-DOC-001", "ZT-DOC-002"}},
		{"docker pinned non-root ok", "Dockerfile", "FROM python:3.12-slim\nUSER app\n", nil},
		{"zt-ignore suppresses", "a.py", `requests.get(u, verify=False)  # zt-ignore`, nil},
		{"unrelated extension ignored", "notes.txt", `password = "hunter2hunter2"`, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, tc.file), []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			ev, err := Scan(dir)
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]bool{}
			for _, f := range ev.Findings {
				got[f.ID] = true
			}
			if len(got) != len(tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			for _, id := range tc.want {
				if !got[id] {
					t.Fatalf("got %v, want %v", got, tc.want)
				}
			}
		})
	}
}

func TestScanReportsUnreadableOrOversizedFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "large.java")
	if err := os.WriteFile(path, []byte(strings.Repeat("x", 1<<20+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Scan(dir); err == nil {
		t.Fatal("oversized input must not produce a clean scan")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "missing"), filepath.Join(dir, "missing.py")); err != nil {
		t.Fatal(err)
	}
	if _, err := Scan(dir); err == nil {
		t.Fatal("unreadable input must not produce a clean scan")
	}
}

func TestRootDockerfileCapsScore(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("USER root\n"), 0o600)
	ev, _ := Scan(dir)
	if len(ev.Findings) != 1 || ev.Findings[0].Cap != 69 {
		t.Fatalf("%+v", ev.Findings)
	}
}

func TestSecretEvidenceIsRedacted(t *testing.T) {
	dir := t.TempDir()
	const secret = "sample-secret-value"
	if err := os.WriteFile(filepath.Join(dir, "a.py"), []byte(`password = "`+secret+`"; requests.get(url, verify=False)`), 0o600); err != nil {
		t.Fatal(err)
	}
	ev, err := Scan(dir)
	if err != nil || len(ev.Findings) != 2 {
		t.Fatalf("findings=%+v err=%v", ev.Findings, err)
	}
	for _, finding := range ev.Findings {
		if finding.Evidence != "[redacted]" {
			t.Fatalf("unredacted finding: %+v", finding)
		}
	}
}

func TestFixtures(t *testing.T) {
	bad, err := Scan("../../../examples/vulnerable-app")
	if err != nil || len(bad.Findings) < 7 {
		t.Fatalf("vulnerable-app: %d findings, err=%v", len(bad.Findings), err)
	}
	for _, id := range []string{"ZT-JAVA-001", "ZT-AI-001"} {
		found := false
		for _, f := range bad.Findings {
			found = found || f.ID == id
		}
		if !found {
			t.Errorf("vulnerable-app must trigger %s", id)
		}
	}
	good, err := Scan("../../../examples/secure-app")
	if err != nil || len(good.Findings) != 0 {
		t.Fatalf("secure-app must be clean: %+v err=%v", good.Findings, err)
	}
}
