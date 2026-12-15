// Package code applies static rules mapped to OWASP/CWE/CIS to source files and Dockerfiles.
package code

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/challamani/verif0/pkg/schema"
)

type rule struct {
	id, title, standard, cwe string
	sev                      schema.Severity
	pillar                   schema.Pillar
	cap                      int
	re                       *regexp.Regexp
	kinds                    map[string]bool // file kinds the rule applies to
}

func kinds(k ...string) map[string]bool {
	m := map[string]bool{}
	for _, x := range k {
		m[x] = true
	}
	return m
}

var (
	source        = []string{".go", ".py", ".js", ".ts", ".java", ".rb", ".php"}
	config        = append([]string{".yaml", ".yml", ".json", ".env", ".properties", "Dockerfile"}, source...)
	secretPattern = regexp.MustCompile(`(?i)(password|passwd|secret|api[_-]?key|token)\s*[:=]\s*["'][^"']{6,}["']|AKIA[0-9A-Z]{16}|-----BEGIN (RSA |EC )?PRIVATE KEY-----`) // zt-ignore: rule pattern
)

var rules = []rule{
	{"ZT-SEC-001", "Hardcoded secret or credential", "OWASP A07:2025 / ASVS 5.0 V13", "CWE-798", schema.High, schema.Authentication, 0,
		secretPattern, kinds(config...)},
	{"ZT-TLS-001", "TLS certificate verification disabled", "OWASP A04:2025 / ASVS 5.0 V12", "CWE-295", schema.High, schema.Traffic, 0,
		regexp.MustCompile(`InsecureSkipVerify\s*:\s*true|verify\s*=\s*False|rejectUnauthorized\s*:\s*false`), kinds(source...)},
	{"ZT-TLS-002", "Deprecated TLS/SSL minimum version", "OWASP A04:2025 / ASVS 5.0 V12", "CWE-326", schema.Medium, schema.Traffic, 0,
		regexp.MustCompile(`tls\.VersionSSL30|tls\.VersionTLS1[01]\b|PROTOCOL_TLSv1(_1)?\b`), kinds(source...)}, // zt-ignore: rule pattern
	{"ZT-NET-001", "Plaintext HTTP server (no TLS)", "OWASP A04:2025 / NIST SP 800-207 Tenet 2", "CWE-319", schema.Medium, schema.Traffic, 0,
		regexp.MustCompile(`http\.ListenAndServe\(`), kinds(".go")},
	{"ZT-NET-002", "Plaintext http:// service call", "OWASP A04:2025 / ASVS 5.0 V12", "CWE-319", schema.Low, schema.Traffic, 0,
		regexp.MustCompile(`["']http://[a-zA-Z0-9][^"']*["']`), kinds(source...)},
	{"ZT-INJ-001", "SQL built by string concatenation/formatting", "OWASP A05:2025 / ASVS 5.0 V1", "CWE-89", schema.High, schema.Device, 0,
		regexp.MustCompile("(?i)(\"\\s*(SELECT|INSERT|UPDATE|DELETE)\\b[^\"]*\"\\s*(\\+|%\\s*\\w)|Sprintf\\(\\s*\"\\s*(SELECT|INSERT|UPDATE|DELETE)\\b[^\"]*%[sv]|\\bf\"\\s*(SELECT|INSERT|UPDATE|DELETE)\\b[^\"]*\\{)"), kinds(source...)},
	{"ZT-INJ-002", "OS command run through a shell", "OWASP A05:2025 / ASVS 5.0 V1", "CWE-78", schema.High, schema.Device, 0,
		regexp.MustCompile(`exec\.Command\(\s*"(sh|bash)"\s*,\s*"-c"|os\.system\(|subprocess\.\w+\([^)]*shell\s*=\s*True`), kinds(source...)},
	{"ZT-CRY-001", "Weak hash algorithm (MD5/SHA-1)", "OWASP A04:2025 / ASVS 5.0 V11", "CWE-327", schema.Medium, schema.Device, 0,
		regexp.MustCompile(`"crypto/(md5|sha1)"|hashlib\.(md5|sha1)\(|MessageDigest\.getInstance\("(MD5|SHA-?1)"\)`), kinds(source...)},
	{"ZT-CRY-002", "Non-cryptographic RNG", "OWASP A04:2025", "CWE-338", schema.Low, schema.Device, 0,
		regexp.MustCompile(`"math/rand"|\brandom\.(random|randint)\(`), kinds(source...)}, // zt-ignore: rule pattern
	{"ZT-JAVA-001", "Apache HTTP hostname verification disabled", "OWASP A04:2025 / ASVS 5.0 V12", "CWE-297", schema.High, schema.Traffic, 0,
		regexp.MustCompile(`\bNoopHostnameVerifier\s*\.\s*INSTANCE\b|\bnew\s+NoopHostnameVerifier\s*\(`), kinds(".java")}, // zt-ignore: rule pattern
	{"ZT-AI-001", "Python REPL tool can execute arbitrary code", "OWASP Top 10 for LLM Applications:2025", "CWE-94", schema.Medium, schema.Entitlements, 0,
		regexp.MustCompile(`\bPython(?:Ast)?REPLTool\s*\(`), kinds(".py")}, // zt-ignore: rule pattern
	{"ZT-DOC-001", "Container image uses mutable 'latest' tag", "SLSA / CIS Docker 4.x", "CWE-829", schema.Low, schema.Device, 0,
		regexp.MustCompile(`(?m)^FROM\s+\S+:latest\b`), kinds("Dockerfile")},
	{"ZT-DOC-002", "Container runs as root", "CIS Docker 4.1", "CWE-250", schema.Medium, schema.Device, 69,
		regexp.MustCompile(`(?mi)^USER\s+(root|0)\s*$`), kinds("Dockerfile")},
}

var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, "bin": true}

func kindOf(path string) string {
	if filepath.Base(path) == "Dockerfile" {
		return "Dockerfile"
	}
	return strings.ToLower(filepath.Ext(path))
}

// Scan walks root and applies every rule line by line.
// A line containing "zt-ignore" is skipped. Test files are not scanned.
func Scan(root string) (schema.Evidence, error) {
	ev := schema.Evidence{Measured: []schema.Pillar{schema.Authentication, schema.Traffic, schema.Device}}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipDirs[d.Name()] && p != root {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(p, "_test.go") {
			return nil
		}
		findings, err := scanFile(p)
		if err != nil {
			return err
		}
		ev.Findings = append(ev.Findings, findings...)
		return nil
	})
	return ev, err
}

func scanFile(path string) ([]schema.Finding, error) {
	k := kindOf(path)
	var applicable []rule
	for _, r := range rules {
		if r.kinds[k] {
			applicable = append(applicable, r)
		}
	}
	if len(applicable) == 0 {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	var out []schema.Finding
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if strings.Contains(line, "zt-ignore") {
			continue
		}
		evidence := strings.TrimSpace(line)
		if secretPattern.MatchString(line) {
			evidence = "[redacted]"
		}
		for _, r := range applicable {
			if r.re.MatchString(line) {
				out = append(out, schema.Finding{
					ID: r.id, Title: r.title, Severity: r.sev, Pillar: r.pillar, Standard: r.standard, CWE: r.cwe, Cap: r.cap,
					Location: path + ":" + strconv.Itoa(n), Evidence: evidence,
				})
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return out, nil
}
