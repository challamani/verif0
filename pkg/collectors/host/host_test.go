package host

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// fixture copies an examples/ node tree to a temp dir so file modes can be set
// (git does not preserve 0640).
func fixture(t *testing.T, name string) string {
	t.Helper()
	src := filepath.Join("..", "..", "..", "examples", name)
	dst := t.TempDir()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		mode := fs.FileMode(0o644)
		if rel == filepath.Join("etc", "shadow") {
			mode = 0o640
		}
		return os.WriteFile(filepath.Join(dst, rel), b, mode)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

func ids(t *testing.T, root string) map[string]int {
	t.Helper()
	ev, err := Audit(Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]int{}
	for _, f := range ev.Findings {
		m[f.ID]++
	}
	return m
}

func TestHardenedNodeIsClean(t *testing.T) {
	if m := ids(t, fixture(t, "node-hardened")); len(m) != 0 {
		t.Fatalf("expected clean node, got %v", m)
	}
}

func TestWeakNodeFindings(t *testing.T) {
	m := ids(t, fixture(t, "node-weak"))
	for _, id := range []string{
		"ZT-HOST-001", "ZT-HOST-020", "ZT-HOST-021", "ZT-HOST-022", "ZT-HOST-034", "ZT-HOST-040",
		"ZT-HOST-050", "ZT-HOST-061", "ZT-HOST-062", "ZT-HOST-063", "ZT-HOST-064", "ZT-HOST-072",
	} {
		if m[id] == 0 {
			t.Errorf("missing %s in %v", id, m)
		}
	}
}

func write(t *testing.T, root, rel, body string, mode fs.FileMode) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
}

func TestPlatformSignals(t *testing.T) {
	root := t.TempDir()
	write(t, root, "sys/class/dmi/x", "", 0o644) // marks a physical/VM host
	write(t, root, "sys/kernel/security/lockdown", "none [integrity] confidentiality", 0o644)
	if m := ids(t, root); m["ZT-HOST-030"] != 0 || m["ZT-HOST-032"] != 1 || m["ZT-HOST-033"] != 1 {
		t.Fatalf("legacy BIOS + no TPM expected, lockdown on: %v", m)
	}
	write(t, root, "sys/kernel/security/lockdown", "[none] integrity confidentiality", 0o644)
	write(t, root, "sys/firmware/efi/efivars/SecureBoot-8be4df61", "\x06\x00\x00\x00\x00", 0o644)
	write(t, root, "sys/class/tpm/tpm0/x", "", 0o644)
	m := ids(t, root)
	if m["ZT-HOST-030"] != 1 || m["ZT-HOST-031"] != 1 || m["ZT-HOST-033"] != 0 || m["ZT-HOST-032"] != 0 {
		t.Fatalf("lockdown none + secure boot off expected: %v", m)
	}
}

func TestSecurityPermissions(t *testing.T) {
	root := t.TempDir()
	write(t, root, "etc/shadow", "root:!:1:::::::\n", 0o644)
	write(t, root, "etc/passwd", "root:x:0:0::/:/bin/sh\ntoor:x:0:0::/:/bin/sh\n", 0o644)
	m := ids(t, root)
	if m["ZT-HOST-041"] != 1 || m["ZT-HOST-042"] != 1 {
		t.Fatalf("%v", m)
	}
}

func TestSSHFirstKeywordWins(t *testing.T) {
	root := t.TempDir()
	write(t, root, "etc/ssh/sshd_config", "PermitRootLogin no\nPermitRootLogin yes\nPasswordAuthentication no\n", 0o644)
	if m := ids(t, root); m["ZT-HOST-020"] != 0 || m["ZT-HOST-021"] != 0 {
		t.Fatalf("%v", m)
	}
}

func TestSysctlNumericComparison(t *testing.T) {
	root := t.TempDir()
	write(t, root, "proc/sys/kernel/kptr_restrict", "2\n", 0o644) // >=1 passes
	write(t, root, "proc/sys/kernel/dmesg_restrict", "0\n", 0o644)
	m := ids(t, root)
	if m["ZT-HOST-002"] != 0 || m["ZT-HOST-004"] != 1 {
		t.Fatalf("%v", m)
	}
}

func TestBadRootIsError(t *testing.T) {
	if _, err := Audit(Options{Root: "/does/not/exist"}); err == nil {
		t.Fatal("missing root must be an error, not a clean host")
	}
}

func TestDockerSocketPerms(t *testing.T) {
	root := t.TempDir()
	write(t, root, "var/run/docker.sock", "", 0o666)
	if err := os.Chmod(filepath.Join(root, "var/run/docker.sock"), 0o666); err != nil {
		t.Fatal(err)
	}
	if m := ids(t, root); m["ZT-HOST-074"] != 1 {
		t.Fatalf("%v", m)
	}
}
