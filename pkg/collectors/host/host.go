// Package host audits Linux node hardening (CIS Linux / Kubernetes benchmarks,
// NIST SP 800-123, kernel self-protection guidance) by reading files only.
// Root lets tests and offline audits point at a fixture or mounted node image.
package host

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/challamani/verif0/pkg/schema"
	"gopkg.in/yaml.v3"
)

const (
	cis  = "CIS Linux Benchmark"
	cisK = "CIS Kubernetes Benchmark 4.2"
	nist = "NIST SP 800-207 §2.1 / SP 800-123"
)

// Options controls the audit.
type Options struct {
	Root string // filesystem root; "/" for the live host
}

// Audit inspects hardening settings. Missing evidence is reported as a gap only
// when the control is mandatory; unreadable optional files are skipped.
func Audit(o Options) (schema.Evidence, error) {
	if o.Root == "" {
		o.Root = "/"
	}
	if st, err := os.Stat(o.Root); err != nil || !st.IsDir() {
		return schema.Evidence{}, fmt.Errorf("host root %q is not a readable directory", o.Root)
	}
	a := &auditor{root: o.Root}
	a.sysctl()
	a.ssh()
	a.platform()
	a.accounts()
	a.logging()
	a.kubelet()
	a.docker()
	return schema.Evidence{
		Findings: a.out,
		Measured: []schema.Pillar{schema.Device, schema.Visibility},
	}, nil
}

type auditor struct {
	root string
	out  []schema.Finding
}

func (a *auditor) path(p string) string { return filepath.Join(a.root, p) }

func (a *auditor) read(p string) (string, bool) {
	b, err := os.ReadFile(a.path(p))
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

func (a *auditor) add(id, title string, sev schema.Severity, p schema.Pillar, std, loc, ev string, cap int) {
	a.out = append(a.out, schema.Finding{ID: id, Title: title, Severity: sev, Pillar: p, Standard: std, Location: loc, Evidence: ev, Cap: cap})
}

// sysctl compares /proc/sys values against hardened expectations.
func (a *auditor) sysctl() {
	type rule struct {
		key  string
		ok   func(int) bool
		want string
		id   string
		sev  schema.Severity
	}
	eq := func(n int) func(int) bool { return func(v int) bool { return v == n } }
	ge := func(n int) func(int) bool { return func(v int) bool { return v >= n } }
	rules := []rule{
		{"kernel/randomize_va_space", eq(2), "2", "ZT-HOST-001", schema.High},
		{"kernel/kptr_restrict", ge(1), ">=1", "ZT-HOST-002", schema.Medium},
		{"kernel/yama/ptrace_scope", ge(1), ">=1", "ZT-HOST-003", schema.Medium},
		{"kernel/dmesg_restrict", eq(1), "1", "ZT-HOST-004", schema.Low},
		{"kernel/unprivileged_bpf_disabled", ge(1), ">=1", "ZT-HOST-005", schema.Medium},
		{"net/ipv4/conf/all/rp_filter", ge(1), ">=1", "ZT-HOST-006", schema.Medium},
		{"net/ipv4/conf/all/accept_redirects", eq(0), "0", "ZT-HOST-007", schema.Medium},
		{"net/ipv4/conf/all/send_redirects", eq(0), "0", "ZT-HOST-007", schema.Low},
		{"net/ipv4/conf/all/accept_source_route", eq(0), "0", "ZT-HOST-008", schema.Medium},
		{"net/ipv4/tcp_syncookies", eq(1), "1", "ZT-HOST-009", schema.Low},
		{"fs/protected_symlinks", eq(1), "1", "ZT-HOST-010", schema.Low},
		{"fs/suid_dumpable", eq(0), "0", "ZT-HOST-010", schema.Low},
	}
	for _, r := range rules {
		raw, ok := a.read("proc/sys/" + r.key)
		if !ok {
			continue // not every kernel exposes every knob
		}
		v, err := strconv.Atoi(strings.Fields(raw + " x")[0])
		if err != nil || r.ok(v) {
			continue
		}
		a.add(r.id, "Kernel setting "+strings.ReplaceAll(r.key, "/", ".")+" is not hardened", r.sev, schema.Device, cis,
			"/proc/sys/"+r.key, fmt.Sprintf("value %d, want %s", v, r.want), 0)
	}
}

// ssh parses sshd_config; the first occurrence of a keyword wins, as in OpenSSH.
func (a *auditor) ssh() {
	b, ok := a.read("etc/ssh/sshd_config")
	if !ok {
		return
	}
	cfg := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || strings.HasPrefix(f[0], "#") {
			continue
		}
		k := strings.ToLower(f[0])
		if _, seen := cfg[k]; !seen {
			cfg[k] = strings.ToLower(f[1])
		}
	}
	loc := "/etc/ssh/sshd_config"
	if v := cfg["permitrootlogin"]; v == "" || v == "yes" {
		a.add("ZT-HOST-020", "SSH permits direct root login", schema.High, schema.Authentication, cis, loc, "PermitRootLogin "+orDefault(v, "(default: prohibit-password)"), 0)
	}
	if cfg["passwordauthentication"] != "no" {
		a.add("ZT-HOST-021", "SSH allows password authentication", schema.Medium, schema.Authentication, cis, loc, "PasswordAuthentication "+orDefault(cfg["passwordauthentication"], "(default: yes)"), 0)
	}
	if cfg["permitemptypasswords"] == "yes" {
		a.add("ZT-HOST-022", "SSH permits empty passwords", schema.Critical, schema.Authentication, cis, loc, "PermitEmptyPasswords yes", 69)
	}
	if v := cfg["x11forwarding"]; v == "yes" {
		a.add("ZT-HOST-023", "SSH X11 forwarding enabled", schema.Low, schema.Traffic, cis, loc, "X11Forwarding yes", 0)
	}
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

// platform checks boot integrity, disk protection and mandatory access control:
// the host-level "platform verification" signals.
func (a *auditor) platform() {
	if st, ok := a.read("sys/kernel/security/lockdown"); ok {
		if strings.Contains(st, "[none]") {
			a.add("ZT-HOST-030", "Kernel lockdown is disabled", schema.Medium, schema.Device, nist, "/sys/kernel/security/lockdown", st, 0)
		}
	}
	if _, err := os.Stat(a.path("sys/firmware/efi")); err == nil {
		if m, _ := filepath.Glob(a.path("sys/firmware/efi/efivars/SecureBoot-*")); len(m) > 0 {
			if b, err := os.ReadFile(m[0]); err == nil && len(b) > 0 && b[len(b)-1] == 0 {
				a.add("ZT-HOST-031", "UEFI Secure Boot is disabled", schema.High, schema.Device, "NIST SP 800-193 / "+nist, m[0], "SecureBoot=0", 0)
			}
		}
	} else if a.exists("sys/class/dmi") {
		a.add("ZT-HOST-032", "Host booted in legacy BIOS mode (no Secure Boot possible)", schema.Medium, schema.Device, "NIST SP 800-193", "/sys/firmware/efi", "not present", 0)
	}
	if a.exists("sys/class/dmi") && !a.exists("sys/class/tpm") {
		a.add("ZT-HOST-033", "No TPM exposed for hardware-rooted attestation", schema.Medium, schema.Device, "NIST SP 800-155 / TCG", "/sys/class/tpm", "not present", 0)
	}
	lsm, ok := a.read("sys/kernel/security/lsm")
	if ok && !strings.Contains(lsm, "apparmor") && !strings.Contains(lsm, "selinux") {
		a.add("ZT-HOST-034", "No mandatory access control (AppArmor/SELinux) active", schema.Medium, schema.Device, cis, "/sys/kernel/security/lsm", lsm, 0)
	}
	if se, ok := a.read("sys/fs/selinux/enforce"); ok && se == "0" {
		a.add("ZT-HOST-035", "SELinux is in permissive mode", schema.Medium, schema.Device, cis, "/sys/fs/selinux/enforce", "0", 0)
	}
	if crypt, ok := a.read("proc/mounts"); ok && !a.exists("etc/crypttab") && !strings.Contains(crypt, "/dev/mapper/") && a.exists("sys/class/dmi") {
		a.add("ZT-HOST-036", "No evidence of full-disk encryption (no dm-crypt mapping)", schema.Medium, schema.Device, "NIST SP 800-111", "/proc/mounts", "no /dev/mapper volumes", 0)
	}
}

func (a *auditor) exists(p string) bool { _, err := os.Stat(a.path(p)); return err == nil }

// accounts flags weak credential state and permissive credential-file modes.
func (a *auditor) accounts() {
	if b, ok := a.read("etc/shadow"); ok {
		sc := bufio.NewScanner(strings.NewReader(b))
		for sc.Scan() {
			f := strings.Split(sc.Text(), ":")
			if len(f) > 1 && f[1] == "" {
				a.add("ZT-HOST-040", "Account with an empty password", schema.Critical, schema.Authentication, cis, "/etc/shadow", "user "+f[0], 69)
			}
		}
	}
	if st, err := os.Stat(a.path("etc/shadow")); err == nil && st.Mode().Perm()&0o027 != 0 {
		a.add("ZT-HOST-041", "/etc/shadow is readable by group/other", schema.High, schema.Device, cis, "/etc/shadow", st.Mode().Perm().String(), 0)
	}
	if b, ok := a.read("etc/passwd"); ok {
		sc := bufio.NewScanner(strings.NewReader(b))
		for sc.Scan() {
			f := strings.Split(sc.Text(), ":")
			if len(f) > 2 && f[2] == "0" && f[0] != "root" {
				a.add("ZT-HOST-042", "Non-root account with UID 0", schema.High, schema.Entitlements, cis, "/etc/passwd", "user "+f[0], 0)
			}
		}
	}
}

// logging is the Visibility pillar for a node: audit trail and log forwarding.
func (a *auditor) logging() {
	if !a.exists("etc/audit/auditd.conf") && !a.exists("etc/audit/rules.d") {
		a.add("ZT-HOST-050", "Linux auditing (auditd) is not configured", schema.Medium, schema.Visibility, cis, "/etc/audit", "not present", 0)
	}
	fwd := false
	for _, p := range []string{"etc/rsyslog.conf", "etc/rsyslog.d/50-default.conf", "etc/fluent-bit/fluent-bit.conf", "etc/vector/vector.yaml", "etc/filebeat/filebeat.yml", "etc/otelcol/config.yaml"} {
		if a.exists(p) {
			fwd = true
		}
	}
	if !fwd && !a.exists("etc/systemd/journal-upload.conf") {
		a.add("ZT-HOST-051", "No log forwarding agent configured", schema.Low, schema.Visibility, "NIST SP 800-92", "/etc", "no rsyslog/fluent-bit/vector/filebeat/otel config", 0)
	}
}

// kubelet reads the kubelet configuration file (CIS Kubernetes 4.2.x).
func (a *auditor) kubelet() {
	var path string
	for _, p := range []string{"var/lib/kubelet/config.yaml", "etc/kubernetes/kubelet.conf.yaml"} {
		if a.exists(p) {
			path = p
			break
		}
	}
	if path == "" {
		return
	}
	b, _ := os.ReadFile(a.path(path))
	var cfg struct {
		Authentication struct {
			Anonymous struct{ Enabled *bool } `yaml:"anonymous"`
			Webhook   struct{ Enabled *bool } `yaml:"webhook"`
		} `yaml:"authentication"`
		Authorization struct {
			Mode string `yaml:"mode"`
		} `yaml:"authorization"`
		ReadOnlyPort         int   `yaml:"readOnlyPort"`
		ProtectKernelDefault *bool `yaml:"protectKernelDefaults"`
		RotateCertificates   *bool `yaml:"rotateCertificates"`
	}
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		a.add("ZT-HOST-060", "kubelet config is unparseable", schema.Medium, schema.Device, cisK, "/"+path, err.Error(), 0)
		return
	}
	loc := "/" + path
	if cfg.Authentication.Anonymous.Enabled == nil || *cfg.Authentication.Anonymous.Enabled {
		a.add("ZT-HOST-061", "kubelet allows anonymous authentication", schema.Critical, schema.Authentication, cisK+" 4.2.1", loc, "authentication.anonymous.enabled != false", 39)
	}
	if cfg.Authorization.Mode == "" || strings.EqualFold(cfg.Authorization.Mode, "AlwaysAllow") {
		a.add("ZT-HOST-062", "kubelet authorization mode is AlwaysAllow", schema.Critical, schema.Entitlements, cisK+" 4.2.2", loc, "authorization.mode="+orDefault(cfg.Authorization.Mode, "(default AlwaysAllow)"), 39)
	}
	if cfg.ReadOnlyPort != 0 {
		a.add("ZT-HOST-063", "kubelet read-only port is open (unauthenticated)", schema.High, schema.Traffic, cisK+" 4.2.4", loc, fmt.Sprintf("readOnlyPort=%d", cfg.ReadOnlyPort), 0)
	}
	if cfg.ProtectKernelDefault == nil || !*cfg.ProtectKernelDefault {
		a.add("ZT-HOST-064", "kubelet protectKernelDefaults is not true", schema.Medium, schema.Device, cisK+" 4.2.6", loc, "protectKernelDefaults != true", 0)
	}
	if cfg.RotateCertificates == nil || !*cfg.RotateCertificates {
		a.add("ZT-HOST-065", "kubelet certificate rotation is not enabled", schema.Low, schema.Authentication, cisK+" 4.2.11", loc, "rotateCertificates != true", 0)
	}
}

// docker checks daemon.json and the runtime socket permissions.
func (a *auditor) docker() {
	if b, ok := a.read("etc/docker/daemon.json"); ok {
		var cfg struct {
			ICC          *bool    `json:"icc"`
			LiveRestore  *bool    `json:"live-restore"`
			NoNewPriv    *bool    `json:"no-new-privileges"`
			UserNSRemap  string   `json:"userns-remap"`
			Hosts        []string `json:"hosts"`
			TLS          bool     `json:"tls"`
			InsecureRegs []string `json:"insecure-registries"`
		}
		if err := json.Unmarshal([]byte(b), &cfg); err == nil {
			loc := "/etc/docker/daemon.json"
			if cfg.ICC == nil || *cfg.ICC {
				a.add("ZT-HOST-070", "Docker inter-container communication is unrestricted", schema.Medium, schema.Traffic, "CIS Docker Benchmark 2.1", loc, "icc != false", 0)
			}
			if cfg.NoNewPriv == nil || !*cfg.NoNewPriv {
				a.add("ZT-HOST-071", "Docker no-new-privileges is not default", schema.Low, schema.Device, "CIS Docker Benchmark 2.13", loc, "no-new-privileges != true", 0)
			}
			for _, h := range cfg.Hosts {
				if strings.HasPrefix(h, "tcp://") && !cfg.TLS {
					a.add("ZT-HOST-072", "Docker API exposed over TCP without TLS", schema.Critical, schema.Traffic, "CIS Docker Benchmark 2.6", loc, h, 39)
				}
			}
			if len(cfg.InsecureRegs) > 0 {
				a.add("ZT-HOST-073", "Docker trusts insecure registries", schema.Medium, schema.Traffic, "CIS Docker Benchmark 2.4", loc, strings.Join(cfg.InsecureRegs, ","), 0)
			}
		}
	}
	if st, err := os.Stat(a.path("var/run/docker.sock")); err == nil && st.Mode().Perm()&0o006 != 0 {
		a.add("ZT-HOST-074", "Docker socket is world-accessible", schema.Critical, schema.Entitlements, "CIS Docker Benchmark 3.15", "/var/run/docker.sock", st.Mode().Perm().String(), 69)
	}
}
