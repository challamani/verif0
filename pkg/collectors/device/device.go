// Package device evaluates an MDM/EDR device-posture report (NIST SP 800-207
// §3.3.1 "device state", CISA ZTMM Device pillar, NIST SP 800-124r2 for mobile).
// The report is vendor-neutral JSON that an Intune/Jamf/CrowdStrike export can be
// mapped onto; unknown (absent) signals are treated as failures, never as passes.
package device

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/challamani/verif0/pkg/schema"
)

// Report is the posture document.
type Report struct {
	DeviceID    string    `json:"device_id"`
	CollectedAt time.Time `json:"collected_at"`
	Managed     *bool     `json:"managed"`
	DiskEncrypt *bool     `json:"disk_encrypted"`
	SecureBoot  *bool     `json:"secure_boot"`
	TPM         *bool     `json:"tpm"`
	Firewall    *bool     `json:"firewall"`
	ScreenLock  *bool     `json:"screen_lock"`
	Jailbroken  *bool     `json:"jailbroken"`
	OS          struct {
		Name         string `json:"name"`
		PatchAgeDays *int   `json:"patch_age_days"`
		Supported    *bool  `json:"supported"`
	} `json:"os"`
	EDR struct {
		Running       *bool `json:"running"`
		LastSeenHours *int  `json:"last_seen_hours"`
	} `json:"edr"`
}

// Options bounds acceptable posture.
type Options struct {
	MaxPatchAgeDays int           // default 30
	MaxReportAge    time.Duration // default 24h
	Now             time.Time     // injectable clock
}

// Load reads a report file.
func Load(path string) (Report, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Report{}, err
	}
	var r Report
	if err := json.Unmarshal(b, &r); err != nil {
		return Report{}, fmt.Errorf("parse device report: %w", err)
	}
	if r.DeviceID == "" {
		return Report{}, fmt.Errorf("device report has no device_id")
	}
	return r, nil
}

// Evaluate converts a report into findings.
func Evaluate(r Report, o Options) schema.Evidence {
	if o.MaxPatchAgeDays == 0 {
		o.MaxPatchAgeDays = 30
	}
	if o.MaxReportAge == 0 {
		o.MaxReportAge = 24 * time.Hour
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	var out []schema.Finding
	loc := "device:" + r.DeviceID
	add := func(id, title string, sev schema.Severity, std, ev string, cap int) {
		out = append(out, schema.Finding{ID: id, Title: title, Severity: sev, Pillar: schema.Device, Standard: std, Location: loc, Evidence: ev, Cap: cap})
	}
	// must requires a signal to be present and true; absent == unverifiable.
	must := func(v *bool, id, title string, sev schema.Severity, std string, cap int) {
		switch {
		case v == nil:
			add(id, title+" (no evidence reported)", sev, std, "signal missing", cap)
		case !*v:
			add(id, title, sev, std, "reported false", cap)
		}
	}
	const nist = "NIST SP 800-207 §3.3.1"

	if r.CollectedAt.IsZero() || o.Now.Sub(r.CollectedAt) > o.MaxReportAge {
		add("ZT-DEV-001", "Device posture report is stale or undated", schema.Medium, nist, fmt.Sprintf("collected_at=%s", r.CollectedAt.Format(time.RFC3339)), 0)
	}
	must(r.Managed, "ZT-DEV-002", "Device is not enrolled in MDM/endpoint management", schema.High, "CISA ZTMM Device", 69)
	must(r.DiskEncrypt, "ZT-DEV-003", "Disk is not encrypted", schema.High, "NIST SP 800-111", 69)
	must(r.SecureBoot, "ZT-DEV-004", "Secure Boot is not enabled", schema.Medium, "NIST SP 800-193", 0)
	must(r.TPM, "ZT-DEV-005", "No hardware root of trust (TPM/Secure Enclave)", schema.Medium, "NIST SP 800-155", 0)
	must(r.Firewall, "ZT-DEV-006", "Host firewall is disabled", schema.Medium, "CIS Controls v8 4.4", 0)
	must(r.ScreenLock, "ZT-DEV-007", "Screen lock is not enforced", schema.Low, "CIS Controls v8 4.3", 0)
	must(r.EDR.Running, "ZT-DEV-008", "EDR/anti-malware agent is not running", schema.High, "CISA ZTMM Device", 69)
	if r.EDR.LastSeenHours != nil && *r.EDR.LastSeenHours > 24 {
		add("ZT-DEV-009", "EDR agent has not checked in for over 24h", schema.Medium, "CISA ZTMM Device", fmt.Sprintf("%dh", *r.EDR.LastSeenHours), 0)
	}
	if r.OS.PatchAgeDays == nil {
		add("ZT-DEV-010", "OS patch level not reported", schema.Medium, "NIST SP 800-40r4", "signal missing", 0)
	} else if *r.OS.PatchAgeDays > o.MaxPatchAgeDays {
		add("ZT-DEV-010", "OS patches are out of date", schema.High, "NIST SP 800-40r4", fmt.Sprintf("%d days > %d", *r.OS.PatchAgeDays, o.MaxPatchAgeDays), 0)
	}
	if r.OS.Supported != nil && !*r.OS.Supported {
		add("ZT-DEV-011", "Operating system is end-of-life", schema.High, "NIST SP 800-40r4", r.OS.Name, 69)
	}
	if r.Jailbroken != nil && *r.Jailbroken {
		add("ZT-DEV-012", "Device is jailbroken/rooted", schema.Critical, "NIST SP 800-124r2", "reported true", 39)
	}
	return schema.Evidence{Findings: out, Measured: []schema.Pillar{schema.Device}}
}
