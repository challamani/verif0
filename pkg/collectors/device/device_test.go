package device

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

var now = time.Date(2025, 1, 10, 12, 0, 0, 0, time.UTC)

func ids(r Report) map[string]int {
	m := map[string]int{}
	for _, f := range Evaluate(r, Options{Now: now}).Findings {
		m[f.ID]++
	}
	return m
}

func good() Report {
	t, i3, i1 := true, 3, 1
	r := Report{DeviceID: "d1", CollectedAt: now.Add(-time.Hour), Managed: &t, DiskEncrypt: &t, SecureBoot: &t, TPM: &t, Firewall: &t, ScreenLock: &t}
	r.EDR.Running, r.EDR.LastSeenHours = &t, &i1
	r.OS.PatchAgeDays, r.OS.Supported = &i3, &t
	return r
}

func TestHealthyDevice(t *testing.T) {
	if m := ids(good()); len(m) != 0 {
		t.Fatalf("%v", m)
	}
}

func TestUnknownSignalsFail(t *testing.T) {
	r := good()
	r.DiskEncrypt, r.Managed = nil, nil
	m := ids(r)
	if m["ZT-DEV-002"] != 1 || m["ZT-DEV-003"] != 1 {
		t.Fatalf("absent evidence must fail: %v", m)
	}
}

func TestEachFailure(t *testing.T) {
	f, old, stale := false, 90, 48
	r := good()
	r.Managed, r.DiskEncrypt, r.EDR.Running, r.Jailbroken = &f, &f, &f, new(bool)
	*r.Jailbroken = true
	r.OS.PatchAgeDays, r.OS.Supported, r.EDR.LastSeenHours = &old, &f, &stale
	r.CollectedAt = now.Add(-72 * time.Hour)
	m := ids(r)
	for _, id := range []string{"ZT-DEV-001", "ZT-DEV-002", "ZT-DEV-003", "ZT-DEV-008", "ZT-DEV-009", "ZT-DEV-010", "ZT-DEV-011", "ZT-DEV-012"} {
		if m[id] != 1 {
			t.Errorf("missing %s in %v", id, m)
		}
	}
}

func TestJailbreakCapsScore(t *testing.T) {
	r := good()
	j := true
	r.Jailbroken = &j
	for _, f := range Evaluate(r, Options{Now: now}).Findings {
		if f.ID == "ZT-DEV-012" && f.Cap != 39 {
			t.Fatalf("cap=%d", f.Cap)
		}
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "r.json")
	os.WriteFile(p, []byte(`{"device_id":"x","managed":true}`), 0o600)
	if r, err := Load(p); err != nil || r.DeviceID != "x" {
		t.Fatal(r, err)
	}
	os.WriteFile(p, []byte(`{"managed":true}`), 0o600)
	if _, err := Load(p); err == nil {
		t.Fatal("missing device_id must error")
	}
	os.WriteFile(p, []byte(`nope`), 0o600)
	if _, err := Load(p); err == nil {
		t.Fatal("bad JSON must error")
	}
	if _, err := Load(filepath.Join(dir, "none")); err == nil {
		t.Fatal("missing file must error")
	}
}
