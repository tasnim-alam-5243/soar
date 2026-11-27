package integrations

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yourorg/soar/internal/domain"
	"github.com/yourorg/soar/internal/ingest"
)

// normalizedV2 is the stable part of a v2 event: the v1 fields plus the OCSF model.
func normalizedV2(ev domain.Event) map[string]any {
	out := normalized(ev)
	b, _ := json.Marshal(ev.Alert.Model)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	out["model"] = m
	return out
}

func TestWazuhV2GoldenFixtures(t *testing.T) {
	p := pipelineV(t, lists{}, "wazuh-prod", "wazuh_alert@2")
	files, _ := filepath.Glob("wazuh/testdata/*.json")
	files = filterOut(files, ".expected.json")
	if len(files) != 8 {
		t.Fatalf("want 8 fixtures (six from v1, two Windows), found %d", len(files))
	}
	for _, f := range files {
		name := filepath.Base(f)
		t.Run(name, func(t *testing.T) {
			out := p.ProcessRecords([]map[string]any{loadFixture(t, name)})
			if len(out.Failures) > 0 || len(out.Events) != 1 {
				t.Fatalf("events=%d filtered=%d failures=%+v", len(out.Events), out.Filtered, out.Failures)
			}
			got, _ := json.MarshalIndent(normalizedV2(out.Events[0]), "", "  ")
			golden := strings.TrimSuffix(f, ".json") + ".v2.expected.json"
			if *update {
				if err := os.WriteFile(golden, append(got, '\n'), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatalf("no golden file (run go test ./integrations -update): %v", err)
			}
			if strings.TrimSpace(string(want)) != strings.TrimSpace(string(got)) {
				t.Errorf("normalized output changed.\n--- want\n%s\n--- got\n%s", want, got)
			}
		})
	}
}

func hasObs(a domain.Alert, typ, value, role string) bool {
	for _, o := range a.Observables {
		if o.Type == typ && o.Value == value && o.Role == role {
			return true
		}
	}
	return false
}

// The facts playbooks rely on, independent of the golden snapshots.
func TestWazuhV2Model(t *testing.T) {
	p := pipelineV(t, lists{}, "wazuh-prod", "wazuh_alert@2")
	one := func(file string) domain.Alert {
		t.Helper()
		out := p.ProcessRecords([]map[string]any{loadFixture(t, file)})
		if len(out.Events) != 1 {
			t.Fatalf("%s: events=%d failures=%+v", file, len(out.Events), out.Failures)
		}
		return out.Events[0].Alert
	}

	// Windows 4625 (the alert fortigate_ip_block missed): no full_log, the address is in data.win.eventdata
	a := one("07_windows_4625_logon_failures.json")
	if a.SrcEndpoint == nil || a.SrcEndpoint.IP != "203.0.113.50" || a.SrcEndpoint.Hostname != "DESKTOP-EXT01" {
		t.Errorf("4625 src_endpoint: %+v", a.SrcEndpoint)
	}
	if a.User == nil || a.User.Name != "Administrator" {
		t.Errorf("4625 user: %+v", a.User)
	}
	if ac := a.Activity; ac == nil || ac.ClassUID != 3002 || ac.ClassName != "Authentication" || ac.CategoryUID != 3 ||
		ac.Status != "Failure" || ac.StatusID != 2 || ac.ActivityName != "Logon" || ac.LogonType != "Network" ||
		ac.StatusDetail != "Wrong password" {
		t.Errorf("4625 activity: %+v", a.Activity)
	}
	if d := a.Device; d == nil || d.UID != "003" || d.Hostname != "WIN11-01.corp.example" || d.Name != "win-agent-01" || d.IP != "10.20.0.174" {
		t.Errorf("4625 device: %+v", a.Device)
	}
	if f := a.FindingInfo; f == nil || f.Analytic == nil || f.Analytic.UID != "60204" {
		t.Errorf("4625 finding_info: %+v", a.FindingInfo)
	}
	if a.Metadata == nil || a.Metadata.EventCode != "4625" || a.Metadata.Product == nil || a.Metadata.Product.Name == "" {
		t.Errorf("4625 metadata: %+v", a.Metadata)
	}
	if !hasObs(a, "ip", "203.0.113.50", "source") || !hasObs(a, "user", "Administrator", "target") || !hasObs(a, "ip", "10.20.0.174", "device") {
		t.Errorf("4625 observables: %+v", a.Observables)
	}

	// Windows 4624: success, same attacker address
	b := one("08_windows_4624_remote_logon.json")
	if b.Activity == nil || b.Activity.Status != "Success" || b.SrcEndpoint == nil || b.SrcEndpoint.IP != "203.0.113.50" {
		t.Errorf("4624: activity %+v src %+v", b.Activity, b.SrcEndpoint)
	}

	// sshd: decoder fields
	c := one("05_sshd_auth_success.json")
	if c.SrcEndpoint == nil || c.SrcEndpoint.IP != "10.10.192.1" || c.User == nil || c.User.Name != "root" {
		t.Errorf("sshd: src %+v user %+v", c.SrcEndpoint, c.User)
	}
	if c.Activity == nil || c.Activity.ClassUID != 3002 || c.Activity.Status != "Success" {
		t.Errorf("sshd activity: %+v", c.Activity)
	}

	// FIM: file path and hashes, empty-input hashes left out
	d := one("01_fim_added_make_dummy_cert.json")
	if d.File == nil || d.File.Path != "/usr/bin/make-dummy-cert" || len(d.File.Hashes) != 3 || d.File.Hashes[0].Algorithm != "SHA-256" {
		t.Errorf("fim file: %+v", d.File)
	}
	if d.Activity == nil || d.Activity.ClassUID != 1001 || d.Activity.ActivityName != "added" {
		t.Errorf("fim activity: %+v", d.Activity)
	}
	if e := one("02_fim_added_npx_symlink_empty_hashes.json"); e.File == nil || len(e.File.Hashes) != 0 {
		t.Errorf("empty-input hashes must be skipped: %+v", e.File)
	}

	// dedup on model paths: another attacker address is another alert (v1 folded them)
	rec := loadFixture(t, "07_windows_4625_logon_failures.json")
	other := loadFixture(t, "07_windows_4625_logon_failures.json")
	other["data"].(map[string]any)["win"].(map[string]any)["eventdata"].(map[string]any)["ipAddress"] = "198.51.100.9"
	x := p.ProcessRecords([]map[string]any{rec, other}).Events
	if len(x) != 2 || x[0].Alert.Fingerprint == x[1].Alert.Fingerprint {
		t.Error("different source addresses must give different fingerprints")
	}
	v1 := pipeline(t, lists{}, "wazuh-prod").ProcessRecords([]map[string]any{rec, other}).Events
	if v1[0].Alert.Fingerprint != v1[1].Alert.Fingerprint {
		t.Error("sanity: v1 folds them (that is the bug v2 fixes)")
	}
}

// The field catalog finds what a mapping misses: under v1 the Windows source address is a
// gap (an IP in the raw event that no observable carries); under v2 it is mapped.
func TestCatalogFindsTheWindowsGapInV1NotInV2(t *testing.T) {
	const path = "data.win.eventdata.ipaddress"
	for _, c := range []struct {
		ref         string
		gap, mapped bool
	}{{"wazuh_alert@1", true, false}, {"wazuh_alert@2", false, true}} {
		p := pipelineV(t, lists{}, "wazuh-prod", c.ref)
		p.Catalog = ingest.NewCatalog("wazuh-prod", c.ref, p.Mapping.RawPaths(), p.Mapping.Ignore())
		p.ProcessRecords([]map[string]any{loadFixture(t, "07_windows_4625_logon_failures.json")})
		fields, cov, alerts := p.Catalog.Drain()
		d := fields[path]
		if d == nil || d.Types["ip"] != 1 || d.Count != 1 || len(d.Samples) != 1 {
			t.Fatalf("%s: catalog entry %+v", c.ref, d)
		}
		if (d.GapCount > 0) != c.gap || (c.gap && d.GapType != "ip") {
			t.Errorf("%s: gap %d (%s), want gap=%v", c.ref, d.GapCount, d.GapType, c.gap)
		}
		if p.Catalog.IsMapped(path) != c.mapped {
			t.Errorf("%s: mapped=%v, want %v", c.ref, p.Catalog.IsMapped(path), c.mapped)
		}
		if alerts != 1 || (cov["src_endpoint.ip"] == 1) != (c.ref == "wazuh_alert@2") {
			t.Errorf("%s: coverage %v over %d alerts", c.ref, cov, alerts)
		}
		if c.ref == "wazuh_alert@2" && (fields["agent.ip"] == nil || fields["agent.ip"].GapCount != 0) {
			t.Errorf("v2: the agent address reaches the alert as device.ip: %+v", fields["agent.ip"])
		}
	}
}
