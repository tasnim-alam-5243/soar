package domain

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestOCSFFinding(t *testing.T) {
	at := time.Date(2026, 11, 27, 6, 2, 42, 0, time.UTC)
	a := Alert{Meta: Meta{ID: "alt_1"}, SourceID: "wazuh-prod", Title: "Logon failures", Severity: 4, Status: "acknowledged",
		ReceivedAt: at, OccurredAt: &at, RawRef: "raw_1", Ext: JSON{"rule": map[string]any{"id": "60204"}},
		Observables: []Observable{{Type: "ip", Value: "203.0.113.5", Role: "source", Name: "src_endpoint.ip"}, {Type: "domain", Value: "evil.example"}},
		Mitre:       &Mitre{TechniqueIDs: []string{"T1110"}, Techniques: []string{"Brute Force"}}}
	a.SrcEndpoint = &OCSFEndpoint{IP: "203.0.113.5"}
	a.Activity = &Activity{ClassUID: 3002, ClassName: "Authentication", Status: "Failure", StatusID: 2}
	f := OCSFFinding(a)
	b, _ := json.Marshal(f)
	s := string(b)
	for _, want := range []string{
		`"class_uid":2004`, `"type_uid":200401`, `"severity_id":4`, `"severity":"High"`, `"status":"In Progress"`, `"status_id":2`,
		`"time":` + "1795759362000", `"evidences":[{`, `"src_endpoint":{"ip":"203.0.113.5"}`, `"class_name":"Authentication"`,
		`{"name":"src_endpoint.ip","type":"IP Address","type_id":2,"value":"203.0.113.5"}`,
		`{"name":"domain","type":"Hostname","type_id":1,"value":"evil.example"}`,
		`"attacks":[{"technique":{"name":"Brute Force","uid":"T1110"}}]`, `"related_events":[{"uid":"raw_1"}]`,
		`"vendor":{"rule":{"id":"60204"}}`, `"version":"1.3.0"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s in %s", want, s)
		}
	}
	if c, ok := LookupOCSFClass(0, "  authentication "); !ok || c.UID != 3002 || c.CategoryName != "Identity & Access Management" {
		t.Errorf("class by name: %+v", c)
	}
	if _, ok := LookupOCSFClass(1234, ""); ok {
		t.Error("unknown class uid")
	}
	if s, ok := CanonicalStatus("FAILURE"); !ok || s != "Failure" {
		t.Error("status canonical form")
	}
}
