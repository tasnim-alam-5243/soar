package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/yourorg/soar/internal/actions"
	"github.com/yourorg/soar/internal/domain"
	"github.com/yourorg/soar/internal/engine"
	"github.com/yourorg/soar/internal/orchestrator"
)

// The shipped FortiSIEM -> FortiGate playbook runs through the real orchestrator, worker and
// timers with the connector actions stubbed: the incident's extra source addresses join the
// alert's, a FortiSIEM failure still blocks the alert's own address, event alerts skip the
// incident lookup and the write-back, and an alert without addresses touches nothing.
func TestFortiSIEMFortiGatePlaybook(t *testing.T) {
	f := newFlow(t, flowOpts{})
	var mu sync.Mutex
	blocked := map[string][]string{}     // alert id -> iocs sent to the FortiGate
	notes := map[string]map[string]any{} // alert id -> fortisiem.incident.update params
	reg := func(id, effect string, fn func(context.Context, actions.Input) (any, error)) {
		m := actions.Manifest{ID: id, Version: 1, Class: actions.ClassBuiltin, Description: id, SideEffect: effect, Risk: "low", SupportsDryRun: true}
		if err := f.reg.Register(actions.Func{M: m, Fn: fn}); err != nil {
			t.Fatal(err)
		}
	}
	reg("fortisiem.incident.get", "read", func(_ context.Context, in actions.Input) (any, error) {
		switch in.Params["incident_id"] {
		case "7713":
			return map[string]any{"incident": map[string]any{"incidentId": 7713}, "source_ips": []any{"203.0.113.140", "198.51.100.9"}}, nil
		default:
			return nil, actions.Errf("network", false, "supervisor unreachable")
		}
	})
	reg("fortigate.blocklist.block", "write", func(_ context.Context, in actions.Input) (any, error) {
		var iocs []string
		seen := map[string]bool{}
		for _, v := range in.Params["iocs"].([]any) {
			if s := v.(string); !seen[s] {
				seen[s] = true
				iocs = append(iocs, s)
			}
		}
		sort.Strings(iocs)
		mu.Lock()
		blocked[in.AlertID] = iocs
		mu.Unlock()
		return map[string]any{"added": iocs, "already": []any{}, "skipped": []any{}, "created": []any{}, "changed": true}, nil
	})
	reg("fortisiem.incident.update", "write", func(_ context.Context, in actions.Input) (any, error) {
		mu.Lock()
		notes[in.AlertID] = in.Params
		mu.Unlock()
		return map[string]any{"incident_id": in.Params["incident_id"], "updated": true}, nil
	})

	src, err := os.ReadFile("../../examples/workflows/fortisiem_fortigate_block.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var def map[string]any
	if err := yaml.Unmarshal(src, &def); err != nil {
		t.Fatal(err)
	}
	for _, n := range def["nodes"].([]any) {
		if m := n.(map[string]any); m["id"] == "settle" {
			m["duration"] = "200ms" // keep the test short; the shipped value is 10s
		}
	}
	b, _ := yaml.Marshal(def)
	w := f.workflow("fortisiem-fortigate-block", string(b))

	start := func(a domain.Alert) string {
		if _, err := f.st.Alerts.Create(f.ctx, a); err != nil {
			t.Fatal(err)
		}
		var am map[string]any
		ab, _ := json.Marshal(a)
		_ = json.Unmarshal(ab, &am)
		exe := orchestrator.NewExecution(w, "", domain.ExecutionTrigger{Type: "alert", AlertID: a.ID}, 2, false)
		exe.Context = (&engine.State{Status: engine.StatusQueued}).JSON()
		if _, err := f.st.Executions.Create(f.ctx, exe); err != nil {
			t.Fatal(err)
		}
		m, err := orchestrator.StartMessage(exe, orchestrator.StartPayload{Alert: am})
		if err != nil {
			t.Fatal(err)
		}
		if err := f.q.Publish(f.ctx, m); err != nil {
			t.Fatal(err)
		}
		return exe.ID
	}
	alert := func(source, ext string, ips ...string) domain.Alert {
		a := domain.Alert{Meta: domain.NewMeta(domain.PrefixAlert), SourceID: source, ExternalID: ext, Title: "FortiSIEM test " + ext, Severity: 5}
		for _, ip := range ips {
			a.Observables = append(a.Observables, domain.Observable{Type: "ip", Value: ip, Role: "source", Name: "src_endpoint.ip"})
		}
		a.Observables = append(a.Observables, domain.Observable{Type: "ip", Value: "10.0.3.22", Role: "target"})
		return a
	}
	incident := alert("fortisiem-pull", "7713", "203.0.113.140")
	unreachable := alert("fortisiem-incidents", "500", "192.0.2.50")
	event := alert("fortisiem-events", "8810462211932219904", "198.51.100.23")
	empty := alert("fortisiem-pull", "7714")
	ids := map[string]string{}
	for name, a := range map[string]domain.Alert{"incident": incident, "unreachable": unreachable, "event": event, "empty": empty} {
		ids[name] = start(a)
	}
	status := func(e domain.Execution, node string) string {
		st, _ := engine.StateFromJSON(e.Context)
		if ns := st.Nodes[node]; ns != nil {
			return ns.Status
		}
		return "-"
	}
	done := map[string]domain.Execution{}
	for name, id := range ids {
		done[name] = f.wait(id, func(e domain.Execution) bool { return engine.IsTerminal(e.Status) }, 20*time.Second)
		if done[name].Status != engine.StatusSucceeded {
			t.Errorf("%s: execution %s, want succeeded (%s)", name, done[name].Status, done[name].Error)
		}
	}
	mu.Lock()
	defer mu.Unlock()

	if got := fmt.Sprint(blocked[incident.ID]); got != "[198.51.100.9 203.0.113.140]" {
		t.Errorf("incident: blocked %s, want the alert's and the incident's source addresses", got)
	}
	if n := notes[incident.ID]; n == nil || n["incident_id"] != "7713" || n["ticket_id"] != "SOAR-"+incident.ID || n["ticket_state"] != "FortiGate: 2 blocked, 0 already blocked, 0 skipped" {
		t.Errorf("incident: write-back %v", notes[incident.ID])
	}
	if s := status(done["incident"], "record"); s != engine.NodeSucceeded {
		t.Errorf("incident: record %s", s)
	}

	if got := fmt.Sprint(blocked[unreachable.ID]); got != "[192.0.2.50]" {
		t.Errorf("unreachable FortiSIEM: blocked %s, want the alert's own address", got)
	}
	if s := status(done["unreachable"], "incident"); s != engine.NodeFailed {
		t.Errorf("unreachable FortiSIEM: incident node %s, want failed (continue_on_error)", s)
	}

	if got := fmt.Sprint(blocked[event.ID]); got != "[198.51.100.23]" {
		t.Errorf("event: blocked %s", got)
	}
	if s := status(done["event"], "incident"); s != engine.NodeSkipped {
		t.Errorf("event: incident node %s, want skipped", s)
	}
	if notes[event.ID] != nil {
		t.Errorf("event alerts have no incident to write back to: %v", notes[event.ID])
	}

	if _, ok := blocked[empty.ID]; ok {
		t.Errorf("an alert without source addresses must not reach the firewall: %v", blocked[empty.ID])
	}
	for _, node := range []string{"block", "record", "note"} {
		if s := status(done["empty"], node); s == engine.NodeSucceeded {
			t.Errorf("empty: %s %s, want skipped", node, s)
		}
	}
}
