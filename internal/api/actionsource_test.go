package api

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/yourorg/soar/integrations"
	"github.com/yourorg/soar/internal/domain"
	"github.com/yourorg/soar/internal/ingest/pack"
	"github.com/yourorg/soar/internal/store/memory"
)

// Sources with adapter "action" are checked against the connector's ingest spec, and an
// enabled pull source must name an existing connection (of the right connector).
func TestActionSourceValidation(t *testing.T) {
	st := memory.NewStore("soar")
	ctx := context.Background()
	b, err := pack.Load(integrations.Packs, "fortisiem")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pack.Install(ctx, st, b); err != nil {
		t.Fatal(err)
	}
	for name, connector := range map[string]string{"FortiSIEM": "fortisiem", "iris": "dfir_iris"} {
		if _, err := st.Connections.Create(ctx, domain.Connection{Meta: domain.NewMeta("con"), ConnectorID: connector, Name: name, Config: domain.JSON{"base_url": "https://x.example"}}); err != nil {
			t.Fatal(err)
		}
	}
	base := newTestServer(t, st).URL + Prefix
	src := func(name string, cfg map[string]any, enabled bool) map[string]any {
		return map[string]any{"name": name, "adapter": "action", "parser": "json", "mapping": "fortisiem_incident@1",
			"schedule": "every 60s", "enabled": enabled, "config": cfg}
	}
	cfg := func(kv ...any) map[string]any {
		m := map[string]any{"connection": "FortiSIEM", "ingest": "fortisiem/incidents"}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	for i, tc := range []struct {
		cfg     map[string]any
		enabled bool
		want    string
	}{
		{cfg("ingest", "fortisiem/nothing"), true, "no installed connector offers it"},
		{cfg("params", map[string]any{"time_from": 1}), true, "time_from cannot be set"},
		{cfg("connection", "fortisiem"), true, `no connection named \"fortisiem\" exists (names are case-sensitive); existing: FortiSIEM`},
		{cfg("connection", "iris"), true, `\"iris\" is a dfir_iris connection; this source needs a fortisiem connection`},
	} {
		code, out := postJSON(t, "POST", base+"/sources", src(fmt.Sprintf("bad-%d", i), tc.cfg, tc.enabled))
		if raw := fmt.Sprint(out); code != 422 || !strings.Contains(raw, strings.ReplaceAll(tc.want, `\"`, `"`)) {
			t.Errorf("case %d: %d %v, want 422 containing %q", i, code, out, tc.want)
		}
	}
	// a disabled source may name a connection that does not exist yet (packs ship that way)
	if code, out := postJSON(t, "POST", base+"/sources", src("later", cfg("connection", "fortisiem"), false)); code != 201 {
		t.Fatalf("disabled source: %d %v", code, out)
	}
	code, out := postJSON(t, "POST", base+"/sources", src("fsm-incidents", cfg("params", map[string]any{"status": []any{0, 1}}, "page_size", 200), true))
	if code != 201 || out["adapter"] != "action" {
		t.Fatalf("valid source: %d %v", code, out)
	}
	// the connector catalog lists what each connector can ingest
	code, conns := postJSON(t, "GET", base+"/connectors", nil)
	if code != 200 || !strings.Contains(fmt.Sprint(conns), "fortisiem.incident.list") {
		t.Fatalf("GET /connectors must list the fortisiem ingest spec: %d", code)
	}
}
