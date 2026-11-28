package adapters

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/yourorg/soar/internal/domain"
)

var incSpec = domain.IngestSpec{
	Connector: "fortisiem", ID: "incidents", Title: "Incidents", Action: "fortisiem.incident.list",
	Records: "incidents", IDField: "incidentId", TimeField: "incidentLastSeen",
	Window:     domain.IngestWindow{From: "time_from", To: "time_to", Size: "size"},
	Order:      domain.IngestOrder{OldestFirst: map[string]any{"descending": false}, NewestFirst: map[string]any{"descending": true}},
	Conditions: []string{"status"}, Defaults: map[string]any{"status": []any{0.0}}, PageSize: 500,
}

func lookup(ref string) (domain.IngestSpec, bool) {
	if ref == incSpec.Ref() {
		return incSpec, true
	}
	return domain.IngestSpec{}, false
}

func actionSrc(cfg map[string]any) domain.Source {
	return domain.Source{Name: "fsm", Adapter: "action", Config: cfg}
}

func TestParseActionSourceChecksTheConditions(t *testing.T) {
	as, err := ParseActionSource(actionSrc(map[string]any{"ingest": "fortisiem/incidents", "params": map[string]any{"status": []any{0.0, 1.0}}, "page_size": 50.0}), lookup)
	if err != nil {
		t.Fatal(err)
	}
	if as.PageSize != 50 || len(as.Params["status"].([]any)) != 2 {
		t.Fatalf("parsed %+v", as)
	}
	def, _ := ParseActionSource(actionSrc(map[string]any{"ingest": "fortisiem/incidents"}), lookup)
	if def.PageSize != 500 || def.Params["status"] == nil {
		t.Fatalf("spec defaults not applied: %+v", def)
	}
	for cfg, want := range map[string]map[string]any{
		"config.ingest is required":   {},
		"no installed connector":      {"ingest": "splunk/notables"},
		"time_from cannot be set":     {"ingest": "fortisiem/incidents", "params": map[string]any{"time_from": 1.0}},
		"page_size must be a whole":   {"ingest": "fortisiem/incidents", "page_size": 5000.0},
		"params must be an object of": {"ingest": "fortisiem/incidents", "params": "status=0"},
	} {
		if _, err := ParseActionSource(actionSrc(want), lookup); err == nil || !strings.Contains(err.Error(), cfg) {
			t.Errorf("%v: got %v, want an error containing %q", want, err, cfg)
		}
	}
}

func TestActionPollerFillsTheWindowAndReadsTheRecords(t *testing.T) {
	var calls []map[string]any
	env := ActionEnv{Ingest: lookup, Run: func(_ context.Context, action string, p map[string]any) (any, error) {
		if action != "fortisiem.incident.list" {
			t.Fatalf("ran %s", action)
		}
		calls = append(calls, p)
		return map[string]any{"total": 2.0, "incidents": []any{
			map[string]any{"incidentId": 7.0, "incidentLastSeen": 1795760000000.0},
			map[string]any{"incidentId": 8.0, "incidentLastSeen": 1795760060000.0},
		}}, nil
	}}
	conn := domain.Connection{Name: "FortiSIEM", ConnectorID: "fortisiem"}
	p, err := NewActionPoller(actionSrc(map[string]any{"ingest": "fortisiem/incidents", "page_size": 2.0}), conn, env)
	if err != nil {
		t.Fatal(err)
	}
	from := time.UnixMilli(1795759000000).UTC()
	pg, err := p.Page(context.Background(), Query{From: from})
	if err != nil {
		t.Fatal(err)
	}
	if len(pg.Items) != 2 || strings.Join(pg.IDs, ",") != "7,8" || !pg.Full || !pg.Last.Equal(time.UnixMilli(1795760060000).UTC()) {
		t.Fatalf("page %+v", pg)
	}
	c := calls[0]
	if c["time_from"] != from.UnixMilli() || c["size"] != 2 || c["descending"] != false || c["time_to"] != nil || c["status"] == nil {
		t.Fatalf("new-data call params %v", c)
	}
	to := from.Add(time.Minute)
	if _, err := p.Page(context.Background(), Query{From: from, To: to, Newest: true}); err != nil {
		t.Fatal(err)
	}
	if c := calls[1]; c["time_to"] != to.UnixMilli() || c["descending"] != true {
		t.Fatalf("late-arrival sweep params %v", c)
	}
}

func TestActionPollerRefusesAConnectionOfAnotherConnector(t *testing.T) {
	_, err := NewActionPoller(actionSrc(map[string]any{"ingest": "fortisiem/incidents"}), domain.Connection{Name: "iris", ConnectorID: "dfir_iris"}, ActionEnv{Ingest: lookup, Run: func(context.Context, string, map[string]any) (any, error) { return nil, nil }})
	if err == nil || !strings.Contains(err.Error(), "needs a fortisiem connection") {
		t.Fatalf("got %v", err)
	}
}

func TestRecordsPageAndRecordTimes(t *testing.T) {
	if pg, err := RecordsPage(incSpec, map[string]any{"total": 0.0}, 10); err != nil || len(pg.Items) != 0 || pg.Full {
		t.Fatalf("no records: %+v %v", pg, err)
	}
	if _, err := RecordsPage(incSpec, map[string]any{"incidents": "x"}, 10); err == nil {
		t.Fatal("a non-list must be refused")
	}
	nested := incSpec
	nested.Records = "data.items"
	pg, err := RecordsPage(nested, map[string]any{"data": map[string]any{"items": []any{map[string]any{"incidentId": "a1", "incidentLastSeen": "2026-11-28T05:00:00Z"}}}}, 10)
	if err != nil || pg.IDs[0] != "a1" || pg.Last.Format(time.RFC3339) != "2026-11-28T05:00:00Z" {
		t.Fatalf("nested path: %+v %v", pg, err)
	}
	for in, want := range map[any]string{
		1795760000.0:          "2026-11-27T06:13:20Z",
		1795760000000.0:       "2026-11-27T06:13:20Z",
		"1795760000":          "2026-11-27T06:13:20Z",
		"2026-11-27 06:13:20": "2026-11-27T06:13:20Z",
	} {
		if got, ok := ParseRecordTime(in); !ok || got.Format(time.RFC3339) != want {
			t.Errorf("ParseRecordTime(%v) = %v %v, want %s", in, got, ok, want)
		}
	}
	if _, ok := ParseRecordTime("yesterday"); ok {
		t.Error("text that is not a time must not parse")
	}
}
