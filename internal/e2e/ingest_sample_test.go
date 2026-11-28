package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/yourorg/soar/integrations"
	"github.com/yourorg/soar/internal/api"
	"github.com/yourorg/soar/internal/domain"
	"github.com/yourorg/soar/internal/ingest/pack"
	"github.com/yourorg/soar/internal/runner/runnertest"
)

// The console's "fetch sample" runs the connector's ingest action through the worker and
// the real runner, then previews each record through the inline filter and the mapping.
func TestSourceSampleRunsTheIngestActionAndPreviewsTheRecords(t *testing.T) {
	t.Setenv("SOAR_SECRET_FSM_USER", "soar")
	t.Setenv("SOAR_SECRET_FSM_PASS", "pw")
	now := time.Now().UTC()
	var mu sync.Mutex
	var asked map[string]any
	fsm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "super/soar" || p != "pw" || r.URL.Path != "/phoenix/rest/pub/incident" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		_ = json.NewDecoder(r.Body).Decode(&asked)
		mu.Unlock()
		inc := func(id, sev float64, src string, ago time.Duration) map[string]any {
			ls := float64(now.Add(-ago).UnixMilli())
			return map[string]any{"incidentId": id, "incidentTitle": "Traffic from " + src, "eventSeverity": sev,
				"incidentSrc": "srcIpAddr:" + src + ",", "incidentFirstSeen": ls, "incidentLastSeen": ls}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"total": 3, "data": []any{
			inc(3, 10, "203.0.113.30", time.Minute), inc(2, 6, "10.0.0.2", 2*time.Minute), inc(1, 9, "198.51.100.10", 3*time.Minute),
		}})
	}))
	defer fsm.Close()

	f := newFlow(t, flowOpts{packs: integrations.Packs, exec: runnertest.Start(t)})
	b, err := pack.Load(integrations.Packs, "fortisiem")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pack.Install(f.ctx, f.st, b); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Connections.Create(f.ctx, domain.Connection{
		Meta: domain.NewMeta("con"), ConnectorID: "fortisiem", Name: "FortiSIEM", AuthType: "basic",
		SecretRefs: domain.JSON{"username": "env:SOAR_SECRET_FSM_USER", "password": "env:SOAR_SECRET_FSM_PASS"},
		Config:     domain.JSON{"base_url": fsm.URL, "organization": "super"},
	}); err != nil {
		t.Fatal(err)
	}
	s := api.New(f.st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.WithEngine(f.reg, f.q, 2)
	mux := http.NewServeMux()
	s.Mount(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	body, _ := json.Marshal(map[string]any{
		"connection": "FortiSIEM", "ingest": "fortisiem/incidents", "params": map[string]any{"status": []any{0, 1}},
		"lookback": "6h", "limit": 10, "mapping": "fortisiem_incident@1",
		"filter": map[string]any{"mode": "first_match", "default": "drop", "rules": []any{map[string]any{
			"name": "high", "stage": "pre_map", "action": "keep", "when": `to_int(get_path(raw, "eventSeverity"), 0) >= 9`}}},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST", srv.URL+api.Prefix+"/sources/sample", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct {
		OK                     bool
		Error                  string
		Records                []map[string]any
		Kept, Filtered, Failed int
		Preview                []struct {
			Kept  bool
			Alert *domain.Alert
		}
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || resp.StatusCode != 200 {
		t.Fatalf("status %d: %v", resp.StatusCode, err)
	}
	if !out.OK || len(out.Records) != 3 || out.Kept != 2 || out.Filtered != 1 || out.Failed != 0 {
		t.Fatalf("sample: ok=%v error=%q records=%d kept=%d filtered=%d failed=%d", out.OK, out.Error, len(out.Records), out.Kept, out.Filtered, out.Failed)
	}
	if a := out.Preview[0].Alert; a == nil || a.ExternalID != "3" || a.Severity != 5 || a.Title == "" {
		t.Fatalf("first preview (newest, severity 10): %+v", out.Preview[0])
	}
	if out.Preview[1].Kept {
		t.Error("the severity 6 incident must be dropped by the inline filter")
	}
	mu.Lock()
	defer mu.Unlock()
	from, _ := asked["timeFrom"].(float64)
	if asked["descending"] != true || asked["size"] != float64(10) || now.Sub(time.UnixMilli(int64(from))) < 5*time.Hour {
		t.Fatalf("FortiSIEM was asked %v: want newest first, size 10, a 6 h window", asked)
	}
}
