package collector

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/yourorg/soar/integrations"
	"github.com/yourorg/soar/internal/actions"
	"github.com/yourorg/soar/internal/domain"
	"github.com/yourorg/soar/internal/runner/runnertest"
)

// An adapter "action" source pulls through the connector's own action: the collector fills
// the window, the Python fortisiem.incident.list action calls the supervisor, and the
// records go through the pack's mapping, each incident once across cycles.
func TestActionSourcePullsFortiSIEMIncidentsThroughTheRunner(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second) // the action's default window end is the runner's clock
	fake := &fakeFSM{queries: map[string][2]int64{}}
	for i := 0; i < 7; i++ { // 7 incidents over the last 30 minutes: 4 pages of 2
		ls := now.Add(-30*time.Minute + time.Duration(i)*4*time.Minute).UnixMilli()
		fake.incidents = append(fake.incidents, map[string]any{
			"incidentId": float64(200 + i), "incidentTitle": fmt.Sprintf("incident %d", i), "eventSeverity": float64(9),
			"incidentSrc": fmt.Sprintf("srcIpAddr:198.51.100.%d,", 10+i), "incidentFirstSeen": float64(ls), "incidentLastSeen": float64(ls),
		})
	}
	r := newFSMRig(t, fake, "fortisiem-pull", nil)
	ctx := context.Background()
	if _, err := r.st.Sources.Create(ctx, domain.Source{
		Meta: domain.Meta{ID: domain.DeterministicID(domain.PrefixSource, "fsm-incidents")}, Name: "fsm-incidents", System: "fortisiem",
		Adapter: "action", Parser: "json", MappingID: "fortisiem_incident@1", Schedule: "every 1s", Enabled: true,
		Config: domain.JSON{"connection": "fortisiem", "ingest": "fortisiem/incidents", "page_size": float64(2),
			"cursor": map[string]any{"initial": "1h", "overlap": "60s"}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := r.reg.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	reg, err := actions.Build(actions.Deps{Store: r.st, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, integrations.Packs, runnertest.Start(t))
	if err != nil {
		t.Fatal(err)
	}
	r.col.Actions = reg

	r.now = now
	r.drain("fsm-incidents")
	r.now = now.Add(5 * time.Second)
	r.drain("fsm-incidents") // steady state: the overlap is re-read newest first, nothing published twice
	if got := strings.Join(r.publishedIDs(), ","); got != "200,201,202,203,204,205,206" {
		t.Fatalf("published %s, want each incident once", got)
	}
	if n := r.cq.published.Load(); n != 7 {
		t.Errorf("%d publish attempts: re-read incidents must be skipped before publishing", n)
	}
	cur, _, err := r.st.Cursors.Get(ctx, cursorID("fsm-incidents"))
	if err != nil {
		t.Fatal(err)
	}
	pos, _ := parsePosition(cur.Cursor)
	if want := time.UnixMilli(int64(fake.incidents[6]["incidentLastSeen"].(float64))).UTC(); !pos.TS.Equal(want) {
		t.Errorf("cursor %v, want the newest incident's last-seen time %v", pos.TS, want)
	}
}

// A connection of another connector, or a collector without a runner, fails the cycle with
// a message that names the problem (it shows up in the source health).
func TestActionSourceErrorsNameTheProblem(t *testing.T) {
	fake := &fakeFSM{queries: map[string][2]int64{}}
	r := newFSMRig(t, fake, "fortisiem-pull", nil)
	ctx := context.Background()
	if _, err := r.st.Connections.Create(ctx, domain.Connection{Meta: domain.NewMeta("con"), ConnectorID: "dfir_iris", Name: "iris", Config: domain.JSON{"base_url": "https://iris.example"}}); err != nil {
		t.Fatal(err)
	}
	mk := func(name, conn string) {
		if _, err := r.st.Sources.Create(ctx, domain.Source{
			Meta: domain.Meta{ID: domain.DeterministicID(domain.PrefixSource, name)}, Name: name, System: "fortisiem",
			Adapter: "action", Parser: "json", MappingID: "fortisiem_incident@1", Schedule: "every 1s", Enabled: true,
			Config: domain.JSON{"connection": conn, "ingest": "fortisiem/incidents"},
		}); err != nil {
			t.Fatal(err)
		}
	}
	mk("wrong-connector", "iris")
	mk("no-runner", "fortisiem")
	if err := r.reg.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	reg, err := actions.Build(actions.Deps{Store: r.st}, integrations.Packs, nil) // no runner
	if err != nil {
		t.Fatal(err)
	}
	r.col.Actions = reg
	r.now = time.Now().UTC()
	for name, want := range map[string]string{
		"wrong-connector": `connection "iris" is a dfir_iris connection; fortisiem/incidents needs a fortisiem connection`,
		"no-runner":       "runner_unavailable",
	} {
		rt, _ := r.reg.Get(name)
		if _, err := r.col.cycle(ctx, rt, time.Second); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", name, err, want)
		}
	}
}
