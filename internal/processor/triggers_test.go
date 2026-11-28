package processor

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/yourorg/soar/internal/domain"
	"github.com/yourorg/soar/internal/store/memory"
)

// A switched-off workflow is started neither by its alert triggers nor by a route filter;
// switching it on again takes effect at the next refresh.
func TestDisabledWorkflowsAreNotTriggered(t *testing.T) {
	ctx := context.Background()
	st := memory.NewStore("soar")
	mk := func(name string, off bool) domain.Workflow {
		w := domain.Workflow{
			Meta: domain.NewMeta(domain.PrefixWorkflow), Name: name, Version: 1, Status: "published", Disabled: off,
			Definition: domain.JSON{"nodes": []any{}}, Triggers: []domain.Trigger{{Type: "alert", Match: "alert.severity >= 4"}},
		}
		if _, err := st.Workflows.Create(ctx, w); err != nil {
			t.Fatal(err)
		}
		return w
	}
	mk("on", false)
	off := mk("off", true)
	ti, err := NewTriggerIndex(st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := ti.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	names := func(ev domain.Event) []string {
		var out []string
		for _, m := range ti.For(ev) {
			out = append(out, m.WorkflowName)
		}
		return out
	}
	ev := domain.Event{Alert: domain.Alert{Severity: 5}}
	if got := names(ev); len(got) != 1 || got[0] != "on" {
		t.Fatalf("matched %v, want only the enabled workflow", got)
	}
	ev.Route = "off"
	if got := names(ev); len(got) != 1 || got[0] != "on" {
		t.Fatalf("a route filter must not start a disabled workflow: %v", got)
	}
	if _, _, err := st.Workflows.Update(ctx, off.ID, func(d *domain.Workflow) error { d.Disabled = false; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := ti.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if got := names(domain.Event{Alert: domain.Alert{Severity: 5}}); len(got) != 2 {
		t.Fatalf("switched on again: matched %v", got)
	}
}
