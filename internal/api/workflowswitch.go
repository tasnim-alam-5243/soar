package api

import (
	"net/http"

	"github.com/yourorg/soar/internal/domain"
	"github.com/yourorg/soar/internal/engine"
	"github.com/yourorg/soar/internal/orchestrator"
	"github.com/yourorg/soar/internal/queue"
	"github.com/yourorg/soar/internal/store"
)

// POST /workflows/{id}/enable and /disable switch a workflow on and off. Off, its alert and
// schedule triggers and route filters no longer start it (manual runs and subworkflow calls
// still do; schedule slots that pass while it is off are skipped). The switch belongs to the
// workflow name: every version shares it, and new versions inherit it.

type workflowSwitchIn struct {
	CancelRunning bool `json:"cancel_running"` // disable only: also cancel its unfinished executions
}

type workflowSwitchOut struct {
	Name      string `json:"name"`
	Enabled   bool   `json:"enabled"`
	Versions  int    `json:"versions"`  // versions whose switch changed
	Cancelled int    `json:"cancelled"` // unfinished executions asked to stop
}

func (s *Server) enableWorkflow(w http.ResponseWriter, r *http.Request) error {
	return s.switchWorkflow(w, r, true)
}

func (s *Server) disableWorkflow(w http.ResponseWriter, r *http.Request) error {
	return s.switchWorkflow(w, r, false)
}

func (s *Server) switchWorkflow(w http.ResponseWriter, r *http.Request, on bool) error {
	var in workflowSwitchIn
	if err := decodeOptional(r, &in); err != nil {
		return err
	}
	if on && in.CancelRunning {
		return unprocessable([]FieldError{{Path: "cancel_running", Message: "only applies when disabling"}})
	}
	if in.CancelRunning {
		if err := s.needPublisher(); err != nil {
			return err
		}
	}
	ctx := r.Context()
	wf, _, err := s.st.Workflows.Get(ctx, r.PathValue("id"))
	if err != nil {
		return err
	}
	ids := map[string]bool{wf.ID: true} // the search below may lag behind a version created moments ago
	cursor := ""
	for {
		page, err := s.st.Workflows.List(ctx, store.ListQuery{Terms: map[string][]string{"name.raw": {wf.Name}}, Limit: 200, After: cursor})
		if err != nil {
			return err
		}
		for _, v := range page.Items {
			ids[v.ID] = true
		}
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	out := workflowSwitchOut{Name: wf.Name, Enabled: on}
	for id := range ids {
		changed := false
		_, _, err := s.st.Workflows.Update(ctx, id, func(d *domain.Workflow) error {
			changed = d.Disabled == on
			d.Disabled = !on
			return nil
		})
		if err != nil {
			return err
		}
		if changed {
			out.Versions++
		}
	}
	if in.CancelRunning {
		n, err := s.cancelUnfinished(r, wf.Name)
		out.Cancelled = n
		if err != nil {
			return err
		}
	}
	action := "workflow.enable"
	if !on {
		action = "workflow.disable"
	}
	s.audit(r, action, "workflow:"+wf.Name, nil, map[string]any{"cancelled": out.Cancelled})
	return writeJSON(w, http.StatusOK, out)
}

// cancelUnfinished asks every unfinished execution of a workflow name to stop.
func (s *Server) cancelUnfinished(r *http.Request, name string) (int, error) {
	ctx := r.Context()
	n := 0
	cursor := ""
	for {
		page, err := s.st.Executions.List(ctx, store.ListQuery{
			Terms: map[string][]string{"workflow_name": {name}, "status": {engine.StatusQueued, engine.StatusRunning, engine.StatusWaiting}},
			Limit: 200, After: cursor,
		})
		if err != nil {
			return n, err
		}
		for _, exe := range page.Items {
			if engine.IsTerminal(exe.Status) {
				continue
			}
			m, err := orchestrator.ControlMessage(queue.MsgCancel, "cancel:"+exe.ID, exe, "", orchestrator.CancelPayload{Actor: s.actor(r), Reason: "workflow disabled"})
			if err != nil {
				return n, err
			}
			if err := s.pub.Publish(ctx, m); err != nil {
				return n, newProblem(http.StatusServiceUnavailable, "queue-unavailable", "Queue unavailable", "the workflow is disabled, but its running executions could not all be asked to stop; try again")
			}
			n++
		}
		if page.NextCursor == "" {
			return n, nil
		}
		cursor = page.NextCursor
	}
}
