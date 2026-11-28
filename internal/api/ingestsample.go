package api

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/yourorg/soar/internal/blob"
	"github.com/yourorg/soar/internal/domain"
	"github.com/yourorg/soar/internal/engine"
	"github.com/yourorg/soar/internal/ingest"
	"github.com/yourorg/soar/internal/ingest/adapters"
	"github.com/yourorg/soar/internal/orchestrator"
)

// POST /sources/sample shows what a source with adapter "action" would bring in, before it
// exists: the connector's ingest action runs once through the worker (secrets are decrypted
// only there) over the last `lookback`, newest first, and each record is previewed through
// the chosen filter sets and mapping.

type sourceSampleIn struct {
	Connection string         `json:"connection"`
	Ingest     string         `json:"ingest"`
	Params     map[string]any `json:"params"`
	Lookback   string         `json:"lookback"` // default 24h; Go durations or <n>d
	Limit      int            `json:"limit"`    // default 20, at most 100
	Mapping    string         `json:"mapping"`  // optional: preview the records through it
	Filters    []string       `json:"filters"`  // optional stored filter sets
	Filter     *filterIn      `json:"filter"`   // optional inline filter set, not stored
}

type samplePreview struct {
	Kept  bool          `json:"kept"`
	Alert *domain.Alert `json:"alert,omitempty"`
	Error string        `json:"error,omitempty"`
}

type sourceSampleOut struct {
	OK          bool             `json:"ok"`
	Status      string           `json:"status"`
	ExecutionID string           `json:"execution_id"`
	Error       string           `json:"error,omitempty"`
	Params      map[string]any   `json:"params"`
	Records     []map[string]any `json:"records"`
	Preview     []samplePreview  `json:"preview,omitempty"`
	Kept        int              `json:"kept"`
	Filtered    int              `json:"filtered"`
	Failed      int              `json:"failed"`
}

const (
	sampleFilterName = "wizard-preview" // the inline filter set, never stored
	maxSampleLimit   = 100
)

func parseLookback(s string) (time.Duration, error) {
	if s == "" {
		return 24 * time.Hour, nil
	}
	if n, ok := strings.CutSuffix(s, "d"); ok {
		if d, err := strconv.Atoi(n); err == nil && d > 0 && d <= 30 {
			return time.Duration(d) * 24 * time.Hour, nil
		}
		return 0, fmt.Errorf("must be 1d to 30d")
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < time.Minute || d > 30*24*time.Hour {
		return 0, fmt.Errorf("must be a duration from 1m to 30d, such as 30m, 6h or 7d")
	}
	return d, nil
}

func (s *Server) sampleSource(w http.ResponseWriter, r *http.Request) error {
	if err := s.needPublisher(); err != nil {
		return err
	}
	if s.reg == nil {
		return conflict("no-sample", "this API instance has no action registry")
	}
	var in sourceSampleIn
	if err := decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	var v verr
	lookback, err := parseLookback(in.Lookback)
	if err != nil {
		v.add("lookback", "%s", err.Error())
	}
	if in.Limit == 0 {
		in.Limit = 20
	}
	if in.Limit < 1 || in.Limit > maxSampleLimit {
		v.add("limit", "must be 1-%d", maxSampleLimit)
	}
	if in.Connection == "" {
		v.add("connection", "is required")
	}
	cfg := domain.JSON{"connection": in.Connection, "ingest": in.Ingest, "page_size": float64(max(in.Limit, 1))}
	if in.Params != nil {
		cfg["params"] = in.Params
	}
	src := domain.Source{Name: "sample", System: "sample", Adapter: "action", Parser: "json", MappingID: in.Mapping, Config: cfg}
	as, err := adapters.ParseActionSource(src, s.reg.IngestSpec)
	if err != nil {
		v.add("ingest", "%s", err.Error())
	} else if in.Connection != "" {
		s.checkSourceConnection(ctx, &v, in.Connection, as.Spec.Connector)
	}
	if len(v.errs) > 0 {
		return v.err()
	}
	pipe, err := s.samplePipeline(ctx, src, in)
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	params := as.CallParams(adapters.Query{From: now.Add(-lookback), To: now, Newest: true})
	nodeParams := map[string]any{"connection": "inputs.connection"}
	for k := range params {
		nodeParams[k] = fmt.Sprintf("inputs.params[%q]", k)
	}
	wf, err := s.systemWorkflow(ctx, "_system.ingest_sample."+as.Spec.Connector, map[string]any{
		"inputs": []any{map[string]any{"name": "connection", "required": true}, map[string]any{"name": "params", "required": true}},
		"nodes": []any{map[string]any{"id": "fetch", "action": as.Spec.Action, "params": nodeParams,
			"retry": map[string]any{"max_attempts": 1}, "timeout": "90s"}},
	})
	if err != nil {
		return err
	}
	exe := orchestrator.NewExecution(wf, "", domain.ExecutionTrigger{Type: "manual", User: s.actor(r)}, s.partitions, false)
	stored, err := s.startExecution(r, exe, orchestrator.StartPayload{Inputs: map[string]any{"connection": in.Connection, "params": params}})
	if err != nil {
		return err
	}
	out := sourceSampleOut{Status: stored.Status, ExecutionID: stored.ID, Params: params, Records: []map[string]any{}}
	wait := s.testWait
	if wait == 0 {
		wait = 95 * time.Second
	}
	cur, done, err := s.waitExecution(ctx, stored.ID, wait)
	if err != nil {
		return err
	}
	out.Status = cur.Status
	if !done {
		out.Error = "the sample did not finish in time; follow the execution for its result"
		return writeJSON(w, http.StatusOK, out)
	}
	st, _ := engine.StateFromJSON(cur.Context)
	ns := st.Nodes["fetch"]
	if ns == nil || cur.Status != engine.StatusSucceeded {
		out.Error = cur.Error
		if ns != nil && ns.Error != nil {
			out.Error = ns.Error.Code + ": " + ns.Error.Message
		}
		return writeJSON(w, http.StatusOK, out)
	}
	result := ns.Output
	if result == nil && ns.OutputRef != "" {
		if result, err = blob.Load(ctx, s.blob, ns.OutputRef); err != nil {
			out.Error = "the action's output could not be read: " + err.Error()
			return writeJSON(w, http.StatusOK, out)
		}
	}
	pg, err := adapters.RecordsPage(as.Spec, result, in.Limit)
	if err != nil {
		out.Error = err.Error()
		return writeJSON(w, http.StatusOK, out)
	}
	if len(pg.Items) > in.Limit {
		pg.Items = pg.Items[:in.Limit]
	}
	out.OK, out.Records = true, pg.Items
	if pipe != nil {
		for _, rec := range pg.Items {
			o := pipe.ProcessRecords([]map[string]any{cloneRecord(rec)})
			switch {
			case len(o.Failures) > 0:
				out.Failed++
				out.Preview = append(out.Preview, samplePreview{Error: o.Failures[0].Stage + ": " + o.Failures[0].Err})
			case len(o.Events) > 0:
				out.Kept++
				a := o.Events[0].Alert
				out.Preview = append(out.Preview, samplePreview{Kept: true, Alert: &a})
			default:
				out.Filtered++
				out.Preview = append(out.Preview, samplePreview{})
			}
		}
	}
	return writeJSON(w, http.StatusOK, out)
}

// samplePipeline builds the preview pipeline when a mapping is given: the stored filter
// sets plus the inline one, which exists only for this request.
func (s *Server) samplePipeline(ctx context.Context, src domain.Source, in sourceSampleIn) (*ingest.Pipeline, error) {
	if in.Mapping == "" {
		return nil, nil
	}
	res := s.resolver(ctx)
	src.Filters = append([]string(nil), in.Filters...)
	if in.Filter != nil {
		inline := domain.FilterSet{Name: sampleFilterName, Version: 1, Mode: in.Filter.Mode, Default: in.Filter.Default, Rules: toRules(in.Filter.Rules)}
		stored := res.Filters
		res.Filters = func(n string, ver int) (domain.FilterSet, error) {
			if n == sampleFilterName {
				return inline, nil
			}
			return stored(n, ver)
		}
		src.Filters = append(src.Filters, sampleFilterName+"@1")
	}
	lists, err := s.storedLists(ctx)
	if err != nil {
		return nil, err
	}
	p, err := ingest.BuildPipeline(src, lists, res)
	if err != nil {
		return nil, unprocessable([]FieldError{{Path: "mapping", Message: err.Error()}})
	}
	return p, nil
}

// waitExecution polls an execution until it ends or wait passes; done is false on timeout.
func (s *Server) waitExecution(ctx context.Context, id string, wait time.Duration) (domain.Execution, bool, error) {
	deadline := time.Now().Add(wait)
	var last domain.Execution
	for {
		cur, _, err := s.st.Executions.Get(ctx, id)
		if err == nil {
			last = cur
			if engine.IsTerminal(cur.Status) {
				return cur, true, nil
			}
		}
		if !time.Now().Before(deadline) {
			return last, false, nil
		}
		select {
		case <-ctx.Done():
			return last, false, ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
}

// cloneRecord copies the top level, so mapping a preview never changes the returned record.
func cloneRecord(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
