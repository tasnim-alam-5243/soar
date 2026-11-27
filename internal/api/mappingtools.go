package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/yourorg/soar/internal/domain"
	"github.com/yourorg/soar/internal/expr"
	"github.com/yourorg/soar/internal/ingest"
	"github.com/yourorg/soar/internal/ingest/mapping"
	"github.com/yourorg/soar/internal/store"
)

// sourceByIDOrName accepts a source id (sr_...) or its name.
func (s *Server) sourceByIDOrName(ctx context.Context, key string) (domain.Source, error) {
	if src, _, err := s.st.Sources.Get(ctx, key); err == nil {
		return src, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return domain.Source{}, err
	}
	src, _, err := s.st.Sources.Get(ctx, domain.DeterministicID(domain.PrefixSource, key))
	return src, err
}

type rawOut struct {
	domain.RawRecord
	Record map[string]any `json:"record,omitempty"` // the body, decoded
}

func decodeRaw(items []domain.RawRecord) []rawOut {
	out := make([]rawOut, 0, len(items))
	for _, r := range items {
		o := rawOut{RawRecord: r}
		if r.Body != "" {
			var m map[string]any
			if json.Unmarshal([]byte(r.Body), &m) == nil {
				o.Record = m
				o.Body = ""
			}
		}
		out = append(out, o)
	}
	return out
}

func limitParam(r *http.Request, def, max int) (int, error) {
	v := r.URL.Query().Get("limit")
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > max {
		return 0, badRequest("limit must be an integer from 1 to %d", max)
	}
	return n, nil
}

// sourceRaw lists a source's most recent raw records (the mapping studio's samples).
func (s *Server) sourceRaw(w http.ResponseWriter, r *http.Request) error {
	src, err := s.sourceByIDOrName(r.Context(), r.PathValue("id"))
	if err != nil {
		return err
	}
	limit, err := limitParam(r, 20, 200)
	if err != nil {
		return err
	}
	page, err := s.st.Raw.List(r.Context(), store.ListQuery{Terms: map[string][]string{"source_id": {src.Name}}, Sort: "received_at", Desc: true, Limit: limit})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]any{"items": decodeRaw(page.Items)})
}

// alertRaw lists the raw records an alert was mapped from (the first, then repeats).
func (s *Server) alertRaw(w http.ResponseWriter, r *http.Request) error {
	a, _, err := s.st.Alerts.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		return err
	}
	limit, err := limitParam(r, 20, 200)
	if err != nil {
		return err
	}
	page, err := s.st.Raw.List(r.Context(), store.ListQuery{Terms: map[string][]string{"alert_id": {a.ID}}, Sort: "received_at", Limit: limit})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]any{"items": decodeRaw(page.Items)})
}

// sourceFields is the source's field catalog: every raw path seen, its types, samples,
// whether the mapping reads it, and gaps.
func (s *Server) sourceFields(w http.ResponseWriter, r *http.Request) error {
	src, err := s.sourceByIDOrName(r.Context(), r.PathValue("id"))
	if err != nil {
		return err
	}
	q := store.ListQuery{Terms: map[string][]string{"source_id": {src.Name}}, Sort: "path", Limit: 200, After: r.URL.Query().Get("cursor")}
	switch r.URL.Query().Get("filter") {
	case "", "all":
	case "gaps":
		q.Terms["gap"] = []string{"true"}
	case "unmapped":
		q.Terms["mapped"] = []string{"false"}
	default:
		return badRequest("filter must be all, gaps or unmapped")
	}
	page, err := s.st.FieldCatalog.List(r.Context(), q)
	if err != nil {
		return err
	}
	return writePage(w, page)
}

// sourceCoverage counts how many alerts of the source's current mapping carried each key
// model path.
func (s *Server) sourceCoverage(w http.ResponseWriter, r *http.Request) error {
	src, err := s.sourceByIDOrName(r.Context(), r.PathValue("id"))
	if err != nil {
		return err
	}
	ref := src.MappingID
	if v := r.URL.Query().Get("mapping"); v != "" {
		ref = v
	}
	cov, _, err := s.st.Coverage.Get(r.Context(), domain.DeterministicID("cov", src.Name, ref))
	if errors.Is(err, store.ErrNotFound) {
		cov = domain.Coverage{SourceID: src.Name, Mapping: ref, Paths: map[string]int64{}}
	} else if err != nil {
		return err
	}
	type row struct {
		Path    string  `json:"path"`
		Alerts  int64   `json:"alerts"`
		Percent float64 `json:"percent"`
	}
	rows := []row{}
	for _, p := range ingest.CoveragePaths {
		n := cov.Paths[p]
		pct := 0.0
		if cov.Alerts > 0 {
			pct = float64(int(float64(n)*1000/float64(cov.Alerts))) / 10
		}
		rows = append(rows, row{p, n, pct})
	}
	return writeJSON(w, http.StatusOK, map[string]any{"source": src.Name, "mapping": ref, "alerts": cov.Alerts, "paths": rows})
}

// compileFor compiles a mapping by reference or inline definition, with its includes.
func (s *Server) compileFor(ctx context.Context, ref string, def map[string]any) (*mapping.Compiled, error) {
	name, ver := "inline", 1
	if ref != "" {
		n, v, err := ingest.ParseRef(ref)
		if err != nil {
			return nil, unprocessable([]FieldError{{Path: "mapping", Message: err.Error()}})
		}
		m, err := s.mappingDoc(ctx, n, v)
		if err != nil {
			return nil, err
		}
		name, ver, def = n, v, m.Definition
	}
	lists, err := s.storedLists(ctx)
	if err != nil {
		return nil, err
	}
	eng, err := expr.New(lists, mapping.Vars...)
	if err != nil {
		return nil, err
	}
	c, err := mapping.Compile(eng, name, ver, def)
	if err != nil {
		return nil, unprocessable([]FieldError{{Path: "definition", Message: err.Error()}})
	}
	if err := c.Resolve(func(n string, v int) (domain.Mapping, error) { return s.mappingDoc(ctx, n, v) }); err != nil {
		return nil, unprocessable([]FieldError{{Path: "definition.include", Message: err.Error()}})
	}
	return c, nil
}

// flatten turns the comparable part of a mapped alert into path → JSON text.
func flatten(a domain.Alert, dedup []string) map[string]string {
	a.Ext, a.ID, a.EventID, a.LastSeen, a.RawRef = nil, "", "", nil, ""
	m, _ := json.Marshal(a)
	var tree map[string]any
	_ = json.Unmarshal(m, &tree)
	for _, k := range []string{"received_at", "occurrence_count", "status", "created_at", "updated_at", "schema_version", "id"} {
		delete(tree, k)
	}
	out := map[string]string{}
	var walk func(prefix string, v any)
	walk = func(prefix string, v any) {
		switch t := v.(type) {
		case map[string]any:
			for k, e := range t {
				p := k
				if prefix != "" {
					p = prefix + "." + k
				}
				walk(p, e)
			}
		default:
			b, _ := json.Marshal(t)
			out[prefix] = string(b)
		}
	}
	// observables compare as a set: order is not a change
	if obs, ok := tree["observables"].([]any); ok {
		var keys []string
		for _, o := range obs {
			b, _ := json.Marshal(o)
			keys = append(keys, string(b))
		}
		sort.Strings(keys)
		tree["observables"] = strings.Join(keys, "\n")
	}
	walk("", tree)
	if len(dedup) > 0 {
		b, _ := json.Marshal(dedup)
		out["dedup_key"] = string(b)
	}
	return out
}

type replayIn struct {
	Source     string         `json:"source"`
	Mapping    string         `json:"mapping"`
	Definition map[string]any `json:"definition"`
	Limit      int            `json:"limit"`
}

type fieldChange struct {
	Path string `json:"path"`
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
}

type replayRecord struct {
	RawID          string        `json:"raw_id"`
	AlertID        string        `json:"alert_id,omitempty"`
	Added          []fieldChange `json:"added,omitempty"`
	Removed        []fieldChange `json:"removed,omitempty"`
	Changed        []fieldChange `json:"changed,omitempty"`
	ErrorCurrent   string        `json:"error_current,omitempty"`
	ErrorCandidate string        `json:"error_candidate,omitempty"`
}

type replayTotals struct {
	Added   int `json:"added"`
	Removed int `json:"removed"`
	Changed int `json:"changed"`
}

// replayMapping runs a candidate mapping over a source's recent raw records and compares
// every result with the source's current mapping. Nothing is written.
func (s *Server) replayMapping(w http.ResponseWriter, r *http.Request) error {
	var in replayIn
	if err := decode(r, &in); err != nil {
		return err
	}
	var v verr
	v.required("source", in.Source)
	if (in.Mapping == "") == (in.Definition == nil) {
		v.add("mapping", "give exactly one of mapping (name@version) or definition")
	}
	if in.Limit == 0 {
		in.Limit = 50
	}
	v.intRange("limit", in.Limit, 1, 500)
	if err := v.err(); err != nil {
		return err
	}
	src, err := s.sourceByIDOrName(r.Context(), in.Source)
	if err != nil {
		return err
	}
	current, err := s.compileFor(r.Context(), src.MappingID, nil)
	if err != nil {
		return err
	}
	cand, err := s.compileFor(r.Context(), in.Mapping, in.Definition)
	if err != nil {
		return err
	}
	if cand.Kind != "alert" {
		return unprocessable([]FieldError{{Path: "definition.kind", Message: "only alert mappings can be replayed"}})
	}
	page, err := s.st.Raw.List(r.Context(), store.ListQuery{Terms: map[string][]string{"source_id": {src.Name}}, Sort: "received_at", Desc: true, Limit: in.Limit})
	if err != nil {
		return err
	}
	totals := map[string]*replayTotals{}
	tot := func(p string) *replayTotals {
		if totals[p] == nil {
			totals[p] = &replayTotals{}
		}
		return totals[p]
	}
	var records []replayRecord
	compared, skipped := 0, 0
	for _, raw := range page.Items {
		var rec map[string]any
		if raw.Body == "" || json.Unmarshal([]byte(raw.Body), &rec) != nil {
			skipped++
			continue
		}
		rr := replayRecord{RawID: raw.ID, AlertID: raw.AlertID}
		before, errA := current.Apply(rec)
		after, errB := cand.Apply(rec)
		if errA != nil {
			rr.ErrorCurrent = errA.Error()
		}
		if errB != nil {
			rr.ErrorCandidate = errB.Error()
		}
		if errA == nil && errB == nil {
			fa, fb := flatten(before.Alert, before.DedupKey), flatten(after.Alert, after.DedupKey)
			for p, x := range fb {
				y, ok := fa[p]
				switch {
				case !ok:
					rr.Added = append(rr.Added, fieldChange{Path: p, To: x})
					tot(p).Added++
				case y != x:
					rr.Changed = append(rr.Changed, fieldChange{Path: p, From: y, To: x})
					tot(p).Changed++
				}
			}
			for p, y := range fa {
				if _, ok := fb[p]; !ok {
					rr.Removed = append(rr.Removed, fieldChange{Path: p, From: y})
					tot(p).Removed++
				}
			}
			for _, l := range [][]fieldChange{rr.Added, rr.Removed, rr.Changed} {
				sort.Slice(l, func(i, j int) bool { return l[i].Path < l[j].Path })
			}
		}
		compared++
		records = append(records, rr)
	}
	return writeJSON(w, http.StatusOK, map[string]any{
		"source": src.Name, "current": src.MappingID, "candidate": candidateName(in), "compared": compared,
		"skipped": skipped, "totals": totals, "records": records,
	})
}

func candidateName(in replayIn) string {
	if in.Mapping != "" {
		return in.Mapping
	}
	return "inline definition"
}

type suggestIn struct {
	Sample     map[string]any `json:"sample"`
	Definition map[string]any `json:"definition"`
}

// suggestMapping proposes set lines for a sample by field names and value types.
func (s *Server) suggestMapping(w http.ResponseWriter, r *http.Request) error {
	var in suggestIn
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.Sample == nil {
		return unprocessable([]FieldError{{Path: "sample", Message: "is required"}})
	}
	already := map[string]bool{}
	if in.Definition != nil {
		c, err := s.compileFor(r.Context(), "", in.Definition)
		if err != nil {
			return err
		}
		for _, p := range c.SetPaths() {
			already[p] = true
		}
	}
	out := mapping.Suggest(in.Sample, already)
	if out == nil {
		out = []mapping.Suggestion{}
	}
	return writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

// alertOCSF exports an alert as an OCSF Detection Finding.
func (s *Server) alertOCSF(w http.ResponseWriter, r *http.Request) error {
	a, _, err := s.st.Alerts.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, domain.OCSFFinding(a))
}
