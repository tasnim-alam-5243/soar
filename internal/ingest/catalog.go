package ingest

import (
	"context"
	"net/mail"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/yourorg/soar/internal/domain"
	"github.com/yourorg/soar/internal/expr"
	"github.com/yourorg/soar/internal/store"
)

// Catalog limits keep a noisy or adversarial source from growing memory without bound.
const (
	maxCatalogPaths    = 5000 // distinct paths kept per source between flushes
	maxLeavesPerRecord = 1000
	maxSamples         = 5
	maxSampleLen       = 120
	maxWalkDepth       = 12
)

// CoveragePaths are the model paths whose presence coverage counts.
var CoveragePaths = []string{
	"activity.class_uid", "finding_info.analytic.uid", "src_endpoint.ip", "dst_endpoint.ip", "user.name",
	"actor.user.name", "device.hostname", "device.ip", "process.name", "file.path", "file.hashes",
	"url.url_string", "email.from",
}

// Catalog profiles one source's raw records: every leaf path with its value types, a few
// samples and a count; whether the mapping reads it; and gaps, values that look like an
// IP, hash, e-mail or URL but reached the alert as no observable. It also counts which
// key model paths alerts carried (coverage). Drain hands the deltas to the flusher.
type Catalog struct {
	Source  string
	Mapping string // name@version
	mapped  []string
	ignore  []string

	mu       sync.Mutex
	fields   map[string]*FieldDelta
	coverage map[string]int64
	alerts   int64
	dropped  int64 // paths not kept because the source exceeded maxCatalogPaths
}

// FieldDelta is what a catalog learned about one path since its last flush.
type FieldDelta struct {
	Types    map[string]int64
	Samples  []string
	Count    int64
	GapCount int64
	GapType  string
	LastSeen time.Time
}

// NewCatalog profiles a source whose mapping reads the given raw paths (lower case).
func NewCatalog(source, mappingRef string, mappedPaths, ignore []string) *Catalog {
	return &Catalog{Source: source, Mapping: mappingRef, mapped: mappedPaths, ignore: ignore,
		fields: map[string]*FieldDelta{}, coverage: map[string]int64{}}
}

var hashValueRe = regexp.MustCompile(`^(?i)(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{128})$`)

// inferType classifies a leaf value. Only a value that is one whole indicator counts as
// ip, hash, email or url; text that merely contains one is text.
func inferType(v any) string {
	switch t := v.(type) {
	case bool:
		return "bool"
	case float64, int64, int, uint64:
		return "number"
	case nil:
		return "null"
	case []any:
		return "list"
	case string:
		s := strings.TrimSpace(t)
		switch {
		case s == "":
			return "empty"
		case expr.CleanIP(s) != "" || isAddr(s):
			return "ip"
		case hashValueRe.MatchString(s) && !expr.IsEmptyHash(s):
			return "hash"
		case strings.Contains(s, "@") && !strings.ContainsAny(s, " <>") && isEmail(s):
			return "email"
		case strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://"):
			if u, err := url.Parse(s); err == nil && u.Host != "" {
				return "url"
			}
			return "text"
		case looksLikeTime(s):
			return "timestamp"
		}
		if _, ok := expr.ToInt(s); ok {
			return "number"
		}
		return "text"
	}
	return "text"
}

// isAddr: loopback and unspecified addresses are still addresses (they are just never
// indicators, so gap detection skips them).
func isAddr(s string) bool {
	switch s {
	case "127.0.0.1", "::1", "0.0.0.0", "::":
		return true
	}
	return false
}

func isEmail(s string) bool {
	a, err := mail.ParseAddress(s)
	return err == nil && a.Address == s
}

var timeRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}`)

func looksLikeTime(s string) bool { return timeRe.MatchString(s) }

// Observe profiles one record and the alert it was mapped into.
func (c *Catalog) Observe(raw map[string]any, a *domain.Alert) {
	have := map[string]bool{}
	for _, o := range a.Observables {
		have[strings.ToLower(o.Value)] = true
	}
	type leaf struct {
		path string
		val  any
	}
	var leaves []leaf
	var walk func(prefix string, v any, depth int)
	walk = func(prefix string, v any, depth int) {
		if len(leaves) >= maxLeavesPerRecord || depth > maxWalkDepth {
			return
		}
		switch t := v.(type) {
		case map[string]any:
			for k, e := range t {
				p := strings.ToLower(k)
				if prefix != "" {
					p = prefix + "." + p
				}
				walk(p, e, depth+1)
			}
		case []any:
			objects := false
			for _, e := range t {
				if _, ok := e.(map[string]any); ok {
					objects = true
					walk(prefix+"[]", e, depth+1)
				}
			}
			if !objects {
				leaves = append(leaves, leaf{prefix, t})
			}
		default:
			leaves = append(leaves, leaf{prefix, t})
		}
	}
	walk("", raw, 0)
	now := time.Now().UTC()

	c.mu.Lock()
	defer c.mu.Unlock()
	seenThisRecord := map[string]bool{}
	for _, l := range leaves {
		d, ok := c.fields[l.path]
		if !ok {
			if len(c.fields) >= maxCatalogPaths {
				c.dropped++
				continue
			}
			d = &FieldDelta{Types: map[string]int64{}}
			c.fields[l.path] = d
		}
		typ := inferType(l.val)
		if list, ok := l.val.([]any); ok && len(list) > 0 { // a list of scalars: the type of its elements
			typ = inferType(list[0])
		}
		d.Types[typ]++
		if !seenThisRecord[l.path] {
			seenThisRecord[l.path] = true
			d.Count++
		}
		d.LastSeen = now
		if len(d.Samples) < maxSamples {
			s := expr.Text(l.val)
			if len(s) > maxSampleLen {
				s = s[:maxSampleLen-3] + "..."
			}
			if s != "" && !contains(d.Samples, s) {
				d.Samples = append(d.Samples, s)
			}
		}
		if gapType := c.gap(l.path, typ, l.val, have); gapType != "" {
			d.GapCount++
			d.GapType = gapType
		}
	}
	c.alerts++
	am, _ := toMap(*a)
	for _, p := range CoveragePaths {
		if v := expr.GetPath(am, p); v != nil && expr.Text(v) != "" {
			c.coverage[p]++
		}
	}
}

// gap returns the indicator type of a value the alert should have had but did not.
func (c *Catalog) gap(path, typ string, v any, have map[string]bool) string {
	switch typ {
	case "ip", "hash", "email", "url":
	default:
		return ""
	}
	for _, ig := range c.ignore {
		if path == ig || strings.HasPrefix(path, ig+".") {
			return ""
		}
	}
	vals := []any{v}
	if list, ok := v.([]any); ok {
		vals = list
	}
	for _, x := range vals {
		s := strings.TrimSpace(expr.Text(x))
		if typ == "ip" {
			if s = expr.CleanIP(s); s == "" {
				continue // loopback and unspecified addresses are never indicators
			}
		}
		if s != "" && !have[strings.ToLower(s)] {
			return typ
		}
	}
	return ""
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// IsMapped reports whether the mapping reads path (or a parent object of it).
func (c *Catalog) IsMapped(path string) bool {
	norm := strings.ReplaceAll(path, "[]", "")
	for _, m := range c.mapped {
		if norm == m || strings.HasPrefix(norm, m+".") {
			return true
		}
	}
	return false
}

// Drain returns and resets what was learned since the last call.
func (c *Catalog) Drain() (fields map[string]*FieldDelta, coverage map[string]int64, alerts int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fields, coverage, alerts = c.fields, c.coverage, c.alerts
	c.fields, c.coverage, c.alerts = map[string]*FieldDelta{}, map[string]int64{}, 0
	return
}

// BulkWriter writes bulk operations (opensearch.Bulk).
type BulkWriter interface {
	Write(ctx context.Context, ops []store.BulkOp) ([]store.BulkResult, error)
}

// fieldScript merges a delta into a catalog entry. A new mapping version starts the gap
// count afresh: old gaps say nothing about the new mapping.
const fieldScript = `
def s = ctx._source;
if (s.mapping != params.mapping) { s.gap_count = 0L; s.gap = false; s.gap_type = null; }
s.mapping = params.mapping;
s.count = (s.count == null ? 0L : s.count) + params.count;
if (s.types == null) { s.types = new HashMap(); }
for (def e : params.types.entrySet()) {
  def k = e.getKey(); def cur = s.types.get(k);
  s.types.put(k, (cur == null ? 0L : Long.parseLong(cur.toString())) + e.getValue());
}
if (s.samples == null) { s.samples = new ArrayList(); }
for (def x : params.samples) { if (s.samples.size() < 5 && !s.samples.contains(x)) { s.samples.add(x); } }
s.last_seen = params.last_seen;
s.mapped = params.mapped;
s.gap_count = (s.gap_count == null ? 0L : s.gap_count) + params.gap_count;
if (params.gap_count > 0) { s.gap_type = params.gap_type; }
s.gap = s.gap_count > 0;
s.updated_at = params.now;
`

const coverageScript = `
def s = ctx._source;
s.alerts = (s.alerts == null ? 0L : s.alerts) + params.alerts;
if (s.paths == null) { s.paths = new HashMap(); }
for (def e : params.paths.entrySet()) {
  def k = e.getKey(); def cur = s.paths.get(k);
  s.paths.put(k, (cur == null ? 0L : Long.parseLong(cur.toString())) + e.getValue());
}
s.updated_at = params.now;
`

// CatalogOps turns a drained catalog into bulk upserts: one document per source and path,
// one coverage document per source and mapping version.
func (c *Catalog) CatalogOps(names store.Names, fields map[string]*FieldDelta, coverage map[string]int64, alerts int64) []store.BulkOp {
	now := time.Now().UTC()
	var ops []store.BulkOp
	paths := make([]string, 0, len(fields))
	for p := range fields {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		d := fields[p]
		id := domain.DeterministicID("fld", c.Source, p)
		mapped := c.IsMapped(p)
		doc := domain.FieldStat{
			Meta:     domain.Meta{ID: id, CreatedAt: now, UpdatedAt: now, SchemaVersion: domain.SchemaVersion},
			SourceID: c.Source, Path: p, Types: d.Types, Samples: d.Samples, Count: d.Count, LastSeen: d.LastSeen,
			Mapped: mapped, Gap: d.GapCount > 0, GapCount: d.GapCount, GapType: d.GapType, Mapping: c.Mapping,
		}
		types := map[string]any{}
		for k, v := range d.Types {
			types[k] = v
		}
		samples := make([]any, 0, len(d.Samples))
		for _, s := range d.Samples {
			samples = append(samples, s)
		}
		ops = append(ops, store.BulkOp{Action: store.BulkUpdate, Index: names.Index("field-catalog"), ID: id, Retries: 5, Body: map[string]any{
			"script": map[string]any{"lang": "painless", "source": fieldScript, "params": map[string]any{
				"mapping": c.Mapping, "count": d.Count, "types": types, "samples": samples,
				"last_seen": d.LastSeen.Format(time.RFC3339Nano), "mapped": mapped, "gap_count": d.GapCount,
				"gap_type": d.GapType, "now": now.Format(time.RFC3339Nano),
			}},
			"upsert": doc,
		}})
	}
	if alerts > 0 {
		id := domain.DeterministicID("cov", c.Source, c.Mapping)
		doc := domain.Coverage{Meta: domain.Meta{ID: id, CreatedAt: now, UpdatedAt: now, SchemaVersion: domain.SchemaVersion},
			SourceID: c.Source, Mapping: c.Mapping, Alerts: alerts, Paths: coverage, Since: now}
		cp := map[string]any{}
		for k, v := range coverage {
			cp[k] = v
		}
		ops = append(ops, store.BulkOp{Action: store.BulkUpdate, Index: names.Index("coverage"), ID: id, Retries: 5, Body: map[string]any{
			"script": map[string]any{"lang": "painless", "source": coverageScript, "params": map[string]any{
				"alerts": alerts, "paths": cp, "now": now.Format(time.RFC3339Nano),
			}},
			"upsert": doc,
		}})
	}
	return ops
}

// FlushCatalogs writes what every loaded source's catalog learned since the last flush.
// Failed writes are dropped (the catalog is a profile, not a record of truth).
func (r *Registry) FlushCatalogs(ctx context.Context, w BulkWriter) {
	for _, rt := range r.All() {
		if rt.Pipeline == nil || rt.Pipeline.Catalog == nil {
			continue
		}
		c := rt.Pipeline.Catalog
		fields, cov, alerts := c.Drain()
		ops := c.CatalogOps(r.st.Names, fields, cov, alerts)
		if len(ops) == 0 {
			continue
		}
		res, err := w.Write(ctx, ops)
		failed := 0
		for _, x := range res {
			if !x.OK() {
				failed++
			}
		}
		if err != nil || failed > 0 {
			r.log.Warn("field catalog flush incomplete", "source", c.Source, "ops", len(ops), "failed", failed, "error", errString(err))
		}
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
