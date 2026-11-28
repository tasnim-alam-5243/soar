package adapters

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/yourorg/soar/internal/domain"
)

// ActionEnv lets a pull adapter run connector actions. The collector supplies it, bound to
// the source's connection.
type ActionEnv struct {
	// Run runs a read action of the connection's connector with that connection.
	Run func(ctx context.Context, action string, params map[string]any) (any, error)
	// Ingest finds a connector's ingest spec by "<connector>/<id>".
	Ingest func(ref string) (domain.IngestSpec, bool)
}

// ActionFactory builds a poller that fetches through connector actions.
type ActionFactory func(src domain.Source, conn domain.Connection, env ActionEnv) (Poller, error)

var actionRegistry = map[string]ActionFactory{}

// RegisterAction adds an action-backed pull adapter. It panics on duplicates.
func RegisterAction(name string, f ActionFactory) {
	_, dup := registry[name]
	_, dupA := actionRegistry[name]
	if dup || dupA {
		panic("adapters: duplicate adapter " + name)
	}
	actionRegistry[name] = f
}

// GetAction returns the action-backed factory registered under name.
func GetAction(name string) (ActionFactory, bool) { f, ok := actionRegistry[name]; return f, ok }

func init() { RegisterAction("action", NewActionPoller) }

// DefaultActionPageSize is the page size when neither the source nor the spec sets one.
const DefaultActionPageSize = 100

// ActionSource is the checked configuration of an adapter "action" source:
//
//	config:
//	  connection: FortiSIEM            # a connection of the spec's connector
//	  ingest: fortisiem/incidents      # <connector>/<ingest id> from the connector manifest
//	  params: { status: [0] }          # conditions: only the spec's condition parameters
//	  page_size: 500                   # optional, 1-1000
//	  cursor: { initial: 1h, overlap: 120s }
type ActionSource struct {
	Spec     domain.IngestSpec
	Params   map[string]any // spec defaults overlaid with the source's conditions
	PageSize int
}

// ParseActionSource checks an adapter "action" source against the spec it names.
func ParseActionSource(src domain.Source, lookup func(string) (domain.IngestSpec, bool)) (ActionSource, error) {
	ref, _ := src.Config["ingest"].(string)
	if ref == "" {
		return ActionSource{}, fmt.Errorf("config.ingest is required (<connector>/<ingest id>, for example fortisiem/incidents)")
	}
	if lookup == nil {
		return ActionSource{}, fmt.Errorf("config.ingest %q: no connector catalog is available", ref)
	}
	spec, ok := lookup(ref)
	if !ok {
		return ActionSource{}, fmt.Errorf("config.ingest %q: no installed connector offers it", ref)
	}
	out := ActionSource{Spec: spec, Params: map[string]any{}, PageSize: spec.PageSize}
	for k, v := range spec.Defaults {
		out.Params[k] = v
	}
	if raw, present := src.Config["params"]; present && raw != nil {
		ps, ok := raw.(map[string]any)
		if !ok {
			return ActionSource{}, fmt.Errorf("config.params must be an object of condition values")
		}
		var bad []string
		for k, v := range ps {
			if !spec.HasCondition(k) {
				bad = append(bad, k)
				continue
			}
			out.Params[k] = v
		}
		if len(bad) > 0 {
			sort.Strings(bad)
			return ActionSource{}, fmt.Errorf("config.params: %s cannot be set; %s accepts %v", strings.Join(bad, ", "), ref, spec.Conditions)
		}
	}
	if n, present := src.Config["page_size"]; present {
		f, ok := n.(float64)
		if i, isInt := n.(int); isInt {
			f, ok = float64(i), true
		}
		if !ok || f != math.Trunc(f) || f < 1 || f > 1000 {
			return ActionSource{}, fmt.Errorf("config.page_size must be a whole number from 1 to 1000")
		}
		out.PageSize = int(f)
	}
	if out.PageSize <= 0 {
		out.PageSize = DefaultActionPageSize
	}
	return out, nil
}

// NewActionPoller builds the poller of an adapter "action" source.
func NewActionPoller(src domain.Source, conn domain.Connection, env ActionEnv) (Poller, error) {
	as, err := ParseActionSource(src, env.Ingest)
	if err != nil {
		return nil, err
	}
	if conn.ConnectorID != as.Spec.Connector {
		return nil, fmt.Errorf("connection %q is a %s connection; %s needs a %s connection", conn.Name, conn.ConnectorID, as.Spec.Ref(), as.Spec.Connector)
	}
	if env.Run == nil {
		return nil, fmt.Errorf("this collector cannot run connector actions (no runner configured)")
	}
	return &actionPoller{src: as, run: env.Run}, nil
}

type actionPoller struct {
	src ActionSource
	run func(ctx context.Context, action string, params map[string]any) (any, error)
}

// CallParams returns the action parameters of one call for q: the conditions, the window
// and the order. The collector and the console's sample fetch use the same parameters.
func (as ActionSource) CallParams(q Query) map[string]any {
	s := as.Spec
	p := make(map[string]any, len(as.Params)+5)
	for k, v := range as.Params {
		p[k] = v
	}
	p[s.Window.From] = formatTime(q.From, s.Window.Format)
	if s.Window.To != "" && !q.To.IsZero() {
		p[s.Window.To] = formatTime(q.To, s.Window.Format)
	}
	if s.Window.Size != "" {
		p[s.Window.Size] = as.PageSize
	}
	order := s.Order.OldestFirst
	if q.Newest {
		order = s.Order.NewestFirst
	}
	for k, v := range order {
		p[k] = v
	}
	return p
}

func (a *actionPoller) Page(ctx context.Context, q Query) (Page, error) {
	s := a.src.Spec
	out, err := a.run(ctx, s.Action, a.src.CallParams(q))
	if err != nil {
		return Page{}, err
	}
	return RecordsPage(s, out, a.src.PageSize)
}

// RecordsPage turns one action output into a page: the records at spec.Records, their
// identities and the newest record time.
func RecordsPage(s domain.IngestSpec, out any, pageSize int) (Page, error) {
	raw := pathGet(out, s.Records)
	if raw == nil {
		return Page{}, nil // nothing in this window
	}
	list, ok := raw.([]any)
	if !ok {
		return Page{}, fmt.Errorf("%s output %q is %T, not a list of records", s.Action, s.Records, raw)
	}
	pg := Page{Items: make([]map[string]any, 0, len(list)), Full: len(list) >= pageSize}
	if s.IDField != "" {
		pg.IDs = make([]string, 0, len(list))
	}
	for i, r := range list {
		m, ok := r.(map[string]any)
		if !ok {
			return Page{}, fmt.Errorf("%s output %q: record %d is %T, not an object", s.Action, s.Records, i, r)
		}
		pg.Items = append(pg.Items, m)
		if s.IDField != "" {
			pg.IDs = append(pg.IDs, idText(m[s.IDField]))
		}
		if t, ok := ParseRecordTime(m[s.TimeField]); ok && t.After(pg.Last) {
			pg.Last = t
		}
	}
	return pg, nil
}

func formatTime(t time.Time, format string) any {
	switch format {
	case "epoch_s":
		return t.Unix()
	case "rfc3339":
		return t.UTC().Format("2006-01-02T15:04:05.000Z07:00")
	default:
		return t.UnixMilli()
	}
}

// ParseRecordTime reads a record time: epoch seconds or milliseconds (number or digits),
// RFC 3339, or "2006-01-02 15:04:05" (UTC).
func ParseRecordTime(v any) (time.Time, bool) {
	switch t := v.(type) {
	case float64:
		return epoch(t)
	case int64:
		return epoch(float64(t))
	case int:
		return epoch(float64(t))
	case string:
		s := strings.TrimSpace(t)
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return epoch(f)
		}
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05", "2006-01-02T15:04:05"} {
			if ts, err := time.Parse(layout, s); err == nil {
				return ts.UTC(), true
			}
		}
	}
	return time.Time{}, false
}

func epoch(f float64) (time.Time, bool) {
	if f <= 0 || math.IsNaN(f) || math.IsInf(f, 0) {
		return time.Time{}, false
	}
	if f > 1e11 { // milliseconds (1e11 s is the year 5138)
		return time.UnixMilli(int64(f)).UTC(), true
	}
	return time.Unix(int64(f), int64((f-math.Trunc(f))*1e9)).UTC(), true
}

func idText(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case float64:
		if t == math.Trunc(t) && math.Abs(t) < 1e15 {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		return fmt.Sprint(t)
	}
}

// pathGet walks a dotted path through nested objects; "" is the value itself.
func pathGet(v any, path string) any {
	if path == "" || path == "." {
		return v
	}
	for _, k := range strings.Split(path, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[k]
	}
	return v
}
