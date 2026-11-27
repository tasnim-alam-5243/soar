package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/yourorg/soar/integrations"
	"github.com/yourorg/soar/internal/domain"
	"github.com/yourorg/soar/internal/ingest"
	"github.com/yourorg/soar/internal/ingest/pack"
	"github.com/yourorg/soar/internal/queue"
	"github.com/yourorg/soar/internal/queue/queuetest"
	"github.com/yourorg/soar/internal/security"
	"github.com/yourorg/soar/internal/store"
	"github.com/yourorg/soar/internal/store/memory"
)

// fakeFSM is a FortiSIEM supervisor: incidents by last-seen time (JSON incident API) and
// events by receive second (XML event query), both windows inclusive like a real
// range query. Basic auth super/soar:pw.
type fakeFSM struct {
	mu        sync.Mutex
	incidents []map[string]any // sorted by incidentLastSeen
	events    []fsmEv          // sorted by sec
	queries   map[string][2]int64
	nq        int
}

type fsmEv struct {
	id  string
	sec int64
	src string
}

func (f *fakeFSM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if u, p, ok := r.BasicAuth(); !ok || u != "super/soar" || p != "pw" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	switch {
	case r.URL.Path == "/phoenix/rest/pub/incident":
		var q struct {
			Start, Size      int
			TimeFrom, TimeTo int64
			Descending       bool
		}
		_ = json.NewDecoder(r.Body).Decode(&q)
		var hits []map[string]any
		for _, inc := range f.incidents {
			if ls := int64(inc["incidentLastSeen"].(float64)); ls >= q.TimeFrom && ls <= q.TimeTo {
				hits = append(hits, inc)
			}
		}
		if q.Descending {
			sort.SliceStable(hits, func(i, j int) bool {
				return hits[i]["incidentLastSeen"].(float64) > hits[j]["incidentLastSeen"].(float64)
			})
		}
		end := min(q.Start+q.Size, len(hits))
		_ = json.NewEncoder(w).Encode(map[string]any{"total": len(hits), "data": hits[min(q.Start, end):end]})
	case r.URL.Path == "/phoenix/rest/query/eventQuery":
		b, _ := io.ReadAll(r.Body)
		low, _ := strconv.ParseInt(regexp.MustCompile(`<Low>(\d+)</Low>`).FindStringSubmatch(string(b))[1], 10, 64)
		high, _ := strconv.ParseInt(regexp.MustCompile(`<High>(\d+)</High>`).FindStringSubmatch(string(b))[1], 10, 64)
		f.nq++
		id := fmt.Sprintf("q%d", f.nq)
		f.queries[id] = [2]int64{low, high}
		_, _ = io.WriteString(w, id)
	case strings.HasPrefix(r.URL.Path, "/phoenix/rest/query/progress/"):
		_, _ = io.WriteString(w, "100")
	case strings.HasPrefix(r.URL.Path, "/phoenix/rest/query/events/"):
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/phoenix/rest/query/events/"), "/")
		win := f.queries[parts[0]]
		off, _ := strconv.Atoi(parts[1])
		size, _ := strconv.Atoi(parts[2])
		var hits []fsmEv
		for _, e := range f.events {
			if e.sec >= win[0] && e.sec <= win[1] {
				hits = append(hits, e)
			}
		}
		var b strings.Builder
		fmt.Fprintf(&b, `<queryResult totalCount="%d"><events>`, len(hits))
		for i := off; i < min(off+size, len(hits)); i++ {
			e := hits[i]
			fmt.Fprintf(&b, `<event id="%s"><attributes><attribute name="eventType">FortiGate-ips</attribute><attribute name="eventSeverity">9</attribute><attribute name="srcIpAddr">%s</attribute><attribute name="phRecvTime">%d</attribute></attributes></event>`, e.id, e.src, e.sec)
		}
		b.WriteString(`</events></queryResult>`)
		_, _ = io.WriteString(w, b.String())
	default:
		http.NotFound(w, r)
	}
}

type fsmRig struct {
	t   *testing.T
	st  *store.Store
	q   *queue.Client
	cq  *countingQ
	reg *ingest.Registry
	col *Collector
	now time.Time
}

func newFSMRig(t *testing.T, fake *fakeFSM, source string, cfg map[string]any) *fsmRig {
	t.Helper()
	t.Setenv("SOAR_SECRET_FSM_USER", "soar")
	t.Setenv("SOAR_SECRET_FSM_PASS", "pw")
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	st := memory.NewStore("soar")
	b, err := pack.Load(integrations.Packs, "fortisiem")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pack.Install(ctx, st, b); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Connections.Create(ctx, domain.Connection{
		Meta: domain.NewMeta("con"), ConnectorID: "fortisiem", Name: "fortisiem", AuthType: "basic",
		SecretRefs: domain.JSON{"username": "env:SOAR_SECRET_FSM_USER", "password": "env:SOAR_SECRET_FSM_PASS"},
		Config:     domain.JSON{"base_url": srv.URL, "organization": "super"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Sources.Update(ctx, domain.DeterministicID(domain.PrefixSource, source), func(s *domain.Source) error {
		s.Enabled, s.Schedule = true, "every 1s"
		for k, v := range cfg {
			s.Config[k] = v
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	q, err := queue.Connect([]string{queuetest.Start(t)}, "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(q.Close)
	if err := q.EnsureStreams(ctx, queue.StreamOptions{EventsMaxBytes: 64 << 20}); err != nil {
		t.Fatal(err)
	}
	reg := ingest.NewRegistry(st, log, (&security.SecretStore{}).Resolver())
	reg.Serves = ingest.IsPull
	if err := reg.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	r := &fsmRig{t: t, st: st, q: q, cq: &countingQ{Queue: q}, reg: reg}
	r.col = &Collector{Reg: reg, Q: r.cq, St: st, Log: log, Secrets: (&security.SecretStore{}).Resolver(), Owner: "collector-a", Now: func() time.Time { return r.now }}
	return r
}

// drain runs cycles until the source reports it is caught up.
func (r *fsmRig) drain(source string) int {
	r.t.Helper()
	rt, ok := r.reg.Get(source)
	if !ok || rt.Err != nil {
		r.t.Fatalf("%s not loaded: %v", source, rt)
	}
	for i := 1; i <= 50; i++ {
		behind, err := r.col.cycle(context.Background(), rt, time.Second)
		if err != nil {
			r.t.Fatalf("cycle %d: %v", i, err)
		}
		if !behind {
			return i
		}
	}
	r.t.Fatal("never caught up")
	return 0
}

// publishedIDs takes the queued events off the stream (they are work-queue messages) and
// returns their external ids, sorted.
func (r *fsmRig) publishedIDs() []string {
	r.t.Helper()
	ctx := context.Background()
	cons, err := r.q.JS().CreateOrUpdateConsumer(ctx, queue.EventsStream, jetstream.ConsumerConfig{Durable: "check", AckPolicy: jetstream.AckExplicitPolicy})
	if err != nil {
		r.t.Fatal(err)
	}
	var ids []string
	for {
		batch, err := cons.FetchNoWait(500)
		if err != nil {
			r.t.Fatal(err)
		}
		n := 0
		for m := range batch.Messages() {
			n++
			var ev domain.Event
			if err := json.Unmarshal(m.Data(), &ev); err != nil {
				r.t.Fatal(err)
			}
			ids = append(ids, ev.Alert.ExternalID)
			_ = m.DoubleAck(ctx)
		}
		if n == 0 {
			break
		}
	}
	sort.Strings(ids)
	return ids
}

func TestFortiSIEMIncidentsPulledOnceAcrossCycles(t *testing.T) {
	now := time.Unix(1795760000, 0).UTC()
	fake := &fakeFSM{queries: map[string][2]int64{}}
	for i := 0; i < 7; i++ { // 7 incidents over the last 30 minutes, 4 pages of 2
		ls := now.Add(-30*time.Minute + time.Duration(i)*4*time.Minute).UnixMilli()
		fake.incidents = append(fake.incidents, map[string]any{
			"incidentId": float64(100 + i), "incidentTitle": fmt.Sprintf("incident %d", i), "eventSeverity": float64(9),
			"incidentSrc": fmt.Sprintf("srcIpAddr:198.51.100.%d,", 10+i), "incidentFirstSeen": float64(ls), "incidentLastSeen": float64(ls),
		})
	}
	r := newFSMRig(t, fake, "fortisiem-pull", map[string]any{"page_size": float64(2)})
	r.now = now
	r.drain("fortisiem-pull")
	r.now = now.Add(5 * time.Second)
	r.drain("fortisiem-pull") // steady state: the overlap is re-read but nothing is published twice
	got := r.publishedIDs()
	if strings.Join(got, ",") != "100,101,102,103,104,105,106" {
		t.Fatalf("published %v, want each incident once", got)
	}
	if n := r.cq.published.Load(); n != 7 {
		t.Errorf("%d publish attempts: re-read incidents must be skipped before publishing", n)
	}
	cur, _, err := r.st.Cursors.Get(context.Background(), cursorID("fortisiem-pull"))
	if err != nil {
		t.Fatal(err)
	}
	pos, _ := parsePosition(cur.Cursor)
	if want := time.UnixMilli(int64(fake.incidents[6]["incidentLastSeen"].(float64))).UTC(); !pos.TS.Equal(want) {
		t.Errorf("cursor %v, want the newest incident's last-seen time %v", pos.TS, want)
	}
}

func TestFortiSIEMEventsPulledInClosedWindows(t *testing.T) {
	now := time.Unix(1795760000, 0).UTC()
	fake := &fakeFSM{queries: map[string][2]int64{}}
	// 25 events over the last 14 minutes; the newest 40 s are not closed yet (settle 60 s)
	for i := 0; i < 25; i++ {
		sec := now.Add(-14*time.Minute + time.Duration(i)*33*time.Second).Unix()
		fake.events = append(fake.events, fsmEv{id: fmt.Sprintf("e%02d", i), sec: sec, src: fmt.Sprintf("203.0.113.%d", i)})
	}
	r := newFSMRig(t, fake, "fortisiem-events", map[string]any{
		"page_size": float64(4),
		"query":     map[string]any{"filter": "eventSeverity >= 7", "max_window": "5m", "settle": "60s"},
		"cursor":    map[string]any{"initial": "15m", "overlap": "120s"},
	})
	r.now = now
	r.drain("fortisiem-events")
	closed := now.Add(-time.Minute)
	var want []string
	for _, e := range fake.events {
		if e.sec <= closed.Unix() {
			want = append(want, e.id)
		}
	}
	got := r.publishedIDs()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("published %v\nwant %v (every closed event once)", got, want)
	}
	cur, _, _ := r.st.Cursors.Get(context.Background(), cursorID("fortisiem-events"))
	pos, _ := parsePosition(cur.Cursor)
	if !pos.TS.Equal(closed) || pos.After != nil {
		t.Errorf("cursor %+v, want the end of the last closed window %v", pos, closed)
	}
	// two minutes later the rest is closed and read, nothing twice
	r.now = now.Add(2 * time.Minute)
	r.drain("fortisiem-events")
	all := r.publishedIDs()
	if len(all) != len(fake.events)-len(want) {
		t.Fatalf("second round published %v, want the %d events closed since", all, len(fake.events)-len(want))
	}
	if n := r.cq.published.Load(); n != int64(len(fake.events)) {
		t.Errorf("%d publish attempts for %d events: window boundaries and sweeps must not republish", n, len(fake.events))
	}
}
