package adapters

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yourorg/soar/internal/domain"
)

func fsmConn(base string, refs map[string]any, cfg map[string]any) domain.Connection {
	c := domain.JSON{"base_url": base}
	for k, v := range cfg {
		c[k] = v
	}
	return domain.Connection{Name: "fortisiem", ConnectorID: "fortisiem", SecretRefs: domain.JSON(refs), Config: c}
}

func fsmResolve(vals map[string]string) func(string) (string, error) {
	return func(ref string) (string, error) {
		if v, ok := vals[ref]; ok {
			return v, nil
		}
		return "", fmt.Errorf("no secret %s", ref)
	}
}

func fsmSource(cfg map[string]any) domain.Source {
	return domain.Source{Name: "fortisiem-pull", Adapter: "fortisiem", Config: domain.JSON(cfg)}
}

func basicUser(t *testing.T, r *http.Request) string {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(r.Header.Get("Authorization"), "Basic "))
	if err != nil {
		t.Fatalf("authorization header: %v", err)
	}
	return string(b)
}

func TestFortiSIEMIncidentsBasicAuth(t *testing.T) {
	var got map[string]any
	var user string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/phoenix/rest/pub/incident" {
			http.NotFound(w, r)
			return
		}
		user = basicUser(t, r)
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = io.WriteString(w, `{"total": 2, "start": 0, "size": 2, "data": [
			{"incidentId": 101, "incidentTitle": "a", "incidentLastSeen": 1795759400000, "incidentSrc": "srcIpAddr:203.0.113.5,"},
			{"incidentId": 102, "incidentTitle": "b", "incidentLastSeen": 1795759460000}]}`)
	}))
	defer srv.Close()

	src := fsmSource(map[string]any{"connection": "fortisiem", "mode": "incidents", "page_size": float64(2)})
	conn := fsmConn(srv.URL, map[string]any{"username": "u", "password": "p"}, map[string]any{"organization": "super"})
	p, err := NewFortiSIEMPoller(src, conn, fsmResolve(map[string]string{"u": "admin", "p": "pw"}))
	if err != nil {
		t.Fatal(err)
	}
	from := time.UnixMilli(1795759000000).UTC()
	now := time.UnixMilli(1795759500000).UTC()
	pg, err := p.Page(context.Background(), Query{From: from, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if user != "super/admin:pw" {
		t.Errorf("basic user = %q, want super/admin:pw", user)
	}
	if got["timeFrom"] != float64(from.UnixMilli()) || got["timeTo"] != float64(now.Add(time.Minute).UnixMilli()) {
		t.Errorf("time window = %v..%v", got["timeFrom"], got["timeTo"])
	}
	if got["orderBy"] != "incidentLastSeen" || got["descending"] != false || got["size"] != float64(2) {
		t.Errorf("order/size = %v %v %v", got["orderBy"], got["descending"], got["size"])
	}
	if f, _ := got["filters"].(map[string]any); fmt.Sprint(f["status"]) != "[0]" {
		t.Errorf("filters = %v, want status [0]", got["filters"])
	}
	if fl, _ := got["fields"].([]any); !strings.Contains(fmt.Sprint(fl), "incidentId") {
		t.Errorf("fields must include incidentId: %v", fl)
	}
	if len(pg.Items) != 2 || !pg.Full || strings.Join(pg.IDs, ",") != "101,102" {
		t.Fatalf("page = %+v", pg)
	}
	if !pg.Last.Equal(time.UnixMilli(1795759460000)) {
		t.Errorf("last = %v", pg.Last)
	}

	// the late-arrival sweep asks newest first within [From, To]
	to := from.Add(time.Minute)
	if _, err := p.Page(context.Background(), Query{From: from, To: to, Newest: true, Now: now}); err != nil {
		t.Fatal(err)
	}
	if got["descending"] != true || got["timeTo"] != float64(to.UnixMilli()) {
		t.Errorf("sweep: descending %v timeTo %v", got["descending"], got["timeTo"])
	}
}

func TestFortiSIEMUserNames(t *testing.T) {
	if got := FortiSIEMUser("super", "admin"); got != "super/admin" {
		t.Errorf("got %q", got)
	}
	if got := FortiSIEMUser("super", "org1/analyst"); got != "org1/analyst" {
		t.Errorf("an explicit organization must be kept: %q", got)
	}
	if _, err := NewFortiSIEMClient(fsmConn("https://x", map[string]any{}, nil), fsmResolve(nil)); err == nil {
		t.Error("a connection without credentials must be refused")
	}
	if _, err := NewFortiSIEMClient(fsmConn("https://x", map[string]any{"client_secret": "s"}, nil), fsmResolve(map[string]string{"s": "x"})); err == nil {
		t.Error("an API token without client_id must be refused")
	}
}

func TestFortiSIEMAPITokenFlow(t *testing.T) {
	var mu sync.Mutex
	var tokenCalls, apiCalls []string
	issued := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/phoenix/rest/pub/security/oauth/token":
			tokenCalls = append(tokenCalls, r.Method)
			if r.Method == http.MethodGet {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			b, _ := io.ReadAll(r.Body)
			body := string(b)
			if !strings.Contains(body, "grant_type=client_credentials") || !strings.Contains(body, "client_id=cid") || !strings.Contains(body, "client_secret=csec") {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			issued++
			_, _ = fmt.Fprintf(w, `{"access_token": "tok%d", "token_type": "Bearer", "expires_in": 3600}`, issued)
		case "/phoenix/rest/pub/incident":
			apiCalls = append(apiCalls, r.Header.Get("Authorization"))
			if r.Header.Get("Authorization") == "Bearer tok1" && len(apiCalls) == 2 {
				w.WriteHeader(http.StatusUnauthorized) // revoked: the client must fetch a new token
				return
			}
			_, _ = io.WriteString(w, `{"data": []}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	conn := fsmConn(srv.URL, map[string]any{"client_secret": "s"}, map[string]any{"client_id": "cid"})
	p, err := NewFortiSIEMPoller(fsmSource(map[string]any{"connection": "fortisiem"}), conn, fsmResolve(map[string]string{"s": "csec"}))
	if err != nil {
		t.Fatal(err)
	}
	if m := p.(*FortiSIEMPoller).c.Mode(); m != "token" {
		t.Fatalf("mode = %s", m)
	}
	q := Query{From: time.Now().Add(-time.Hour)}
	for i := 0; i < 2; i++ {
		if _, err := p.Page(context.Background(), q); err != nil {
			t.Fatalf("page %d: %v", i, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(tokenCalls, ",") != "GET,POST,GET,POST" {
		t.Errorf("token calls = %v (GET, 405, POST; then again after the 401)", tokenCalls)
	}
	if strings.Join(apiCalls, ",") != "Bearer tok1,Bearer tok1,Bearer tok2" {
		t.Errorf("api calls = %v (cached token reused, 401 refreshes once)", apiCalls)
	}
}

func TestFortiSIEMEventsWindowPaging(t *testing.T) {
	var mu sync.Mutex
	submits, progress := 0, 0
	var query string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer static-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/phoenix/rest/query/eventQuery":
			submits++
			b, _ := io.ReadAll(r.Body)
			query = string(b)
			_, _ = io.WriteString(w, "4711,1795760000000")
		case strings.HasPrefix(r.URL.Path, "/phoenix/rest/query/progress/4711,1795760000000"):
			progress++
			if progress%2 == 1 {
				_, _ = io.WriteString(w, "40")
				return
			}
			_, _ = io.WriteString(w, "100")
		case r.URL.Path == "/phoenix/rest/query/events/4711,1795760000000/0/2":
			_, _ = io.WriteString(w, `<?xml version="1.0"?><queryResult totalCount="3"><events>
				<event id="9001" custId="1" index="0"><eventType>FortiGate-ips</eventType>
				<attributes><attribute name="srcIpAddr">198.51.100.7</attribute><attribute name="eventSeverity">9</attribute></attributes></event>
				<event id="9002" custId="1" index="1"><attributes><attribute name="srcIpAddr">198.51.100.8</attribute></attributes></event>
				</events></queryResult>`)
		case r.URL.Path == "/phoenix/rest/query/events/4711,1795760000000/2/2":
			_, _ = io.WriteString(w, `<queryResult totalCount="3"><events><event id="9003"><attributes><attribute name="srcIpAddr">198.51.100.9</attribute></attributes></event></events></queryResult>`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	src := fsmSource(map[string]any{
		"connection": "fortisiem", "mode": "events", "page_size": float64(2),
		"query": map[string]any{"filter": "eventSeverity >= 7", "max_window": "10m", "settle": "60s"},
	})
	conn := fsmConn(srv.URL, map[string]any{"api_key": "k"}, nil)
	pp, err := NewFortiSIEMPoller(src, conn, fsmResolve(map[string]string{"k": "static-token"}))
	if err != nil {
		t.Fatal(err)
	}
	p := pp.(*FortiSIEMPoller)
	p.pollEvery = time.Millisecond

	now := time.Unix(1795760000, 0).UTC()
	from := now.Add(-5 * time.Minute)
	pg, err := p.Page(context.Background(), Query{From: from, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	high := now.Add(-time.Minute)
	if len(pg.Items) != 2 || !pg.Full || fmt.Sprint(pg.LastKey) != fmt.Sprint([]any{from.Unix(), high.Unix(), 2}) || !pg.Last.IsZero() {
		t.Fatalf("first page = %+v", pg)
	}
	if pg.Items[0]["srcIpAddr"] != "198.51.100.7" || pg.Items[0]["eventType"] != "FortiGate-ips" || pg.Items[0]["id"] != "9001" || pg.Items[0]["custId"] != "1" {
		t.Errorf("event record = %v", pg.Items[0])
	}
	for _, want := range []string{"eventSeverity &gt;= 7", fmt.Sprintf("<Low>%d</Low>", from.Unix()-1), fmt.Sprintf("<High>%d</High>", high.Unix()), "phRecvTime ASC", "<custScope>all</custScope>"} {
		if !strings.Contains(query, want) {
			t.Errorf("query XML lacks %q:\n%s", want, query)
		}
	}
	// the collector passes the key back with the same From: the same query is paged on
	pg2, err := p.Page(context.Background(), Query{From: from, After: pg.LastKey, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if len(pg2.Items) != 1 || pg2.Full || pg2.LastKey != nil || !pg2.Last.Equal(high) {
		t.Fatalf("second page = %+v", pg2)
	}
	if submits != 1 {
		t.Errorf("submits = %d: the window's query must be reused while paging", submits)
	}
	// nothing closed after the window: an empty page
	pg3, err := p.Page(context.Background(), Query{From: high, Now: now})
	if err != nil || len(pg3.Items) != 0 || pg3.Full {
		t.Fatalf("third page = %+v %v", pg3, err)
	}
}

func TestFortiSIEMEventsQueryRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `<response><error code="255"><description>bad filter</description></error></response>`)
	}))
	defer srv.Close()
	src := fsmSource(map[string]any{"connection": "fortisiem", "mode": "events", "query": map[string]any{"filter": "nonsense"}})
	p, err := NewFortiSIEMPoller(src, fsmConn(srv.URL, map[string]any{"api_key": "k"}, nil), fsmResolve(map[string]string{"k": "t"}))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if _, err := p.Page(context.Background(), Query{From: now.Add(-10 * time.Minute), Now: now}); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("err = %v", err)
	}
	if _, err := NewFortiSIEMPoller(fsmSource(map[string]any{"mode": "events"}), fsmConn(srv.URL, map[string]any{"api_key": "k"}, nil), fsmResolve(map[string]string{"k": "t"})); err == nil {
		t.Error("events mode without query.filter must be refused")
	}
}
