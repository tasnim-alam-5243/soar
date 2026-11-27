package adapters

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yourorg/soar/internal/domain"
)

func init() { Register("fortisiem", NewFortiSIEMPoller) }

// FortiSIEM API paths (Integration API guide; *verify* against your version).
const (
	fsmIncidentPath = "/phoenix/rest/pub/incident"
	fsmTokenPath    = "/phoenix/rest/pub/security/oauth/token"
	fsmSubmitPath   = "/phoenix/rest/query/eventQuery"
	fsmProgressPath = "/phoenix/rest/query/progress"
	fsmResultsPath  = "/phoenix/rest/query/events"
)

// fsmIncidentFields is what the incident API returns when asked (orderBy must be one of them).
var fsmIncidentFields = []string{
	"incidentId", "incidentTitle", "eventName", "eventType", "eventSeverity", "eventSeverityCat",
	"incidentFirstSeen", "incidentLastSeen", "incidentSrc", "incidentTarget", "incidentDetail",
	"incidentRptIp", "incidentRptDevName", "incidentStatus", "incidentReso", "incidentComments",
	"customer", "count", "phIncidentCategory", "phSubIncidentCategory", "attackTactic", "attackTechnique",
	"incidentClearedReason", "incidentClearedTime", "incidentClearedUser",
	"incidentExtTicketId", "incidentExtTicketState", "incidentExtTicketType", "incidentExtUser",
}

var fsmDefaultEventAttrs = []string{
	"phRecvTime", "eventType", "eventName", "eventSeverity", "eventSeverityCat", "srcIpAddr", "destIpAddr",
	"srcIpPort", "destIpPort", "ipProto", "user", "hostName", "hostIpAddr", "srcName", "destName",
	"reptDevIpAddr", "reptDevName", "fileName", "hashCode", "infoURL", "rawEventMsg",
}

// FortiSIEMPoller pulls from a FortiSIEM supervisor. Two modes:
//
//   - incidents: the JSON incident API (POST /phoenix/rest/pub/incident, 6.3+), paged by
//     time on cursor.field (incidentLastSeen by default, epoch milliseconds), oldest first.
//   - events: the event query API (XML report, then progress, then results). Events are
//     read in closed time windows that end `settle` before now, so a window's result set no
//     longer changes and can be paged by offset; the cursor moves to the window end once
//     the window is read.
//
// Authentication comes from the connection (see FortiSIEMClient).
type FortiSIEMPoller struct {
	name string
	c    *FortiSIEMClient
	mode string
	size int

	// incidents
	filters     map[string]any
	cursorField string
	fields      []string

	// events
	filter, org         string
	attrs               []string
	maxWindow, settle   time.Duration
	queryTimeout        time.Duration
	submit, prog, rslts string
	pollEvery           time.Duration

	mu   sync.Mutex
	last struct { // the last submitted query, reused while its window is being paged
		low, high int64
		id        string
		at        time.Time
	}
}

// NewFortiSIEMPoller builds the fortisiem adapter from a source and its connection.
func NewFortiSIEMPoller(src domain.Source, conn domain.Connection, resolve func(string) (string, error)) (Poller, error) {
	c, err := NewFortiSIEMClient(conn, resolve)
	if err != nil {
		return nil, err
	}
	cfg := src.Config
	p := &FortiSIEMPoller{name: src.Name, c: c, size: asInt(cfg["page_size"], 500)}
	if p.size < 1 || p.size > 1000 {
		return nil, fmt.Errorf("source %s: config.page_size must be 1-1000", src.Name)
	}
	p.mode, _ = cfg["mode"].(string)
	if p.mode == "" {
		p.mode = "incidents"
	}
	switch p.mode {
	case "incidents":
		p.filters = map[string]any{"status": []any{0}}
		if f, ok := cfg["filters"].(map[string]any); ok {
			p.filters = f
		}
		cur := asMap(cfg["cursor"])
		p.cursorField, _ = cur["field"].(string)
		if p.cursorField == "" {
			p.cursorField = "incidentLastSeen"
		}
		p.fields = fsmIncidentFields
		if fl, ok := cfg["fields"].([]any); ok && len(fl) > 0 {
			p.fields = nil
			for _, f := range fl {
				if s, ok := f.(string); ok && s != "" {
					p.fields = append(p.fields, s)
				}
			}
		}
		for _, need := range []string{"incidentId", p.cursorField} {
			if !contains(p.fields, need) {
				p.fields = append(p.fields, need)
			}
		}
	case "events":
		q := asMap(cfg["query"])
		p.filter, _ = q["filter"].(string)
		if strings.TrimSpace(p.filter) == "" {
			return nil, fmt.Errorf("source %s: config.query.filter is required in events mode (FortiSIEM filter syntax, for example: eventSeverity >= 7)", src.Name)
		}
		p.org, _ = q["organization"].(string)
		if p.org == "" {
			p.org = "all"
		}
		p.attrs = fsmDefaultEventAttrs
		if al, ok := q["attributes"].([]any); ok && len(al) > 0 {
			p.attrs = nil
			for _, a := range al {
				if s, ok := a.(string); ok && s != "" {
					p.attrs = append(p.attrs, s)
				}
			}
		}
		var err error
		if p.maxWindow, err = durOf(q["max_window"], 10*time.Minute); err != nil {
			return nil, fmt.Errorf("source %s: query.max_window: %w", src.Name, err)
		}
		if p.settle, err = durOf(q["settle"], time.Minute); err != nil {
			return nil, fmt.Errorf("source %s: query.settle: %w", src.Name, err)
		}
		if p.queryTimeout, err = durOf(q["timeout"], time.Minute); err != nil {
			return nil, fmt.Errorf("source %s: query.timeout: %w", src.Name, err)
		}
		p.submit, p.prog, p.rslts = strOr(q["submit_path"], fsmSubmitPath), strOr(q["progress_path"], fsmProgressPath), strOr(q["results_path"], fsmResultsPath)
		p.pollEvery = time.Second
	default:
		return nil, fmt.Errorf("source %s: config.mode must be incidents or events", src.Name)
	}
	return p, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func strOr(v any, def string) string {
	if s, _ := v.(string); s != "" {
		return s
	}
	return def
}

func durOf(v any, def time.Duration) (time.Duration, error) {
	s, _ := v.(string)
	if s == "" {
		return def, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%q is not a positive duration", s)
	}
	return d, nil
}

// Page implements Poller.
func (p *FortiSIEMPoller) Page(ctx context.Context, q Query) (Page, error) {
	if p.mode == "events" {
		return p.events(ctx, q)
	}
	return p.incidents(ctx, q)
}

func (p *FortiSIEMPoller) incidents(ctx context.Context, q Query) (Page, error) {
	now := q.Now
	if now.IsZero() {
		now = time.Now()
	}
	to := q.To
	if to.IsZero() {
		to = now.Add(time.Minute) // timeTo is required; a little ahead covers clock skew
	}
	body, _ := json.Marshal(map[string]any{
		"filters": p.filters, "start": 0, "size": p.size, "fields": p.fields,
		"orderBy": p.cursorField, "descending": q.Newest,
		"timeFrom": q.From.UnixMilli(), "timeTo": to.UnixMilli(),
	})
	raw, err := p.c.Do(ctx, http.MethodPost, fsmIncidentPath, body, "application/json")
	if err != nil {
		return Page{}, err
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return Page{}, fmt.Errorf("fortisiem: incident response is not JSON: %w", err)
	}
	list := incidentList(doc)
	pg := Page{Full: len(list) >= p.size}
	for _, it := range list {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		if t, ok := epochTime(m[p.cursorField]); ok && t.After(pg.Last) {
			pg.Last = t
		}
		pg.Items = append(pg.Items, m)
		pg.IDs = append(pg.IDs, idOf(m["incidentId"]))
	}
	return pg, nil
}

// incidentList finds the incident array: {"data": [...]} (documented), {"pagedData": {"data": [...]}}
// or a bare array.
func incidentList(doc any) []any {
	switch t := doc.(type) {
	case []any:
		return t
	case map[string]any:
		if l, ok := t["data"].([]any); ok {
			return l
		}
		if pd, ok := t["pagedData"].(map[string]any); ok {
			if l, ok := pd["data"].([]any); ok {
				return l
			}
		}
	}
	return nil
}

// epochTime reads epoch milliseconds (or seconds, for values below 1e11) from a JSON number
// or a numeric string.
func epochTime(v any) (time.Time, bool) {
	var f float64
	switch t := v.(type) {
	case float64:
		f = t
	case int64:
		f = float64(t)
	case int:
		f = float64(t)
	case string:
		n, err := strconv.ParseFloat(strings.TrimSpace(t), 64)
		if err != nil {
			return time.Time{}, false
		}
		f = n
	default:
		return time.Time{}, false
	}
	if f <= 0 {
		return time.Time{}, false
	}
	if f < 1e11 {
		return time.Unix(int64(f), 0).UTC(), true
	}
	return time.UnixMilli(int64(f)).UTC(), true
}

func toInt64(v any) (int64, bool) {
	switch t := v.(type) {
	case float64:
		return int64(t), true
	case int64:
		return t, true
	case int:
		return int64(t), true
	case json.Number:
		n, err := t.Int64()
		return n, err == nil
	}
	return 0, false
}

// events reads one page of the oldest unread closed window. q.After is
// [window low (unix s), window high (unix s), offset] while a window is being paged.
func (p *FortiSIEMPoller) events(ctx context.Context, q Query) (Page, error) {
	now := q.Now
	if now.IsZero() {
		now = time.Now()
	}
	closedUntil := now.Add(-p.settle).Truncate(time.Second)
	if q.Newest { // late-arrival sweep of [From, To]: one page, newest first
		high := q.To
		if high.IsZero() || high.After(closedUntil) {
			high = closedUntil
		}
		if !high.After(q.From) {
			return Page{}, nil
		}
		items, _, err := p.query(ctx, q.From.Truncate(time.Second), high, 0, true)
		if err != nil {
			return Page{}, err
		}
		return eventPage(items), nil
	}
	low := q.From.Truncate(time.Second)
	high := low.Add(p.maxWindow)
	if high.After(closedUntil) {
		high = closedUntil
	}
	offset := 0
	if len(q.After) == 3 {
		l, ok1 := toInt64(q.After[0])
		h, ok2 := toInt64(q.After[1])
		o, ok3 := toInt64(q.After[2])
		if ok1 && ok2 && ok3 && l == low.Unix() && h > l {
			high, offset = time.Unix(h, 0).UTC(), int(o)
		}
	}
	if !high.After(low) {
		return Page{}, nil // nothing closed yet
	}
	items, total, err := p.query(ctx, low, high, offset, false)
	if err != nil {
		return Page{}, err
	}
	pg := eventPage(items)
	read := offset + len(items)
	if len(items) >= p.size && (total < 0 || total > read) {
		pg.Full, pg.LastKey = true, []any{low.Unix(), high.Unix(), read}
		return pg, nil
	}
	pg.Last = high
	pg.Full = closedUntil.After(high) // more closed windows are waiting: read on at once
	return pg, nil
}

func eventPage(items []map[string]any) Page {
	pg := Page{Items: items}
	for _, it := range items {
		pg.IDs = append(pg.IDs, idOf(it["id"]))
	}
	return pg
}

var fsmQueryID = regexp.MustCompile(`^[A-Za-z0-9,._-]{1,200}$`)

// query runs (or reuses) the event query for [low, high] and returns one page of results
// from offset, plus the total count (-1 when the server does not report it).
func (p *FortiSIEMPoller) query(ctx context.Context, low, high time.Time, offset int, newest bool) ([]map[string]any, int, error) {
	p.mu.Lock()
	reuse := !newest && p.last.id != "" && p.last.low == low.Unix() && p.last.high == high.Unix() && time.Since(p.last.at) < 2*time.Minute
	id := p.last.id
	p.mu.Unlock()
	if !reuse {
		var err error
		if id, err = p.submitQuery(ctx, low, high, newest); err != nil {
			return nil, 0, err
		}
		if !newest {
			p.mu.Lock()
			p.last.low, p.last.high, p.last.id, p.last.at = low.Unix(), high.Unix(), id, time.Now()
			p.mu.Unlock()
		}
	}
	raw, err := p.c.Do(ctx, http.MethodGet, fmt.Sprintf("%s/%s/%d/%d", p.rslts, id, offset, p.size), nil, "")
	if err != nil {
		return nil, 0, err
	}
	return ParseFortiSIEMEvents(raw)
}

func (p *FortiSIEMPoller) submitQuery(ctx context.Context, low, high time.Time, newest bool) (string, error) {
	body := FortiSIEMQueryXML(p.filter, p.org, p.attrs, low.Add(-time.Second), high, newest)
	raw, err := p.c.Do(ctx, http.MethodPost, p.submit, []byte(body), "text/xml")
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(raw))
	if !fsmQueryID.MatchString(id) {
		return "", fmt.Errorf("fortisiem: event query refused: %s", snippet(id))
	}
	deadline := time.Now().Add(p.queryTimeout)
	for {
		pr, err := p.c.Do(ctx, http.MethodGet, p.prog+"/"+id, nil, "")
		if err != nil {
			return "", err
		}
		if n, ok := firstInt(pr); ok && n >= 100 {
			return id, nil
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("fortisiem: event query %s not finished after %s (progress %s)", id, p.queryTimeout, snippet(string(pr)))
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(p.pollEvery):
		}
	}
}

var fsmInt = regexp.MustCompile(`-?\d+`)

func firstInt(b []byte) (int, bool) {
	m := fsmInt.Find(b)
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(string(m))
	return n, err == nil
}

func xmlText(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// FortiSIEMQueryXML builds the report the event query API takes. The interval is in
// epoch seconds; results are ordered by receive time.
func FortiSIEMQueryXML(filter, org string, attrs []string, low, high time.Time, newest bool) string {
	order := "ASC"
	if newest {
		order = "DESC"
	}
	window := max(int64(high.Sub(low).Seconds()), 1)
	return `<?xml version="1.0" encoding="UTF-8"?>` +
		`<Reports><Report baseline="" rsSync="">` +
		`<Name>SOAR collector</Name>` +
		`<custScope>` + xmlText(org) + `</custScope>` +
		`<SelectClause><AttrList>` + xmlText(strings.Join(attrs, ",")) + `</AttrList></SelectClause>` +
		`<OrderByClause><AttrList>phRecvTime ` + order + `</AttrList></OrderByClause>` +
		`<PatternClause window="` + strconv.FormatInt(window, 10) + `"><SubPattern id="1" name="SOAR">` +
		`<SingleEvtConstr>` + xmlText(filter) + `</SingleEvtConstr></SubPattern></PatternClause>` +
		`<ReportInterval><Low>` + strconv.FormatInt(low.Unix(), 10) + `</Low><High>` + strconv.FormatInt(high.Unix(), 10) + `</High></ReportInterval>` +
		`</Report></Reports>`
}

type fsmXMLEvent struct {
	ID     string `xml:"id,attr"`
	CustID string `xml:"custId,attr"`
	Attrs  []struct {
		Name  string `xml:"name,attr"`
		Value string `xml:",chardata"`
	} `xml:"attributes>attribute"`
	Fields []struct {
		XMLName xml.Name
		Value   string `xml:",chardata"`
	} `xml:",any"`
}

// ParseFortiSIEMEvents reads an event query result page: every <event> element (at any
// depth) becomes a record of its simple child elements and its named attributes, plus
// "id" and "custId". The total is the root's totalCount attribute, or -1.
func ParseFortiSIEMEvents(raw []byte) ([]map[string]any, int, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	total, root := -1, true
	var out []map[string]any
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, 0, fmt.Errorf("fortisiem: event results are not XML: %w", err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if root {
			root = false
			for _, a := range se.Attr {
				if a.Name.Local == "totalCount" {
					if n, err := strconv.Atoi(strings.TrimSpace(a.Value)); err == nil {
						total = n
					}
				}
			}
			if se.Name.Local == "error" {
				return nil, 0, fmt.Errorf("fortisiem: event results: %s", snippet(string(raw)))
			}
		}
		if se.Name.Local != "event" {
			continue
		}
		var ev fsmXMLEvent
		if err := dec.DecodeElement(&ev, &se); err != nil {
			return nil, 0, fmt.Errorf("fortisiem: event element: %w", err)
		}
		rec := map[string]any{}
		for _, f := range ev.Fields {
			if v := strings.TrimSpace(f.Value); v != "" && f.XMLName.Local != "attributes" {
				rec[f.XMLName.Local] = v
			}
		}
		for _, a := range ev.Attrs {
			if v := strings.TrimSpace(a.Value); a.Name != "" && v != "" {
				rec[a.Name] = v
			}
		}
		if ev.ID != "" {
			rec["id"] = ev.ID
		}
		if ev.CustID != "" {
			rec["custId"] = ev.CustID
		}
		out = append(out, rec)
	}
	return out, total, nil
}

func snippet(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 300 {
		return s[:300]
	}
	return s
}

// ---- client ----

// FortiSIEMClient talks to a FortiSIEM supervisor with one of three credentials, chosen by
// config.auth_mode or by which secret the connection has:
//
//   - token (secret client_secret, config client_id): a FortiSIEM API token (7.5.1+,
//     Admin > Settings > System > API Token): OAuth client credentials exchanged at
//     config.token_path for an access token, cached until shortly before it expires.
//   - bearer (secret api_key): an access token used as is.
//   - basic (secret password, username from secret or config): HTTP Basic as
//     "<organization>/<user>", organization from config (default "super").
type FortiSIEMClient struct {
	base string
	http *http.Client
	mode string

	authz string // basic or bearer header

	clientID, clientSecret string
	tokenPath, tokenMethod string

	mu     sync.Mutex
	token  string
	expiry time.Time
}

// NewFortiSIEMClient builds a client from a fortisiem connection.
func NewFortiSIEMClient(conn domain.Connection, resolve func(string) (string, error)) (*FortiSIEMClient, error) {
	cfg := conn.Config
	base, _ := cfg["base_url"].(string)
	if base == "" {
		return nil, fmt.Errorf("connection %s: config.base_url is required", conn.Name)
	}
	secret := func(k string) (string, bool, error) {
		ref, _ := conn.SecretRefs[k].(string)
		if ref == "" {
			return "", false, nil
		}
		v, err := resolve(ref)
		if err != nil {
			return "", true, fmt.Errorf("connection %s: secret %s: %w", conn.Name, k, err)
		}
		return v, true, nil
	}
	c := &FortiSIEMClient{base: strings.TrimRight(base, "/"), tokenPath: strOr(cfg["token_path"], fsmTokenPath), tokenMethod: strings.ToUpper(strOr(cfg["token_method"], http.MethodGet))}
	hasRef := func(k string) bool { s, _ := conn.SecretRefs[k].(string); return s != "" }
	mode, _ := cfg["auth_mode"].(string)
	if mode == "" {
		switch {
		case hasRef("client_secret"):
			mode = "token"
		case hasRef("api_key"):
			mode = "bearer"
		case hasRef("password"):
			mode = "basic"
		default:
			return nil, fmt.Errorf("connection %s: secret_refs needs password (with username), client_secret (API token, with config.client_id) or api_key", conn.Name)
		}
	}
	c.mode = mode
	switch mode {
	case "basic":
		user, _ := cfg["username"].(string)
		if v, ok, err := secret("username"); err != nil {
			return nil, err
		} else if ok {
			user = v
		}
		pass, _, err := secret("password")
		if err != nil {
			return nil, err
		}
		if user == "" || pass == "" {
			return nil, fmt.Errorf("connection %s: basic auth needs a username (secret or config) and the password secret", conn.Name)
		}
		c.authz = "Basic " + basicToken(FortiSIEMUser(strOr(cfg["organization"], "super"), user), pass)
	case "token":
		c.clientID, _ = cfg["client_id"].(string)
		if v, ok, err := secret("client_id"); err != nil {
			return nil, err
		} else if ok {
			c.clientID = v
		}
		var err error
		if c.clientSecret, _, err = secret("client_secret"); err != nil {
			return nil, err
		}
		if c.clientID == "" || c.clientSecret == "" {
			return nil, fmt.Errorf("connection %s: an API token needs config.client_id and the client_secret secret", conn.Name)
		}
	case "bearer":
		tok, _, err := secret("api_key")
		if err != nil {
			return nil, err
		}
		if tok == "" {
			return nil, fmt.Errorf("connection %s: bearer auth needs the api_key secret", conn.Name)
		}
		c.authz = "Bearer " + tok
	default:
		return nil, fmt.Errorf("connection %s: config.auth_mode must be basic, token or bearer", conn.Name)
	}
	tr, err := connTransport(conn)
	if err != nil {
		return nil, err
	}
	timeout := 60 * time.Second
	if s := asInt(cfg["timeout_s"], 0); s > 0 {
		timeout = time.Duration(s) * time.Second
	}
	c.http = &http.Client{Transport: tr, Timeout: timeout}
	return c, nil
}

// FortiSIEMUser is the Basic-auth user name: "<organization>/<user>" unless the user
// already names its organization.
func FortiSIEMUser(org, user string) string {
	if strings.Contains(user, "/") {
		return user
	}
	return org + "/" + user
}

func basicToken(user, pass string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
}

// connTransport applies a connection's TLS settings: ca_pem (PEM text), ca_file, and
// verify_tls: false (logged).
func connTransport(conn domain.Connection) (*http.Transport, error) {
	tr := &http.Transport{MaxIdleConnsPerHost: 2, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	var pem []byte
	if s, _ := conn.Config["ca_pem"].(string); s != "" {
		pem = []byte(s)
	} else if f, _ := conn.Config["ca_file"].(string); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("connection %s: read CA file: %w", conn.Name, err)
		}
		pem = b
	}
	if pem != nil {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("connection %s: CA has no valid certificates", conn.Name)
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	if verifyOff(conn.Config["verify_tls"]) {
		slog.Warn("TLS certificate verification is DISABLED for this connection; use ca_pem outside a lab", "connection", conn.Name)
		tr.TLSClientConfig.InsecureSkipVerify = true //nolint:gosec // explicit per-connection setting, logged above
	}
	return tr, nil
}

// Mode reports the authentication in use (basic, token or bearer).
func (c *FortiSIEMClient) Mode() string { return c.mode }

func (c *FortiSIEMClient) header(ctx context.Context) (string, error) {
	if c.mode != "token" {
		return c.authz, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && time.Now().Before(c.expiry) {
		return "Bearer " + c.token, nil
	}
	tok, ttl, err := c.fetchToken(ctx)
	if err != nil {
		return "", err
	}
	c.token, c.expiry = tok, time.Now().Add(ttl-min(ttl/5, time.Minute))
	return "Bearer " + tok, nil
}

func (c *FortiSIEMClient) dropToken() {
	c.mu.Lock()
	c.token = ""
	c.mu.Unlock()
}

// fetchToken exchanges the client credentials for an access token. The documented call is
// GET with grant_type, client_id and client_secret in a form body; a 405 retries as POST.
func (c *FortiSIEMClient) fetchToken(ctx context.Context) (string, time.Duration, error) {
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {c.clientID}, "client_secret": {c.clientSecret}}.Encode()
	methods := []string{c.tokenMethod}
	if c.tokenMethod == http.MethodGet {
		methods = append(methods, http.MethodPost)
	}
	var lastErr error
	for _, m := range methods {
		req, err := http.NewRequestWithContext(ctx, m, c.base+c.tokenPath, strings.NewReader(form))
		if err != nil {
			return "", 0, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")
		resp, err := c.http.Do(req)
		if err != nil {
			return "", 0, fmt.Errorf("fortisiem: token request: %w", err)
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode == http.StatusMethodNotAllowed {
			lastErr = fmt.Errorf("fortisiem: token endpoint answered 405 to %s", m)
			continue
		}
		var out struct {
			AccessToken string          `json:"access_token"`
			ExpiresIn   json.RawMessage `json:"expires_in"`
		}
		_ = json.Unmarshal(b, &out)
		if resp.StatusCode != http.StatusOK || out.AccessToken == "" {
			return "", 0, fmt.Errorf("fortisiem: token request: HTTP %d (check the API token's client ID and secret, and its expiry)", resp.StatusCode)
		}
		ttl := 10 * time.Minute
		if n, ok := firstInt(out.ExpiresIn); ok && n > 0 {
			ttl = time.Duration(n) * time.Second
		}
		return out.AccessToken, ttl, nil
	}
	return "", 0, lastErr
}

// Do sends one request with the connection's credentials and returns the body of a 2xx
// answer. With an API token a 401 fetches a new access token and retries once.
func (c *FortiSIEMClient) Do(ctx context.Context, method, path string, body []byte, ctype string) ([]byte, error) {
	for attempt := 0; ; attempt++ {
		h, err := c.header(ctx)
		if err != nil {
			return nil, err
		}
		var rd io.Reader
		if body != nil {
			rd = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", h)
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, fmt.Errorf("fortisiem: %s %s: %w", method, path, err)
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusUnauthorized && c.mode == "token" && attempt == 0 {
			c.dropToken()
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			hint := ""
			if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
				hint = " (check the credentials; Basic auth users are <organization>/<user>, for example super/admin)"
			}
			return nil, fmt.Errorf("fortisiem: %s %s: HTTP %d%s: %s", method, path, resp.StatusCode, hint, snippet(string(raw)))
		}
		return raw, nil
	}
}
