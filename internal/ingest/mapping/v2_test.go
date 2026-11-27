package mapping

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/yourorg/soar/internal/domain"
	"github.com/yourorg/soar/internal/expr"
)

func def(t *testing.T, src string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := yaml.Unmarshal([]byte(src), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func engine(t *testing.T) *expr.Engine {
	t.Helper()
	e, err := expr.New(nil, Vars...)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// store of content modules for Resolve
type mods map[string]string

func (m mods) get(t *testing.T) func(string, int) (domain.Mapping, error) {
	return func(name string, v int) (domain.Mapping, error) {
		src, ok := m[fmt.Sprintf("%s@%d", name, v)]
		if !ok {
			return domain.Mapping{}, fmt.Errorf("not found")
		}
		d := def(t, src)
		k, _ := d["kind"].(string)
		return domain.Mapping{Name: name, Version: v, Kind: k, Definition: d}, nil
	}
}

func compile(t *testing.T, src string, m mods) *Compiled {
	t.Helper()
	c, err := Compile(engine(t), "test", 1, def(t, src))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Resolve(m.get(t)); err != nil {
		t.Fatal(err)
	}
	return c
}

const winModule = `
kind: content
keys: insensitive
tables: { failures: { "4625": true } }
set:
  src_endpoint.ip: 'clean_ip(src.eventdata.ipaddress)'
  user.name: 'src.eventdata.targetusername'
rules:
  - when: 'string(src.system.eventid) in tables.failures'
    set: { activity.class_uid: '3002', activity.status: '"failure"' }
`

func TestV2SetIncludeRulesAndDerivation(t *testing.T) {
	c := compile(t, `
classify:
  - { when: 'has(raw.data.win)', family: windows }
fields: { title: 'raw.title' }
set:
  src_endpoint.ip: 'raw.data.srcip'         # absent for Windows: must not block the include
  device.hostname: 'raw.agent'
  src_endpoint.port: 'raw.port'
include:
  - { use: win@1, at: 'raw.data.win', when: 'family == "windows"' }
rules:
  - when: 'family == "windows"'
    set: { metadata.log_name: '"Security"', user.name: '""' }   # blank never overwrites
`, mods{"win@1": winModule})
	res, err := c.Apply(map[string]any{
		"title": "logon failure", "agent": "pc1", "port": "445",
		"data": map[string]any{"win": map[string]any{
			"System":    map[string]any{"EventID": "4625"},
			"eventdata": map[string]any{"IpAddress": "203.0.113.5", "TargetUserName": "admin"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	a := res.Alert
	if res.Family != "windows" || a.SrcEndpoint.IP != "203.0.113.5" || a.SrcEndpoint.Port != 445 || a.User.Name != "admin" {
		t.Fatalf("model: family %q %+v %+v", res.Family, a.SrcEndpoint, a.User)
	}
	if a.Activity.ClassName != "Authentication" || a.Activity.Status != "Failure" || a.Activity.StatusID != 2 || a.Metadata.LogName != "Security" {
		t.Errorf("activity/metadata: %+v %+v", a.Activity, a.Metadata)
	}
	want := []domain.Observable{
		{Type: "ip", Value: "203.0.113.5", Role: "source", Name: "src_endpoint.ip"},
		{Type: "host", Value: "pc1", Role: "device", Name: "device.hostname"},
		{Type: "user", Value: "admin", Role: "target", Name: "user.name"},
	}
	if !reflect.DeepEqual(a.Observables, want) {
		t.Errorf("observables: %+v", a.Observables)
	}
	if a.Entities == nil || !reflect.DeepEqual(a.Entities.Hosts, []string{"pc1"}) || !reflect.DeepEqual(a.Entities.Users, []string{"admin"}) {
		t.Errorf("entities: %+v", a.Entities)
	}
}

func TestV2WarningsDropValuesThatDoNotFit(t *testing.T) {
	c := compile(t, `
fields: { title: '"x"' }
set:
  src_endpoint.ip: 'raw.ip'
  src_endpoint.port: 'raw.port'
  device.ip: '"-"'                      # placeholder: dropped without a warning
  activity.class_uid: '9999'
  activity.status: '"maybe"'
  file.hashes: '["d41d8cd98f00b204e9800998ecf8427e", "5d41402abc4b2a76b9719d911017c592"]'
`, nil)
	res, err := c.Apply(map[string]any{"ip": "any", "port": "http"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Alert.SrcEndpoint != nil || res.Alert.Activity != nil || res.Alert.Device != nil {
		t.Errorf("values that do not fit must be dropped: %+v %+v %+v", res.Alert.SrcEndpoint, res.Alert.Activity, res.Alert.Device)
	}
	joined := strings.Join(res.Warnings, " | ")
	for _, w := range []string{`src_endpoint.ip: "any" is not an IP address`, `src_endpoint.port: "http" is not a whole number`, "unknown OCSF class", `"maybe" is not Success`} {
		if !strings.Contains(joined, w) {
			t.Errorf("missing warning %q in %s", w, joined)
		}
	}
	if strings.Contains(joined, "device.ip") {
		t.Error("placeholders are not warned about")
	}
	if h := res.Alert.File.Hashes; len(h) != 1 || h[0].Algorithm != "MD5" || h[0].Value != "5d41402abc4b2a76b9719d911017c592" {
		t.Errorf("hashes: the empty-input MD5 is dropped, the other gets its algorithm: %+v", h)
	}
}

func TestV2CompileErrors(t *testing.T) {
	for src, want := range map[string]string{
		`{fields: {title: '"x"'}, set: {src_endpoint.hostnme: 'raw.x'}}`:      "did you mean src_endpoint.hostname?",
		`{fields: {title: '"x"'}, set: {source.ip: 'raw.x'}}`:                 "did you mean src_endpoint.ip?",
		`{fields: {title: '"x"'}, set: {fields.Bad-Name: 'raw.x'}}`:           "custom field names",
		`{fields: {title: '"x"'}, include: [{use: nover}]}`:                   "expected name@version",
		`{fields: {title: '"x"'}, classify: [{when: 'true', family: "Bad"}]}`: "lower case",
		`{kind: content, fields: {title: '"x"'}}`:                             `unknown key "fields" for kind content`,
		`{kind: outbound}`: "render: is required",
		`{kind: alien}`:    "not alert, content or outbound",
	} {
		_, err := Compile(engine(t), "x", 1, def(t, src))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", src, err, want)
		}
	}
}

func TestV2IncludeResolution(t *testing.T) {
	alert := `{fields: {title: '"x"'}, include: [{use: a@1}]}`
	cases := map[string]struct {
		m    mods
		want string
	}{
		"missing":     {mods{}, "include a@1: not found"},
		"not content": {mods{"a@1": `{fields: {title: '"y"'}}`}, "only content modules can be included"},
		"cycle":       {mods{"a@1": `{kind: content, include: [{use: b@1}]}`, "b@1": `{kind: content, include: [{use: a@1}]}`}, "include cycle"},
		"too deep": {mods{
			"a@1": `{kind: content, include: [{use: b@1}]}`, "b@1": `{kind: content, include: [{use: c@1}]}`,
			"c@1": `{kind: content, include: [{use: d@1}]}`, "d@1": `{kind: content, include: [{use: e@1}]}`,
			"e@1": `{kind: content, set: {user.name: 'src.x'}}`}, "deeper than"},
	}
	for name, c := range cases {
		cm, err := Compile(engine(t), "x", 1, def(t, alert))
		if err != nil {
			t.Fatal(err)
		}
		if err := cm.Resolve(c.m.get(t)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
		if _, err := cm.Apply(map[string]any{}); err == nil {
			t.Errorf("%s: an unresolved mapping must not apply", name)
		}
	}
}

func TestV2MissingFieldsAreLenientOtherErrorsAreNot(t *testing.T) {
	c := compile(t, `
fields: { title: '"x"' }
set: { user.name: 'raw.a.b.c' }
rules: [{ when: 'raw.flag.deep == true', set: { user.name: '"never"' } }]
`, nil)
	res, err := c.Apply(map[string]any{})
	if err != nil || res.Alert.User != nil {
		t.Fatalf("missing fields yield nothing: %v %+v", err, res)
	}
	c = compile(t, `{fields: {title: '"x"'}, set: {user.name: 'raw.n / 0'}}`, nil)
	if _, err := c.Apply(map[string]any{"n": 1}); err == nil {
		t.Error("an expression error that is not a missing field must fail the record")
	}
}

func TestV2ExtractOutboundRawPathsCustomFields(t *testing.T) {
	c := compile(t, `
fields: { title: '"x"' }
set:
  src_endpoint.ip: 'raw.src'
  fields.ticket: 'raw.ticket'
include: [{ use: win@1, at: 'raw.data.win' }]
extract: ['raw.message']
`, mods{"win@1": winModule})
	res, err := c.Apply(map[string]any{"src": "198.51.100.1", "ticket": "T-1", "message": "seen 198.51.100.1 and 192.0.2.7 at evil.example"})
	if err != nil {
		t.Fatal(err)
	}
	var extracted []string
	for _, o := range res.Alert.Observables {
		if o.Name == "extracted" {
			extracted = append(extracted, o.Type+":"+o.Value)
		}
	}
	if !reflect.DeepEqual(extracted, []string{"domain:evil.example", "ip:192.0.2.7"}) {
		t.Errorf("extracted (an address the model already has is not repeated): %v", extracted)
	}
	if res.Alert.Fields["ticket"] != "T-1" || !reflect.DeepEqual(c.CustomFields(), []string{"ticket"}) {
		t.Errorf("custom field: %+v %v", res.Alert.Fields, c.CustomFields())
	}
	paths := c.RawPaths()
	for _, x := range paths {
		if x == "data.win.system.eventid" {
			t.Error("a field read only in a condition is not mapped")
		}
	}
	for _, p := range []string{"src", "ticket", "message", "data.win.eventdata.ipaddress", "data.win.eventdata.targetusername"} {
		found := false
		for _, x := range paths {
			found = found || x == p
		}
		if !found {
			t.Errorf("raw paths %v lack %s", paths, p)
		}
	}

	out := compile(t, `
kind: outbound
tables: { sev: { "5": critical, "4": high } }
render:
  title: '"[SOAR] " + alert.title'
  severity: 'lookup(tables.sev, string(alert.severity), "medium")'
  source_ip: 'alert.src_endpoint.ip'
  missing: 'alert.user.name'
  tags: ['"soar"', 'alert.source_id']
  fixed: 3
`, nil)
	got, err := out.Render(map[string]any{"title": "t", "severity": 4, "src_endpoint": map[string]any{"ip": "1.2.3.4"}, "source_id": "s"})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"title": "[SOAR] t", "severity": "high", "source_ip": "1.2.3.4", "tags": []any{"soar", "s"}, "fixed": 3}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("render: %#v", got)
	}
}

func TestV1MappingsAreUnchanged(t *testing.T) {
	c := compile(t, `
fields: { title: 'raw.t' }
observables: [{ type: ip, value: 'raw.ip', role: source }]
`, nil)
	res, err := c.Apply(map[string]any{"t": "x", "ip": "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(res.Alert.Observables, []domain.Observable{{Type: "ip", Value: "10.0.0.1", Role: "source"}}) ||
		!reflect.DeepEqual(res.Alert.Model, domain.Model{}) || len(res.Warnings) != 0 {
		t.Errorf("v1: %+v model %+v warnings %v", res.Alert.Observables, res.Alert.Model, res.Warnings)
	}
}

func TestSuggest(t *testing.T) {
	sample := map[string]any{
		"src": "203.0.113.9", "dest_port": "443", "user": "alice", "signature": "Brute force",
		"win":      map[string]any{"eventdata": map[string]any{"IpAddress": "-", "TargetUserName": "bob"}},
		"source":   map[string]any{"ip": "not-an-ip"},
		"Computer": "dc01.corp.example",
	}
	got := map[string]string{}
	for _, s := range Suggest(sample, map[string]bool{"finding_info.analytic.name": true}) {
		got[s.Path] = s.Expr
	}
	want := map[string]string{
		"src_endpoint.ip":   "clean_ip(raw.src)",
		"dst_endpoint.port": "raw.dest_port",
		"user.name":         "raw.user",
		"device.hostname":   "raw.Computer",
	}
	for p, e := range want {
		if got[p] != e {
			t.Errorf("%s: got %q, want %q (all: %v)", p, got[p], e, got)
		}
	}
	if _, ok := got["finding_info.analytic.name"]; ok {
		t.Error("already-set paths are not suggested")
	}
	if exprFor("raw", "a.b-c.d") != `get_path(raw, "a.b-c.d")` || exprFor("raw", "a.in") != `get_path(raw, "a.in")` {
		t.Error("paths that are not CEL identifiers go through get_path")
	}
}

func TestSuggestChecksTheValue(t *testing.T) {
	got := map[string]bool{}
	for _, s := range Suggest(map[string]any{"rule": map[string]any{"mail": false}, "host": "10.0.0.5", "computer": 42, "email": "not-an-address"}, nil) {
		got[s.Path] = true
	}
	for _, p := range []string{"user.email_addr", "device.hostname"} {
		if got[p] {
			t.Errorf("%s must not be suggested from a value that cannot be one (got %v)", p, got)
		}
	}
}
