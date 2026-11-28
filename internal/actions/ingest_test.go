package actions

import (
	"strings"
	"testing"
	"testing/fstest"
)

const ingestManifest = `
name: demo
title: Demo
defaults: { class: python }
actions:
  - id: demo.items.list
    title: List items
    description: List items
    side_effect: read
    risk: low
    entrypoint: "actions/demo.py:items"
    params_schema:
      type: object
      additionalProperties: false
      properties: { since: {}, until: {}, limit: {}, sort: {}, kind: {} }
  - id: demo.item.delete
    title: Delete item
    description: Delete item
    side_effect: destructive
    risk: high
    entrypoint: "actions/demo.py:delete"
    params_schema: { type: object, properties: { id: {} } }
ingest:
  - id: items
    title: Items
    action: %ACTION%
    records: items
    id_field: id
    time_field: updated
    window: { from: since, to: until, size: limit }
    order: { oldest_first: { sort: asc }, newest_first: { sort: desc } }
    conditions: [%COND%]
    defaults: { kind: alert }
`

func loadIngest(action, cond string) ([]Package, error) {
	m := strings.NewReplacer("%ACTION%", action, "%COND%", cond).Replace(ingestManifest)
	return LoadPackages(fstest.MapFS{"demo/manifest.yaml": {Data: []byte(m)}}, ".")
}

func TestIngestSpecsAreCheckedAgainstTheirAction(t *testing.T) {
	pkgs, err := loadIngest("demo.items.list", "kind")
	if err != nil {
		t.Fatal(err)
	}
	s := pkgs[0].Ingest[0]
	if s.Connector != "demo" || s.Ref() != "demo/items" {
		t.Fatalf("spec %+v", s)
	}
	r := NewRegistry()
	if err := RegisterPackages(r, pkgs, nil); err != nil {
		t.Fatal(err)
	}
	if got, ok := r.IngestSpec("demo/items"); !ok || got.Action != "demo.items.list" {
		t.Fatalf("registry lookup: %+v %v", got, ok)
	}
	if _, ok := r.IngestSpec("demo/other"); ok {
		t.Fatal("an unknown spec must not be found")
	}
	if c, _ := r.Connector("demo"); len(c.Ingest) != 1 {
		t.Fatalf("GET /connectors must list the spec: %+v", c)
	}
	for _, tc := range []struct{ action, cond, want string }{
		{"demo.missing", "kind", "is not an action of demo"},
		{"demo.item.delete", "kind", "must be a read action"},
		{"demo.items.list", "colour", `condition "colour" is not a parameter`},
		{"demo.items.list", "since", "is set by the collector"},
	} {
		if _, err := loadIngest(tc.action, tc.cond); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("action %s condition %s: got %v, want %q", tc.action, tc.cond, err, tc.want)
		}
	}
}
