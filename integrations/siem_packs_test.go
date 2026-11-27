package integrations

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yourorg/soar/internal/domain"
	"github.com/yourorg/soar/internal/expr"
	"github.com/yourorg/soar/internal/ingest"
	"github.com/yourorg/soar/internal/ingest/pack"
)

// expectation is a fixture's <name>.expect.json: what the mapped alert must contain.
type expectation struct {
	Source      string         `json:"source"` // pack source whose pipeline maps it; default: the pack's webhook source
	Title       string         `json:"title"`
	Severity    int            `json:"severity"`
	Paths       map[string]any `json:"paths"`       // alert paths (model, envelope) → value
	Observables [][3]string    `json:"observables"` // [type, value, role] that must be present
}

// Every SIEM pack maps its fixtures to the expected model, with no mapping warnings, and
// every pack source builds against the stored content modules.
func TestSIEMPacks(t *testing.T) {
	for _, name := range AlertPacks {
		if name == "wazuh" {
			continue // TestWazuhV2Model and the golden files cover it
		}
		t.Run(name, func(t *testing.T) {
			b, err := pack.Load(Packs, name)
			if err != nil {
				t.Fatal(err)
			}
			if len(b.Sources) == 0 || len(b.Mappings) == 0 {
				t.Fatalf("pack: %d sources, %d mappings", len(b.Sources), len(b.Mappings))
			}
			all := packMappings(t, name)
			pipelines := map[string]*ingest.Pipeline{}
			webhook := ""
			for _, src := range b.Sources {
				if src.Enabled {
					t.Errorf("%s: SIEM pack sources ship disabled until configured", src.Name)
				}
				p, err := ingest.BuildPipeline(src, lists{}, ingest.Resolver{
					Mappings: func(n string, v int) (domain.Mapping, error) {
						for _, m := range all {
							if m.Name == n && m.Version == v {
								return m, nil
							}
						}
						return domain.Mapping{}, fmt.Errorf("not in pack")
					},
					Filters: func(n string, v int) (domain.FilterSet, error) { return domain.FilterSet{}, fmt.Errorf("none") },
				})
				if err != nil {
					t.Fatalf("%s: %v", src.Name, err)
				}
				pipelines[src.Name] = p
				if src.Adapter == ingest.PushAdapter {
					if webhook != "" {
						t.Fatalf("pack has two webhook sources (%s, %s): fixtures must name theirs", webhook, src.Name)
					}
					webhook = src.Name
				}
			}
			if webhook == "" && len(b.Sources) == 1 {
				webhook = b.Sources[0].Name
			}
			files, _ := filepath.Glob(filepath.Join(name, "testdata", "*.json"))
			files = filterOut(files, ".expect.json")
			if len(files) == 0 {
				t.Fatal("no fixtures")
			}
			for _, f := range files {
				var rec map[string]any
				b, _ := os.ReadFile(f)
				if err := json.Unmarshal(b, &rec); err != nil {
					t.Fatal(err)
				}
				var want expectation
				eb, err := os.ReadFile(strings.TrimSuffix(f, ".json") + ".expect.json")
				if err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(eb, &want); err != nil {
					t.Fatal(err)
				}
				srcName := want.Source
				if srcName == "" {
					srcName = webhook
				}
				p := pipelines[srcName]
				if p == nil {
					t.Fatalf("%s: no pack source %q", f, srcName)
				}
				out := p.ProcessRecords([]map[string]any{rec})
				if len(out.Events) != 1 {
					t.Fatalf("%s: events=%d failures=%+v", f, len(out.Events), out.Failures)
				}
				a := out.Events[0].Alert
				if res, _ := p.Mapping.Apply(rec); res != nil && len(res.Warnings) > 0 {
					t.Errorf("%s: mapping warnings %v", f, res.Warnings)
				}
				if a.Title != want.Title || a.Severity != want.Severity {
					t.Errorf("%s: title %q severity %d, want %q %d", f, a.Title, a.Severity, want.Title, want.Severity)
				}
				am := alertJSON(t, a)
				for path, w := range want.Paths {
					got := expr.GetPath(am, path)
					gj, _ := json.Marshal(got)
					wj, _ := json.Marshal(w)
					if path == "occurred_at" && a.OccurredAt != nil {
						gj, _ = json.Marshal(a.OccurredAt.UTC().Format("2006-01-02T15:04:05Z"))
					}
					if string(gj) != string(wj) {
						t.Errorf("%s: %s = %s, want %s", filepath.Base(f), path, gj, wj)
					}
				}
				for _, o := range want.Observables {
					if !hasObs(a, o[0], o[1], o[2]) {
						t.Errorf("%s: no observable %v in %+v", filepath.Base(f), o, a.Observables)
					}
				}
				if !reflectDeep(a.Ext, rec) {
					t.Errorf("%s: ext must keep the whole record", filepath.Base(f))
				}
			}
		})
	}
}

func alertJSON(t *testing.T, a domain.Alert) map[string]any {
	t.Helper()
	b, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

func reflectDeep(a, b map[string]any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}
