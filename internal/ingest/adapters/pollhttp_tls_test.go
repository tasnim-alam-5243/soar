package adapters

import (
	"net/http"
	"testing"

	"github.com/yourorg/soar/internal/domain"
)

// A connection turns certificate checks off with verify_tls: false (what the console's
// switch writes) or the older insecure_skip_verify: true; anything else keeps them on.
func TestHTTPPollerVerifyTLS(t *testing.T) {
	src := domain.Source{Name: "pull", Config: domain.JSON{
		"request": map[string]any{"path": "/x"},
		"cursor":  map[string]any{"field": "@timestamp"},
	}}
	for _, c := range []struct {
		cfg      domain.JSON
		insecure bool
	}{
		{domain.JSON{}, false},
		{domain.JSON{"verify_tls": true}, false},
		{domain.JSON{"verify_tls": false}, true},
		{domain.JSON{"verify_tls": "false"}, true},
		{domain.JSON{"verify_tls": " FALSE "}, true},
		{domain.JSON{"verify_tls": "off"}, false}, // fail closed, like the connector SDK
		{domain.JSON{"verify_tls": 0}, false},
		{domain.JSON{"verify_tls": nil}, false},
		{domain.JSON{"insecure_skip_verify": true}, true},
	} {
		c.cfg["base_url"] = "https://indexer.example:9200"
		p, err := NewHTTPPoller(src, domain.Connection{Name: "c", Config: c.cfg}, func(string) (string, error) { return "", nil })
		if err != nil {
			t.Fatalf("%v: %v", c.cfg, err)
		}
		got := p.(*HTTPPoller).client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify
		if got != c.insecure {
			t.Errorf("%v: InsecureSkipVerify = %v, want %v", c.cfg, got, c.insecure)
		}
	}
}
