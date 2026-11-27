package processor

import (
	"strings"
	"testing"
	"time"

	"github.com/yourorg/soar/internal/domain"
)

func TestRawRecordFor(t *testing.T) {
	now := time.Now().UTC()
	raw := domain.JSON{"id": "1", "rule": map[string]any{"level": 5.0}}
	for name, c := range map[string]struct {
		ev       domain.Event
		ok       bool
		body     bool
		parseErr string
	}{
		"raw travels":    {domain.Event{EventID: "evt_1", SourceID: "s", Raw: raw}, true, true, ""},
		"raw is the ext": {domain.Event{EventID: "evt_1", SourceID: "s", RawInExt: true, Alert: domain.Alert{Ext: raw}}, true, true, ""},
		"too large":      {domain.Event{EventID: "evt_1", SourceID: "s", RawTruncated: true}, true, false, "larger than the event limit"},
		"old event":      {domain.Event{EventID: "evt_1", SourceID: "s"}, false, false, ""},
		"huge body":      {domain.Event{EventID: "evt_1", SourceID: "s", Raw: domain.JSON{"x": strings.Repeat("a", MaxRawBody)}}, true, false, "larger than 256 KB"},
	} {
		r, ok := rawRecordFor(c.ev, "alt_1", now)
		if ok != c.ok {
			t.Errorf("%s: ok=%v", name, ok)
			continue
		}
		if !ok {
			continue
		}
		if r.ID != RawRecordID("evt_1") || r.AlertID != "alt_1" || r.EventID != "evt_1" || r.SourceID != "s" {
			t.Errorf("%s: identity %+v", name, r)
		}
		if (r.Body != "") != c.body || (c.parseErr != "" && !strings.Contains(r.ParseError, c.parseErr)) {
			t.Errorf("%s: body %d bytes, parse error %q", name, len(r.Body), r.ParseError)
		}
		if c.body && (r.SHA256 == "" || r.Size != int64(len(r.Body)) || !strings.Contains(r.Body, `"level":5`)) {
			t.Errorf("%s: %+v", name, r)
		}
	}
}
