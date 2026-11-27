package processor

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/yourorg/soar/internal/domain"
)

// MaxRawBody is the largest record body stored inline in the raw index.
const MaxRawBody = 256 << 10

// RawRecordID is the id of the raw record an event produces.
func RawRecordID(eventID string) string { return domain.DeterministicID("raw", eventID) }

// rawRecordFor builds the raw record of an event: the parsed vendor record it carried, or
// its alert's ext when the mapping copied the whole record there (the event then carries
// only that fact, not the record twice).
func rawRecordFor(ev domain.Event, alertID string, now time.Time) (domain.RawRecord, bool) {
	var rec map[string]any
	switch {
	case ev.Raw != nil:
		rec = ev.Raw
	case ev.RawInExt && ev.Alert.Ext != nil:
		rec = ev.Alert.Ext
	case !ev.RawTruncated:
		return domain.RawRecord{}, false // an event from before raw retention, or a test
	}
	r := domain.RawRecord{
		Meta:     domain.Meta{ID: RawRecordID(ev.EventID), CreatedAt: now, UpdatedAt: now, SchemaVersion: domain.SchemaVersion},
		SourceID: ev.SourceID, Transport: "event", ReceivedAt: ev.ReceivedAt, AlertID: alertID, EventID: ev.EventID,
	}
	if rec == nil {
		r.ParseError = "record larger than the event limit; not kept"
		return r, true
	}
	b, err := json.Marshal(rec)
	if err != nil {
		r.ParseError = "record could not be encoded: " + err.Error()
		return r, true
	}
	sum := sha256.Sum256(b)
	r.Size, r.SHA256 = int64(len(b)), hex.EncodeToString(sum[:])
	if len(b) <= MaxRawBody {
		r.Body = string(b)
	} else {
		r.ParseError = "record larger than 256 KB: size and hash kept, body not stored"
	}
	return r, true
}
