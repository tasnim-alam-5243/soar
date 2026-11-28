package domain

import (
	"fmt"
	"regexp"
)

// IngestSpec is something a connector can feed into SOAR (manifest "ingest", spec 9.3): a
// read action that the collector runs on a schedule with a moving time window. A source with
// adapter "action" names one (config.ingest: "<connector>/<id>") and sets its conditions.
type IngestSpec struct {
	Connector   string         `json:"connector"`             // set by the manifest loader
	ID          string         `json:"id"`                    // unique within the connector
	Title       string         `json:"title"`                 // shown in the console
	Description string         `json:"description,omitempty"` // what one record is
	Action      string         `json:"action"`                // a read action of the connector
	Records     string         `json:"records"`               // dotted path of the record list in the action output
	IDField     string         `json:"id_field,omitempty"`    // a record's stable identity (skips re-reads)
	TimeField   string         `json:"time_field"`            // the record time the cursor follows (epoch s/ms or RFC 3339)
	Window      IngestWindow   `json:"window"`
	Order       IngestOrder    `json:"order"`
	PageSize    int            `json:"page_size,omitempty"`  // records per call (default 100)
	Conditions  []string       `json:"conditions,omitempty"` // action parameters a source may set
	Defaults    map[string]any `json:"defaults,omitempty"`   // condition values used when a source sets none
	Mapping     string         `json:"mapping,omitempty"`    // suggested mapping, name@version
	Schedule    string         `json:"schedule,omitempty"`   // suggested schedule, "every 60s"
}

// IngestWindow names the action parameters the collector fills on every call.
type IngestWindow struct {
	From   string `json:"from"`             // receives the window start
	To     string `json:"to,omitempty"`     // receives the window end (the late-arrival sweep sets it)
	Size   string `json:"size,omitempty"`   // receives the page size
	Format string `json:"format,omitempty"` // how times are passed: epoch_ms (default), epoch_s or rfc3339
}

// IngestOrder holds the parameters that sort the records oldest first (new data) and
// newest first (the late-arrival sweep).
type IngestOrder struct {
	OldestFirst map[string]any `json:"oldest_first,omitempty"`
	NewestFirst map[string]any `json:"newest_first,omitempty"`
}

// Ref is how a source names the spec: "<connector>/<id>".
func (s IngestSpec) Ref() string { return s.Connector + "/" + s.ID }

var ingestIDRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// Check validates the spec against the action it runs: params are the property names of
// the action's params schema (nil skips the parameter checks).
func (s IngestSpec) Check(actionSideEffect string, params map[string]bool) error {
	switch {
	case !ingestIDRe.MatchString(s.ID):
		return fmt.Errorf("ingest id %q: use lowercase letters, digits and _", s.ID)
	case s.Title == "":
		return fmt.Errorf("ingest %s: title is required", s.ID)
	case s.Action == "":
		return fmt.Errorf("ingest %s: action is required", s.ID)
	case actionSideEffect != "read":
		return fmt.Errorf("ingest %s: action %s must be a read action, not %q", s.ID, s.Action, actionSideEffect)
	case s.Records == "" || s.TimeField == "" || s.Window.From == "":
		return fmt.Errorf("ingest %s: records, time_field and window.from are required", s.ID)
	case s.PageSize < 0 || s.PageSize > 1000:
		return fmt.Errorf("ingest %s: page_size must be 1-1000", s.ID)
	}
	switch s.Window.Format {
	case "", "epoch_ms", "epoch_s", "rfc3339":
	default:
		return fmt.Errorf("ingest %s: window.format must be epoch_ms, epoch_s or rfc3339", s.ID)
	}
	if params == nil {
		return nil
	}
	window := map[string]bool{}
	for _, p := range []string{s.Window.From, s.Window.To, s.Window.Size} {
		if p == "" {
			continue
		}
		if !params[p] {
			return fmt.Errorf("ingest %s: window parameter %q is not a parameter of %s", s.ID, p, s.Action)
		}
		window[p] = true
	}
	for _, o := range []map[string]any{s.Order.OldestFirst, s.Order.NewestFirst} {
		for p := range o {
			if !params[p] {
				return fmt.Errorf("ingest %s: order parameter %q is not a parameter of %s", s.ID, p, s.Action)
			}
			window[p] = true
		}
	}
	for _, c := range s.Conditions {
		if !params[c] {
			return fmt.Errorf("ingest %s: condition %q is not a parameter of %s", s.ID, c, s.Action)
		}
		if window[c] {
			return fmt.Errorf("ingest %s: condition %q is set by the collector (window or order)", s.ID, c)
		}
	}
	for d := range s.Defaults {
		if !s.HasCondition(d) {
			return fmt.Errorf("ingest %s: default %q is not one of the conditions", s.ID, d)
		}
	}
	return nil
}

// HasCondition reports whether a source may set parameter p.
func (s IngestSpec) HasCondition(p string) bool {
	for _, c := range s.Conditions {
		if c == p {
			return true
		}
	}
	return false
}
