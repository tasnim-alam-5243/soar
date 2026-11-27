package domain

import (
	"encoding/json"
	"time"
)

// OCSFVersion is the OCSF schema version the export follows.
const OCSFVersion = "1.3.0"

var ocsfSeverity = map[int]string{1: "Informational", 2: "Low", 3: "Medium", 4: "High", 5: "Critical"}

// finding status: our triage status → OCSF Detection Finding status_id and name
var ocsfFindingStatus = map[string]struct {
	id   int
	name string
}{
	"new": {1, "New"}, "acknowledged": {2, "In Progress"}, "in_progress": {2, "In Progress"},
	"closed": {4, "Resolved"},
}

// observable type → OCSF observable type_id
var ocsfObservableType = map[string]struct {
	id   int
	name string
}{
	"host": {1, "Hostname"}, "domain": {1, "Hostname"}, "ip": {2, "IP Address"}, "user": {4, "User Name"},
	"email": {5, "Email Address"}, "url": {6, "URL String"}, "file_path": {7, "File Name"}, "hash": {8, "Hash"},
}

func ms(t time.Time) int64 { return t.UnixMilli() }

func toJSONMap(v any) map[string]any {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil || len(m) == 0 {
		return nil
	}
	return m
}

// OCSFFinding renders an alert as an OCSF Detection Finding (class_uid 2004). The model
// objects are copied as they are (they already use OCSF names); the activity they
// describe becomes the evidence; vendor fields and SOAR state go under unmapped.
func OCSFFinding(a Alert) map[string]any {
	t := a.ReceivedAt
	if a.OccurredAt != nil {
		t = *a.OccurredAt
	}
	f := map[string]any{
		"class_uid": 2004, "class_name": "Detection Finding", "category_uid": 2, "category_name": "Findings",
		"activity_id": 1, "activity_name": "Create", "type_uid": 200401, "type_name": "Detection Finding: Create",
		"severity_id": a.Severity, "severity": ocsfSeverity[a.Severity],
		"time": ms(t), "message": a.Title,
	}
	if st, ok := ocsfFindingStatus[a.Status]; ok {
		f["status_id"], f["status"] = st.id, st.name
	} else {
		f["status_id"], f["status"] = 0, "Unknown"
	}
	meta := toJSONMap(a.Metadata)
	if meta == nil {
		meta = map[string]any{}
	}
	meta["version"] = OCSFVersion
	if _, ok := meta["uid"]; !ok {
		meta["uid"] = a.ID
	}
	if _, ok := meta["product"]; !ok {
		meta["product"] = map[string]any{"name": a.SourceID}
	}
	f["metadata"] = meta

	fi := toJSONMap(a.FindingInfo)
	if fi == nil {
		fi = map[string]any{}
	}
	fi["uid"] = a.ID
	fi["title"] = a.Title
	if a.Description != "" {
		fi["desc"] = a.Description
	}
	if a.ExternalURL != "" {
		fi["src_url"] = a.ExternalURL
	}
	fi["created_time"] = ms(a.ReceivedAt)
	if a.OccurredAt != nil {
		fi["first_seen_time"] = ms(*a.OccurredAt)
	}
	if a.LastSeen != nil {
		fi["last_seen_time"] = ms(*a.LastSeen)
	}
	if a.RawRef != "" {
		fi["related_events"] = []any{map[string]any{"uid": a.RawRef}}
	}
	f["finding_info"] = fi

	evidence := map[string]any{}
	for k, v := range map[string]any{
		"src_endpoint": a.SrcEndpoint, "dst_endpoint": a.DstEndpoint, "actor": a.Actor, "user": a.User,
		"process": a.Process, "file": a.File, "url": a.URL, "email": a.Email, "connection_info": a.ConnectionInfo,
	} {
		if m := toJSONMap(v); m != nil {
			evidence[k] = m
		}
	}
	if act := toJSONMap(a.Activity); act != nil {
		evidence["data"] = map[string]any{"activity": act} // the event class and outcome the evidence comes from
	}
	if len(evidence) > 0 {
		f["evidences"] = []any{evidence}
	}
	if d := toJSONMap(a.Device); d != nil {
		f["device"] = d
	}
	if c := toJSONMap(a.Cloud); c != nil {
		f["cloud"] = c
	}
	if a.RiskScore > 0 {
		f["risk_score"] = a.RiskScore
	}
	if a.RiskLevel != "" {
		f["risk_level"] = a.RiskLevel
	}
	var obs []any
	for _, o := range a.Observables {
		ty, ok := ocsfObservableType[o.Type]
		if !ok {
			ty.id, ty.name = 99, "Other"
		}
		name := o.Name
		if name == "" {
			name = o.Type
		}
		obs = append(obs, map[string]any{"name": name, "type_id": ty.id, "type": ty.name, "value": o.Value})
	}
	if len(obs) > 0 {
		f["observables"] = obs
	}
	if m := a.Mitre; m != nil {
		var attacks []any
		for i, id := range m.TechniqueIDs {
			tech := map[string]any{"uid": id}
			if i < len(m.Techniques) {
				tech["name"] = m.Techniques[i]
			}
			attacks = append(attacks, map[string]any{"technique": tech})
		}
		if len(attacks) > 0 {
			f["attacks"] = attacks
		}
	}
	unmapped := map[string]any{"soar": map[string]any{
		"alert_id": a.ID, "source_id": a.SourceID, "system": a.System, "fingerprint": a.Fingerprint,
		"occurrence_count": a.OccurrenceCount, "verdict": a.Verdict, "case_id": a.CaseID, "tags": a.Tags,
		"original_severity": a.OriginalSeverity, "external_id": a.ExternalID,
	}}
	if len(a.Ext) > 0 {
		unmapped["vendor"] = a.Ext
	}
	if len(a.Fields) > 0 {
		unmapped["fields"] = a.Fields
	}
	f["unmapped"] = unmapped
	return f
}
