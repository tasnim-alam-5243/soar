package domain

import (
	"net/netip"
	"strings"
	"time"
)

// The normalized alert model: a profile of OCSF Detection Finding, cut down to what
// playbooks use (SOAR_TECHNICAL_SPEC.md §9.6, §9.7). JSON names are OCSF's, so an OCSF
// export is close to a copy and OCSF sources map almost one to one.

// Activity describes the OCSF event the finding is about (an authentication, a network
// connection, a process start). It is an object of its own because alert.status is the
// triage status, which matches OCSF's finding status.
type Activity struct {
	ClassUID     int    `json:"class_uid,omitempty"`
	ClassName    string `json:"class_name,omitempty"`
	CategoryUID  int    `json:"category_uid,omitempty"`
	CategoryName string `json:"category_name,omitempty"`
	ActivityName string `json:"activity_name,omitempty"`
	Status       string `json:"status,omitempty"` // Success | Failure | Unknown | Other
	StatusID     int    `json:"status_id,omitempty"`
	StatusCode   string `json:"status_code,omitempty"`
	StatusDetail string `json:"status_detail,omitempty"`
	LogonType    string `json:"logon_type,omitempty"` // Authentication: Interactive, Network, RemoteInteractive, ...
}

type OCSFProduct struct {
	Name       string `json:"name,omitempty"`
	VendorName string `json:"vendor_name,omitempty"`
	Version    string `json:"version,omitempty"`
}

type OCSFMetadata struct {
	Product      *OCSFProduct `json:"product,omitempty"`
	EventCode    string       `json:"event_code,omitempty"`
	LogName      string       `json:"log_name,omitempty"`
	UID          string       `json:"uid,omitempty"`
	OriginalTime string       `json:"original_time,omitempty"`
}

type OCSFAnalytic struct {
	UID  string `json:"uid,omitempty"`
	Name string `json:"name,omitempty"`
	Type string `json:"type,omitempty"`
}

type OCSFFindingInfo struct {
	UID      string        `json:"uid,omitempty"`
	Title    string        `json:"title,omitempty"`
	Desc     string        `json:"desc,omitempty"`
	Types    []string      `json:"types,omitempty"`
	Analytic *OCSFAnalytic `json:"analytic,omitempty"`
	SrcURL   string        `json:"src_url,omitempty"`
}

type OCSFLocation struct {
	Country string `json:"country,omitempty"`
	Region  string `json:"region,omitempty"`
	City    string `json:"city,omitempty"`
}

// OCSFEndpoint is OCSF's Network Endpoint (src_endpoint, dst_endpoint).
type OCSFEndpoint struct {
	IP       string        `json:"ip,omitempty"`
	Port     int           `json:"port,omitempty"`
	Hostname string        `json:"hostname,omitempty"`
	MAC      string        `json:"mac,omitempty"`
	Domain   string        `json:"domain,omitempty"`
	Name     string        `json:"name,omitempty"`
	UID      string        `json:"uid,omitempty"`
	Location *OCSFLocation `json:"location,omitempty"`
}

type OCSFUser struct {
	Name      string `json:"name,omitempty"`
	UID       string `json:"uid,omitempty"`
	Domain    string `json:"domain,omitempty"`
	EmailAddr string `json:"email_addr,omitempty"`
	Type      string `json:"type,omitempty"`
}

type OCSFHash struct {
	Algorithm string `json:"algorithm,omitempty"` // MD5 | SHA-1 | SHA-256 | SHA-512 | ...
	Value     string `json:"value,omitempty"`
}

type OCSFFile struct {
	Name   string     `json:"name,omitempty"`
	Path   string     `json:"path,omitempty"`
	Size   int64      `json:"size,omitempty"`
	Hashes []OCSFHash `json:"hashes,omitempty"`
}

type OCSFParentProcess struct {
	Name    string    `json:"name,omitempty"`
	PID     int       `json:"pid,omitempty"`
	CmdLine string    `json:"cmd_line,omitempty"`
	File    *OCSFFile `json:"file,omitempty"`
}

type OCSFProcess struct {
	Name          string             `json:"name,omitempty"`
	PID           int                `json:"pid,omitempty"`
	CmdLine       string             `json:"cmd_line,omitempty"`
	File          *OCSFFile          `json:"file,omitempty"`
	User          *OCSFUser          `json:"user,omitempty"`
	ParentProcess *OCSFParentProcess `json:"parent_process,omitempty"`
}

type OCSFSession struct {
	UID string `json:"uid,omitempty"`
}

type OCSFActor struct {
	User    *OCSFUser    `json:"user,omitempty"`
	Process *OCSFProcess `json:"process,omitempty"`
	Session *OCSFSession `json:"session,omitempty"`
}

type OCSFOS struct {
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
}

// OCSFDevice is the host that reported the activity (a Wazuh agent, an EDR sensor).
type OCSFDevice struct {
	Hostname string  `json:"hostname,omitempty"`
	IP       string  `json:"ip,omitempty"`
	UID      string  `json:"uid,omitempty"`
	Name     string  `json:"name,omitempty"`
	OS       *OCSFOS `json:"os,omitempty"`
	Type     string  `json:"type,omitempty"`
}

type OCSFURL struct {
	URLString string `json:"url_string,omitempty"`
	Hostname  string `json:"hostname,omitempty"`
	Path      string `json:"path,omitempty"`
	Scheme    string `json:"scheme,omitempty"`
	Port      int    `json:"port,omitempty"`
}

type OCSFEmail struct {
	From    string   `json:"from,omitempty"`
	To      []string `json:"to,omitempty"`
	Cc      []string `json:"cc,omitempty"`
	Subject string   `json:"subject,omitempty"`
	UID     string   `json:"uid,omitempty"`
}

type OCSFConnectionInfo struct {
	ProtocolName string `json:"protocol_name,omitempty"`
	Direction    string `json:"direction,omitempty"` // Inbound | Outbound | Lateral | Unknown
}

type OCSFTraffic struct {
	BytesIn    int64 `json:"bytes_in,omitempty"`
	BytesOut   int64 `json:"bytes_out,omitempty"`
	PacketsIn  int64 `json:"packets_in,omitempty"`
	PacketsOut int64 `json:"packets_out,omitempty"`
}

type OCSFAccount struct {
	UID  string `json:"uid,omitempty"`
	Name string `json:"name,omitempty"`
}

type OCSFCloud struct {
	Provider string       `json:"provider,omitempty"`
	Region   string       `json:"region,omitempty"`
	Account  *OCSFAccount `json:"account,omitempty"`
}

// Model is the normalized part of an alert. Alert embeds it, so its fields appear at the
// top level of the alert document (alert.src_endpoint.ip).
type Model struct {
	Activity       *Activity           `json:"activity,omitempty"`
	Metadata       *OCSFMetadata       `json:"metadata,omitempty"`
	FindingInfo    *OCSFFindingInfo    `json:"finding_info,omitempty"`
	SrcEndpoint    *OCSFEndpoint       `json:"src_endpoint,omitempty"`
	DstEndpoint    *OCSFEndpoint       `json:"dst_endpoint,omitempty"`
	Actor          *OCSFActor          `json:"actor,omitempty"`
	User           *OCSFUser           `json:"user,omitempty"`
	Device         *OCSFDevice         `json:"device,omitempty"`
	Process        *OCSFProcess        `json:"process,omitempty"`
	File           *OCSFFile           `json:"file,omitempty"`
	URL            *OCSFURL            `json:"url,omitempty"`
	Email          *OCSFEmail          `json:"email,omitempty"`
	ConnectionInfo *OCSFConnectionInfo `json:"connection_info,omitempty"`
	Traffic        *OCSFTraffic        `json:"traffic,omitempty"`
	Cloud          *OCSFCloud          `json:"cloud,omitempty"`
	RiskScore      int                 `json:"risk_score,omitempty"` // 0-100
	RiskLevel      string              `json:"risk_level,omitempty"`
	Fields         JSON                `json:"fields,omitempty"` // registered custom fields
}

// OCSFClass is one entry of the built-in OCSF class table.
type OCSFClass struct {
	UID          int
	Name         string
	CategoryUID  int
	CategoryName string
}

var ocsfCategories = map[int]string{
	1: "System Activity", 2: "Findings", 3: "Identity & Access Management", 4: "Network Activity",
	5: "Discovery", 6: "Application Activity",
}

// OCSFClasses lists the OCSF event classes a mapping may name (class_uid or class_name).
var OCSFClasses = func() []OCSFClass {
	raw := []struct {
		uid  int
		name string
	}{
		{1001, "File System Activity"}, {1002, "Kernel Extension Activity"}, {1003, "Kernel Activity"},
		{1004, "Memory Activity"}, {1005, "Module Activity"}, {1006, "Scheduled Job Activity"},
		{1007, "Process Activity"},
		{2002, "Vulnerability Finding"}, {2003, "Compliance Finding"}, {2004, "Detection Finding"},
		{2005, "Incident Finding"}, {2006, "Data Security Finding"},
		{3001, "Account Change"}, {3002, "Authentication"}, {3003, "Authorize Session"},
		{3004, "Entity Management"}, {3005, "User Access Management"}, {3006, "Group Management"},
		{4001, "Network Activity"}, {4002, "HTTP Activity"}, {4003, "DNS Activity"}, {4004, "DHCP Activity"},
		{4005, "RDP Activity"}, {4006, "SMB Activity"}, {4007, "SSH Activity"}, {4008, "FTP Activity"},
		{4009, "Email Activity"}, {4010, "Network File Activity"}, {4011, "Email File Activity"},
		{4012, "Email URL Activity"},
		{5001, "Device Inventory Info"}, {5003, "User Inventory Info"},
		{6001, "Web Resources Activity"}, {6002, "Application Lifecycle"}, {6003, "API Activity"},
		{6004, "Web Resource Access Activity"}, {6005, "Datastore Activity"}, {6006, "File Hosting Activity"},
	}
	out := make([]OCSFClass, 0, len(raw))
	for _, r := range raw {
		out = append(out, OCSFClass{UID: r.uid, Name: r.name, CategoryUID: r.uid / 1000, CategoryName: ocsfCategories[r.uid/1000]})
	}
	return out
}()

// LookupOCSFClass finds a class by uid, or by name (case and spacing ignored) when uid is 0.
func LookupOCSFClass(uid int, name string) (OCSFClass, bool) {
	norm := func(s string) string { return strings.ToLower(strings.Join(strings.Fields(s), " ")) }
	for _, c := range OCSFClasses {
		if (uid != 0 && c.UID == uid) || (uid == 0 && name != "" && norm(c.Name) == norm(name)) {
			return c, true
		}
	}
	return OCSFClass{}, false
}

// OCSFStatusIDs maps the activity status names to OCSF status_id.
var OCSFStatusIDs = map[string]int{"Unknown": 0, "Success": 1, "Failure": 2, "Other": 99}

// CanonicalStatus returns the OCSF spelling of an activity status ("failure" → "Failure").
func CanonicalStatus(s string) (string, bool) {
	for k := range OCSFStatusIDs {
		if strings.EqualFold(strings.TrimSpace(s), k) {
			return k, true
		}
	}
	return "", false
}

// DeriveObservables lists the observables the model implies, each with the model path it
// came from (OCSF's observable "name"). Values that are not usable (an invalid IP) are
// skipped; duplicates are the caller's concern.
func (m *Model) DeriveObservables() []Observable {
	var out []Observable
	add := func(typ, role, name, value string) {
		value = strings.TrimSpace(value)
		if value == "" {
			return
		}
		if typ == "ip" {
			if _, err := netip.ParseAddr(value); err != nil {
				return
			}
		}
		out = append(out, Observable{Type: typ, Value: value, Role: role, Name: name})
	}
	endpoint := func(e *OCSFEndpoint, role, prefix string) {
		if e != nil {
			add("ip", role, prefix+".ip", e.IP)
			add("host", role, prefix+".hostname", e.Hostname)
			add("domain", role, prefix+".domain", e.Domain)
		}
	}
	hashes := func(f *OCSFFile, prefix string) {
		if f == nil {
			return
		}
		for _, h := range f.Hashes {
			add("hash", "", prefix+".hashes", h.Value)
		}
		add("file_path", "", prefix+".path", f.Path)
	}
	endpoint(m.SrcEndpoint, "source", "src_endpoint")
	endpoint(m.DstEndpoint, "target", "dst_endpoint")
	if d := m.Device; d != nil {
		add("ip", "device", "device.ip", d.IP)
		add("host", "device", "device.hostname", d.Hostname)
	}
	if a := m.Actor; a != nil {
		if a.User != nil {
			add("user", "source", "actor.user.name", a.User.Name)
			add("email", "source", "actor.user.email_addr", a.User.EmailAddr)
		}
		if a.Process != nil {
			hashes(a.Process.File, "actor.process.file")
		}
	}
	if u := m.User; u != nil {
		add("user", "target", "user.name", u.Name)
		add("email", "target", "user.email_addr", u.EmailAddr)
	}
	if p := m.Process; p != nil {
		hashes(p.File, "process.file")
		if p.ParentProcess != nil {
			hashes(p.ParentProcess.File, "process.parent_process.file")
		}
	}
	hashes(m.File, "file")
	if u := m.URL; u != nil {
		add("url", "", "url.url_string", u.URLString)
		add("domain", "", "url.hostname", u.Hostname)
	}
	if e := m.Email; e != nil {
		add("email", "source", "email.from", e.From)
		for _, t := range e.To {
			add("email", "target", "email.to", t)
		}
		for _, t := range e.Cc {
			add("email", "target", "email.cc", t)
		}
	}
	return out
}

// CustomField is a tenant-defined alert field (alert.fields.<name>) that mappings may set.
type CustomField struct {
	Meta
	Name        string `json:"name"`
	Type        string `json:"type"` // string | number | bool | list | ip
	Label       string `json:"label,omitempty"`
	Description string `json:"description,omitempty"`
	CreatedBy   string `json:"created_by,omitempty"`
}

// CustomFieldTypes are the types a custom field may have.
var CustomFieldTypes = []string{"string", "number", "bool", "list", "ip"}

// FieldStat is one field-catalog entry: a raw field path seen in a source's records.
type FieldStat struct {
	Meta
	SourceID string           `json:"source_id"`
	Path     string           `json:"path"` // dotted, lower case; list elements as []
	Types    map[string]int64 `json:"types,omitempty"`
	Samples  []string         `json:"samples,omitempty"` // up to 5 short distinct values
	Count    int64            `json:"count"`
	LastSeen time.Time        `json:"last_seen"`
	Mapped   bool             `json:"mapped"` // the source's mapping reads this path
	Gap      bool             `json:"gap"`    // holds indicators the alert did not get
	GapCount int64            `json:"gap_count,omitempty"`
	GapType  string           `json:"gap_type,omitempty"` // ip | hash | email | url
	Mapping  string           `json:"mapping,omitempty"`  // name@version the flags refer to
}

// Coverage counts, per source, how many alerts carried each key model path.
type Coverage struct {
	Meta
	SourceID string           `json:"source_id"`
	Mapping  string           `json:"mapping,omitempty"`
	Alerts   int64            `json:"alerts"`
	Paths    map[string]int64 `json:"paths,omitempty"`
	Since    time.Time        `json:"since"`
}
