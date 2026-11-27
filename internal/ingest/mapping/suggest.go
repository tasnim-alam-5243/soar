package mapping

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/yourorg/soar/internal/expr"
)

// synonyms maps vendor field names (lower case, letters and digits only) to model paths.
// The names come from the field models SIEMs use: CEF, Splunk CIM, Sentinel ASIM, Google
// UDM, Elastic ECS, QRadar, FortiSIEM, Windows events, Wazuh decoders.
var synonyms = func() map[string]string {
	groups := map[string][]string{
		"src_endpoint.ip": {"srcip", "src", "sourceip", "sourceaddress", "srcipaddr", "srcaddr", "ipaddress", "clientip",
			"cip", "sourceipaddress", "remoteip", "remoteaddr", "sip", "saddr", "principalip", "callerip", "callermachine",
			"attackerip", "originatingip", "ipaddr", "clientaddress"},
		"src_endpoint.port":     {"srcport", "sourceport", "sport", "spt", "ipport", "clientport", "principalport"},
		"src_endpoint.hostname": {"srchost", "sourcehostname", "workstationname", "srchostname", "clienthostname", "shost", "workstation", "principalhostname", "srcdvc"},
		"src_endpoint.mac":      {"srcmac", "sourcemac", "smac", "principalmac"},
		"dst_endpoint.ip": {"dstip", "dest", "destip", "destinationip", "destinationaddress", "dstipaddr", "dstaddr", "dip",
			"daddr", "serverip", "targetip", "destipaddr", "dstipaddress"},
		"dst_endpoint.port":     {"dstport", "destport", "destinationport", "dport", "dpt", "targetport"},
		"dst_endpoint.hostname": {"dsthost", "desthost", "destinationhostname", "dhost", "dsthostname", "targethostname", "queryname", "query"},
		"user.name": {"user", "username", "dstuser", "destuser", "targetusername", "targetuser", "account", "accountname",
			"duser", "targetaccount", "upn", "userprincipalname", "loginname", "logonname"},
		"user.domain":     {"targetdomainname", "userdomain", "dstuserdomain", "domainname"},
		"user.email_addr": {"useremail", "email", "emailaddress", "mail"},
		"actor.user.name": {"srcuser", "sourceuser", "suser", "subjectusername", "actor", "initiatinguser", "principaluser",
			"principalusername", "callerusername", "caller", "initiatedby"},
		"device.hostname": {"host", "hostname", "computer", "computername", "devicename", "dvchost", "agentname",
			"devicehostname", "endpoint", "assetname", "observerhostname", "reportinghost"},
		"device.ip":                   {"agentip", "deviceip", "dvc", "dvcip", "hostip", "observerip", "reporterip", "reportingip", "deviceaddress"},
		"device.uid":                  {"agentid", "deviceid", "sensorid", "assetid", "dvcid"},
		"device.os.name":              {"os", "osname", "platform", "osplatform"},
		"process.name":                {"processname", "image", "process", "exe", "newprocessname", "processpath", "executable"},
		"process.cmd_line":            {"commandline", "cmdline", "processcommandline", "command"},
		"process.pid":                 {"pid", "processid", "newprocessid"},
		"process.parent_process.name": {"parentprocessname", "parentimage", "parentprocess", "initiatingprocessparentfilename"},
		"file.path":                   {"filepath", "path", "targetfilename", "syscheckpath", "fullpath", "filefullpath"},
		"file.name":                   {"filename", "file", "fname"},
		"file.hashes": {"sha256", "filehashsha256", "md5", "sha1", "filehash", "hash", "sha256after", "md5after",
			"sha1after", "hashes"},
		"url.url_string":                {"url", "requesturl", "uri", "fullurl", "requesturi", "urloriginal"},
		"url.hostname":                  {"urlhost", "urldomain", "httphost"},
		"email.from":                    {"sender", "from", "mailfrom", "senderaddress", "senderfromaddress", "suser_mail"},
		"email.to":                      {"recipient", "to", "rcptto", "recipientaddress", "recipientemailaddress"},
		"email.subject":                 {"subject", "emailsubject", "mailsubject"},
		"email.uid":                     {"messageid", "internetmessageid", "networkmessageid"},
		"finding_info.analytic.uid":     {"ruleid", "signatureid", "sigid", "analyticid", "detectionid", "ruleuid", "eventtypeid", "qid"},
		"finding_info.analytic.name":    {"rulename", "signature", "rule", "alertname", "detectionname", "searchname", "ruledescription", "analyticname", "ruletitle"},
		"metadata.event_code":           {"eventid", "eventcode", "eventidentifier"},
		"connection_info.protocol_name": {"protocol", "proto", "transport", "ipprotocol"},
		"connection_info.direction":     {"direction", "networkdirection"},
		"traffic.bytes_in":              {"bytesin", "rcvdbyte", "receivedbytes", "inbytes", "bytesreceived"},
		"traffic.bytes_out":             {"bytesout", "sentbyte", "sentbytes", "outbytes", "bytessent"},
		"risk_score":                    {"riskscore", "risk", "riskscorevalue", "score"},
		"risk_level":                    {"risklevel", "riskseverity"},
		"cloud.region":                  {"region", "awsregion", "cloudregion"},
		"cloud.account.uid":             {"accountid", "awsaccountid", "subscriptionid", "tenantid", "cloudaccountid"},
		"cloud.provider":                {"cloudprovider", "provider"},
		"activity.status":               {"outcome", "result", "eventoutcome", "status_result"},
	}
	m := map[string]string{}
	for path, names := range groups {
		for _, n := range names {
			m[normKey(n)] = path
		}
	}
	return m
}()

var nonAlnum = regexp.MustCompile(`[^a-z0-9]`)

func normKey(k string) string { return nonAlnum.ReplaceAllString(strings.ToLower(k), "") }

// synonymFor names the model path a vendor field most likely means. It tries the field's
// own name, then the last two path segments joined ("source.ip" → sourceip).
func synonymFor(path string) (string, bool) {
	segs := strings.Split(path, ".")
	last := segs[len(segs)-1]
	if p, ok := synonyms[normKey(last)]; ok {
		return p, true
	}
	if len(segs) >= 2 {
		if p, ok := synonyms[normKey(segs[len(segs)-2]+last)]; ok {
			return p, true
		}
	}
	return "", false
}

func levenshtein(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}

// closestPath suggests the model path a mistyped or vendor-style path meant.
func closestPath(path string) string {
	best, bestD := "", 1<<30
	for p := range modelLeaves {
		if d := levenshtein(p, path); d < bestD {
			best, bestD = p, d
		}
	}
	if bestD <= 3 {
		return best
	}
	if p, ok := synonymFor(path); ok {
		return p
	}
	return ""
}

// Suggestion proposes one set line for a sample field.
type Suggestion struct {
	Path   string `json:"path"`   // model path
	Expr   string `json:"expr"`   // CEL expression reading the sample field
	Field  string `json:"field"`  // the sample field path
	Sample string `json:"sample"` // its value (shortened)
	Reason string `json:"reason"`
}

var identRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// exprFor builds the CEL that reads a dotted path from root (raw or src).
func exprFor(root, path string) string {
	for _, seg := range strings.Split(path, ".") {
		if !identRe.MatchString(seg) || seg == "in" || seg == "null" || seg == "true" || seg == "false" {
			return fmt.Sprintf("get_path(%s, %q)", root, path)
		}
	}
	return root + "." + path
}

// Suggest proposes set lines for a sample record by matching field names against the
// synonym table and checking that the values fit (an address for *.ip, a number for
// ports). Paths in already are skipped; the first field found for a path wins.
func Suggest(sample map[string]any, already map[string]bool) []Suggestion {
	var leaves []struct {
		path string
		val  any
	}
	var walk func(prefix string, v any, depth int)
	walk = func(prefix string, v any, depth int) {
		if depth > 8 {
			return
		}
		switch t := v.(type) {
		case map[string]any:
			for _, k := range expr.SortedKeys(t) {
				p := k
				if prefix != "" {
					p = prefix + "." + k
				}
				walk(p, t[k], depth+1)
			}
		case []any:
			if len(t) > 0 {
				if _, isMap := t[0].(map[string]any); !isMap {
					leaves = append(leaves, struct {
						path string
						val  any
					}{prefix, t})
				}
			}
		default:
			leaves = append(leaves, struct {
				path string
				val  any
			}{prefix, v})
		}
	}
	walk("", sample, 0)
	sort.SliceStable(leaves, func(i, j int) bool { // shallower fields first: they are usually the summary
		return strings.Count(leaves[i].path, ".") < strings.Count(leaves[j].path, ".")
	})
	taken := map[string]bool{}
	for p := range already {
		taken[p] = true
	}
	var out []Suggestion
	for _, l := range leaves {
		target, ok := synonymFor(l.path)
		if !ok || taken[target] {
			continue
		}
		text := expr.Text(l.val)
		if isPlaceholder(text) || !valueFits(target, l.val, text) {
			continue
		}
		e := exprFor("raw", l.path)
		reason := "field name"
		switch modelLeaves[target] {
		case kindIP:
			if expr.CleanIP(text) == "" {
				continue
			}
			e = "clean_ip(" + e + ")"
			reason = "field name and an IP address value"
		case kindInt:
			if _, ok := expr.ToInt(l.val); !ok {
				continue
			}
			reason = "field name and a number value"
		}
		if len(text) > 80 {
			text = text[:77] + "..."
		}
		taken[target] = true
		out = append(out, Suggestion{Path: target, Expr: e, Field: l.path, Sample: text, Reason: reason})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// valueFits rejects a name match whose value cannot be what the path means: a boolean is
// never a name or an address, an e-mail path needs an address with @, a host name is not
// a number or an IP address.
func valueFits(target string, v any, text string) bool {
	if _, isBool := v.(bool); isBool && modelLeaves[target] != kindInt {
		return false
	}
	switch {
	case strings.HasSuffix(target, "email_addr"), target == "email.from", target == "email.to":
		return strings.Contains(text, "@")
	case strings.HasSuffix(target, "hostname"), strings.HasSuffix(target, ".name") && strings.HasPrefix(target, "device"):
		_, numeric := expr.ToInt(v)
		return !numeric && expr.CleanIP(text) == ""
	}
	return true
}
