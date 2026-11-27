package mapping

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strings"

	"github.com/yourorg/soar/internal/domain"
	"github.com/yourorg/soar/internal/expr"
)

// leafKind says how a model path's value is checked and converted.
type leafKind int

const (
	kindString  leafKind = iota
	kindInt              // ports, pids, byte counts, class_uid: numbers or numeric strings
	kindIP               // a valid address; placeholders are dropped
	kindStrList          // a list of strings (a single value becomes a one-element list)
	kindObjList          // a list of objects, set whole (file.hashes)
)

// ModelPath describes one settable path of the normalized model.
type ModelPath struct {
	Path string `json:"path"`
	Type string `json:"type"` // string | integer | ip | list | object_list
}

var (
	modelLeaves = map[string]leafKind{}
	modelPaths  []ModelPath
)

func init() {
	var walk func(t reflect.Type, prefix string)
	walk = func(t reflect.Type, prefix string) {
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if name == "" || name == "-" || name == "fields" {
				continue
			}
			path := prefix + name
			ft := f.Type
			if ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			switch {
			case ft.Kind() == reflect.Struct:
				walk(ft, path+".")
			case ft.Kind() == reflect.Slice && ft.Elem().Kind() == reflect.Struct:
				modelLeaves[path] = kindObjList
			case ft.Kind() == reflect.Slice:
				modelLeaves[path] = kindStrList
			case ft.Kind() == reflect.Int || ft.Kind() == reflect.Int64:
				modelLeaves[path] = kindInt
			case name == "ip":
				modelLeaves[path] = kindIP
			default:
				modelLeaves[path] = kindString
			}
		}
	}
	walk(reflect.TypeOf(domain.Model{}), "")
	names := map[leafKind]string{kindString: "string", kindInt: "integer", kindIP: "ip", kindStrList: "list", kindObjList: "object_list"}
	for p, k := range modelLeaves {
		modelPaths = append(modelPaths, ModelPath{Path: p, Type: names[k]})
	}
	sort.Slice(modelPaths, func(i, j int) bool { return modelPaths[i].Path < modelPaths[j].Path })
}

// ModelPaths lists every path a mapping may set (plus fields.<name> for custom fields).
func ModelPaths() []ModelPath { return append([]ModelPath(nil), modelPaths...) }

var customFieldRe = regexp.MustCompile(`^fields\.[a-z][a-z0-9_]{0,62}$`)

// checkPath reports why path cannot be set, or "" when it can.
func checkPath(path string) string {
	if _, ok := modelLeaves[path]; ok {
		return ""
	}
	if strings.HasPrefix(path, "fields.") {
		if customFieldRe.MatchString(path) {
			return ""
		}
		return "custom field names are fields.<name>: lower case letters, digits and _, starting with a letter"
	}
	if best := closestPath(path); best != "" {
		return fmt.Sprintf("not a model path (did you mean %s?)", best)
	}
	return "not a model path (see GET /mappings/model)"
}

// isPlaceholder says a vendor wrote "nothing" in its own way.
func isPlaceholder(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "-", "n/a", "na", "null", "none", "unknown", "::1", "0.0.0.0", "127.0.0.1", "localhost":
		return true
	}
	return false
}

func hashAlgorithm(v string) string {
	switch len(v) {
	case 32:
		return "MD5"
	case 40:
		return "SHA-1"
	case 64:
		return "SHA-256"
	case 128:
		return "SHA-512"
	}
	return "Unknown"
}

// buildModel turns path → value pairs into the model, checking and converting each value.
// A value that does not fit its path is dropped and explained in the warnings.
func buildModel(vals map[string]any) (domain.Model, []string) {
	var warnings []string
	tree := map[string]any{}
	put := func(path string, v any) {
		parts := strings.Split(path, ".")
		m := tree
		for _, p := range parts[:len(parts)-1] {
			next, ok := m[p].(map[string]any)
			if !ok {
				next = map[string]any{}
				m[p] = next
			}
			m = next
		}
		m[parts[len(parts)-1]] = v
	}
	paths := make([]string, 0, len(vals))
	for p := range vals {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, path := range paths {
		v := vals[path]
		if strings.HasPrefix(path, "fields.") {
			put(path, v)
			continue
		}
		switch modelLeaves[path] {
		case kindString:
			if s := strings.TrimSpace(expr.Text(v)); s != "" && s != "-" { // "-" is how Windows writes "nothing"
				put(path, s)
			}
		case kindInt:
			n, ok := expr.ToInt(v)
			if !ok {
				if !isPlaceholder(expr.Text(v)) {
					warnings = append(warnings, fmt.Sprintf("%s: %q is not a whole number", path, expr.Text(v)))
				}
				continue
			}
			put(path, n)
		case kindIP:
			s := expr.Text(v)
			ip := expr.CleanIP(s)
			if ip == "" {
				if !isPlaceholder(s) {
					warnings = append(warnings, fmt.Sprintf("%s: %q is not an IP address", path, s))
				}
				continue
			}
			put(path, ip)
		case kindStrList:
			if l := strList(v); len(l) > 0 {
				put(path, l)
			}
		case kindObjList:
			var out []any
			items, ok := v.([]any)
			if !ok {
				items = []any{v}
			}
			for _, it := range items {
				switch t := it.(type) {
				case map[string]any:
					out = append(out, t)
				case nil:
				default: // a bare hash value: guess the algorithm from its length
					if s := strings.TrimSpace(expr.Text(t)); s != "" && !expr.IsEmptyHash(s) {
						out = append(out, map[string]any{"algorithm": hashAlgorithm(s), "value": s})
					}
				}
			}
			if len(out) > 0 {
				put(path, out)
			}
		}
	}
	var m domain.Model
	b, err := json.Marshal(tree)
	if err == nil {
		err = json.Unmarshal(b, &m)
	}
	if err != nil {
		return domain.Model{}, append(warnings, "model: "+err.Error())
	}
	if a := m.Activity; a != nil {
		if a.ClassUID != 0 || a.ClassName != "" {
			if c, ok := domain.LookupOCSFClass(a.ClassUID, a.ClassName); ok {
				a.ClassUID, a.ClassName, a.CategoryUID, a.CategoryName = c.UID, c.Name, c.CategoryUID, c.CategoryName
			} else {
				warnings = append(warnings, fmt.Sprintf("activity: unknown OCSF class (class_uid %d, class_name %q)", a.ClassUID, a.ClassName))
				a.ClassUID, a.ClassName, a.CategoryUID, a.CategoryName = 0, "", 0, ""
			}
		}
		if a.Status != "" {
			if s, ok := domain.CanonicalStatus(a.Status); ok {
				a.Status, a.StatusID = s, domain.OCSFStatusIDs[s]
			} else {
				warnings = append(warnings, fmt.Sprintf("activity.status: %q is not Success, Failure, Unknown or Other", a.Status))
				a.Status, a.StatusID = "", 0
			}
		}
		if *a == (domain.Activity{}) {
			m.Activity = nil
		}
	}
	return m, warnings
}
