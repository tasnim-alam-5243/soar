package mapping

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/yourorg/soar/internal/domain"
	"github.com/yourorg/soar/internal/expr"
)

// MaxIncludeDepth bounds nested content modules.
const MaxIncludeDepth = 4

var knownKeys = map[string]map[string]bool{
	"alert": set("kind", "fields", "observables", "mitre", "dedup_key", "ext",
		"classify", "set", "rules", "include", "tables", "extract", "ignore"),
	"content":  set("kind", "set", "rules", "include", "tables", "keys", "observables"),
	"outbound": set("kind", "render", "tables"),
}

func set(keys ...string) map[string]bool {
	m := map[string]bool{}
	for _, k := range keys {
		m[k] = true
	}
	return m
}

var familyRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

type setRule struct {
	path string
	prog *expr.Program
}

type condRule struct {
	when *expr.Program
	sets []setRule
}

type classRule struct {
	when   *expr.Program
	family string
}

type include struct {
	ref      string
	name     string
	ver      int
	at, when *expr.Program
	mod      *Compiled
}

// renderNode is a compiled outbound template: a CEL program, a map or a list of nodes,
// or a literal (numbers, booleans).
type renderNode struct {
	prog *expr.Program
	m    map[string]*renderNode
	l    []*renderNode
	lit  any
}

type v2 struct {
	eng             *expr.Engine
	classify        []classRule
	sets            []setRule
	rules           []condRule
	includes        []include
	tables          map[string]any
	extract         []*expr.Program
	ignore          []string
	keysInsensitive bool
	render          *renderNode
	isResolved      bool
}

func (c *Compiled) compileV2(def map[string]any, comp func(string, any) *expr.Program) []string {
	var problems []string
	compSets := func(path string, raw any) []setRule {
		m, ok := raw.(map[string]any)
		if !ok {
			problems = append(problems, path+": must be a map of model path to CEL expression")
			return nil
		}
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var out []setRule
		for _, k := range keys {
			if why := checkPath(k); why != "" {
				problems = append(problems, fmt.Sprintf("%s.%s: %s", path, k, why))
				continue
			}
			if p := comp(path+"."+k, m[k]); p != nil {
				out = append(out, setRule{path: k, prog: p})
			}
		}
		return out
	}

	if raw, ok := def["classify"]; ok {
		list, ok := raw.([]any)
		if !ok {
			problems = append(problems, "classify: must be a list of {when, family}")
		}
		for i, r := range list {
			m, _ := r.(map[string]any)
			fam, _ := m["family"].(string)
			if !familyRe.MatchString(fam) {
				problems = append(problems, fmt.Sprintf("classify[%d].family: lower case letters, digits and _", i))
			}
			if p := comp(fmt.Sprintf("classify[%d].when", i), m["when"]); p != nil {
				c.classify = append(c.classify, classRule{when: p, family: fam})
			}
		}
	}
	if raw, ok := def["set"]; ok {
		c.sets = compSets("set", raw)
	}
	if raw, ok := def["rules"]; ok {
		list, ok := raw.([]any)
		if !ok {
			problems = append(problems, "rules: must be a list of {when, set}")
		}
		for i, r := range list {
			m, _ := r.(map[string]any)
			path := fmt.Sprintf("rules[%d]", i)
			w := comp(path+".when", m["when"])
			s := compSets(path+".set", m["set"])
			if w != nil {
				c.rules = append(c.rules, condRule{when: w, sets: s})
			}
		}
	}
	if raw, ok := def["include"]; ok {
		list, ok := raw.([]any)
		if !ok {
			problems = append(problems, "include: must be a list of {use, at, when}")
		}
		for i, r := range list {
			m, _ := r.(map[string]any)
			path := fmt.Sprintf("include[%d]", i)
			use, _ := m["use"].(string)
			name, ver, err := parseRef(use)
			if err != nil {
				problems = append(problems, path+".use: "+err.Error())
				continue
			}
			inc := include{ref: use, name: name, ver: ver}
			if v, ok := m["at"]; ok {
				inc.at = comp(path+".at", v)
			}
			if v, ok := m["when"]; ok {
				inc.when = comp(path+".when", v)
			}
			c.includes = append(c.includes, inc)
		}
	}
	if raw, ok := def["tables"]; ok {
		if t, ok := raw.(map[string]any); ok {
			c.tables = t
		} else {
			problems = append(problems, "tables: must be a map of table name to map")
		}
	}
	if raw, ok := def["extract"]; ok {
		list, ok := raw.([]any)
		if !ok {
			problems = append(problems, "extract: must be a list of CEL expressions yielding text")
		}
		for i, v := range list {
			if p := comp(fmt.Sprintf("extract[%d]", i), v); p != nil {
				c.extract = append(c.extract, p)
			}
		}
	}
	if raw, ok := def["ignore"]; ok {
		for _, v := range strList(raw) {
			c.ignore = append(c.ignore, strings.ToLower(v))
		}
	}
	if raw, ok := def["keys"]; ok {
		switch raw {
		case "insensitive":
			c.keysInsensitive = true
		case "exact":
		default:
			problems = append(problems, `keys: "insensitive" or "exact"`)
		}
	}
	if raw, ok := def["render"]; ok {
		var walk func(path string, v any) *renderNode
		walk = func(path string, v any) *renderNode {
			switch t := v.(type) {
			case string:
				return &renderNode{prog: comp(path, t)}
			case map[string]any:
				n := &renderNode{m: map[string]*renderNode{}}
				for k, e := range t {
					n.m[k] = walk(path+"."+k, e)
				}
				return n
			case []any:
				n := &renderNode{l: []*renderNode{}}
				for i, e := range t {
					n.l = append(n.l, walk(fmt.Sprintf("%s[%d]", path, i), e))
				}
				return n
			}
			return &renderNode{lit: v}
		}
		c.render = walk("render", raw)
	} else if c.Kind == "outbound" {
		problems = append(problems, "render: is required for kind outbound")
	}
	c.isResolved = len(c.includes) == 0
	return problems
}

// Includes lists the content modules this mapping uses (name@version).
func (c *Compiled) Includes() []string {
	out := make([]string, 0, len(c.includes))
	for _, i := range c.includes {
		out = append(out, i.ref)
	}
	return out
}

// Ignore lists raw paths (lower case) the gap detector should not report.
func (c *Compiled) Ignore() []string { return append([]string(nil), c.ignore...) }

func (c *Compiled) resolved() bool { return c.isResolved }

// Resolve compiles the content modules this mapping includes, recursively. get returns a
// stored mapping by name and version. Cycles and nesting deeper than MaxIncludeDepth fail.
func (c *Compiled) Resolve(get func(name string, version int) (domain.Mapping, error)) error {
	return c.resolve(get, map[string]bool{fmt.Sprintf("%s@%d", c.Name, c.Version): true}, 0)
}

func (c *Compiled) resolve(get func(string, int) (domain.Mapping, error), stack map[string]bool, depth int) error {
	for i := range c.includes {
		inc := &c.includes[i]
		if depth >= MaxIncludeDepth {
			return fmt.Errorf("mapping %s: includes nest deeper than %d", c.Name, MaxIncludeDepth)
		}
		if stack[inc.ref] {
			return fmt.Errorf("mapping %s: include cycle through %s", c.Name, inc.ref)
		}
		md, err := get(inc.name, inc.ver)
		if err != nil {
			return fmt.Errorf("mapping %s: include %s: %w", c.Name, inc.ref, err)
		}
		kind, _ := md.Definition["kind"].(string)
		if kind == "" {
			kind = md.Kind
		}
		if kind != "content" {
			return fmt.Errorf("mapping %s: include %s is kind %q; only content modules can be included", c.Name, inc.ref, kind)
		}
		child, err := Compile(c.eng, md.Name, md.Version, md.Definition)
		if err != nil {
			return fmt.Errorf("mapping %s: include %s: %w", c.Name, inc.ref, err)
		}
		stack[inc.ref] = true
		err = child.resolve(get, stack, depth+1)
		delete(stack, inc.ref)
		if err != nil {
			return err
		}
		inc.mod = child
	}
	c.isResolved = true
	return nil
}

func (c *Compiled) tablesValue() map[string]any {
	if c.tables == nil {
		return map[string]any{}
	}
	return c.tables
}

// lenient evaluation: a field the record does not have yields nothing instead of failing
// the record (vendors leave fields out all the time). Other errors still fail.
func missing(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "no such key") || strings.Contains(s, "no such attribute") ||
		strings.Contains(s, "no such field") || strings.Contains(s, "unsupported index type") ||
		strings.Contains(s, "type 'null_type'") || strings.Contains(s, "null_type") ||
		strings.Contains(s, "out of range") // an element the list does not have
}

func (c *Compiled) evalLenient(field string, p *expr.Program, vars map[string]any) (any, error) {
	v, err := p.Eval(vars)
	if missing(err) {
		return nil, nil
	}
	if err != nil {
		return nil, &Error{Field: c.Name + ": " + field, Expr: p.Source(), Err: err}
	}
	return v, nil
}

func (c *Compiled) boolLenient(field string, p *expr.Program, vars map[string]any) (bool, error) {
	v, err := c.evalLenient(field, p, vars)
	if err != nil || v == nil {
		return false, err
	}
	b, ok := v.(bool)
	if !ok {
		return false, &Error{Field: c.Name + ": " + field, Expr: p.Source(), Err: fmt.Errorf("must be true or false, got %v", v)}
	}
	return b, nil
}

func (c *Compiled) classifyRecord(vars map[string]any) (string, error) {
	for i, r := range c.classify {
		ok, err := c.boolLenient(fmt.Sprintf("classify[%d].when", i), r.when, vars)
		if err != nil {
			return "", err
		}
		if ok {
			return r.family, nil
		}
	}
	return "", nil
}

func blankValue(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(t) == ""
	case []any:
		return len(t) == 0
	case map[string]any:
		return len(t) == 0
	}
	return false
}

// applySets runs set, then includes, then rules; a later value wins, a blank one never
// overwrites an earlier value.
func (c *Compiled) applySets(vars map[string]any, vals map[string]any, depth int) error {
	put := func(field string, s setRule) error {
		v, err := c.evalLenient(field, s.prog, vars)
		if err != nil {
			return err
		}
		if !blankValue(v) {
			vals[s.path] = v
		}
		return nil
	}
	for _, s := range c.sets {
		if err := put("set."+s.path, s); err != nil {
			return err
		}
	}
	for i, inc := range c.includes {
		field := fmt.Sprintf("include[%d]", i)
		if inc.when != nil {
			ok, err := c.boolLenient(field+".when", inc.when, vars)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
		}
		var src any = vars["src"]
		if c.Kind == "alert" {
			src = vars["raw"]
		}
		if inc.at != nil {
			v, err := c.evalLenient(field+".at", inc.at, vars)
			if err != nil {
				return err
			}
			src = v
		}
		m, ok := src.(map[string]any)
		if !ok || inc.mod == nil {
			continue
		}
		if inc.mod.keysInsensitive {
			m = lowerKeys(m).(map[string]any)
		}
		cv := map[string]any{"raw": vars["raw"], "value": nil, "family": vars["family"], "tables": inc.mod.tablesValue(), "src": m, "alert": nil}
		if err := inc.mod.applySets(cv, vals, depth+1); err != nil {
			return err
		}
	}
	for i, r := range c.rules {
		ok, err := c.boolLenient(fmt.Sprintf("rules[%d].when", i), r.when, vars)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		for _, s := range r.sets {
			if err := put(fmt.Sprintf("rules[%d].set.%s", i, s.path), s); err != nil {
				return err
			}
		}
	}
	return nil
}

func lowerKeys(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, e := range t {
			out[strings.ToLower(k)] = lowerKeys(e)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = lowerKeys(e)
		}
		return out
	}
	return v
}

// extractIOCs finds indicators in the text the mapping's extract expressions yield.
func (c *Compiled) extractIOCs(vars map[string]any) ([]domain.Observable, error) {
	var out []domain.Observable
	for i, p := range c.extract {
		v, err := c.evalLenient(fmt.Sprintf("extract[%d]", i), p, vars)
		if err != nil {
			return nil, err
		}
		text := strings.Join(strList(v), "\n")
		if text == "" {
			continue
		}
		for typ, vals := range expr.ExtractIOCs(text) {
			for _, val := range vals {
				if typ == "ip" && expr.CleanIP(val) == "" {
					continue
				}
				out = append(out, domain.Observable{Type: typ, Value: val, Name: "extracted"})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Type+out[i].Value < out[j].Type+out[j].Value })
	return out, nil
}

func hasValue(list []domain.Observable, typ, value string) bool {
	for _, o := range list {
		if o.Type == typ && o.Value == value {
			return true
		}
	}
	return false
}

func toAlertMap(a domain.Alert) (map[string]any, error) {
	b, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return m, nil
}

// Render evaluates an outbound mapping against an alert (as a JSON map).
func (c *Compiled) Render(alert map[string]any) (any, error) {
	if c.Kind != "outbound" || c.render == nil {
		return nil, fmt.Errorf("mapping %s is kind %s: only outbound mappings render", c.Name, c.Kind)
	}
	vars := map[string]any{"raw": nil, "value": nil, "family": "", "tables": c.tablesValue(), "src": nil, "alert": alert}
	var walk func(n *renderNode, path string) (any, error)
	walk = func(n *renderNode, path string) (any, error) {
		switch {
		case n.prog != nil:
			return c.evalLenient(path, n.prog, vars)
		case n.m != nil:
			out := map[string]any{}
			for k, e := range n.m {
				v, err := walk(e, path+"."+k)
				if err != nil {
					return nil, err
				}
				if v != nil {
					out[k] = v
				}
			}
			return out, nil
		case n.l != nil:
			out := []any{}
			for i, e := range n.l {
				v, err := walk(e, fmt.Sprintf("%s[%d]", path, i))
				if err != nil {
					return nil, err
				}
				out = append(out, v)
			}
			return out, nil
		}
		return n.lit, nil
	}
	return walk(c.render, "render")
}

var (
	rawPathRe = regexp.MustCompile(`\braw((?:\.[A-Za-z_][A-Za-z0-9_]*)+)`)
	getPathRe = regexp.MustCompile(`get_path\(\s*raw\s*,\s*"([^"]+)"\s*\)`)
	srcPathRe = regexp.MustCompile(`\bsrc((?:\.[A-Za-z_][A-Za-z0-9_]*)+)`)
	srcGetRe  = regexp.MustCompile(`get_path\(\s*src\s*,\s*"([^"]+)"\s*\)`)
)

// RawPaths lists (lower case) the raw record paths this mapping reads, found by scanning
// its expressions; content modules count under the raw path their include selects. ext is
// not counted: copying the whole record maps nothing. Approximate by design: it feeds the
// field catalog's "mapped" mark and the gap detector, not correctness.
func (c *Compiled) RawPaths() []string {
	seen := map[string]bool{}
	c.rawPaths("", seen)
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func (c *Compiled) programs() []*expr.Program {
	var ps []*expr.Program
	for _, p := range c.fields {
		ps = append(ps, p)
	}
	for _, r := range c.obs {
		ps = append(ps, r.value, r.from)
	}
	for _, p := range c.mitre {
		ps = append(ps, p)
	}
	ps = append(ps, c.dedup...)
	// conditions (classify, rules when) read fields without mapping them: not counted
	for _, s := range c.sets {
		ps = append(ps, s.prog)
	}
	for _, r := range c.rules {
		for _, s := range r.sets {
			ps = append(ps, s.prog)
		}
	}
	ps = append(ps, c.extract...)
	return ps
}

func (c *Compiled) rawPaths(prefix string, seen map[string]bool) {
	addAll := func(re *regexp.Regexp, src string, base string, dotted bool) {
		for _, m := range re.FindAllStringSubmatch(src, -1) {
			p := m[1]
			if dotted {
				p = strings.TrimPrefix(p, ".")
			}
			if base != "" {
				p = base + "." + p
			}
			seen[strings.ToLower(p)] = true
		}
	}
	for _, p := range c.programs() {
		if p == nil {
			continue
		}
		s := p.Source()
		if prefix == "" {
			addAll(rawPathRe, s, "", true)
			addAll(getPathRe, s, "", false)
		} else {
			addAll(srcPathRe, s, prefix, true)
			addAll(srcGetRe, s, prefix, false)
		}
	}
	for _, inc := range c.includes {
		if inc.mod == nil {
			continue
		}
		base := prefix
		if inc.at != nil {
			if m := rawPathRe.FindStringSubmatch(inc.at.Source()); m != nil && strings.TrimSpace(inc.at.Source()) == "raw"+m[1] {
				base = strings.TrimPrefix(m[1], ".")
			} else if m := srcPathRe.FindStringSubmatch(inc.at.Source()); m != nil && prefix != "" {
				base = prefix + m[1]
			}
		}
		inc.mod.rawPaths(base, seen)
	}
}

// parseRef splits "name@version" (the same rule as ingest.ParseRef, which imports this package).
func parseRef(s string) (string, int, error) {
	i := strings.LastIndex(s, "@")
	if i <= 0 {
		return "", 0, fmt.Errorf("%q: expected name@version", s)
	}
	var v int
	if _, err := fmt.Sscanf(s[i+1:], "%d", &v); err != nil || v < 1 || fmt.Sprint(v) != s[i+1:] {
		return "", 0, fmt.Errorf("%q: version must be a positive integer", s)
	}
	return s[:i], v, nil
}

// CustomFields lists the custom fields (fields.<name>, without the prefix) this mapping
// and its resolved includes set.
func (c *Compiled) CustomFields() []string {
	seen := map[string]bool{}
	var walk func(m *Compiled)
	walk = func(m *Compiled) {
		add := func(rs []setRule) {
			for _, r := range rs {
				if name, ok := strings.CutPrefix(r.path, "fields."); ok {
					seen[name] = true
				}
			}
		}
		add(m.sets)
		for _, r := range m.rules {
			add(r.sets)
		}
		for _, inc := range m.includes {
			if inc.mod != nil {
				walk(inc.mod)
			}
		}
	}
	walk(c)
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// ExtIsRaw says the mapping copies the whole record into ext (ext: 'raw').
func (c *Compiled) ExtIsRaw() bool { return c.ext != nil && strings.TrimSpace(c.ext.Source()) == "raw" }

// SetPaths lists the model paths this mapping and its includes set (for suggestions).
func (c *Compiled) SetPaths() []string {
	seen := map[string]bool{}
	var walk func(m *Compiled)
	walk = func(m *Compiled) {
		for _, r := range m.sets {
			seen[r.path] = true
		}
		for _, cr := range m.rules {
			for _, r := range cr.sets {
				seen[r.path] = true
			}
		}
		for _, inc := range m.includes {
			if inc.mod != nil {
				walk(inc.mod)
			}
		}
	}
	walk(c)
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}
