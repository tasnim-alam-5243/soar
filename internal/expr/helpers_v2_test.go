package expr

import "testing"

func TestV2Helpers(t *testing.T) {
	e, err := New(nil, "raw")
	if err != nil {
		t.Fatal(err)
	}
	raw := map[string]any{
		"kibana.alert.rule.name": "Brute force", "source": map[string]any{"ip": "203.0.113.5"},
		"list": []any{map[string]any{"ip": "198.51.100.1"}}, "ms": 1795759362000.0, "s": "1795759362", "Entities": `[{"Type":"ip","Address":"192.0.2.9"}]`,
		"src": "srcIpAddr:203.0.113.7,hostName:pc1,",
	}
	for src, want := range map[string]any{
		`get_path(raw, "kibana.alert.rule.name")`:                               "Brute force",
		`get_path(raw, "source.ip")`:                                            "203.0.113.5",
		`get_path(raw, "list.0.ip")`:                                            "198.51.100.1",
		`get_path(raw, "list.5.ip") == null`:                                    true,
		`parse_time(raw.ms)`:                                                    "2026-11-27T06:02:42Z",
		`parse_time(raw.s)`:                                                     "2026-11-27T06:02:42Z",
		`parse_time(1795759362)`:                                                "2026-11-27T06:02:42Z",
		`parse_json(raw.Entities)[0].Address`:                                   "192.0.2.9",
		`parse_json(raw.list)[0].ip`:                                            "198.51.100.1",
		`parse_json("{bad") == null`:                                            true,
		`kv(raw.src, ",", ":").srcIpAddr`:                                       "203.0.113.7",
		`clean_ip("::ffff:10.1.2.3")`:                                           "10.1.2.3",
		`clean_ip("-") == null && clean_ip("127.0.0.1") == null`:                true,
		`split("a, b,,c", ",")`:                                                 []any{"a", "b", "c"},
		`join(["a", null, "", 7, raw.ms], "; ")`:                                "a; 7; 1795759362000",
		`join([], ",") + join(null, ",") + join("x", ",")`:                      "x",
		`join([["a"], ["b", "c"]].map(l, join(l, ",")), ";")`:                   "a;b,c",
		`size(split(join([["a"], ["b", "c"]].map(l, join(l, ",")), ","), ","))`: int64(3),
		`to_int("0x1a4", 0) + to_int("x", 7)`:                                   int64(427),
		`first([null, "", "x"])`:                                                "x",
		`parse_time(null)`:                                                      "",
		`size(as_list(null)) + size(as_list("a")) + size(as_list(["a", "b"]))`:  int64(3),
		`lookup({"a": "b"}, "a", "z") + lookup({"a": "b"}, "q", "z")`:           "bz",
	} {
		p, err := e.Compile(src)
		if err != nil {
			t.Errorf("%s: %v", src, err)
			continue
		}
		got, err := p.Eval(map[string]any{"raw": raw})
		if err != nil {
			t.Errorf("%s: %v", src, err)
			continue
		}
		if l, ok := want.([]any); ok {
			gl, _ := got.([]any)
			if len(gl) != len(l) {
				t.Errorf("%s = %v, want %v", src, got, want)
			}
			continue
		}
		if got != want {
			t.Errorf("%s = %#v, want %#v", src, got, want)
		}
	}
}
