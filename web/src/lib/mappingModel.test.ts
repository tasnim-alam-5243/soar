import { describe, expect, it } from "vitest";
import { alertPathPrefix, celRef, extUses, flattenSample, insertSetLine, leafType, modelKeyPrefix, modelOf, summaryRows } from "./mappingModel";

describe("flattenSample", () => {
  it("lists leaves with dotted paths and indexes lists of objects", () => {
    const leaves = flattenSample({ data: { win: { eventdata: { IpAddress: "203.0.113.5" } } }, tags: ["a", "b"], ev: [{ ip: "10.0.0.1" }] });
    expect(leaves.map((l) => [l.path, l.type])).toEqual([
      ["data.win.eventdata.IpAddress", "ip"], ["ev.0.ip", "ip"], ["tags", "text"],
    ]);
  });
  it("types values like the catalog", () => {
    expect(leafType("d41d8cd98f00b204e9800998ecf8427e")).toBe("hash");
    expect(leafType("https://x.example/a")).toBe("url");
    expect(leafType("a@b.example")).toBe("email");
    expect(leafType("2026-11-27T06:02:42Z")).toBe("timestamp");
    expect(leafType(3)).toBe("number");
    expect(leafType("2001:db8::1")).toBe("ip");
  });
});

describe("celRef", () => {
  it("uses get_path for names that are not CEL identifiers", () => {
    expect(celRef("raw", "data.srcip")).toBe("raw.data.srcip");
    expect(celRef("raw", "kibana.alert.rule-name")).toBe('get_path(raw, "kibana.alert.rule-name")');
    expect(celRef("raw", "a.in")).toBe('get_path(raw, "a.in")');
    expect(celRef("raw", "ev.0.ip")).toBe('get_path(raw, "ev.0.ip")');
  });
});

describe("insertSetLine", () => {
  const base = "id: x\nfields:\n  title: 'raw.t'\nset:\n  # addresses\n  user.name: 'raw.u'\ninclude: []\n";
  it("adds to the set block, keeping comments", () => {
    expect(insertSetLine(base, "src_endpoint.ip", "clean_ip(raw.ip)")).toBe(
      "id: x\nfields:\n  title: 'raw.t'\nset:\n  # addresses\n  user.name: 'raw.u'\n  src_endpoint.ip: 'clean_ip(raw.ip)'\ninclude: []\n");
  });
  it("replaces an existing entry", () => {
    expect(insertSetLine(base, "user.name", "raw.user")).toContain("  user.name: 'raw.user'\ninclude");
  });
  it("creates the block when missing and quotes single quotes", () => {
    expect(insertSetLine("fields:\n  title: 'raw.t'", "user.name", `raw.u == 'x'`)).toBe("fields:\n  title: 'raw.t'\nset:\n  user.name: 'raw.u == ''x'''\n");
  });
  it("matches the block's indentation", () => {
    expect(insertSetLine("set:\n    a.b: 'x'\n", "c.d", "y")).toBe("set:\n    a.b: 'x'\n    c.d: 'y'\n");
  });
});

describe("prefixes and lint", () => {
  it("finds the partial model path being typed", () => {
    expect(modelKeyPrefix("  src_end")).toBe("src_end");
    expect(modelKeyPrefix("set:")).toBeNull();
    expect(alertPathPrefix("ip: 'alert.src_endpoint.i")).toBe("src_endpoint.i");
    expect(alertPathPrefix("x: alert.")).toBe("");
    expect(alertPathPrefix("x: myalert.")).toBeNull();
  });
  it("finds alert.ext uses outside comments", () => {
    expect(extUses("a: 'alert.ext.data.srcip'\n# alert.ext in a comment\nb: alert.src_endpoint.ip\nc: get_path(alert.ext, \"x\")")).toEqual([1, 4]);
  });
  it("picks and flattens the model", () => {
    const m = modelOf({ title: "x", src_endpoint: { ip: "1.2.3.4" }, activity: { status: "Failure" }, ext: { a: 1 } });
    expect(Object.keys(m)).toEqual(["activity", "src_endpoint"]);
    expect(summaryRows(m)).toEqual([{ path: "activity.status", value: "Failure" }, { path: "src_endpoint.ip", value: "1.2.3.4" }]);
  });
});
