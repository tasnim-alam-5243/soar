import { describe, expect, it } from "vitest";
import { scopeLabels, secretRefPrefix, usedBy, workflowUse } from "./secrets";

describe("workflowUse", () => {
  it("gives the expression for unscoped secrets with identifier names", () => {
    expect(workflowUse("vt_api_key")).toEqual({ ref: "secrets.vt_api_key" });
    expect(workflowUse("Token2", "")).toEqual({ ref: "secrets.Token2" });
  });
  it("accepts a scope that includes workflows", () => {
    expect(workflowUse("k", "dfir_iris, workflows")).toEqual({ ref: "secrets.k" });
  });
  it("explains names that workflows cannot reference", () => {
    expect(workflowUse("fortigate-token")).toHaveProperty("problem");
    expect(workflowUse("a.b")).toHaveProperty("problem");
  });
  it("explains scopes that exclude workflows", () => {
    const u = workflowUse("iris_api_key", "dfir_iris");
    expect("problem" in u && u.problem).toContain("dfir_iris");
    expect("label" in u && u.label).toBe("connections only");
  });
});

describe("usedBy", () => {
  const conns = [
    { id: "c1", name: "iris", connector_id: "dfir_iris", secret_refs: { api_key: "iris_api_key" } },
    { id: "c2", name: "fw", connector_id: "fortigate", secret_refs: { api_key: "secret:iris_api_key", other: "env:X" } },
    { id: "c3", name: "none", connector_id: "x", secret_refs: null },
  ];
  it("matches bare and secret: references", () => {
    expect(usedBy("iris_api_key", conns).map((u) => `${u.conn.name}.${u.key}`)).toEqual(["iris.api_key", "fw.api_key"]);
    expect(usedBy("X", conns)).toEqual([]);
  });
});

describe("helpers", () => {
  it("splits scopes", () => {
    expect(scopeLabels(" a, b ,")).toEqual(["a", "b"]);
    expect(scopeLabels(undefined)).toEqual([]);
  });
  it("finds a secrets. prefix before the cursor", () => {
    expect(secretRefPrefix("token: 'Bearer ' + secrets.vt")).toBe("vt");
    expect(secretRefPrefix("x: secrets.")).toBe("");
    expect(secretRefPrefix("x: mysecrets.a")).toBeNull();
  });
});
