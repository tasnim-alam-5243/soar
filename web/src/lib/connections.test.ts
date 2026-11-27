import { describe, expect, it } from "vitest";
import { connectionAuth, refProblem, refRows, rowsToRefs, supportsTlsSwitch, tlsVerifyOff, withTlsVerify } from "./connections";

describe("tlsVerifyOff", () => {
  it("is off only for an explicit false", () => {
    expect(tlsVerifyOff({ verify_tls: false })).toBe(true);
    expect(tlsVerifyOff({ verify_tls: " False " })).toBe(true);
    expect(tlsVerifyOff({ insecure_skip_verify: true })).toBe(true);
    for (const c of [{}, { verify_tls: true }, { verify_tls: "off" }, { verify_tls: 0 }, { verify_tls: null }, null, undefined]) {
      expect(tlsVerifyOff(c as never)).toBe(false);
    }
  });
});

describe("withTlsVerify", () => {
  it("writes verify_tls false to turn checks off and removes both keys to turn them on", () => {
    expect(withTlsVerify({ base_url: "https://x" }, false)).toEqual({ base_url: "https://x", verify_tls: false });
    expect(withTlsVerify({ base_url: "https://x", verify_tls: false, insecure_skip_verify: true }, true)).toEqual({ base_url: "https://x" });
    expect(withTlsVerify({ insecure_skip_verify: true }, false)).toEqual({ verify_tls: false });
  });
});

describe("supportsTlsSwitch", () => {
  it("follows the connector schema, and shows for unknown connectors", () => {
    expect(supportsTlsSwitch({ properties: { base_url: {}, verify_tls: {} } })).toBe(true);
    expect(supportsTlsSwitch({ properties: { tenant_id: {} } })).toBe(false);
    expect(supportsTlsSwitch(undefined)).toBe(true);
  });
});

describe("connectionAuth", () => {
  it("keeps accepted types and maps the others", () => {
    expect(connectionAuth("api_key")).toBe("api_key");
    expect(connectionAuth("oauth2_client_credentials")).toBe("oauth2_client_credentials");
    expect(connectionAuth("basic_jwt")).toBe("basic");
    expect(connectionAuth(undefined)).toBe("bearer");
  });
});

describe("secret reference rows", () => {
  it("lists declared credentials first, then other stored keys", () => {
    expect(refRows(["api_key"], { extra: "x", api_key: "fg_key" })).toEqual([{ key: "api_key", secret: "fg_key" }, { key: "extra", secret: "x" }]);
    expect(refRows(["password"], undefined)).toEqual([{ key: "password", secret: "" }]);
  });
  it("drops incomplete rows when saving", () => {
    expect(rowsToRefs([{ key: " api_key ", secret: " k " }, { key: "password", secret: "" }, { key: "", secret: "" }])).toEqual({ api_key: "k" });
  });
  it("explains problems", () => {
    const rows = [{ key: "api_key", secret: "k" }, { key: "api_key", secret: "j" }];
    expect(refProblem(rows[0], rows, ["k"]).error).toContain("twice");
    expect(refProblem({ key: "", secret: "k" }, [], null).error).toBeTruthy();
    expect(refProblem({ key: "a", secret: "my secret value!" }, [], null).error).toContain("never the secret value");
    expect(refProblem({ key: "a", secret: "env:1BAD" }, [], null).error).toBeTruthy();
    expect(refProblem({ key: "a", secret: "env:SOAR_X" }, [], ["k"])).toEqual({});
    expect(refProblem({ key: "a", secret: "missing" }, [], ["k"]).warn).toBeTruthy();
    expect(refProblem({ key: "a", secret: "missing" }, [], null)).toEqual({});
    expect(refProblem({ key: "a", secret: "" }, [], ["k"])).toEqual({});
  });
});
