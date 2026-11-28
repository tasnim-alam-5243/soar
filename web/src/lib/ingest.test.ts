import { describe, expect, it } from "vitest";
import { conditionDefault, parseIngestRef, sourceNameFor, uniqueName } from "./ingest";

const spec = {
  connector: "fortisiem", id: "incidents", title: "Incidents", action: "fortisiem.incident.list", records: "incidents",
  time_field: "incidentLastSeen", window: { from: "time_from" }, order: {}, conditions: ["status", "size_hint"], defaults: { status: [0] },
};

describe("ingest helpers", () => {
  it("takes a condition's default from the entry, then from the action schema", () => {
    const schema = { properties: { status: { default: [1] }, size_hint: { default: 5 } } };
    expect(conditionDefault(spec, schema, "status")).toEqual([0]);
    expect(conditionDefault(spec, schema, "size_hint")).toBe(5);
    expect(conditionDefault(spec, undefined, "other")).toBeUndefined();
  });
  it("suggests a valid source name", () => {
    expect(sourceNameFor(spec)).toBe("fortisiem-incidents");
    expect(sourceNameFor({ connector: "Microsoft Defender", id: "alerts" })).toBe("microsoft-defender-alerts");
  });
  it("suggests a name no other source has", () => {
    expect(uniqueName("fortisiem-incidents", new Set(["fortisiem-pull"]))).toBe("fortisiem-incidents");
    expect(uniqueName("fortisiem-incidents", new Set(["fortisiem-incidents"]))).toBe("fortisiem-incidents-pull");
    expect(uniqueName("x", new Set(["x", "x-pull", "x-2"]))).toBe("x-3");
  });
  it("splits an ingest reference", () => {
    expect(parseIngestRef("fortisiem/incidents")).toEqual({ connector: "fortisiem", id: "incidents" });
    expect(parseIngestRef("fortisiem")).toBeNull();
    expect(parseIngestRef("/x")).toBeNull();
  });
});
