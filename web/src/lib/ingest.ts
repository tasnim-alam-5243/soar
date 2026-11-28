import type { Schemas } from "@/lib/api";

type IngestSpec = Schemas["IngestSpec"];

/** The part of JSON Schema the condition form understands. */
export type JSONSchema = {
  type?: string | string[];
  items?: JSONSchema;
  properties?: Record<string, JSONSchema>;
  oneOf?: { const?: unknown; title?: string }[];
  enum?: unknown[];
  description?: string;
  default?: unknown;
  minimum?: number;
  maximum?: number;
};

/** conditionDefault is what a condition is when the source sets nothing: the ingest
 *  entry's default, else the action parameter's own default. */
export function conditionDefault(spec: IngestSpec, schema: JSONSchema | undefined, name: string): unknown {
  const d = (spec.defaults ?? {}) as Record<string, unknown>;
  if (name in d) return d[name];
  return schema?.properties?.[name]?.default;
}

/** sourceNameFor suggests a source name from an ingest entry: "fortisiem-incidents". */
export function sourceNameFor(spec: Pick<IngestSpec, "connector" | "id">): string {
  return `${spec.connector}-${spec.id}`.toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^-+/, "").slice(0, 64);
}

/** uniqueName returns base, or the first of base-pull, base-2, base-3... that is not taken
 *  (packs ship sources too: FortiSIEM's push source is called fortisiem-incidents). */
export function uniqueName(base: string, taken: Set<string>): string {
  if (!taken.has(base)) return base;
  if (!taken.has(`${base}-pull`)) return `${base}-pull`;
  for (let i = 2; ; i++) if (!taken.has(`${base}-${i}`)) return `${base}-${i}`;
}

/** parseIngestRef splits "<connector>/<id>". */
export function parseIngestRef(ref: string): { connector: string; id: string } | null {
  const i = ref.indexOf("/");
  if (i <= 0 || i === ref.length - 1) return null;
  return { connector: ref.slice(0, i), id: ref.slice(i + 1) };
}
