// Helpers for the mapping studio and the workflow editor's model-path completion. Pure, so
// they are unit tested (mappingModel.test.ts).

export type Leaf = { path: string; value: unknown; type: string };

const MAX_LEAVES = 2000;

/** leafType mirrors the server's catalog types closely enough for display. */
export function leafType(v: unknown): string {
  if (v === null || v === undefined) return "null";
  if (Array.isArray(v)) return "list";
  if (typeof v === "number") return "number";
  if (typeof v === "boolean") return "bool";
  const s = String(v).trim();
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(s) || (s.includes(":") && /^[0-9a-f:]+$/i.test(s) && s.split(":").length > 2)) return "ip";
  if (/^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i.test(s)) return "hash";
  if (/^https?:\/\//i.test(s)) return "url";
  if (/^[^\s@<>]+@[^\s@<>]+\.[a-z]{2,}$/i.test(s)) return "email";
  if (/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}/.test(s)) return "timestamp";
  return "text";
}

/** flattenSample lists a record's leaves with dotted paths (list elements by index). */
export function flattenSample(v: unknown, prefix = "", out: Leaf[] = [], depth = 0): Leaf[] {
  if (out.length >= MAX_LEAVES || depth > 12) return out;
  if (v && typeof v === "object" && !Array.isArray(v)) {
    for (const k of Object.keys(v as Record<string, unknown>).sort()) {
      flattenSample((v as Record<string, unknown>)[k], prefix ? `${prefix}.${k}` : k, out, depth + 1);
    }
  } else if (Array.isArray(v) && v.some((x) => x && typeof x === "object" && !Array.isArray(x))) {
    v.forEach((x, i) => flattenSample(x, `${prefix}.${i}`, out, depth + 1));
  } else if (prefix) {
    out.push({ path: prefix, value: v, type: Array.isArray(v) ? (v.length ? leafType(v[0]) : "list") : leafType(v) });
  }
  return out;
}

const IDENT = /^[A-Za-z_][A-Za-z0-9_]*$/;
const RESERVED = new Set(["in", "null", "true", "false", "as", "break", "const", "continue", "else", "for", "function", "if", "import", "let", "loop", "package", "namespace", "return", "var", "void", "while"]);

/** celRef is the CEL expression that reads path from root, as the server's suggestions write it. */
export function celRef(root: string, path: string): string {
  const plain = path.split(".").every((s) => IDENT.test(s) && !RESERVED.has(s));
  return plain ? `${root}.${path}` : `get_path(${root}, ${JSON.stringify(path)})`;
}

/** quote writes a CEL expression as a single-quoted YAML scalar. */
export function yamlQuote(expr: string): string {
  return `'${expr.replace(/'/g, "''")}'`;
}

/**
 * insertSetLine adds (or replaces) `path: 'expr'` in the mapping's top-level `set:` block,
 * editing text so comments and layout survive. A missing block is appended.
 */
export function insertSetLine(text: string, path: string, expr: string): string {
  const lines = text.replace(/\s+$/, "").split("\n");
  const start = lines.findIndex((l) => /^set:\s*(#.*)?$/.test(l));
  const entry = (indent: string) => `${indent}${path}: ${yamlQuote(expr)}`;
  if (start < 0) {
    return `${lines.join("\n")}\nset:\n${entry("  ")}\n`;
  }
  let end = start + 1;
  let indent = "  ";
  for (; end < lines.length; end++) {
    const l = lines[end];
    if (l.trim() === "" || l.trimStart().startsWith("#")) continue;
    const m = /^(\s+)/.exec(l);
    if (!m) break; // the next top-level key ends the block
    if (end === start + 1 || indent === "  ") indent = m[1];
  }
  for (let i = start + 1; i < end; i++) {
    const m = /^(\s+)([^:\s#]+)\s*:/.exec(lines[i]);
    if (m && m[2] === path) {
      lines[i] = entry(m[1]);
      return `${lines.join("\n")}\n`;
    }
  }
  let at = end;
  while (at > start + 1 && lines[at - 1].trim() === "") at--;
  lines.splice(at, 0, entry(indent));
  return `${lines.join("\n")}\n`;
}

/** modelKeyPrefix: the partial key typed at the start of an indented line (a set: entry). */
export function modelKeyPrefix(lineBefore: string): string | null {
  const m = /^\s+([a-z_][a-z0-9_.]*)$/.exec(lineBefore);
  return m ? m[1] : null;
}

/** alertPathPrefix: the partial path after `alert.` (workflow expressions). */
export function alertPathPrefix(lineBefore: string): string | null {
  const m = /\balert\.([a-z_][a-z0-9_.]*)?$/.exec(lineBefore);
  return m ? (m[1] ?? "") : null;
}

/** extUses lists the 1-based lines that read vendor fields through alert.ext. */
export function extUses(text: string): number[] {
  const out: number[] = [];
  text.split("\n").forEach((l, i) => {
    if (/\balert\.ext\b/.test(l.replace(/#.*$/, ""))) out.push(i + 1);
  });
  return out;
}

/** modelFields picks the normalized model out of an alert for display (OCSF objects). */
export const MODEL_KEYS = [
  "activity", "metadata", "finding_info", "src_endpoint", "dst_endpoint", "actor", "user", "device", "process", "file",
  "url", "email", "connection_info", "traffic", "cloud", "risk_score", "risk_level", "fields",
] as const;

export function modelOf(a: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const k of MODEL_KEYS) if (a[k] !== undefined && a[k] !== null) out[k] = a[k];
  return out;
}

/** summaryRows flattens the model's key facts for a compact table. */
export function summaryRows(model: Record<string, unknown>): { path: string; value: string }[] {
  return flattenSample(model)
    .filter((l) => l.value !== null && l.value !== "" && !(Array.isArray(l.value) && l.value.length === 0))
    .map((l) => ({ path: l.path, value: Array.isArray(l.value) ? l.value.join(", ") : String(l.value) }));
}
