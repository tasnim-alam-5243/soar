// How a stored secret can be referenced. Values are write-only: only names, scopes and
// timestamps ever reach the browser.

/** Workflow expressions reference secrets as secrets.<name> (engine/value.go secretRefRe). */
const IDENT = /^[A-Za-z_][A-Za-z0-9_]*$/;

export type WorkflowUse = { ref: string } | { problem: string; label: string };

/** workflowUse says how a workflow uses a secret, or why it cannot. */
export function workflowUse(name: string, scope?: string | null): WorkflowUse {
  if (!IDENT.test(name)) return { label: "rename to use", problem: "Name has - or .: workflows need letters, digits and _ only. Store it again under a new name to use it in workflows." };
  const entries = (scope ?? "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  if (entries.length && !entries.includes("workflows")) return { label: "connections only", problem: `Scoped to ${entries.join(", ")}: add "workflows" to the scope to use it in workflows.` };
  return { ref: `secrets.${name}` };
}

/** scopeLabels turns a scope string into display entries ("" = usable anywhere). */
export function scopeLabels(scope?: string | null): string[] {
  return (scope ?? "").split(",").map((s) => s.trim()).filter(Boolean);
}

type ConnLike = { id: string; name: string; connector_id: string; secret_refs?: Record<string, unknown> | null };

/** usedBy lists the connections whose secret_refs name this secret ("name" or "secret:name"). */
export function usedBy<T extends ConnLike>(name: string, conns: T[]): { conn: T; key: string }[] {
  const out: { conn: T; key: string }[] = [];
  for (const c of conns) {
    for (const [key, ref] of Object.entries(c.secret_refs ?? {})) {
      const r = String(ref ?? "").replace(/^secret:/, "");
      if (r === name) out.push({ conn: c, key });
    }
  }
  return out;
}

/** secretRefPrefix finds "secrets.<partial>" right before the cursor (for editor completion). */
export function secretRefPrefix(lineBeforeCursor: string): string | null {
  const m = /\bsecrets\.([A-Za-z0-9_]*)$/.exec(lineBeforeCursor);
  return m ? m[1] : null;
}
