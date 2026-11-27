// Connection form helpers: the TLS switch and the secret-reference rows. Secret values never
// reach the browser; a connection only stores secret NAMES.

type Config = Record<string, unknown>;

/** tlsVerifyOff mirrors the server's fail-closed rule: only verify_tls false (or "false"), or the
 * older insecure_skip_verify true, turns certificate checks off. */
export function tlsVerifyOff(config: Config | null | undefined): boolean {
  const v = config?.verify_tls;
  if (v === false || (typeof v === "string" && v.trim().toLowerCase() === "false")) return true;
  return config?.insecure_skip_verify === true;
}

/** withTlsVerify returns a copy of config with certificate checks on (the default, so both keys
 * are removed) or off (verify_tls: false). */
export function withTlsVerify(config: Config, verify: boolean): Config {
  const { verify_tls: _v, insecure_skip_verify: _i, ...rest } = config;
  return verify ? rest : { ...rest, verify_tls: false };
}

/** supportsTlsSwitch: show the switch when the connector's schema has verify_tls, or when the
 * connector is not installed here (no schema to tell, e.g. the seeded wazuh-indexer connection). */
export function supportsTlsSwitch(schema: Config | null | undefined): boolean {
  if (!schema) return true;
  const props = schema.properties as Config | undefined;
  return !!props && "verify_tls" in props;
}

/** The auth types a connection accepts (POST/PATCH /connections). */
export const AUTH_TYPES = ["none", "api_key", "basic", "bearer", "oauth2_client_credentials"] as const;

/** connectionAuth maps a connector's declared auth to one a connection accepts: Wazuh declares
 * basic_jwt (basic credentials exchanged for a token), which a connection stores as basic. */
export function connectionAuth(declared: string | undefined): string {
  if (declared && (AUTH_TYPES as readonly string[]).includes(declared)) return declared;
  if (declared?.startsWith("basic")) return "basic";
  return "bearer";
}

export type RefRow = { key: string; secret: string };

/** refRows lists the credentials the connector declares first, then any other stored keys. */
export function refRows(declared: string[] | undefined, refs: Record<string, unknown> | null | undefined): RefRow[] {
  const have = refs ?? {};
  const keys = [...(declared ?? []), ...Object.keys(have).filter((k) => !(declared ?? []).includes(k))];
  return keys.map((key) => ({ key, secret: have[key] == null ? "" : String(have[key]) }));
}

/** rowsToRefs builds secret_refs, leaving out rows without a credential name or a secret. */
export function rowsToRefs(rows: RefRow[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const r of rows) {
    const k = r.key.trim();
    const v = r.secret.trim();
    if (k && v) out[k] = v;
  }
  return out;
}

/** refProblem explains why a row cannot be saved, or warns about a name that is not stored. */
export function refProblem(row: RefRow, rows: RefRow[], stored: string[] | null): { error?: string; warn?: string } {
  const k = row.key.trim();
  const v = row.secret.trim();
  if (v && !k) return { error: "Give the credential a name" };
  if (k && rows.filter((r) => r.key.trim() === k).length > 1) return { error: `"${k}" is listed twice` };
  if (!v) return {};
  if (v.startsWith("env:")) {
    return /^env:[A-Za-z_][A-Za-z0-9_]{0,99}$/.test(v) ? {} : { error: "env: references are env:NAME (letters, digits, _)" };
  }
  if (!/^[A-Za-z0-9_.-]{1,100}$/.test(v)) return { error: "A secret name: letters, digits, . _ - (never the secret value itself)" };
  if (stored && !stored.includes(v)) return { warn: "No stored secret has this name yet" };
  return {};
}
