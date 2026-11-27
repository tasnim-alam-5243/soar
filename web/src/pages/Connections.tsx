import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { AlertTriangle, ArrowRight, Blocks, Cable, KeyRound, Lock, Pencil, Plug, Plus, ShieldOff, Trash2, X } from "lucide-react";
import { api, unwrap } from "@/lib/api";
import { requires, usePerms } from "@/lib/perms";
import { Link } from "react-router-dom";
import { Page } from "@/components/Layout";
import { useSecretNames } from "@/lib/useSecrets";
import { AUTH_TYPES, connectionAuth, refProblem, refRows, rowsToRefs, supportsTlsSwitch, tlsVerifyOff, withTlsVerify, type RefRow } from "@/lib/connections";
import { SecretDialog } from "@/pages/Secrets";
import { Empty, ErrorBox, JsonView, PageHeader, SkeletonRows, StatusBadge, Time } from "@/components/common";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Card, Panel } from "@/components/ui/card";
import { Dialog, DialogContent, confirmDialog } from "@/components/ui/dialog";
import { FormField, Input, Select, Switch, Textarea } from "@/components/ui/input";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";
import { Tip } from "@/components/ui/tooltip";

type TestResult = { ok: boolean; status: string; execution_id: string; output?: unknown; error?: string };
type ConnectorInfo = { id: string; title?: string; builtin?: boolean; secrets?: string[]; connection_schema?: Record<string, unknown>; auth_type?: string };
type Conn = { id: string; name: string; connector_id: string; auth_type: string; secret_refs?: Record<string, unknown>; config?: Record<string, unknown> };

export default function Connections() {
  const qc = useQueryClient();
  const { can } = usePerms();
  const conns = useQuery({ queryKey: ["connections"], queryFn: () => unwrap(api().GET("/connections", { params: { query: { limit: 200 } } })) });
  const connectors = useQuery({ queryKey: ["connectors"], queryFn: () => unwrap(api().GET("/connectors")), enabled: can("connectors:read") });
  const [adding, setAdding] = useState(false);
  const [editing, setEditing] = useState<Conn | null>(null);
  const [addingSecret, setAddingSecret] = useState(false);
  const [results, setResults] = useState<Record<string, TestResult>>({});
  const [shown, setShown] = useState<string | null>(null);
  const del = useMutation({ mutationFn: (id: string) => unwrap(api().DELETE("/connections/{id}", { params: { path: { id } } })), onSuccess: () => { qc.invalidateQueries({ queryKey: ["connections"] }); toast.success("Connection deleted"); } });
  const test = useMutation({
    mutationFn: (id: string) => unwrap(api().POST("/connections/{id}/test", { params: { path: { id } } })),
    onSuccess: (r, id) => { setResults((x) => ({ ...x, [id]: r as TestResult })); (r as TestResult).ok ? toast.success("Connection works") : toast.error("Connection test failed", { description: (r as TestResult).error }); },
  });
  const canWrite = can("connections:write");
  const allConnectors = (connectors.data?.items ?? []) as ConnectorInfo[];
  return (
    <Page>
      <PageHeader
        title="Connections"
        subtitle="Credentials and settings integrations use. Secret values are write-only and decrypted only inside the worker."
        actions={
          <>
            {can("secrets:read_metadata") && <Button asChild variant="ghost"><Link to="/secrets"><KeyRound /> Secrets</Link></Button>}
            <Button onClick={() => setAddingSecret(true)} disabled={!can("secrets:write")} tip={can("secrets:write") ? undefined : requires("secrets:write")}><Lock /> New secret</Button>
            <Button variant="primary" onClick={() => setAdding(true)} disabled={!canWrite} tip={canWrite ? undefined : requires("connections:write")}><Plus /> New connection</Button>
          </>
        }
      />
      <Card className="overflow-hidden">
        {conns.isLoading ? <SkeletonRows rows={3} /> : conns.error ? <div className="p-4"><ErrorBox error={conns.error} /></div> : !conns.data!.items.length ? (
          <Empty icon={<Cable />} title="No connections" text="Connect DFIR-IRIS, Microsoft Graph and other products so workflows can act on them." />
        ) : (
          <Table>
            <THead><TR><TH>Connection</TH><TH>Connector</TH><TH>Auth</TH><TH>Secrets</TH><TH>Last test</TH><TH>Created</TH><TH /></TR></THead>
            <TBody>
              {conns.data!.items.map((c) => {
                const r = results[c.id];
                return (
                  <TR key={c.id}>
                    <TD>
                      <div className="flex items-center gap-2">
                        <span className="font-medium">{c.name}</span>
                        {tlsVerifyOff(c.config) && (
                          <Tip content="Certificate checks are off for this connection (verify_tls: false)">
                            <span className="inline-flex"><Badge tone="yellow"><ShieldOff /> TLS not verified</Badge></span>
                          </Tip>
                        )}
                      </div>
                    </TD>
                    <TD><Badge>{c.connector_id}</Badge></TD>
                    <TD className="text-sm text-fg-2">{c.auth_type}</TD>
                    <TD>
                      <div className="flex flex-wrap gap-1">
                        {Object.entries(c.secret_refs ?? {}).map(([k, v]) => <Badge key={k} tone="outline" className="font-mono"><Lock />{k} → {String(v)}</Badge>)}
                        {!Object.keys(c.secret_refs ?? {}).length && <span className="text-fg-4">—</span>}
                      </div>
                    </TD>
                    <TD>{r ? <button onClick={() => setShown(c.id)} className="hover:underline"><StatusBadge status={r.ok ? "succeeded" : "failed"} /></button> : <span className="text-xs text-fg-4">not tested</span>}</TD>
                    <TD className="text-sm text-fg-3"><Time iso={c.created_at} /></TD>
                    <TD>
                      <div className="flex justify-end gap-1">
                        <Button size="sm" variant="ghost" onClick={() => test.mutate(c.id)} loading={test.isPending && test.variables === c.id} disabled={!can("connections:read")}><Plug /> Test</Button>
                        <Button size="sm" variant="ghost" onClick={() => setEditing(c as Conn)} disabled={!canWrite} tip={canWrite ? undefined : requires("connections:write")} aria-label={`Edit ${c.name}`}><Pencil /> Edit</Button>
                        <Button
                          size="icon-sm"
                          variant="danger-ghost"
                          disabled={!canWrite}
                          tip={canWrite ? "Delete" : requires("connections:write")}
                          aria-label={`Delete ${c.name}`}
                          onClick={async () => (await confirmDialog({ title: `Delete ${c.name}?`, body: "Workflows that use this connection will fail until you create it again.", confirm: "Delete", danger: true })) && del.mutate(c.id)}
                        >
                          <Trash2 />
                        </Button>
                      </div>
                    </TD>
                  </TR>
                );
              })}
            </TBody>
          </Table>
        )}
      </Card>
      <ErrorBox error={del.error ?? test.error} className="mt-3" />

      <div className="mt-6">
        <Panel title="Available connectors" icon={<Blocks />} bodyClassName="p-0">
          <ul className="divide-y divide-line">
            {(connectors.data?.items ?? []).map((c) => (
              <li key={c.id}>
                <details className="group px-4 py-2.5">
                  <summary className="flex cursor-pointer list-none items-center gap-2">
                    <span className="font-medium">{c.title ?? c.id}</span>
                    {c.builtin && <Badge>built-in</Badge>}
                    <span className="ml-auto text-xs text-fg-3">{c.actions.length} actions</span>
                  </summary>
                  <div className="mt-2 flex flex-wrap gap-1">{c.actions.map((a) => <Badge key={a} tone="outline" className="font-mono">{a}</Badge>)}</div>
                </details>
              </li>
            ))}
          </ul>
        </Panel>
      </div>
      {adding && <ConnectionDialog connectors={allConnectors} onClose={() => setAdding(false)} />}
      {editing && (
        <ConnectionDialog
          connectors={allConnectors}
          existing={editing}
          onClose={() => setEditing(null)}
          onSaved={(id) => setResults(({ [id]: _stale, ...rest }) => rest)}
        />
      )}
      {addingSecret && <SecretDialog onClose={() => setAddingSecret(false)} />}
      {shown && results[shown] && (
        <Dialog open onOpenChange={(o) => !o && setShown(null)}>
          <DialogContent wide title="Connection test result">
            <JsonView value={results[shown]} />
          </DialogContent>
        </Dialog>
      )}
    </Page>
  );
}

function parseConfig(text: string): { value?: Record<string, unknown>; error?: string } {
  try {
    const v = JSON.parse(text);
    return v && typeof v === "object" && !Array.isArray(v) ? { value: v } : { error: "Config must be a JSON object" };
  } catch (e) {
    return { error: e instanceof Error ? e.message : String(e) };
  }
}

/** ConnectionDialog creates a connection, or edits one (the connector is then fixed). */
function ConnectionDialog({ connectors, existing, onClose, onSaved }: { connectors: ConnectorInfo[]; existing?: Conn; onClose: () => void; onSaved?: (id: string) => void }) {
  const qc = useQueryClient();
  const { can } = usePerms();
  const editing = !!existing;
  const choices = connectors.filter((c) => !c.builtin);
  const [connector, setConnector] = useState(existing?.connector_id ?? choices[0]?.id ?? "");
  const sel = connectors.find((c) => c.id === connector);
  const [name, setName] = useState(existing?.name ?? "");
  const [auth, setAuth] = useState(existing?.auth_type ?? connectionAuth(sel?.auth_type));
  const [config, setConfig] = useState(existing ? JSON.stringify(existing.config ?? {}, null, 2) : '{\n  "base_url": "https://"\n}');
  const [rows, setRows] = useState<RefRow[]>(() => refRows(existing ? sel?.secrets : (sel?.secrets ?? ["api_key"]), existing?.secret_refs));
  const [newSecret, setNewSecret] = useState(false);
  const parsed = useMemo(() => parseConfig(config), [config]);
  const secrets = useSecretNames();
  const stored = can("secrets:read_metadata") && secrets.data ? secrets.data.items.map((s) => s.name) : null;
  const problems = rows.map((r) => refProblem(r, rows, stored));
  const verifyOff = parsed.value ? tlsVerifyOff(parsed.value) : false;
  const renamed = editing && name.trim() !== existing!.name;
  const m = useMutation({
    mutationFn: () => {
      const body = { name: name.trim(), auth_type: auth as never, config: parsed.value!, secret_refs: rowsToRefs(rows) };
      return editing
        ? unwrap(api().PATCH("/connections/{id}", { params: { path: { id: existing!.id } }, body }))
        : unwrap(api().POST("/connections", { body: { connector_id: connector, ...body } }));
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["connections"] });
      toast.success(editing ? `Connection ${name.trim()} saved` : "Connection created");
      if (existing) onSaved?.(existing.id);
      onClose();
    },
  });
  const blocked = !name.trim() || !connector || !!parsed.error || problems.some((p) => p.error);
  const setRow = (i: number, row: RefRow) => setRows((rs) => rs.map((r, j) => (j === i ? row : r)));
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        wide
        title={editing ? `Edit ${existing!.name}` : "New connection"}
        description={editing ? "Changes apply to the next action that uses this connection." : undefined}
        footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" onClick={() => m.mutate()} disabled={blocked} loading={m.isPending}>{editing ? "Save changes" : "Create connection"}</Button></>}
      >
        <div className="grid gap-4 sm:grid-cols-3">
          <FormField label="Connector" hint={editing ? "Fixed: a connection for another product is a new connection" : undefined}>
            <Select
              value={connector}
              disabled={editing}
              onChange={(e) => {
                setConnector(e.target.value);
                const c = connectors.find((x) => x.id === e.target.value);
                setAuth(connectionAuth(c?.auth_type));
                setRows(refRows(c?.secrets ?? ["api_key"], undefined));
              }}
            >
              {editing && !choices.some((c) => c.id === connector) && <option value={connector}>{sel?.title ?? connector}</option>}
              {choices.map((c) => <option key={c.id} value={c.id}>{c.title ?? c.id}</option>)}
            </Select>
          </FormField>
          <FormField label="Name" hint={renamed ? <span className="text-warn">Workflows and sources that name "{existing!.name}" must be changed too</span> : undefined}>
            <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="iris-prod" className="font-mono" />
          </FormField>
          <FormField label="Auth">
            <Select value={auth} onChange={(e) => setAuth(e.target.value)}>{AUTH_TYPES.map((a) => <option key={a}>{a}</option>)}</Select>
          </FormField>
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <div className="flex flex-col gap-3">
            <FormField label="Config (JSON)" error={parsed.error}>
              <Textarea value={config} onChange={(e) => setConfig(e.target.value)} className="min-h-[160px]" spellCheck={false} />
            </FormField>
            {supportsTlsSwitch(sel?.connection_schema) && (
              <div className="rounded-md border border-line p-3">
                <div className="flex items-center gap-3">
                  <Switch
                    checked={!verifyOff}
                    disabled={!parsed.value}
                    label="Verify TLS certificates"
                    onChange={(on) => parsed.value && setConfig(JSON.stringify(withTlsVerify(parsed.value, on), null, 2))}
                  />
                  <div className="flex flex-col">
                    <span className="text-sm font-medium">Verify TLS certificates</span>
                    <span className="text-xs text-fg-3">{verifyOff ? <>Off: <code>verify_tls: false</code> in the config</> : "On (default). For a private CA, put its PEM in ca_pem instead of turning this off."}</span>
                  </div>
                </div>
                {verifyOff && (
                  <p className="mt-2 flex gap-1.5 text-xs text-warn">
                    <AlertTriangle className="mt-px size-3.5 shrink-0" />
                    Lab use only: the server is not authenticated, so anyone on the network path could read the credentials. Every call logs a warning, and host-pinned secrets are refused.
                  </p>
                )}
              </div>
            )}
          </div>

          <div className="flex flex-col gap-1.5">
            <span className="text-xs font-medium text-fg-2">Secret references</span>
            <span className="text-xs text-fg-3">Each credential points to a stored secret by name. Values are never shown.</span>
            <div className="mt-1 flex flex-col gap-2">
              {rows.map((row, i) => (
                <SecretRefRow
                  key={i}
                  row={row}
                  stored={stored}
                  problem={problems[i]}
                  onChange={(r) => setRow(i, r)}
                  onRemove={() => setRows((rs) => rs.filter((_, j) => j !== i))}
                />
              ))}
              {!rows.length && <span className="text-xs text-fg-4">No credentials (auth none).</span>}
            </div>
            <div className="mt-1 flex flex-wrap items-center gap-2">
              <Button size="xs" variant="ghost" onClick={() => setRows((rs) => [...rs, { key: "", secret: "" }])}><Plus /> Add credential</Button>
              {can("secrets:write") && <Button size="xs" variant="ghost" onClick={() => setNewSecret(true)}><Lock /> New secret</Button>}
              {stored !== null && !stored.length && <span className="text-xs text-fg-3">No secrets stored yet: store one first.</span>}
              {stored === null && !can("secrets:read_metadata") && <span className="text-xs text-fg-3">{requires("secrets:read_metadata")} to list secret names; type the name.</span>}
            </div>
          </div>
        </div>

        {sel?.connection_schema && (
          <details>
            <summary className="cursor-pointer text-xs text-fg-3 hover:text-fg">Config schema for {sel.title ?? sel.id}</summary>
            <JsonView value={sel.connection_schema} className="mt-2" />
          </details>
        )}
        <ErrorBox error={m.error} />
        {newSecret && <SecretDialog onClose={() => setNewSecret(false)} />}
      </DialogContent>
    </Dialog>
  );
}

const OTHER = "\u0000other";

/** SecretRefRow: credential name → a stored secret picked from the list, or a typed name / env: reference. */
function SecretRefRow({ row, stored, problem, onChange, onRemove }: {
  row: RefRow;
  stored: string[] | null;
  problem: { error?: string; warn?: string };
  onChange: (r: RefRow) => void;
  onRemove: () => void;
}) {
  const [custom, setCustom] = useState(false);
  const typed = stored === null || custom || (!!row.secret && !stored.includes(row.secret));
  return (
    <div className="flex flex-col gap-1">
      <div className="flex items-center gap-2">
        <Input value={row.key} onChange={(e) => onChange({ ...row, key: e.target.value })} placeholder="api_key" className="w-32 shrink-0 font-mono" aria-label="Credential name" />
        <ArrowRight className="size-3.5 shrink-0 text-fg-4" />
        {typed ? (
          <Input
            value={row.secret}
            onChange={(e) => onChange({ ...row, secret: e.target.value })}
            placeholder="secret name or env:VAR"
            className="min-w-0 flex-1 font-mono"
            aria-label={`Secret for ${row.key || "credential"}`}
            autoFocus={custom}
          />
        ) : (
          <Select
            value={row.secret}
            onChange={(e) => (e.target.value === OTHER ? setCustom(true) : onChange({ ...row, secret: e.target.value }))}
            className="min-w-0 flex-1 font-mono"
            aria-label={`Secret for ${row.key || "credential"}`}
          >
            <option value="">Select secret…</option>
            {stored!.map((n) => <option key={n} value={n}>{n}</option>)}
            <option value={OTHER}>Other: type a name or env:VAR…</option>
          </Select>
        )}
        <Button size="icon-xs" variant="ghost" onClick={onRemove} aria-label={`Remove ${row.key || "credential"}`} tip="Remove"><X /></Button>
      </div>
      {(problem.error || problem.warn || (typed && stored !== null && stored.length > 0)) && (
        <div className="flex flex-col items-start gap-0.5 pl-[9.875rem] text-xs">
          {problem.error ? <span className="text-crit">{problem.error}</span> : problem.warn ? <span className="text-warn">{problem.warn}</span> : null}
          {typed && stored !== null && stored.length > 0 && (
            <button type="button" className="whitespace-nowrap text-accent hover:underline" onClick={() => { setCustom(false); if (row.secret && !stored.includes(row.secret)) onChange({ ...row, secret: "" }); }}>
              Choose from stored secrets
            </button>
          )}
        </div>
      )}
    </div>
  );
}
