import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { AlertTriangle, KeyRound, Lock, Pencil, Plus, Search, Trash2 } from "lucide-react";
import { api, unwrap } from "@/lib/api";
import { requires, usePerms } from "@/lib/perms";
import { scopeLabels, usedBy, workflowUse } from "@/lib/secrets";
import { useSecretNames } from "@/lib/useSecrets";
import { Page } from "@/components/Layout";
import { CopyButton, Empty, ErrorBox, PageHeader, SkeletonRows, Time } from "@/components/common";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import { Dialog, DialogContent, confirmDialog } from "@/components/ui/dialog";
import { FormField, Input } from "@/components/ui/input";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";
import { Tip } from "@/components/ui/tooltip";

export default function Secrets() {
  const qc = useQueryClient();
  const { can } = usePerms();
  const secrets = useSecretNames();
  const conns = useQuery({ queryKey: ["connections"], queryFn: () => unwrap(api().GET("/connections", { params: { query: { limit: 200 } } })), enabled: can("connections:read") });
  const [q, setQ] = useState("");
  const [editing, setEditing] = useState<{ name: string; scope?: string } | null>(null);
  const del = useMutation({
    mutationFn: (name: string) => unwrap(api().DELETE("/secrets/{name}", { params: { path: { name } } })),
    onSuccess: (_r, name) => { qc.invalidateQueries({ queryKey: ["secrets"] }); toast.success(`Secret ${name} deleted`); },
  });
  const canWrite = can("secrets:write");
  const items = useMemo(() => (secrets.data?.items ?? []).filter((s) => !q || s.name.toLowerCase().includes(q.toLowerCase())), [secrets.data, q]);

  return (
    <Page>
      <PageHeader
        title="Secrets"
        icon={<KeyRound />}
        subtitle="Names are listed so workflows and connections can reference them. Values are encrypted and can never be read back, only replaced."
        actions={<Button variant="primary" onClick={() => setEditing({ name: "" })} disabled={!canWrite} tip={canWrite ? undefined : requires("secrets:write")}><Plus /> New secret</Button>}
      >
        <div className="flex flex-wrap items-center gap-x-6 gap-y-1 text-xs text-fg-3">
          <span>In a workflow parameter: <code className="text-fg-2">secrets.&lt;name&gt;</code>, for example <code className="text-fg-2">'"Bearer " + secrets.vt_api_key'</code></span>
          <span>In a connection: <code className="text-fg-2">secret_refs: {"{"}"api_key": "&lt;name&gt;"{"}"}</code></span>
        </div>
      </PageHeader>
      {!can("secrets:read_metadata") ? (
        <Card><Empty icon={<Lock />} title="No access" text={requires("secrets:read_metadata")} /></Card>
      ) : (
        <Card className="overflow-hidden">
          <div className="border-b border-line p-3">
            <Input icon={<Search />} value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter by name" className="max-w-xs" aria-label="Filter secrets by name" />
          </div>
          {secrets.isLoading ? <SkeletonRows rows={4} /> : secrets.error ? <div className="p-4"><ErrorBox error={secrets.error} /></div> : !items.length ? (
            <Empty icon={<KeyRound />} title={q ? "No matching secrets" : "No secrets stored"} text={q ? undefined : "Store API keys and passwords here, then reference them by name."} />
          ) : (
            <Table>
              <THead><TR><TH>Name</TH><TH>Use in workflows</TH><TH>Scope</TH><TH>Used by connections</TH><TH>Updated</TH><TH /></TR></THead>
              <TBody>
                {items.map((s) => {
                  const use = workflowUse(s.name, s.scope);
                  const users = usedBy(s.name, conns.data?.items ?? []);
                  const scopes = scopeLabels(s.scope);
                  return (
                    <TR key={s.id}>
                      <TD>
                        <div className="flex items-center gap-1.5">
                          <Lock className="size-3.5 shrink-0 text-fg-3" />
                          <code className="text-sm font-medium">{s.name}</code>
                          <CopyButton value={s.name} label="Copy name" />
                        </div>
                      </TD>
                      <TD>
                        {"ref" in use ? (
                          <div className="flex items-center gap-1"><code className="rounded bg-hover px-1.5 py-0.5 text-xs">{use.ref}</code><CopyButton value={use.ref} label="Copy workflow reference" /></div>
                        ) : (
                          <Tip content={use.problem}><span className="inline-flex"><Badge tone={use.label === "connections only" ? "outline" : "yellow"}>{use.label === "connections only" ? <Lock /> : <AlertTriangle />} {use.label}</Badge></span></Tip>
                        )}
                      </TD>
                      <TD>
                        <div className="flex flex-wrap gap-1">
                          {scopes.length ? scopes.map((x) => <Badge key={x} tone="outline" className="font-mono">{x}</Badge>) : <span className="text-xs text-fg-3">anywhere</span>}
                        </div>
                      </TD>
                      <TD>
                        <div className="flex flex-wrap gap-1">
                          {users.length ? users.map((u) => <Badge key={u.conn.id + u.key} className="font-mono">{u.conn.name} · {u.key}</Badge>) : <span className="text-xs text-fg-4">—</span>}
                        </div>
                      </TD>
                      <TD className="text-sm text-fg-3"><Time iso={s.updated_at} /></TD>
                      <TD>
                        <div className="flex justify-end gap-1">
                          <Button size="sm" variant="ghost" onClick={() => setEditing({ name: s.name, scope: s.scope })} disabled={!canWrite} tip={canWrite ? "Store a new value (the old one is not shown)" : requires("secrets:write")}><Pencil /> Replace value</Button>
                          <Button
                            size="icon-sm"
                            variant="danger-ghost"
                            disabled={!canWrite}
                            tip={canWrite ? "Delete" : requires("secrets:write")}
                            aria-label={`Delete secret ${s.name}`}
                            onClick={async () => (await confirmDialog({ title: `Delete secret ${s.name}?`, body: users.length ? `Used by ${users.map((u) => u.conn.name).join(", ")}: they stop working.` : "Connections and workflows that reference it stop working.", confirm: "Delete", danger: true })) && del.mutate(s.name)}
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
      )}
      <ErrorBox error={del.error} className="mt-3" />
      {editing && <SecretDialog initial={editing} onClose={() => setEditing(null)} />}
    </Page>
  );
}

/** SecretDialog stores a new secret, or a new value for an existing one (name fixed). */
export function SecretDialog({ initial, onClose }: { initial?: { name: string; scope?: string }; onClose: () => void }) {
  const qc = useQueryClient();
  const replacing = !!initial?.name;
  const [name, setName] = useState(initial?.name ?? "");
  const [value, setValue] = useState("");
  const [scope, setScope] = useState(initial?.scope ?? "");
  const use = name ? workflowUse(name, scope) : null;
  const m = useMutation({
    mutationFn: () => unwrap(api().PUT("/secrets/{name}", { params: { path: { name } }, body: { value, scope: scope.trim() } })),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["secrets"] }); toast.success(replacing ? `New value stored for ${name}` : `Secret ${name} stored`); onClose(); },
  });
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        title={replacing ? `Replace ${name}` : "New secret"}
        description="Encrypted with the platform master key. It can never be read back, only replaced."
        footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" onClick={() => m.mutate()} disabled={!name || !value} loading={m.isPending}><Lock /> Store secret</Button></>}
      >
        <FormField label="Name" hint={use && "problem" in use ? use.problem : use ? <>Workflows reference it as <code>{use.ref}</code></> : "Letters, digits and _ (workflows cannot reference names with - or .)"}>
          <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="fortigate_api_key" className="font-mono" autoFocus={!replacing} disabled={replacing} />
        </FormField>
        <FormField label="Value"><Input type="password" value={value} onChange={(e) => setValue(e.target.value)} autoComplete="new-password" autoFocus={replacing} /></FormField>
        <FormField label="Scope" hint='Empty: usable anywhere. Or a comma-separated list: a connector id (fortigate, checkpoint, dfir_iris), workflows, ingest, host:<name>, connection:<id>, source:<name>'>
          <Input value={scope} onChange={(e) => setScope(e.target.value)} placeholder="fortigate" className="font-mono" />
        </FormField>
        <ErrorBox error={m.error} />
      </DialogContent>
    </Dialog>
  );
}
