import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { AlertTriangle, ArrowRight, FlaskConical, ListTree, Pencil, Plus, Radio, Wand2 } from "lucide-react";
import { Link } from "react-router-dom";
import { api, unwrap, type Source } from "@/lib/api";
import { pct } from "@/lib/format";
import { requires, usePerms } from "@/lib/perms";
import { Page } from "@/components/Layout";
import { Empty, ErrorBox, JsonView, PageHeader, SkeletonRows, StatusBadge, Time } from "@/components/common";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import { Dialog, DialogContent } from "@/components/ui/dialog";
import { FormField, Input, Segmented, Select, Switch, Textarea } from "@/components/ui/input";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";

export default function Sources() {
  const { can } = usePerms();
  const q = useQuery({ queryKey: ["sources"], queryFn: () => unwrap(api().GET("/sources", { params: { query: { limit: 200, sort: "name" } } })), refetchInterval: 30_000 });
  const [testing, setTesting] = useState<Source | null>(null);
  const [fields, setFields] = useState<Source | null>(null);
  const [editing, setEditing] = useState<Source | null>(null);
  const qc = useQueryClient();
  const toggle = useMutation({
    mutationFn: (s: Source) => unwrap(api().PATCH("/sources/{id}", { params: { path: { id: s.id } }, body: { enabled: !s.enabled } as never })),
    onSuccess: (s) => { qc.invalidateQueries({ queryKey: ["sources"] }); toast.success(`${s.name} ${s.enabled ? "enabled" : "disabled"}`); },
  });
  const canWrite = can("sources:write");
  return (
    <Page>
      <PageHeader
        title="Sources"
        subtitle="Where events come from: transport adapter, parser, mapping and filter sets."
        actions={
          <Button variant="primary" asChild={canWrite} disabled={!canWrite} tip={canWrite ? "Pull records from a connector on a schedule" : requires("sources:write")}>
            {canWrite ? <Link to="/sources/new"><Plus /> New source</Link> : <span><Plus /> New source</span>}
          </Button>
        }
      />
      <Card className="overflow-hidden">
        {q.isLoading ? <SkeletonRows rows={4} /> : q.error ? <div className="p-4"><ErrorBox error={q.error} /></div> : !q.data!.items.length ? (
          <Empty icon={<Radio />} title="No sources" text="Run `soar seed` to install the built-in Wazuh source pack." />
        ) : (
          <Table>
            <THead><TR><TH>Source</TH><TH>Pipeline</TH><TH>Health</TH><TH className="text-right">Rate</TH><TH className="text-right">Errors</TH><TH>Last event</TH><TH>Enabled</TH><TH /></TR></THead>
            <TBody>
              {q.data!.items.map((s) => (
                <TR key={s.id}>
                  <TD>
                    <div className="font-medium">{s.name}</div>
                    <div className="text-xs text-fg-3">{s.system}{s.schedule ? ` · ${s.schedule}` : ""}</div>
                  </TD>
                  <TD>
                    <div className="flex flex-wrap items-center gap-1 text-xs">
                      <Badge>{s.adapter}</Badge><ArrowRight className="size-3 text-fg-4" /><Badge>{s.parser}</Badge><ArrowRight className="size-3 text-fg-4" />
                      <Badge tone="outline" className="font-mono">{s.mapping_id}</Badge>
                      {(s.filters ?? []).length > 0 && <span className="text-fg-3">+{s.filters!.length} filter{s.filters!.length > 1 ? "s" : ""}</span>}
                    </div>
                  </TD>
                  <TD><StatusBadge status={s.enabled ? s.health?.status || "unknown" : "disabled"} /></TD>
                  <TD className="tabular text-right text-sm">{s.health?.rate_per_sec ? `${s.health.rate_per_sec.toFixed(1)}/s` : "—"}</TD>
                  <TD className="tabular text-right text-sm">{s.health?.error_rate ? <span className={s.health.error_rate > 0.05 ? "text-crit" : ""}>{pct(s.health.error_rate)}</span> : "—"}</TD>
                  <TD className="text-sm text-fg-2"><Time iso={s.health?.last_event_at} /></TD>
                  <TD><Switch checked={s.enabled} onChange={() => toggle.mutate(s)} disabled={!canWrite || toggle.isPending} label={`Enable ${s.name}`} /></TD>
                  <TD className="text-right">
                    <div className="flex justify-end gap-1">
                      {s.adapter === "action" ? (
                        <Button size="sm" variant="ghost" asChild={canWrite} disabled={!canWrite} tip={canWrite ? "Connection, conditions, schedule, mapping" : requires("sources:write")}>
                          {canWrite ? <Link to={`/sources/${s.id}/edit`}><Pencil /> Edit</Link> : <span><Pencil /> Edit</span>}
                        </Button>
                      ) : s.adapter !== "webhook" && (
                        <Button size="sm" variant="ghost" onClick={() => setEditing(s)} disabled={!canWrite} tip={canWrite ? "Connection, schedule and settings" : requires("sources:write")}><Pencil /> Edit</Button>
                      )}
                      <Button size="sm" variant="ghost" onClick={() => setFields(s)} disabled={!can("sources:read")} tip="Field catalog, gaps and coverage"><ListTree /> Fields</Button>
                      <Button size="sm" variant="ghost" onClick={() => setTesting(s)} disabled={!can("sources:read")} tip={can("sources:read") ? undefined : requires("sources:read")}><FlaskConical /> Test</Button>
                    </div>
                  </TD>
                </TR>
              ))}
            </TBody>
          </Table>
        )}
      </Card>
      <ErrorBox error={toggle.error} className="mt-3" />
      {testing && <TestSource s={testing} onClose={() => setTesting(null)} />}
      {fields && <SourceFields s={fields} onClose={() => setFields(null)} />}
      {editing && <EditPullSource s={editing} onClose={() => setEditing(null)} />}
    </Page>
  );
}

/** EditPullSource edits a pull or stream source of a built-in adapter (fortisiem, poll_http,
 *  kafka...): its connection, schedule and adapter settings. Action sources use the wizard. */
function EditPullSource({ s, onClose }: { s: Source; onClose: () => void }) {
  const qc = useQueryClient();
  const conns = useQuery({ queryKey: ["connections"], queryFn: () => unwrap(api().GET("/connections", { params: { query: { limit: 200 } } })) });
  const cfg0 = { ...((s.config ?? {}) as Record<string, unknown>) };
  const [connection, setConnection] = useState(typeof cfg0.connection === "string" ? cfg0.connection : "");
  delete cfg0.connection;
  const [schedule, setSchedule] = useState(s.schedule ?? "");
  const [config, setConfig] = useState(JSON.stringify(cfg0, null, 2));
  let parsed: Record<string, unknown> | null = null;
  let parseError: string | null = null;
  try {
    const v = JSON.parse(config || "{}");
    if (v && typeof v === "object" && !Array.isArray(v)) parsed = v; else parseError = "Settings must be a JSON object";
  } catch (e) { parseError = e instanceof Error ? e.message : String(e); }
  const names = (conns.data?.items ?? []).map((c) => c.name);
  const m = useMutation({
    mutationFn: () => unwrap(api().PATCH("/sources/{id}", {
      params: { path: { id: s.id } },
      body: { ...(schedule ? { schedule } : {}), config: { ...parsed, ...(connection ? { connection } : {}) } } as never,
    })),
    onSuccess: (x) => { qc.invalidateQueries({ queryKey: ["sources"] }); toast.success(`${x.name} saved`); onClose(); },
  });
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        wide
        title={`Edit ${s.name}`}
        description={`Adapter ${s.adapter}. Mapping and filter sets stay as they are.`}
        footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" onClick={() => m.mutate()} loading={m.isPending} disabled={!!parseError}>Save</Button></>}
      >
        <div className="grid gap-4 sm:grid-cols-2">
          <FormField label="Connection" hint={connection && !names.includes(connection) ? `No connection is named “${connection}” (names are case-sensitive)` : "By exact name"}>
            <Select value={connection} onChange={(e) => setConnection(e.target.value)}>
              <option value="">none</option>
              {[...new Set([connection, ...names].filter(Boolean))].map((n) => <option key={n}>{n}</option>)}
            </Select>
          </FormField>
          {s.schedule !== undefined && (
            <FormField label="Schedule" hint='"every 30s", "every 5m"'>
              <Input value={schedule} onChange={(e) => setSchedule(e.target.value)} />
            </FormField>
          )}
        </div>
        <FormField label="Settings (JSON)" error={parseError ?? undefined} className="mt-4">
          <Textarea value={config} onChange={(e) => setConfig(e.target.value)} className="min-h-[220px]" spellCheck={false} />
        </FormField>
        <ErrorBox error={m.error} className="mt-3" />
      </DialogContent>
    </Dialog>
  );
}

const sample = `{
  "id": "1793256511.10907",
  "timestamp": "2026-10-29T12:48:31.597+0600",
  "rule": { "id": "5715", "level": 3, "description": "sshd: authentication success." },
  "agent": { "id": "001", "name": "web-1" },
  "data": { "srcip": "10.10.192.1", "dstuser": "root" }
}`;

function TestSource({ s, onClose }: { s: Source; onClose: () => void }) {
  const [payload, setPayload] = useState(sample);
  let parseError: string | null = null;
  try { JSON.parse(payload); } catch (e) { parseError = e instanceof Error ? e.message : String(e); }
  const m = useMutation({ mutationFn: () => unwrap(api().POST("/sources/{id}/test", { params: { path: { id: s.id } }, body: { payload: JSON.parse(payload) } })) });
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent wide title={`Test ${s.name}`} description="Runs a sample through the parser, filters and mapping. Nothing is stored or published.">
        <div className="grid gap-4 lg:grid-cols-2">
          <div className="flex flex-col gap-2">
            <span className="label">Sample payload</span>
            <Textarea className="h-72" value={payload} onChange={(e) => setPayload(e.target.value)} spellCheck={false} />
            {parseError && <span className="text-xs text-crit">{parseError}</span>}
            <Button variant="primary" onClick={() => m.mutate()} loading={m.isPending} disabled={!!parseError}><FlaskConical /> Run test</Button>
          </div>
          <div className="flex min-w-0 flex-col gap-2">
            <span className="label">Result</span>
            <ErrorBox error={m.error} />
            {m.data ? <JsonView value={m.data} className="[&_pre]:max-h-[330px]" /> : <div className="flex h-72 items-center justify-center rounded-md border border-dashed border-line text-sm text-fg-4">The normalized alert appears here</div>}
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}

type Filter = "all" | "gaps" | "unmapped";

/** SourceFields: every raw field the source sent, whether the mapping reads it, gaps, coverage. */
function SourceFields({ s, onClose }: { s: Source; onClose: () => void }) {
  const [filter, setFilter] = useState<Filter>("gaps");
  const fields = useQuery({
    queryKey: ["source-fields", s.id, filter],
    queryFn: () => unwrap(api().GET("/sources/{id}/fields", { params: { path: { id: s.id }, query: { filter } } })),
  });
  const cov = useQuery({ queryKey: ["source-coverage", s.id], queryFn: () => unwrap(api().GET("/sources/{id}/coverage", { params: { path: { id: s.id } } })) });
  const items = fields.data?.items ?? [];
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        wide
        title={`${s.name}: fields`}
        description={<>Raw fields seen in recent events and what <code>{s.mapping_id}</code> does with them. Updated every 30 seconds by the ingest services.</>}
        footer={<Button asChild variant="primary"><Link to={`/mappings?mapping=${encodeURIComponent(s.mapping_id)}&source=${encodeURIComponent(s.name)}`}><Wand2 /> Open in mapping studio</Link></Button>}
      >
        <div className="grid gap-4 md:grid-cols-[1fr_260px]">
          <div className="flex min-w-0 flex-col gap-2">
            <Segmented<Filter> value={filter} onChange={setFilter} options={[{ value: "gaps", label: "Gaps" }, { value: "unmapped", label: "Not mapped" }, { value: "all", label: "All" }]} />
            <ErrorBox error={fields.error} />
            <div className="max-h-[52vh] overflow-y-auto rounded-md border border-line">
              {fields.isLoading && <div className="p-3 text-xs text-fg-3">Loading…</div>}
              {!fields.isLoading && !items.length && (
                <div className="p-3 text-xs text-fg-3">{filter === "gaps" ? "No gaps: every IP, hash, e-mail and URL seen reached the alerts." : "Nothing recorded yet for this source."}</div>
              )}
              {items.map((f) => (
                <div key={f.id} className="border-b border-line/60 px-3 py-2 text-xs last:border-0">
                  <div className="flex items-center gap-2">
                    <code className="truncate text-fg">{f.path}</code>
                    {f.gap && <Badge tone="yellow"><AlertTriangle /> {f.gap_type} gap · {f.gap_count}</Badge>}
                    {f.mapped ? <Badge tone="green">mapped</Badge> : <Badge tone="outline">not mapped</Badge>}
                    <span className="ml-auto tabular text-fg-3">{f.count} event{f.count === 1 ? "" : "s"}</span>
                  </div>
                  <div className="mt-0.5 flex flex-wrap gap-x-3 text-fg-3">
                    <span>{Object.keys(f.types ?? {}).join(", ")}</span>
                    {(f.samples ?? []).slice(0, 3).map((x, i) => <code key={i} className="truncate">{x}</code>)}
                  </div>
                </div>
              ))}
            </div>
          </div>
          <div className="flex flex-col gap-2">
            <div className="text-2xs font-medium uppercase tracking-[0.05em] text-fg-3">Coverage · {cov.data?.alerts ?? 0} alert{cov.data?.alerts === 1 ? "" : "s"}</div>
            {(cov.data?.paths ?? []).map((p) => (
              <div key={p.path} className="text-xs">
                <div className="flex justify-between"><code className="truncate text-fg-2">{p.path}</code><span className="tabular text-fg-3">{p.percent}%</span></div>
                <div className="mt-0.5 h-1.5 rounded-full bg-hover"><div className="h-1.5 rounded-full bg-accent" style={{ width: `${Math.min(100, p.percent ?? 0)}%` }} /></div>
              </div>
            ))}
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}
