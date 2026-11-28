import { Fragment, useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "react-router-dom";
import { toast } from "sonner";
import { ArrowLeft, ArrowRight, Check, CloudDownload, Database, Eye, Filter, Plug, Save, Timer } from "lucide-react";
import { api, unwrap, type Schemas } from "@/lib/api";
import { requires, usePerms } from "@/lib/perms";
import { cn } from "@/lib/utils";
import { Page } from "@/components/Layout";
import { Empty, ErrorBox, JsonView, Loading, ObservableChip, PageHeader, SeverityBadge } from "@/components/common";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import { Checkbox, FormField, Input, Select, Switch, Textarea } from "@/components/ui/input";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";
import { conditionDefault, sourceNameFor, uniqueName, type JSONSchema } from "@/lib/ingest";

type IngestSpec = Schemas["IngestSpec"];
type SampleResult = Schemas["SourceSampleResult"];

const STEPS = [
  { id: "data", label: "Data", icon: Database },
  { id: "connection", label: "Connection", icon: Plug },
  { id: "conditions", label: "Conditions", icon: Filter },
  { id: "schedule", label: "Schedule", icon: Timer },
  { id: "preview", label: "Preview", icon: Eye },
  { id: "save", label: "Save", icon: Save },
] as const;

const SCHEDULES = ["every 30s", "every 60s", "every 5m", "every 15m", "every 1h"];
const LOOKBACKS = ["15m", "1h", "6h", "24h", "72h"];
const NAME_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;

/** SourceWizard creates a source that pulls through a connector action (adapter "action"),
 *  or edits one: data, connection, conditions, schedule, a sample preview, then save. */
export default function SourceWizard() {
  const { id } = useParams();
  const editing = !!id;
  const nav = useNavigate();
  const qc = useQueryClient();
  const { can } = usePerms();

  const connectors = useQuery({ queryKey: ["connectors"], queryFn: () => unwrap(api().GET("/connectors")) });
  const conns = useQuery({ queryKey: ["connections"], queryFn: () => unwrap(api().GET("/connections", { params: { query: { limit: 200 } } })) });
  const mappings = useQuery({ queryKey: ["mappings", "all"], queryFn: () => unwrap(api().GET("/mappings", { params: { query: { limit: 200, sort: "name" } } })) });
  const existing = useQuery({ queryKey: ["source", id], enabled: editing, queryFn: () => unwrap(api().GET("/sources/{id}", { params: { path: { id: id! } } })) });
  const allSources = useQuery({ queryKey: ["sources"], queryFn: () => unwrap(api().GET("/sources", { params: { query: { limit: 200, sort: "name" } } })) });
  const taken = useMemo(() => new Set((allSources.data?.items ?? []).map((s) => s.name)), [allSources.data]);

  const [step, setStep] = useState(0);
  const [ref, setRef] = useState(""); // <connector>/<ingest id>
  const [connection, setConnection] = useState("");
  const [params, setParams] = useState<Record<string, unknown>>({});
  const [condition, setCondition] = useState(""); // CEL over raw, checked by SOAR
  const [keptFilters, setKeptFilters] = useState<string[]>([]); // other filter sets of an edited source
  const [schedule, setSchedule] = useState("every 60s");
  const [lookback, setLookback] = useState("1h");
  const [pageSize, setPageSize] = useState(100);
  const [mapping, setMapping] = useState("");
  const [name, setName] = useState("");
  const [enabled, setEnabled] = useState(true);
  const [sample, setSample] = useState<SampleResult | null>(null);

  const specs = useMemo(() => (connectors.data?.items ?? []).flatMap((c) => (c.ingest ?? []).map((s) => ({ ...s, connectorTitle: c.title || c.id }))), [connectors.data]);
  const spec: (IngestSpec & { connectorTitle: string }) | undefined = specs.find((s) => `${s.connector}/${s.id}` === ref);
  const manifests = useQuery({
    queryKey: ["connector-actions", spec?.connector],
    enabled: !!spec,
    queryFn: () => unwrap(api().GET("/connectors/{id}/actions", { params: { path: { id: spec!.connector } } })),
  });
  const actionSchema = (manifests.data?.items ?? []).find((m) => m.id === spec?.action)?.params_schema as JSONSchema | undefined;
  const fits = (conns.data?.items ?? []).filter((c) => c.connector_id === spec?.connector);

  // edit mode: fill the form from the stored source (once)
  const [loaded, setLoaded] = useState(false);
  useEffect(() => {
    const s = existing.data;
    if (!s || loaded) return;
    const cfg = (s.config ?? {}) as Record<string, unknown>;
    setRef(String(cfg.ingest ?? ""));
    setConnection(String(cfg.connection ?? ""));
    setParams((cfg.params as Record<string, unknown>) ?? {});
    setSchedule(s.schedule || "every 60s");
    const cur = (cfg.cursor ?? {}) as Record<string, unknown>;
    if (typeof cur.initial === "string") setLookback(cur.initial);
    if (typeof cfg.page_size === "number") setPageSize(cfg.page_size);
    setMapping(s.mapping_id);
    setName(s.name);
    setEnabled(s.enabled);
    const own = (s.filters ?? []).find((f) => f.startsWith(`${s.name}-filter@`));
    setKeptFilters((s.filters ?? []).filter((f) => f !== own));
    if (own) {
      // filter ids are derived hashes: find the stored version by name
      const [fname, fver] = own.split("@");
      unwrap(api().GET("/filters", { params: { query: { name: fname, limit: 200 } } }))
        .then((page) => {
          const fs = page.items.find((f) => String(f.version) === fver);
          if (!fs) throw new Error("not found");
          const rules = (fs.rules ?? []) as { action?: string; when?: string }[];
          if (rules.length === 1 && rules[0].action === "keep" && rules[0].when) setCondition(rules[0].when);
          else setKeptFilters((k) => [...k, own]); // not ours to edit: keep it as it is
        })
        .catch(() => setKeptFilters((k) => [...k, own]));
    }
    setStep(2);
    setLoaded(true);
  }, [existing.data, loaded]);

  // choosing what to pull fills the spec's suggestions
  const pick = (s: IngestSpec) => {
    const r = `${s.connector}/${s.id}`;
    setRef(r);
    setParams({});
    setMapping(s.mapping ?? "");
    setPageSize(s.page_size || 100);
    if (s.schedule) setSchedule(s.schedule);
    if (!editing) setName(uniqueName(sourceNameFor(s), taken));
    const only = (conns.data?.items ?? []).filter((c) => c.connector_id === s.connector);
    setConnection(only.length === 1 ? only[0].name : "");
    setSample(null);
    setStep(1);
  };

  const filterSet = condition.trim()
    ? { mode: "first_match", default: "drop", rules: [{ name: "condition", stage: "pre_map", action: "keep", when: condition.trim() }] }
    : undefined;

  const fetchSample = useMutation({
    mutationFn: () => unwrap(api().POST("/sources/sample", {
      body: { connection, ingest: ref, params, lookback, limit: 20, mapping: mapping || undefined, filters: keptFilters, filter: filterSet } as never,
    })),
    onSuccess: (r) => setSample(r as SampleResult),
  });

  const save = useMutation({
    mutationFn: async () => {
      const filters = [...keptFilters];
      if (filterSet) {
        const fs = await unwrap(api().POST("/filters", { body: { name: `${name}-filter`, ...filterSet } as never }));
        filters.push(`${fs.name}@${fs.version}`);
      }
      const config = { connection, ingest: ref, params, page_size: pageSize, cursor: { initial: lookback, overlap: "120s" } };
      if (editing) {
        return unwrap(api().PATCH("/sources/{id}", { params: { path: { id: id! } }, body: { mapping, filters, schedule, config, enabled } as never }));
      }
      return unwrap(api().POST("/sources", {
        body: { name, system: spec?.connector ?? name, adapter: "action", parser: "json", mapping, filters, schedule, config, enabled } as never,
      }));
    },
    onSuccess: (s) => {
      qc.invalidateQueries({ queryKey: ["sources"] });
      toast.success(editing ? `${s.name} saved` : `${s.name} created${s.enabled ? ": the first poll runs within a few seconds" : ""}`);
      nav("/sources");
    },
  });

  if (!can("sources:write")) {
    return <Page><Empty title="Not allowed" text={requires("sources:write")} /></Page>;
  }
  if (connectors.isLoading || (editing && existing.isLoading)) return <Page><Loading /></Page>;

  const nameError = editing ? undefined : !NAME_RE.test(name) ? "Use lowercase letters, digits, - and _" : taken.has(name) ? `A source named ${name} already exists` : undefined;
  const ready = [!!spec, !!connection, true, !nameError, true, true];
  const canGo = (i: number) => ready.slice(0, i).every(Boolean);
  const mappingChoices = (mappings.data?.items ?? []).filter((m) => (m as { kind?: string }).kind !== "content" && (m as { kind?: string }).kind !== "outbound");

  return (
    <Page>
      <PageHeader
        title={editing ? `Edit ${name}` : "New source"}
        subtitle="Pull records from a connector on a schedule; they become alerts that workflows can act on."
        actions={<Button variant="ghost" asChild><Link to="/sources"><ArrowLeft /> Sources</Link></Button>}
      />
      <div className="grid gap-4 lg:grid-cols-[200px_1fr]">
        <nav className="flex gap-1 overflow-x-auto lg:flex-col">
          {STEPS.map((s, i) => (
            <button
              key={s.id}
              type="button"
              disabled={!canGo(i) || (editing && i === 0)}
              onClick={() => setStep(i)}
              className={cn(
                "flex shrink-0 items-center gap-2 rounded-md px-2.5 py-1.5 text-left text-sm transition-colors disabled:opacity-40",
                i === step ? "bg-accent/10 font-medium text-accent" : "text-fg-2 hover:bg-hover",
              )}
            >
              <span className={cn("grid size-5 place-items-center rounded-full border text-2xs", i < step && ready[i] ? "border-good bg-good/10 text-good" : "border-line-strong")}>
                {i < step && ready[i] ? <Check className="size-3" /> : i + 1}
              </span>
              {s.label}
            </button>
          ))}
        </nav>

        <Card className="p-5">
          {step === 0 && (
            <StepData specs={specs} current={ref} onPick={pick} error={connectors.error} />
          )}

          {step === 1 && spec && (
            <div className="space-y-4">
              <Heading title="Connection" text={`The ${spec.connectorTitle} connection to read from. Its credentials stay encrypted and are used only to run ${spec.action}.`} />
              {fits.length === 0 ? (
                <Empty title={`No ${spec.connectorTitle} connection yet`} text={<>Create one under <Link className="text-accent underline" to="/connections">Connections</Link> (connector {spec.connector}), test it, then come back.</>} />
              ) : (
                <FormField label="Connection" hint="Names are case-sensitive; the list shows only connections of this connector.">
                  <Select value={connection} onChange={(e) => setConnection(e.target.value)}>
                    <option value="">Choose…</option>
                    {fits.map((c) => <option key={c.id} value={c.name}>{c.name}</option>)}
                  </Select>
                </FormField>
              )}
            </div>
          )}

          {step === 2 && spec && (
            <div className="space-y-5">
              <Heading title="Conditions" text="Which records to pull. Conditions sent to the product cut the volume at the source; the extra condition is checked by SOAR for anything the product cannot filter." />
              {(spec.conditions ?? []).length === 0 && <p className="text-sm text-fg-3">{spec.connectorTitle} offers no conditions for {spec.title.toLowerCase()}: every record in the window is read.</p>}
              {(spec.conditions ?? []).map((c) => (
                <ConditionField
                  key={c}
                  name={c}
                  schema={actionSchema?.properties?.[c]}
                  value={c in params ? params[c] : conditionDefault(spec, actionSchema, c)}
                  onChange={(v) => setParams((p) => ({ ...p, [c]: v }))}
                />
              ))}
              <FormField
                label="Extra condition (checked by SOAR, optional)"
                hint={<>A CEL expression over the record as {spec.connectorTitle} returns it (<code>raw</code>); records that do not match are dropped. Example: <code>to_int(get_path(raw, "eventSeverity"), 0) &gt;= 9</code>.</>}
              >
                <Textarea value={condition} onChange={(e) => setCondition(e.target.value)} placeholder='to_int(get_path(raw, "eventSeverity"), 0) >= 9' className="min-h-[64px]" spellCheck={false} />
              </FormField>
              {keptFilters.length > 0 && <p className="text-xs text-fg-3">Also applied: {keptFilters.map((f) => <Badge key={f} tone="outline" className="mr-1 font-mono">{f}</Badge>)}</p>}
            </div>
          )}

          {step === 3 && spec && (
            <div className="space-y-4">
              <Heading title="Schedule" text="How often SOAR asks for new records. Each poll reads from where the last one stopped and re-reads a short overlap, so nothing is missed or pulled twice." />
              <div className="grid gap-4 sm:grid-cols-3">
                <FormField label="Poll">
                  <Select value={schedule} onChange={(e) => setSchedule(e.target.value)}>
                    {[...new Set([...SCHEDULES, schedule])].map((s) => <option key={s}>{s}</option>)}
                  </Select>
                </FormField>
                <FormField label="First poll reaches back" hint="Also the sample's window">
                  <Select value={lookback} onChange={(e) => setLookback(e.target.value)}>
                    {[...new Set([...LOOKBACKS, lookback])].map((s) => <option key={s}>{s}</option>)}
                  </Select>
                </FormField>
                <FormField label="Records per call" hint="1–1000">
                  <Input type="number" min={1} max={1000} value={pageSize} onChange={(e) => setPageSize(Math.max(1, Math.min(1000, Number(e.target.value) || 1)))} />
                </FormField>
              </div>
              {!editing && (
                <FormField label="Source name" hint="Lowercase letters, digits, - and _. Workflows trigger on it: alert.source_id == &quot;name&quot;." error={name ? nameError : undefined}>
                  <Input value={name} onChange={(e) => setName(e.target.value)} className="font-mono" />
                </FormField>
              )}
            </div>
          )}

          {step === 4 && spec && (
            <div className="space-y-4">
              <Heading title="Preview" text={`Fetch up to 20 recent records (last ${lookback}) and see what each becomes: kept or dropped by the conditions, and the alert the mapping makes. Nothing is stored.`} />
              <div className="flex flex-wrap items-end gap-3">
                <FormField label="Mapping" className="min-w-[260px] flex-1">
                  <Select value={mapping} onChange={(e) => setMapping(e.target.value)}>
                    <option value="">Choose…</option>
                    {[...new Set([mapping, ...mappingChoices.map((m) => `${m.name}@${m.version}`)].filter(Boolean))].map((m) => <option key={m}>{m}</option>)}
                  </Select>
                </FormField>
                <Button variant="primary" onClick={() => fetchSample.mutate()} loading={fetchSample.isPending} disabled={!connection}><CloudDownload /> Fetch sample</Button>
              </div>
              <ErrorBox error={fetchSample.error} />
              {sample && <SampleView r={sample} />}
              {mapping && <p className="text-xs text-fg-3">Refine the mapping later in <Link className="text-accent underline" to={`/mappings?mapping=${encodeURIComponent(mapping)}${editing ? `&source=${encodeURIComponent(name)}` : ""}`}>Mappings</Link>; the source keeps the version you choose here.</p>}
            </div>
          )}

          {step === 5 && spec && (
            <div className="space-y-4">
              <Heading title={editing ? "Save changes" : "Create the source"} text="Check the summary, then save. The collector picks the change up within a few seconds." />
              <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[180px_1fr]">
                <Summary k="Name" v={<span className="font-mono">{name}</span>} />
                <Summary k="Data" v={`${spec.connectorTitle} · ${spec.title}`} />
                <Summary k="Connection" v={connection} />
                <Summary k="Conditions" v={<code className="text-xs">{JSON.stringify({ ...Object.fromEntries((spec.conditions ?? []).map((c) => [c, conditionDefault(spec, actionSchema, c)])), ...params })}</code>} />
                <Summary k="Extra condition" v={condition.trim() ? <code className="text-xs">{condition.trim()}</code> : "none"} />
                <Summary k="Schedule" v={`${schedule}, first poll reaches back ${lookback}, ${pageSize} per call`} />
                <Summary k="Mapping" v={mapping ? <span className="font-mono">{mapping}</span> : <span className="text-crit">choose one in Preview</span>} />
                <Summary k="Trigger workflows with" v={<code className="text-xs">alert.source_id == "{name}"</code>} />
              </dl>
              <div className="flex items-center gap-2"><Switch checked={enabled} onChange={setEnabled} label="Enabled" /> <span className="text-sm">{enabled ? "Start pulling now" : "Save disabled"}</span></div>
              <ErrorBox error={save.error} />
            </div>
          )}

          <div className="mt-6 flex justify-between border-t border-line pt-4">
            <Button variant="ghost" onClick={() => setStep((s) => Math.max(editing ? 1 : 0, s - 1))} disabled={step === 0 || (editing && step === 1)}><ArrowLeft /> Back</Button>
            {step < STEPS.length - 1 ? (
              <Button variant="primary" onClick={() => setStep((s) => s + 1)} disabled={!ready[step] || step === 0}>Next <ArrowRight /></Button>
            ) : (
              <Button variant="primary" onClick={() => save.mutate()} loading={save.isPending} disabled={!mapping || !connection || !!nameError}><Save /> {editing ? "Save" : "Create source"}</Button>
            )}
          </div>
        </Card>
      </div>
    </Page>
  );
}

function Heading({ title, text }: { title: string; text: string }) {
  return (
    <div>
      <h2 className="text-[15px] font-semibold">{title}</h2>
      <p className="mt-0.5 text-sm text-fg-3">{text}</p>
    </div>
  );
}

function Summary({ k, v }: { k: string; v: React.ReactNode }) {
  return (
    <>
      <dt className="text-fg-3">{k}</dt>
      <dd className="min-w-0 break-words">{v}</dd>
    </>
  );
}

function StepData({ specs, current, onPick, error }: { specs: (IngestSpec & { connectorTitle: string })[]; current: string; onPick: (s: IngestSpec) => void; error: unknown }) {
  return (
    <div className="space-y-4">
      <Heading title="What to pull" text="Connectors that can feed records into SOAR. Webhook and stream sources (Wazuh push, syslog, Kafka) are set up differently: see docs/running.md section 5." />
      <ErrorBox error={error} />
      {specs.length === 0 ? (
        <Empty title="No connector offers ingestion" text="A connector offers it with an ingest entry in its manifest (docs/running.md section 5.7)." />
      ) : (
        <div className="grid gap-2 sm:grid-cols-2">
          {specs.map((s) => {
            const r = `${s.connector}/${s.id}`;
            return (
              <button
                key={r}
                type="button"
                onClick={() => onPick(s)}
                className={cn("rounded-lg border p-3 text-left transition-colors hover:border-accent/60 hover:bg-hover", r === current ? "border-accent bg-accent/5" : "border-line-strong")}
              >
                <div className="flex items-center gap-2">
                  <span className="font-medium">{s.connectorTitle}</span>
                  <Badge tone="outline">{s.title}</Badge>
                </div>
                {s.description && <p className="mt-1 text-xs text-fg-3">{s.description}</p>}
                <p className="mt-1.5 font-mono text-2xs text-fg-4">{s.action}</p>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}

/** ConditionField renders one action parameter from its JSON schema: labelled choices as
 *  checkboxes or a select, booleans as a switch, numbers and text as inputs, anything else as JSON. */
function ConditionField({ name, schema, value, onChange }: { name: string; schema?: JSONSchema; value: unknown; onChange: (v: unknown) => void }) {
  const s = schema ?? {};
  const label = name.replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase());
  const choicesOf = (x?: JSONSchema) =>
    x?.oneOf?.filter((o) => "const" in o).map((o) => ({ value: o.const, title: o.title ?? String(o.const) })) ??
    x?.enum?.map((v) => ({ value: v, title: String(v) }));
  const types = Array.isArray(s.type) ? s.type : [s.type];
  const itemChoices = types.includes("array") ? choicesOf(s.items) : undefined;
  if (itemChoices?.length) {
    const list = Array.isArray(value) ? value : [];
    return (
      <FormField label={label} hint={s.description}>
        <div className="flex flex-wrap gap-x-4 gap-y-2">
          {itemChoices.map((c) => (
            <label key={String(c.value)} className="flex items-center gap-2 text-sm">
              <Checkbox
                checked={list.includes(c.value)}
                onChange={(on) => onChange(on ? [...list, c.value] : list.filter((x) => x !== c.value))}
              />
              {c.title}
            </label>
          ))}
        </div>
      </FormField>
    );
  }
  const choices = choicesOf(s);
  if (choices?.length) {
    return (
      <FormField label={label} hint={s.description}>
        <Select value={JSON.stringify(value ?? null)} onChange={(e) => onChange(JSON.parse(e.target.value))}>
          {choices.map((c) => <option key={String(c.value)} value={JSON.stringify(c.value)}>{c.title}</option>)}
        </Select>
      </FormField>
    );
  }
  if (types.includes("boolean")) {
    return <FormField label={label} hint={s.description}><Switch checked={!!value} onChange={onChange} label={label} /></FormField>;
  }
  if (types.includes("integer") || types.includes("number")) {
    return (
      <FormField label={label} hint={s.description}>
        <Input type="number" min={s.minimum} max={s.maximum} value={value === undefined || value === null ? "" : String(value)} onChange={(e) => onChange(e.target.value === "" ? undefined : Number(e.target.value))} />
      </FormField>
    );
  }
  if (types.includes("string")) {
    return <FormField label={label} hint={s.description}><Input value={String(value ?? "")} onChange={(e) => onChange(e.target.value || undefined)} /></FormField>;
  }
  return <JsonField label={label} hint={s.description} value={value} onChange={onChange} />;
}

function JsonField({ label, hint, value, onChange }: { label: string; hint?: string; value: unknown; onChange: (v: unknown) => void }) {
  const [text, setText] = useState(value === undefined ? "" : JSON.stringify(value));
  const [err, setErr] = useState<string>();
  return (
    <FormField label={label} hint={hint} error={err}>
      <Input
        className="font-mono"
        value={text}
        onChange={(e) => setText(e.target.value)}
        onBlur={() => {
          if (!text.trim()) { setErr(undefined); onChange(undefined); return; }
          try { onChange(JSON.parse(text)); setErr(undefined); } catch { setErr("Not valid JSON"); }
        }}
      />
    </FormField>
  );
}

function SampleView({ r }: { r: SampleResult }) {
  const [open, setOpen] = useState<number | null>(null);
  if (!r.ok) {
    return <div className="rounded-md border border-crit/30 bg-crit/5 p-3 text-sm text-crit">Sample failed: {r.error || r.status}. <Link className="underline" to={`/executions/${r.execution_id}`}>Open the execution</Link></div>;
  }
  if (!r.records.length) {
    return <Empty title="No records in this window" text="Widen “First poll reaches back” or loosen the conditions, then fetch again." />;
  }
  const preview = r.preview ?? [];
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap gap-2 text-sm">
        <Badge>{r.records.length} fetched</Badge>
        {preview.length > 0 && <><Badge tone="green">{r.kept} become alerts</Badge><Badge tone="yellow">{r.filtered} dropped by conditions</Badge>{r.failed > 0 && <Badge tone="red">{r.failed} failed to map</Badge>}</>}
      </div>
      <div className="overflow-hidden rounded-md border border-line">
        <Table>
          <THead><TR><TH className="w-24">Result</TH><TH>Severity</TH><TH>Alert title</TH><TH>Source</TH></TR></THead>
          <TBody>
            {r.records.map((rec, i) => {
              const p = preview[i];
              const a = p?.alert;
              const srcs = (a?.observables ?? []).filter((o) => o.type === "ip" && o.role === "source");
              return (
                <Fragment key={i}>
                  <TR className="cursor-pointer" onClick={() => setOpen(open === i ? null : i)}>
                    <TD>{!p ? <Badge>record</Badge> : p.error ? <Badge tone="red">error</Badge> : p.kept ? <Badge tone="green">alert</Badge> : <Badge tone="yellow">dropped</Badge>}</TD>
                    <TD>{a ? <SeverityBadge severity={a.severity} compact /> : "—"}</TD>
                    <TD className="max-w-[420px] truncate text-sm">{a?.title ?? p?.error ?? <span className="text-fg-3">{previewTitle(rec)}</span>}</TD>
                    <TD><div className="flex flex-wrap gap-1">{srcs.slice(0, 3).map((o) => <ObservableChip key={o.value} type={o.type} value={o.value} role={o.role} />)}</div></TD>
                  </TR>
                  {open === i && (
                    <TR>
                      <TD colSpan={4} className="bg-hover/40">
                        <div className="grid gap-3 lg:grid-cols-2">
                          <div><div className="mb-1 text-xs font-medium text-fg-2">Record</div><JsonView value={rec} className="max-h-72" /></div>
                          {a && <div><div className="mb-1 text-xs font-medium text-fg-2">Alert</div><JsonView value={a} className="max-h-72" /></div>}
                        </div>
                      </TD>
                    </TR>
                  )}
                </Fragment>
              );
            })}
          </TBody>
        </Table>
      </div>
      <p className="text-xs text-fg-3">Click a row for the record and the alert it makes. <Link className="text-accent underline" to={`/executions/${r.execution_id}`}>Execution</Link></p>
    </div>
  );
}

function previewTitle(rec: Record<string, unknown>) {
  for (const k of ["title", "incidentTitle", "name", "eventName", "message", "description"]) {
    if (typeof rec[k] === "string") return rec[k] as string;
  }
  return Object.keys(rec).slice(0, 4).join(", ");
}

