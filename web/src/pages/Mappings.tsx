import { Fragment, useEffect, useMemo, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import Editor from "@monaco-editor/react";
import yaml from "js-yaml";
import { toast } from "sonner";
import {
  AlertCircle, AlertTriangle, ArrowRightLeft, CheckCircle2, ClipboardPaste, Database, FileJson, GitCompare, ListPlus, Loader2,
  Plus, Rocket, Search, Sparkles, Tags, Trash2, Wand2,
} from "lucide-react";
import { api, unwrap, type Schemas } from "@/lib/api";
import { monaco, editorOptions } from "@/lib/monacoSetup";
import { celRef, flattenSample, insertSetLine, modelKeyPrefix, modelOf, summaryRows, type Leaf } from "@/lib/mappingModel";
import { requires, usePerms } from "@/lib/perms";
import { usePrefs } from "@/lib/prefs";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Dialog, DialogContent, confirmDialog } from "@/components/ui/dialog";
import { FormField, Input, Select, Textarea } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Empty, ErrorBox, JsonView, ObservableChip, Time } from "@/components/common";

type Mapping = Schemas["Mapping"];
type TestResult = Schemas["MappingTestResult"];
type RawItem = Schemas["RawRecordList"]["items"][number];

const NEW_TEMPLATE = `# A new alert mapping. Envelope fields first, then model paths (OCSF names).
kind: alert
fields:
  title: 'raw.title'
  severity: '3'
set:
  src_endpoint.ip: 'clean_ip(raw.src_ip)'
dedup_key: ['coalesce(get_path(alert, "src_endpoint.ip"), "")']
ext: 'raw'
`;

// stored definitions are JSON (keys sorted): show them in reading order
const KEY_ORDER = ["kind", "keys", "classify", "tables", "fields", "set", "include", "rules", "observables", "extract", "ignore", "mitre", "dedup_key", "render", "ext"];
function dumpMapping(def: unknown): string {
  const rank = (k: string) => { const i = KEY_ORDER.indexOf(k); return i < 0 ? 100 : i; };
  return yaml.dump(def, { lineWidth: 140, noRefs: true, sortKeys: (a: string, b: string) => rank(a) - rank(b) || a.localeCompare(b) });
}

function useModel() {
  return useQuery({ queryKey: ["mapping-model"], queryFn: () => unwrap(api().GET("/mappings/model")), staleTime: 60_000 });
}

export default function Mappings() {
  const [params, setParams] = useSearchParams();
  const ref = params.get("mapping") ?? "";
  const list = useQuery({ queryKey: ["mappings", "all"], queryFn: () => unwrap(api().GET("/mappings", { params: { query: { limit: 200, sort: "name" } } })) });
  const items = useMemo(() => {
    const all = list.data?.items ?? [];
    return [...all].sort((a, b) => a.name.localeCompare(b.name) || b.version - a.version);
  }, [list.data]);
  const current = items.find((m) => `${m.name}@${m.version}` === ref);
  useEffect(() => { // open the newest alert mapping when nothing is chosen
    if (!ref && items.length) {
      const first = items.find((m) => (m.kind || "alert") === "alert") ?? items[0];
      setParams((p) => { p.set("mapping", `${first.name}@${first.version}`); return p; }, { replace: true });
    }
  }, [ref, items, setParams]);
  const choose = (v: string) => setParams((p) => { p.set("mapping", v); return p; });
  // kept here: publishing chooses the new version, which remounts the studio
  const [switching, setSwitching] = useState<string | null>(null);
  if (list.error) return <div className="p-6"><ErrorBox error={list.error} /></div>;
  // the editor's text is initialised from the mapping once: wait for the list, and remount
  // when another mapping is chosen
  if (list.isLoading || (ref && ref !== "new" && !current)) {
    return <div className="flex h-full items-center justify-center gap-2 text-sm text-fg-3"><Loader2 className="size-4 animate-spin" /> Loading mappings…</div>;
  }
  return (
    <>
    <Studio
      key={current?.id ?? "new"}
      onSwitch={setSwitching}
      mapping={ref === "new" ? undefined : current}
      choices={items}
      onChoose={choose}
      sourceParam={params.get("source") ?? ""}
      loading={list.isLoading}
    />
    {switching && <SwitchSourceDialog mappingRef={switching} onClose={() => setSwitching(null)} />}
    </>
  );
}

function Studio({ mapping, choices, onChoose, onSwitch, sourceParam, loading }: {
  mapping?: Mapping; choices: Mapping[]; onChoose: (ref: string) => void; onSwitch: (ref: string) => void; sourceParam: string; loading: boolean;
}) {
  const qc = useQueryClient();
  const { can } = usePerms();
  const theme = usePrefs((s) => s.theme);
  const dark = theme === "dark" || (theme === "system" && window.matchMedia?.("(prefers-color-scheme: dark)").matches);
  const model = useModel();
  const [name, setName] = useState(mapping?.name ?? "");
  const [text, setText] = useState(() => (mapping ? dumpMapping(mapping.definition) : NEW_TEMPLATE));
  const [dirty, setDirty] = useState(false);
  const [tab, setTab] = useState("preview");
  const [sample, setSample] = useState<Record<string, unknown> | null>(null);
  const [mapLeaf, setMapLeaf] = useState<Leaf | null>(null);
  const editorRef = useRef<monaco.editor.IStandaloneCodeEditor | null>(null);
  const canWrite = can("mappings:write");

  const parsed = useMemo(() => {
    try {
      const v = yaml.load(text);
      if (!v || typeof v !== "object" || Array.isArray(v)) return { error: "the mapping must be a YAML mapping" };
      return { def: v as Record<string, unknown> };
    } catch (e) {
      return { error: e instanceof Error ? e.message.split("\n")[0] : String(e) };
    }
  }, [text]);
  const kind = (parsed.def?.kind as string) || mapping?.kind || "alert";

  // live preview: the server maps the sample with the unsaved definition
  const [preview, setPreview] = useState<TestResult | null>(null);
  const [previewing, setPreviewing] = useState(false);
  useEffect(() => {
    if (!parsed.def || !sample) { setPreview(null); return; }
    setPreviewing(true);
    const t = setTimeout(async () => {
      try {
        setPreview(await unwrap(api().POST("/mappings/test", { body: { definition: parsed.def!, sample } })));
      } catch (e) {
        setPreview({ valid: false, error: { message: e instanceof Error ? e.message : String(e) } });
      } finally {
        setPreviewing(false);
      }
    }, 450);
    return () => clearTimeout(t);
  }, [parsed.def, sample]);

  // model-path completion at the start of an indented line (set: entries)
  useEffect(() => {
    const paths = model.data?.paths ?? [];
    const custom = (model.data?.custom_fields ?? []).map((f) => ({ path: `fields.${f.name}`, type: f.type }));
    if (!paths.length) return;
    const d = monaco.languages.registerCompletionItemProvider("yaml", {
      triggerCharacters: ["."],
      provideCompletionItems: (m, pos) => {
        if (m !== editorRef.current?.getModel()) return { suggestions: [] };
        const prefix = modelKeyPrefix(m.getValueInRange({ startLineNumber: pos.lineNumber, startColumn: 1, endLineNumber: pos.lineNumber, endColumn: pos.column }));
        if (prefix === null) return { suggestions: [] };
        const range = { startLineNumber: pos.lineNumber, endLineNumber: pos.lineNumber, startColumn: pos.column - prefix.length, endColumn: pos.column };
        return {
          suggestions: [...paths, ...custom].filter((p) => p.path!.startsWith(prefix)).map((p) => ({
            label: p.path!, kind: monaco.languages.CompletionItemKind.Field, insertText: `${p.path}: `, detail: `${p.type} (model)`, range,
          })),
        };
      },
    });
    return () => d.dispose();
  }, [model.data]);

  const edit = (t: string) => {
    setText(t);
    setDirty(true);
    editorRef.current?.setValue(t);
  };
  const addSet = (path: string, expr: string) => {
    edit(insertSetLine(text, path, expr));
    toast.success(`Added ${path}`);
  };

  const publish = useMutation({
    mutationFn: () => unwrap(api().POST("/mappings", { body: { name, definition: parsed.def! } })),
    onSuccess: (m) => {
      qc.invalidateQueries({ queryKey: ["mappings"] });
      setDirty(false);
      const r = `${m.name}@${m.version}`;
      toast.success(`${r} published`, { description: "Versions are immutable: switch a source to it to use it." });
      if ((m.kind || "alert") === "alert") onSwitch(r);
      onChoose(r);
    },
  });

  const problems = parsed.error ? 1 : preview && !preview.valid ? 1 : 0;
  return (
    <div className="flex h-full flex-col">
      <div className="flex h-14 shrink-0 items-center gap-3 border-b border-line bg-panel px-4">
        <Wand2 className="size-4 text-fg-3" />
        <div className="min-w-0">
          <h1 className="truncate text-[15px] font-semibold">Mapping studio</h1>
          <div className="text-xs text-fg-3">{mapping ? <>Editing <code>{mapping.name}@{mapping.version}</code> ({mapping.kind || "alert"}). Publishing creates the next version.</> : "A new mapping"}{dirty ? " · unsaved changes" : ""}</div>
        </div>
        <Select value={mapping ? `${mapping.name}@${mapping.version}` : "new"} onChange={(e) => onChoose(e.target.value)} className="ml-4 w-72" aria-label="Mapping">
          <option value="new">New mapping…</option>
          {choices.map((m) => <option key={m.id} value={`${m.name}@${m.version}`}>{m.name}@{m.version}{m.kind && m.kind !== "alert" ? ` (${m.kind})` : ""}</option>)}
        </Select>
        {loading && <Loader2 className="size-4 animate-spin text-fg-3" />}
        <div className="ml-auto flex items-center gap-2">
          <span className={cn("hidden items-center gap-1.5 text-xs md:inline-flex", problems ? "text-crit" : "text-good")}>
            {previewing ? <Loader2 className="size-3.5 animate-spin text-fg-3" /> : problems ? <AlertCircle className="size-3.5" /> : <CheckCircle2 className="size-3.5" />}
            {parsed.error ? "YAML error" : preview && !preview.valid ? "Mapping error" : sample ? "Maps the sample" : "No sample"}
          </span>
          {!mapping && <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="mapping_name" className="w-44 font-mono" aria-label="Mapping name" />}
          {mapping && kind === "alert" && can("sources:write") && <Button variant="ghost" onClick={() => onSwitch(`${mapping.name}@${mapping.version}`)}><ArrowRightLeft /> Use in source</Button>}
          <Button
            variant="primary"
            onClick={() => publish.mutate()}
            loading={publish.isPending}
            disabled={!canWrite || !!parsed.error || !name || (!!mapping && !dirty)}
            tip={!canWrite ? requires("mappings:write") : mapping && !dirty ? "No changes to publish" : undefined}
          >
            <Rocket /> Publish {mapping ? `v${mapping.version + 1}` : "v1"}
          </Button>
        </div>
      </div>
      <ErrorBox error={publish.error} className="mx-4 mt-2" />

      <div className="grid min-h-0 flex-1 grid-cols-[340px_minmax(0,1fr)_440px]">
        <SamplePane sourceParam={sourceParam} sample={sample} onSample={setSample} onMapLeaf={setMapLeaf} preview={preview} />
        <div className="flex min-h-0 flex-col border-x border-line">
          {parsed.error && <div className="border-b border-crit/30 bg-crit/5 px-3 py-1.5 text-xs text-crit">YAML: {parsed.error}</div>}
          <div className="min-h-0 flex-1">
            <Editor
              height="100%"
              language="yaml"
              defaultValue={text}
              onChange={(v) => { setText(v ?? ""); setDirty(true); }}
              onMount={(ed) => { editorRef.current = ed; }}
              theme={dark ? "soar-dark" : "soar-light"}
              options={{ ...editorOptions, readOnly: !canWrite }}
            />
          </div>
        </div>
        <div className="flex min-h-0 flex-col">
          <Tabs value={tab} onValueChange={setTab} className="flex min-h-0 flex-1 flex-col">
            <TabsList className="px-3">
              <TabsTrigger value="preview">Preview</TabsTrigger>
              <TabsTrigger value="suggest">Suggest</TabsTrigger>
              <TabsTrigger value="replay">Replay</TabsTrigger>
              <TabsTrigger value="custom">Custom fields</TabsTrigger>
              <TabsTrigger value="model">Model</TabsTrigger>
            </TabsList>
            <TabsContent value="preview" className="min-h-0 flex-1 overflow-y-auto p-3"><PreviewPane sample={sample} result={preview} kind={kind} /></TabsContent>
            <TabsContent value="suggest" className="min-h-0 flex-1 overflow-y-auto p-3"><SuggestPane sample={sample} def={parsed.def} onAdd={addSet} canWrite={canWrite} /></TabsContent>
            <TabsContent value="replay" className="min-h-0 flex-1 overflow-y-auto p-3"><ReplayPane def={parsed.def} sourceParam={sourceParam} kind={kind} /></TabsContent>
            <TabsContent value="custom" className="min-h-0 flex-1 overflow-y-auto p-3"><CustomFieldsPane /></TabsContent>
            <TabsContent value="model" className="min-h-0 flex-1 overflow-y-auto p-3"><ModelPane onPick={(p) => setMapLeaf({ path: "", value: "", type: "text", target: p } as Leaf & { target: string })} /></TabsContent>
          </Tabs>
        </div>
      </div>
      {mapLeaf && <MapFieldDialog leaf={mapLeaf} onClose={() => setMapLeaf(null)} onAdd={(p, e) => { addSet(p, e); setMapLeaf(null); }} />}
    </div>
  );
}

function SamplePane({ sourceParam, sample, onSample, onMapLeaf, preview }: {
  sourceParam: string; sample: Record<string, unknown> | null; onSample: (s: Record<string, unknown> | null) => void;
  onMapLeaf: (l: Leaf) => void; preview: TestResult | null;
}) {
  const sources = useQuery({ queryKey: ["sources"], queryFn: () => unwrap(api().GET("/sources", { params: { query: { limit: 200, sort: "name" } } })) });
  const [source, setSource] = useState(sourceParam);
  useEffect(() => {
    if (!source && sources.data?.items.length) setSource(sources.data.items[0].name);
  }, [source, sources.data]);
  const raw = useQuery({
    queryKey: ["source-raw", source],
    queryFn: () => unwrap(api().GET("/sources/{id}/raw", { params: { path: { id: source }, query: { limit: 25 } } })),
    enabled: !!source,
  });
  const [picked, setPicked] = useState<string | null>(null);
  const [pasting, setPasting] = useState(false);
  const [paste, setPaste] = useState("");
  const [q, setQ] = useState("");
  useEffect(() => { // take the newest record of the source by default
    const first = raw.data?.items.find((r) => r.record);
    if (!picked && !pasting && first) { setPicked(first.id ?? null); onSample(first.record as Record<string, unknown>); }
  }, [raw.data, picked, pasting, onSample]);
  const leaves = useMemo(() => (sample ? flattenSample(sample) : []), [sample]);
  const mapped = useMemo(() => {
    // values the preview turned into observables or model fields: shown as covered
    const vals = new Set<string>();
    const a = preview?.alert as Record<string, unknown> | undefined;
    for (const o of (a?.observables as { value: string }[] | undefined) ?? []) vals.add(String(o.value).toLowerCase());
    for (const r of summaryRows(modelOf(a ?? {}))) vals.add(r.value.toLowerCase());
    return vals;
  }, [preview]);
  const shown = leaves.filter((l) => !q || l.path.toLowerCase().includes(q.toLowerCase()) || String(l.value).toLowerCase().includes(q.toLowerCase()));

  return (
    <div className="flex min-h-0 flex-col">
      <div className="flex flex-col gap-2 border-b border-line p-3">
        <div className="flex items-center gap-2">
          <Database className="size-3.5 text-fg-3" />
          <Select value={source} onChange={(e) => { setSource(e.target.value); setPicked(null); setPasting(false); }} className="flex-1" aria-label="Sample source">
            {(sources.data?.items ?? []).map((s) => <option key={s.id} value={s.name}>{s.name}</option>)}
          </Select>
          <Button size="icon-sm" variant={pasting ? "secondary" : "ghost"} onClick={() => setPasting((x) => !x)} tip="Paste a sample" aria-label="Paste a sample"><ClipboardPaste /></Button>
        </div>
        {pasting ? (
          <div className="flex flex-col gap-2">
            <Textarea value={paste} onChange={(e) => setPaste(e.target.value)} placeholder='{"title": "...", "src_ip": "203.0.113.5"}' className="min-h-[120px]" />
            <Button size="sm" onClick={() => { try { const v = JSON.parse(paste); onSample(v); setPicked("pasted"); } catch (e) { toast.error("Not JSON", { description: String(e) }); } }}><FileJson /> Use this sample</Button>
          </div>
        ) : (
          <div className="flex max-h-40 flex-col overflow-y-auto rounded-md border border-line">
            {raw.isLoading && <div className="p-2 text-xs text-fg-3">Loading samples…</div>}
            {raw.error && <div className="p-2"><ErrorBox error={raw.error} /></div>}
            {raw.data && !raw.data.items.length && <div className="p-2 text-xs text-fg-3">No raw records kept for this source yet. Paste a sample instead.</div>}
            {raw.data?.items.map((r: RawItem) => (
              <button
                key={r.id}
                disabled={!r.record}
                onClick={() => { setPicked(r.id ?? null); onSample(r.record as Record<string, unknown>); }}
                className={cn("flex items-center gap-2 px-2 py-1 text-left text-xs hover:bg-hover disabled:opacity-50", picked === r.id && "bg-hover")}
              >
                <Time iso={r.received_at} className="shrink-0 text-fg-3" />
                <span className="truncate font-mono text-fg-2">{r.alert_id ?? r.id}</span>
                {r.parse_error && <AlertTriangle className="ml-auto size-3 text-warn" />}
              </button>
            ))}
          </div>
        )}
      </div>
      <div className="border-b border-line p-2">
        <Input icon={<Search />} value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter fields" aria-label="Filter sample fields" />
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto">
        {!sample ? <Empty icon={<FileJson />} title="No sample" text="Pick a raw record of a source, or paste one." /> : shown.map((l) => {
          const covered = mapped.has(String(l.value).toLowerCase());
          return (
            <button key={l.path} onClick={() => onMapLeaf(l)} className="group flex w-full flex-col items-start gap-0.5 border-b border-line/60 px-3 py-1.5 text-left hover:bg-hover" title="Map this field">
              <div className="flex w-full items-center gap-1.5">
                <code className="truncate text-[11.5px] text-fg">{l.path}</code>
                <Badge tone={l.type === "ip" || l.type === "hash" || l.type === "email" || l.type === "url" ? (covered ? "green" : "yellow") : "outline"} className="ml-auto shrink-0">{l.type}</Badge>
              </div>
              <span className="w-full truncate font-mono text-[11px] text-fg-3">{Array.isArray(l.value) ? JSON.stringify(l.value) : String(l.value)}</span>
            </button>
          );
        })}
      </div>
      <div className="border-t border-line px-3 py-1.5 text-2xs text-fg-4">Yellow: an indicator the alert does not carry yet. Click a field to map it.</div>
    </div>
  );
}

function MapFieldDialog({ leaf, onClose, onAdd }: { leaf: Leaf & { target?: string }; onClose: () => void; onAdd: (path: string, expr: string) => void }) {
  const model = useModel();
  const [target, setTarget] = useState(leaf.target ?? "");
  const [expr, setExpr] = useState(leaf.path ? celRef("raw", leaf.path) : "");
  const sug = useQuery({
    queryKey: ["suggest-one", leaf.path],
    queryFn: () => unwrap(api().POST("/mappings/suggest", { body: { sample: leaf.path.split(".").reduceRight<Record<string, unknown>>((acc, k) => ({ [k]: acc }), leaf.value as never) as Record<string, unknown> } })),
    enabled: !!leaf.path && !leaf.target,
  });
  useEffect(() => {
    const s = sug.data?.items?.[0];
    if (s && !target) { setTarget(s.path ?? ""); setExpr(s.expr ?? expr); }
  }, [sug.data]); // eslint-disable-line react-hooks/exhaustive-deps
  const paths = model.data?.paths ?? [];
  const known = paths.some((p) => p.path === target) || /^fields\.[a-z][a-z0-9_]*$/.test(target);
  const isIP = paths.find((p) => p.path === target)?.type === "ip";
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        title={leaf.path ? `Map ${leaf.path}` : `Map to ${leaf.target}`}
        description="Adds a set line: the model path, and the CEL expression that reads it."
        footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" disabled={!known || !expr} onClick={() => onAdd(target, isIP && !expr.startsWith("clean_ip(") ? `clean_ip(${expr})` : expr)}><ListPlus /> Add to set</Button></>}
      >
        {leaf.path && <FormField label="Sample value"><code className="truncate rounded bg-hover px-2 py-1 text-xs">{String(leaf.value)}</code></FormField>}
        <FormField label="Model path" hint={target && !known ? "Not a model path: pick one from the list (or fields.<name> for a custom field)" : sug.data?.items?.[0] ? `Suggested: ${sug.data.items[0].reason}` : "Type to search the OCSF model"}>
          <Input list="model-paths" value={target} onChange={(e) => setTarget(e.target.value)} placeholder="src_endpoint.ip" className="font-mono" autoFocus />
          <datalist id="model-paths">{paths.map((p) => <option key={p.path} value={p.path}>{p.type}</option>)}</datalist>
        </FormField>
        <FormField label="Expression" hint={isIP ? "Addresses are wrapped in clean_ip(): placeholders such as - and ::1 are dropped" : "CEL: raw is the record"}>
          <Input value={expr} onChange={(e) => setExpr(e.target.value)} className="font-mono" />
        </FormField>
      </DialogContent>
    </Dialog>
  );
}

function PreviewPane({ sample, result, kind }: { sample: unknown; result: TestResult | null; kind: string }) {
  if (kind === "content") return <Empty icon={<Tags />} title="Content module" text="Content modules are previewed through an alert mapping that includes them." />;
  if (!sample) return <Empty icon={<FileJson />} title="Pick a sample" text="The preview maps it with the definition in the editor, unsaved." />;
  if (!result) return <div className="flex items-center gap-2 text-xs text-fg-3"><Loader2 className="size-3.5 animate-spin" /> Mapping…</div>;
  if (!result.valid) {
    return (
      <div className="rounded-md border border-crit/30 bg-crit/5 p-3 text-xs">
        <div className="font-medium text-crit">{result.error?.field ?? "Mapping failed"}</div>
        {result.error?.expr && <code className="mt-1 block break-all text-fg-2">{result.error.expr}</code>}
        <div className="mt-1 text-fg-2">{result.error?.message}</div>
      </div>
    );
  }
  if (kind === "outbound") return <JsonView value={result.rendered} />;
  const a = (result.alert ?? {}) as Record<string, unknown>;
  const rows = summaryRows(modelOf(a));
  const obs = (a.observables as { type: string; value: string; role?: string; name?: string }[] | undefined) ?? [];
  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <span className="font-medium text-fg">{String(a.title ?? "")}</span>
        <Badge>severity {String(a.severity ?? "")}</Badge>
        {result.family && <Badge tone="accent">family {result.family}</Badge>}
      </div>
      {(result.warnings?.length ?? 0) > 0 && (
        <div className="rounded-md border border-warn/30 bg-warn/5 p-2 text-xs text-warn">
          {result.warnings!.map((w, i) => <div key={i}>{w}</div>)}
        </div>
      )}
      <div>
        <div className="mb-1 text-2xs font-medium uppercase tracking-[0.05em] text-fg-3">Model · {rows.length}</div>
        {rows.length ? (
          <div className="rounded-md border border-line">
            {rows.map((r) => (
              <div key={r.path} className="flex gap-2 border-b border-line/60 px-2 py-1 text-xs last:border-0">
                <code className="w-48 shrink-0 truncate text-fg-3">{r.path}</code>
                <span className="min-w-0 break-all font-mono text-fg">{r.value}</span>
              </div>
            ))}
          </div>
        ) : <div className="text-xs text-fg-3">Nothing mapped to the model yet. Click a sample field, or use Suggest.</div>}
      </div>
      <div>
        <div className="mb-1 text-2xs font-medium uppercase tracking-[0.05em] text-fg-3">Observables · {obs.length}</div>
        <div className="flex flex-wrap gap-1.5">{obs.map((o, i) => <ObservableChip key={i} type={o.type} value={o.value} role={o.role} />)}</div>
      </div>
      {(result.dedup_key?.length ?? 0) > 0 && <div className="text-xs text-fg-3">Dedup key: <code>{JSON.stringify(result.dedup_key)}</code></div>}
    </div>
  );
}

function SuggestPane({ sample, def, onAdd, canWrite }: { sample: Record<string, unknown> | null; def?: Record<string, unknown>; onAdd: (p: string, e: string) => void; canWrite: boolean }) {
  const m = useMutation({ mutationFn: () => unwrap(api().POST("/mappings/suggest", { body: { sample: sample!, definition: def } })) });
  if (!sample) return <Empty icon={<Sparkles />} title="Pick a sample" text="Suggestions match the sample's field names and values against the model." />;
  return (
    <div className="flex flex-col gap-2">
      <Button size="sm" onClick={() => m.mutate()} loading={m.isPending}><Sparkles /> Suggest set lines</Button>
      <ErrorBox error={m.error} />
      {m.data && !m.data.items.length && <div className="text-xs text-fg-3">No suggestions: every recognisable field is mapped, or the names are new to the synonym table.</div>}
      {m.data?.items.map((s) => (
        <div key={s.path} className="flex items-start gap-2 rounded-md border border-line p-2 text-xs">
          <div className="min-w-0 flex-1">
            <div><code className="text-accent">{s.path}</code> ← <code className="text-fg-2">{s.field}</code></div>
            <div className="truncate font-mono text-fg-3">{s.sample}</div>
            <div className="text-2xs text-fg-4">{s.reason}</div>
          </div>
          <Button size="xs" variant="ghost" disabled={!canWrite} onClick={() => onAdd(s.path!, s.expr!)}><Plus /> Add</Button>
        </div>
      ))}
    </div>
  );
}

function ReplayPane({ def, sourceParam, kind }: { def?: Record<string, unknown>; sourceParam: string; kind: string }) {
  const sources = useQuery({ queryKey: ["sources"], queryFn: () => unwrap(api().GET("/sources", { params: { query: { limit: 200, sort: "name" } } })) });
  const [source, setSource] = useState(sourceParam);
  const [limit, setLimit] = useState(50);
  useEffect(() => { if (!source && sources.data?.items.length) setSource(sources.data.items[0].name); }, [source, sources.data]);
  const m = useMutation({ mutationFn: () => unwrap(api().POST("/mappings/replay", { body: { source, definition: def!, limit } })) });
  if (kind !== "alert") return <Empty icon={<GitCompare />} title="Alert mappings only" text="Replay compares alert mappings over stored raw records." />;
  const totals = Object.entries(m.data?.totals ?? {}).sort((a, b) => (b[1].added! + b[1].removed! + b[1].changed!) - (a[1].added! + a[1].removed! + a[1].changed!));
  const errors = (m.data?.records ?? []).filter((r) => r.error_candidate);
  return (
    <div className="flex flex-col gap-3">
      <p className="text-xs text-fg-3">Runs the editor's definition over the source's recent raw records and compares each result with the source's current mapping. Nothing is written.</p>
      <div className="flex items-end gap-2">
        <FormField label="Source" className="flex-1"><Select value={source} onChange={(e) => setSource(e.target.value)}>{(sources.data?.items ?? []).map((s) => <option key={s.id} value={s.name}>{s.name} ({s.mapping_id})</option>)}</Select></FormField>
        <FormField label="Records" className="w-24"><Input type="number" min={1} max={500} value={limit} onChange={(e) => setLimit(Number(e.target.value) || 50)} /></FormField>
        <Button onClick={() => m.mutate()} loading={m.isPending} disabled={!def || !source}><GitCompare /> Replay</Button>
      </div>
      <ErrorBox error={m.error} />
      {m.data && (
        <>
          <div className="text-xs text-fg-2">
            {m.data.compared} records compared against <code>{m.data.current}</code>{m.data.skipped ? `, ${m.data.skipped} without a body skipped` : ""}.
            {errors.length > 0 && <span className="text-crit"> {errors.length} fail with this definition.</span>}
          </div>
          {totals.length ? (
            <div className="rounded-md border border-line text-xs">
              <div className="grid grid-cols-[1fr_56px_56px_56px] gap-2 border-b border-line bg-hover/50 px-2 py-1 font-medium text-fg-3"><span>Path</span><span className="text-right text-good">gained</span><span className="text-right text-crit">lost</span><span className="text-right text-warn">changed</span></div>
              {totals.map(([p, t]) => (
                <div key={p} className="grid grid-cols-[1fr_56px_56px_56px] gap-2 border-b border-line/60 px-2 py-1 last:border-0">
                  <code className="truncate">{p}</code>
                  <span className="tabular text-right">{t.added || ""}</span><span className="tabular text-right">{t.removed || ""}</span><span className="tabular text-right">{t.changed || ""}</span>
                </div>
              ))}
            </div>
          ) : <div className="text-xs text-good">No differences.</div>}
          {errors.slice(0, 5).map((r) => <div key={r.raw_id} className="rounded-md border border-crit/30 bg-crit/5 p-2 font-mono text-[11px] text-crit">{r.error_candidate}</div>)}
        </>
      )}
    </div>
  );
}

function CustomFieldsPane() {
  const qc = useQueryClient();
  const { can } = usePerms();
  const list = useQuery({ queryKey: ["custom-fields"], queryFn: () => unwrap(api().GET("/custom-fields", { params: { query: { limit: 200 } } })) });
  const [name, setName] = useState("");
  const [type, setType] = useState("string");
  const [label, setLabel] = useState("");
  const add = useMutation({
    mutationFn: () => unwrap(api().POST("/custom-fields", { body: { name, type: type as never, label } })),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["custom-fields"] }); qc.invalidateQueries({ queryKey: ["mapping-model"] }); setName(""); setLabel(""); toast.success(`fields.${name} registered`); },
  });
  const del = useMutation({
    mutationFn: (n: string) => unwrap(api().DELETE("/custom-fields/{name}", { params: { path: { name: n } } })),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["custom-fields"] }); qc.invalidateQueries({ queryKey: ["mapping-model"] }); },
  });
  return (
    <div className="flex flex-col gap-3">
      <p className="text-xs text-fg-3">Fields your organisation adds to every alert (<code>alert.fields.&lt;name&gt;</code>). Register one, then set it in a mapping: <code>fields.ticket: 'raw.ticket_id'</code>.</p>
      <div className="flex items-end gap-2">
        <FormField label="Name" className="flex-1"><Input value={name} onChange={(e) => setName(e.target.value)} placeholder="business_unit" className="font-mono" /></FormField>
        <FormField label="Type" className="w-28"><Select value={type} onChange={(e) => setType(e.target.value)}>{["string", "number", "bool", "list", "ip"].map((t) => <option key={t}>{t}</option>)}</Select></FormField>
      </div>
      <FormField label="Label"><Input value={label} onChange={(e) => setLabel(e.target.value)} placeholder="Business unit" /></FormField>
      <Button size="sm" onClick={() => add.mutate()} loading={add.isPending} disabled={!name || !can("mappings:write")} tip={can("mappings:write") ? undefined : requires("mappings:write")}><Plus /> Register field</Button>
      <ErrorBox error={add.error ?? del.error} />
      <div className="rounded-md border border-line">
        {(list.data?.items ?? []).map((f) => (
          <div key={f.id} className="flex items-center gap-2 border-b border-line/60 px-2 py-1.5 text-xs last:border-0">
            <code className="text-fg">fields.{f.name}</code><Badge tone="outline">{f.type}</Badge><span className="truncate text-fg-3">{f.label}</span>
            <Button className="ml-auto" size="icon-xs" variant="danger-ghost" aria-label={`Delete ${f.name}`} disabled={!can("mappings:write")}
              onClick={async () => (await confirmDialog({ title: `Delete fields.${f.name}?`, body: "Stored alerts keep their values; mappings that set it can no longer be published.", confirm: "Delete", danger: true })) && del.mutate(f.name)}>
              <Trash2 />
            </Button>
          </div>
        ))}
        {list.data && !list.data.items.length && <div className="p-2 text-xs text-fg-3">No custom fields yet.</div>}
      </div>
    </div>
  );
}

function ModelPane({ onPick }: { onPick: (path: string) => void }) {
  const model = useModel();
  const [q, setQ] = useState("");
  const paths = (model.data?.paths ?? []).filter((p) => !q || p.path!.includes(q.toLowerCase()));
  return (
    <div className="flex flex-col gap-3">
      <p className="text-xs text-fg-3">The normalized model uses OCSF names. Playbooks read these paths (<code>alert.src_endpoint.ip</code>) whatever SIEM the alert came from. The full reference is in <code>docs/running.md</code> section 6.</p>
      <Input icon={<Search />} value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter paths" />
      <div className="rounded-md border border-line">
        {paths.map((p) => (
          <button key={p.path} onClick={() => onPick(p.path!)} className="flex w-full items-center gap-2 border-b border-line/60 px-2 py-1 text-left text-xs last:border-0 hover:bg-hover">
            <code className="truncate">{p.path}</code><Badge tone="outline" className="ml-auto">{p.type}</Badge>
          </button>
        ))}
      </div>
      <details>
        <summary className="cursor-pointer text-xs text-fg-3">OCSF classes (activity.class_uid)</summary>
        <div className="mt-2 grid grid-cols-[56px_1fr] gap-x-2 text-xs">{(model.data?.classes ?? []).map((c) => <Fragment key={c.uid}><code className="text-fg-3">{c.uid}</code><span>{c.name}</span></Fragment>)}</div>
      </details>
    </div>
  );
}

function SwitchSourceDialog({ mappingRef, onClose }: { mappingRef: string; onClose: () => void }) {
  const qc = useQueryClient();
  const sources = useQuery({ queryKey: ["sources"], queryFn: () => unwrap(api().GET("/sources", { params: { query: { limit: 200, sort: "name" } } })) });
  const base = mappingRef.split("@")[0];
  const candidates = (sources.data?.items ?? []).filter((s) => s.mapping_id.split("@")[0] === base && s.mapping_id !== mappingRef);
  const others = (sources.data?.items ?? []).filter((s) => s.mapping_id.split("@")[0] !== base);
  const [id, setId] = useState("");
  useEffect(() => { if (!id && candidates.length) setId(candidates[0].id); }, [candidates, id]);
  const m = useMutation({
    mutationFn: () => unwrap(api().PATCH("/sources/{id}", { params: { path: { id } }, body: { mapping: mappingRef } })),
    onSuccess: (s) => { qc.invalidateQueries({ queryKey: ["sources"] }); toast.success(`${s.name} now uses ${mappingRef}`, { description: "The ingest roles pick it up within seconds." }); onClose(); },
  });
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        title={`Use ${mappingRef} in a source`}
        description="New events from the source are mapped with this version. Replay first to see what changes."
        footer={<><Button variant="ghost" onClick={onClose}>Not now</Button><Button variant="primary" disabled={!id} loading={m.isPending} onClick={() => m.mutate()}><ArrowRightLeft /> Switch source</Button></>}
      >
        <FormField label="Source">
          <Select value={id} onChange={(e) => setId(e.target.value)}>
            <option value="">Choose a source</option>
            {candidates.length > 0 && <optgroup label={`Using ${base}`}>{candidates.map((s) => <option key={s.id} value={s.id}>{s.name} ({s.mapping_id})</option>)}</optgroup>}
            {others.length > 0 && <optgroup label="Other sources">{others.map((s) => <option key={s.id} value={s.id}>{s.name} ({s.mapping_id})</option>)}</optgroup>}
          </Select>
        </FormField>
        <ErrorBox error={m.error} />
      </DialogContent>
    </Dialog>
  );
}
