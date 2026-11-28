# SOAR Platform: Technical Spec (v1.0)

The binding design of the platform: what it guarantees, how the parts fit, and the contracts code must keep.
Operations are in [docs/running.md](docs/running.md), playbook authoring in [docs/workflow-guide.md](docs/workflow-guide.md),
status and roadmap in [README.md](README.md). Code comments cite sections of this file (`spec §8.4`), so section
numbers are stable.

**Stack:** Go (core roles) · Python (sandboxed runner, connectors) · OpenSearch (system of record) · NATS JetStream
(queue) · React + TypeScript (UI, embedded in the binary) · S3-compatible object storage · Keycloak (OIDC) · Docker.

**Decisions:** single tenant (path to multi-tenant in §3.2) · peak 1,000 alerts/s through a guaranteed JetStream queue
(§3.3, §8) · ingestion is adapter + parser + mapping, configuration not code (§9) · one normalized alert model with
OCSF names, every raw record kept (§9.6, §9.7) · retention 7 days for data, 3 days after closure for cases,
configurable to 365 days (§5.2) · AI hooks designed in, AI built later (§20).

---

## 1. What it does

Events arrive (webhook, poll, stream, mail, schedule) → filtered and mapped to normalized alerts → matched to
**workflows** → steps run as **actions** (built-in Go or Python connectors) → results update **executions**,
**cases** and **observables** → everything is **audited**. Analysts build workflows, work alerts and cases, and
approve steps in the web console.

## 2. Architecture

```
 Sources ─► ingest (push) / collector (pull, stream) ─► NATS EVENTS ─► processor ─► alerts, observables, executions
 UI ─► api ─────────────────────────────────────────────┐
                                                        ▼
            orchestrator ─► NATS STEPS ─► worker ─► built-in actions
                 ▲                           └─► Python runner (gRPC, sandbox) ─► external systems
                 └────── NATS RESULTS ◄──────┘
 scheduler: timers, cron, outbox and queued sweepers, retention     OpenSearch: all state     S3: large payloads, evidence
```

One Go binary, one image; the subcommand picks the role:

| Command | Role |
|---|---|
| `soar api` | REST API, auth, CRUD, search; serves the web console at `/` |
| `soar ingest` | HTTP push receiver: authenticate, parse, filter, map, publish (never waits on OpenSearch) |
| `soar collector` | Pull and stream adapters (HTTP polling, syslog, Kafka, files/S3, Graph mail); owns cursors |
| `soar processor` | Consumes EVENTS: duplicate guard, grouping, bulk writes, observables, raw records, trigger matching |
| `soar orchestrator` | Advances executions (pure engine + I/O), one consumer per partition |
| `soar worker` | Runs actions, holds secrets, writes step results |
| `soar scheduler` | Timers, cron, sweepers, retention (leader-elected) |
| `soar migrate` / `seed` | Index templates, ISM, buckets / built-in packs (idempotent) |

Plus the Python `runner` (gRPC, sandboxed).

## 3. Design rules, scope, capacity

### 3.1 Rules

1. State in OpenSearch, work in NATS. OpenSearch is never a queue.
2. Optimistic concurrency (`if_seq_no`, `if_primary_term`) on every state write; bounded retry on conflict.
3. Write state first, then publish (transactional outbox, §8.4); publish with `Nats-Msg-Id` = idempotency key.
4. At-least-once + idempotency keys = effectively once. Step key: `{execution_id}:{node_id}:{attempt}`.
5. The engine is a pure function `Next(workflow, state, event) → (commands, newState)`: no I/O, no wall clock.
6. Data access only in `internal/store`; NATS subjects only from `queue.Subject`.
7. Secrets are decrypted only in the worker (and the collector/ingest for source auth); never in context, logs or responses.
8. `dynamic: strict` mappings on every index.
9. Queue-first ingestion: `202` once JetStream has persisted the event.
10. Extend by registry: adapters, parsers, actions (later model providers) register by name.

### 3.2 Single tenant, and the path to multi-tenant

No `tenant_id` anywhere today. To add tenants: (1) `tenant_id` keyword in mappings (new index version + reindex);
(2) tenant segment in `queue.Subject`, dedup fingerprints and idempotency keys; (3) tenant filter in `internal/store`;
(4) tenant resolver (JWT claim / API-key tenant), tenant admin APIs, per-tenant limits and secret keys. Local work
because data access and subject naming each live in one place.

### 3.3 Capacity

| Item | Value |
|---|---|
| Peak / average ingest | 1,000 alerts/s / 100 alerts/s (8.6 M/day) |
| Burst | 2,000 alerts/s for 60 s, absorbed by NATS |
| Alert size | ~2 KB normalized + raw |
| Alerts that trigger a workflow | 10–20 %, ~5 steps each |
| Storage (alerts only) | ~17 GB/day at 100/s → ~120 GB primary for 7 days; ~6.3 TB at 365 days (needs hot/warm tiers) |

Design: `PublishAsync` with ~1,000 in flight, batch endpoint (500 records); processor fetches 256 and acks after the
bulk write; deterministic `_id` (fingerprint + window bucket) so grouping is an upsert; alerts index 2 primaries,
rollover 30 GB / 1 day, refresh 5 s; `SOAR_PARTITIONS=8`.

| Target | Value |
|---|---|
| Sustained peak | 1,000/s for 30 min, zero loss (24 h soak with hourly peaks) |
| Burst | 2,000/s for 60 s, no 5xx, drained within 5 min |
| Ingest latency | p99 < 100 ms to `202` |
| Event → alert searchable | p99 < 5 s |
| Event → first step dispatched | p99 < 2 s |
| Step dispatch | p99 < 250 ms |

Measured (one node, fsync on every write): ~1,100/s, limited by NATS fsync; `make nats-relaxed` (200 ms) or R3 on
fast disks reaches the targets. Mapping v2 with the field catalog costs ~2–4 ms per record per core.

## 4. Repository layout

```
cmd/soar/                 subcommand dispatch (also cmd/loadgen, cmd/stepcheck)
internal/  config domain blob store/opensearch queue api policy expr engine orchestrator worker actions
           runner ingest/{adapters,parsers,mapping,pack} collector processor scheduler security audit obs webui ai(reserved)
api/openapi.yaml          REST contract (source of truth)    api/proto/runner.proto   Go ↔ Python contract
integrations/<name>/      manifest, actions/*.py, sources/, mappings/, filters/, lists/, testdata/
integrations/content/     shared content mappings (windows_security, splunk_cim, google_udm, ocsf, elastic_ecs)
runner/python/            sandboxed runner + soar_sdk      web/   React console
config/                   retention.yaml, policy.yaml, filters/   deploy/ compose, prod, keycloak, nats, prometheus
examples/workflows/       importable playbooks             scripts/  setup, backup, restore
```

Imports: `domain` imports nothing internal; `store`, `queue`, `engine` import `domain`; nothing imports `cmd`.

## 5. Data model (OpenSearch)

Every document: prefixed ULID `id` (`alt_`, `cas_`, `exe_`, `wf_`, `obs_`, `sr_`, ...), `created_at`, `updated_at`,
`schema_version`. Index `soar-<entity>-v<N>` behind alias `soar-<entity>`. Payloads over 64 KB go to object storage
(`*_ref`).

| Index | Kind | Key fields |
|---|---|---|
| `workflows` | state | name, version, status (draft/published/archived), definition, triggers[], checksum, disabled (on/off switch shared by every version of a name: off, no alert, schedule or route start) |
| `executions` | state | workflow_id/version, status, trigger, context, pending_nodes[], outbox[], started/ended_at |
| `approvals` | state | execution_id, node_id, approvers, status, decision, due_at |
| `steprun` | ts | execution_id, node_id, attempt, status, input/output_ref, error, duration_ms, idempotency_key, actor_type, parent_step_id |
| `alerts` | ts | envelope (§9.7) + normalized model + ext, raw_ref, fingerprint, occurrence_count, case_id |
| `raw` | ts | source_id, alert_id, event_id, received_at, body (≤ 256 KB) or size + hash, parse_error |
| `cases`, `case-tasks`, `case-alerts` | state | case fields; tasks; alert snapshots copied on link (outlive alert retention) |
| `observables` | state | type, value, first/last_seen, reputation (reserved), case_ids[] |
| `timeline`, `audit` | ts | subject events; actor, actor_type, action, resource, before/after hash, request_id |
| `secrets`, `principals`, `connections` | state | ciphertext, key_id, scope; roles, key_hash; connector_id, auth_type, secret_refs, config |
| `idempotency`, `seen`, `timers`, `subscriptions` | state | step results; `hash(system, external_id)` (24 h); due timers; event waits |
| `sources`, `mappings`, `filters`, `lists`, `cursors` | state | ingestion configuration (§9) and pull positions |
| `custom-fields`, `field-catalog`, `coverage` | state | registered `fields.*`; raw field profile per source; model coverage per mapping version |

### 5.1 Object storage (S3 API)

| Bucket | Content | Lifecycle |
|---|---|---|
| `soar-raw` | inbound bodies over 64 KB | 7 days |
| `soar-payloads` | step inputs/outputs over 64 KB | 7 days |
| `soar-evidence` | case files, mail attachments (SHA-256 recorded) | deleted with the case; versioning on |
| `soar-exports` | reports and exports | 7 days |

Reference `blob://<bucket>/<yyyy>/<mm>/<dd>/<ulid>` + SHA-256 + size. Upload first, then write the referencing
document (orphans are harmless, dangling references never exist). Access only through `internal/blob`; UI downloads
via 5-minute presigned URLs. Dev runs RustFS; any S3 store works.

### 5.2 Retention

Configuration, not code: `config/retention.yaml` generates ISM policies, bucket lifecycles and scheduler cleanup.

```yaml
default: 7d
classes: { alerts: 7d, raw: 7d, steprun: 7d, timeline: 7d, executions: 7d, cases: 3d, case_evidence: 3d,
           observables: 7d, audit: 7d, idempotency: ttl }
```

Time-series indices: rollover + ISM delete. Executions, cases (with tasks, snapshots, evidence) and observables:
throttled `delete_by_query` by the scheduler; the clock starts at end/closure, so running or open items are never
deleted. Configuration objects never expire. Planned: `audit: 365d`; raising retention needs the §3.3 capacity check.

## 6. Workflow DSL

YAML or JSON; expressions in CEL. Full authoring guide: `docs/workflow-guide.md`.

```yaml
name: phishing_triage
triggers: [{ type: alert, match: 'alert.severity >= 3 && has(alert.url)' }]
inputs:   [{ name: url, from: 'alert.url.url_string' }]
nodes:
  - { id: check, action: http.request, params: { method: GET, url: '"https://intel.example/u?q=" + inputs.url' },
      retry: { max_attempts: 3, backoff: exponential, initial: 2s, max: 30s }, timeout: 20s }
  - { id: decide, type: branch, cases: [{ when: 'steps.check.output.body.score > 70', next: [block] }], default: [close] }
  - { id: block, action: fortigate.blocklist.block, params: { iocs: '[inputs.url]' } }
  - { id: close, action: case.close }
edges: [check -> decide]
```

- **Nodes:** `action`, `branch`, `parallel`, `foreach` (≤ 1,000 items, concurrency cap), `wait` (duration, until or
  event), `approval`, `set`, `subworkflow`, `end`; `agent` is reserved and rejected (§20).
- **Common fields:** `when`, `next`, `on_error`, `continue_on_error`; actions add `params`, `retry`, `timeout`,
  `idempotency_key`, `priority`. Workflow `inputs`, `outputs`, `deadline` (24 h).
- **CEL variables:** `alert`, `inputs`, `vars`, `steps.<id>.output|status`, `item`, `index`, `env`, `secrets.<name>`
  (placeholder, filled only by the worker). A param string that compiles as CEL is an expression, otherwise a literal.
- **Joins:** a node runs when all predecessors finished and at least one activated it (dead-path elimination).
- **Validation on save:** unique ids, targets exist, acyclic, reachable, CEL compiles, action exists, literal params
  match the schema, limits. Published versions are immutable; executions pin their version.

## 7. Execution engine

| From | Event | To |
|---|---|---|
| — | TriggerMatched | queued |
| queued | Claimed | running |
| running | StepSucceeded (more / none left) | running / succeeded |
| running | StepFailed (retries exhausted, no error path) | failed |
| running | WaitStarted | waiting |
| waiting | TimerFired / ApprovalGranted / EventReceived | running |
| queued, running, waiting | CancelRequested | cancelled |
| running, waiting | DeadlineExceeded | timed_out |

Any other transition is refused (`Result.Invalid`). Orchestrator loop: pull → load with seq/term → `Next` → write
state **and outbox** in one checked write → publish → ack. Partition = `hash(execution_id) % N` → `results.<N>`.
Defaults: step timeout 60 s (max 1 h), 3 attempts (max 10), exponential backoff with deterministic jitter, deadline
24 h; retry only network, timeout, 5xx, 429.

## 8. Queue (NATS JetStream)

### 8.1 Guarantees

| Property | Mechanism |
|---|---|
| No accepted event lost | `202` only after a durable JetStream write (R3 quorum in production) |
| No step lost | transactional outbox + sweeper (§8.4) |
| No duplicate side effects | publish dedup + idempotency store + deterministic ids |
| Failures visible | bounded redelivery, then DLQ with reason; replay API |
| Overload safe | bounded streams (`discard: new`) → `503`; `MaxAckPending` caps consumers |
| Ordering | none global; the engine tolerates reordering and duplicates |

Not guaranteed: exactly-once delivery; events accepted but unprocessed are lost only if every replica's storage is destroyed.

### 8.2 Streams

| Stream | Subjects | Retention | Limits |
|---|---|---|---|
| `EVENTS` | `events.<source>` | WorkQueue | 7 d, `SOAR_EVENTS_MAX_BYTES` (20 GiB prod), discard new, dedup 5 min |
| `STEPS` | `steps.<priority>.<class>` (`critical`, `normal`, `bulk`) | WorkQueue | 24 h, discard new |
| `RESULTS` | `results.<partition>` | WorkQueue | 24 h, discard new |
| `DLQ` | `dlq.<origin>` | Limits | 30 d |

File storage, S2 compression, replicas 1 (dev) / 3 (prod). Single node: `sync_interval: always` (spec default) or
200 ms by choice. Envelope: `{id, type, execution_id, node_id, attempt, idempotency_key, traceparent, sent_at,
payload | payload_ref}`.

### 8.3 Consumers

| Consumer | Filter | Batch | AckWait | MaxDeliver | BackOff |
|---|---|---|---|---|---|
| `processor` | `events.>` | 256 | 60 s | 5 | 1 s, 5 s, 30 s, 2 min |
| `orch-p{N}` | `results.{N}` | 64 | 30 s | 10 | 1 s, 5 s, 30 s |
| `worker-{priority}-{class}` | `steps.{priority}.{class}` | concurrency | timeout + 15 s | 3 | 5 s, 30 s |

Ack only after the durable effect; `InProgress` every AckWait/3 for long work; `NakWithDelay` on transient errors;
`Term` + DLQ for invalid messages. OpenSearch outages (connection errors, 429/502/503/504) are not delivery failures:
roles hold in-flight messages and retry in place.

### 8.4 Transactional outbox

1. `Engine.Next` computes state and commands. 2. One checked write saves state + `outbox[]` (`{key, subject,
payload_ref, published:false}`). 3. Publish each with `Nats-Msg-Id = key`, mark published. 4. Ack. 5. The scheduler
sweeper republishes entries unpublished after 10 s; duplicates die in the dedup window or the idempotency store.

### 8.5 Retries and DLQ

Business retries (retryable action errors) are engine timers with backoff and a new attempt key. Delivery retries
(crash, lost ack) are JetStream redeliveries. A mover on max-delivery advisories copies the message to `dlq.<origin>`
with reason and count and removes the original; a dead-lettered step is reported to its execution as
`delivery_failed`. `POST /dlq/{id}/replay` republishes.

### 8.6 Timers and waits

Durable `timers` documents with `due_at`; the leader scheduler fires due timers every second to `results.<N>` with
`Nats-Msg-Id = timer id`, then marks them fired. Approvals and waits use the same timers for timeouts. Event waits are
`subscriptions` that processors reload every 2 s (≤ 10,000 per processor).

### 8.7 Back-pressure

Full stream → publish error → `503` + `Retry-After`. `MaxAckPending` and worker semaphores cap in-flight work.
Slow OpenSearch → processor pauses fetching. `critical` steps have their own subjects and capacity. Per-source rate
limits at ingest.

### 8.8 Efficiency

Batch everywhere (fetch 256, async publish, bulk 500–1,000 docs or 250 ms); one consumer per partition; non-overlapping
subjects; small messages; reused connections. Start: 2–4 processors, 8 partitions, workers per action class.

### 8.9 Monitoring

Alert when: stream bytes > 70 % of max · EVENTS pending rising 5 min or > 50,000 · oldest unacked > 2× AckWait ·
redelivery > 1 % · any DLQ arrival · ingest publish errors > 0.1 % · outbox entries unpublished > 10 s for 1 min ·
timer lag > 5 s. Encoded in `deploy/prometheus/alerts.yml`.

### 8.10 Queue tests (gates)

1 zero loss at 1,000/s (each `event_id` once) · 2 processor killed mid-batch · 3 worker killed mid-step (side effect
once) · 4 orchestrator killed between write and publish · 5 NATS node failure · 6 OpenSearch outage (accept until the
limit, then 503, drain after) · 7 poison message to DLQ without blocking · 8 burst 2,000/s for 60 s.

## 9. Ingestion

Adding a source is configuration (source + mapping); code only for a new transport.

### 9.1 Pipeline

`adapter → raw envelope → parser → pre_map filters → mapping → post_map filters → EVENTS → processor`. Envelope:
`{source_id, kind, received_at, transport, meta, body}`.

### 9.2 Event kinds

`alert` (detections), `case_event` (external ticket changes), `indicator` (threat intel, reserved: today stored as
alerts), `asset`, `custom`. Triggers subscribe by kind.

### 9.3 Adapters

| Adapter | Role | Status |
|---|---|---|
| `webhook` | ingest | built |
| `poll_http` (cursor, paging, index windows, OAuth2/key auth via connections) | collector | built |
| `syslog` (UDP/TCP/TLS, RFC 5424/3164) | collector | built |
| `kafka` (SASL, TLS, consumer group) | collector | built |
| `file_object` (S3 or local directory) | collector | built |
| `graph_mail` (Microsoft 365 mailbox polling) | collector | built |
| `fortisiem` (incident API, or event query in closed windows; Basic org/user, API token or bearer) | collector | built (*verify*) |
| `action` (a connector's read action declared in its manifest `ingest:`, run through the runner with a moving window; conditions in `config.params`) | collector | built |
| `manual` (API/UI) | api | built |
| AMQP/SQS/Pub/Sub, SQL poll, SSE/websocket, TAXII | collector | not built |

Interfaces: `Adapter{Kind, Start(src, sink), Stop}`, `Poller{Poll(src, cursor) → items, next}`; `RawSink.Accept`
returns an error when the queue is full.

### 9.4 Parsers

`json`, `ndjson`, `xml`, `csv`, `cef`, `leef`, `syslog`, `keyvalue`, `regex`. `Parse(raw, meta) → []record`; one body
may yield many records.

### 9.5 Sources

```yaml
id: siem-prod
system: siem-prod          # sources sharing a system share external ids (push + pull dedup)
adapter: webhook
parser: json
mapping: siem_alert@2
auth: { type: token, token_ref: env:SOAR_SOURCE_TOKEN_SIEM }   # or hmac, basic, jwt, mTLS, IP allowlist
filters: [siem-default@1]
dedup: { window: 10m }
rate_limit: { rps: 200, burst: 500 }
```

Pull sources add `schedule`, `request`, `items_path`, `pagination`, `cursor`, `connection`. Outbound credentials
always come from `connections` + `secrets`, never from the source.

### 9.5.1 Filtering

Versioned filter sets referenced as `filters: [name@version]`; stages `pre_map` (on `raw`) and `post_map` (on the
alert). Rule `{name, stage, action, when | script}`; actions `keep`, `drop`, `tag`, `set_severity`, `route`;
`mode: first_match | all`, `default: keep | drop`. CEL over any field plus managed lists (`in_list(v, "name")`, ≤ 100k
items). Script filters run in the runner in batches of 256 (`decide(events) → ["keep" | "drop" | "tag:x" |
"severity:N"]`), fail open. Pull sources may also narrow the query they send (the Wazuh pull source's request
body). `POST /filters/test` traces a sample. Metric `soar_filter_events_total{source,rule,action}`. Not built:
`POST /filters/simulate`, a generic `query_filter` push-down.

### 9.6 Mapping

Declarative YAML with CEL; versions are immutable; sources reference `name@version`.

- **v1:** `fields` (strict envelope), `observables`, `mitre`, `dedup_key`, `ext`.
- **v2 (OCSF model):** `classify` (sets `family`), `set` (model path → CEL), `include` (`kind: content` modules
  selected with `at`, optional `keys: insensitive`, nesting ≤ 4), `rules` (conditional sets), `tables`, `extract`
  (IOCs from text), `ignore` (gap detector). Order: set → include → rules; later wins, blank never overwrites.
  Missing fields yield nothing; values that do not fit their path are dropped with a warning, never an ingest failure.
  Unknown paths and unregistered custom fields are refused at save with a suggestion. `dedup_key` reads the mapped `alert`.
- **`kind: outbound`:** `render` map from the alert model into another system's shape (action `mapping.render`).
- **Helpers:** `get_path`, `coalesce` (≤ 8), `severity_map`, `level_map`, `parse_time` (layouts, epochs), `lower`,
  `regex_extract`, `extract_ips|domains|urls|hashes|emails`, `is_empty_hash`, `in_list`, `clean_ip`, `kv`, `split`,
  `to_int`, `first`, `lookup`, `as_list`, `parse_json`.
- **Packs:** `integrations/<siem>/` ships source (disabled), mapping and fixtures. Every pack must be verified against
  real payloads before it is called supported; golden fixtures run in CI.
- **Tools:** `POST /mappings/test` (alert, family, warnings, dedup key or the failing expression), `/mappings/replay`
  (compare with the source's current mapping over stored raw records), `/mappings/suggest`, `GET /mappings/model`.
- **Raw and catalog:** every accepted record is stored in `raw` with its `alert_id`; ingest roles profile raw paths
  per source (types, samples, mapped or not) and flag gaps (IP/hash/e-mail/URL values that reached no observable);
  coverage counts key model paths per mapping version. Flushed every 30 s.

### 9.7 Normalized alert

| Envelope field | Notes |
|---|---|
| `id`, `event_id`, `kind`, `source_id`, `external_id`, `external_url` | identity |
| `title`, `description`, `summary` | `summary` reserved for humans/AI |
| `severity` (1–5 = OCSF severity_id), `original_severity` | normalized + vendor value |
| `status`, `verdict`, `category`, `tags[]`, `mitre{technique_ids, techniques, tactics}` | triage |
| `observables[]` `{type, value, role, name}` | derived from the model (role `source`/`target`/`device`, `name` = model path) |
| `occurred_at`, `received_at`, `last_seen`, `fingerprint`, `occurrence_count` | time, grouping |
| `ext`, `raw_ref` | vendor record, link to `raw` |

**Model** (profile of OCSF Detection Finding): `activity` (class_uid, activity, status, logon_type), `metadata`,
`finding_info`, `src_endpoint`, `dst_endpoint`, `actor`, `user` (target), `device` (reporter), `process`, `file`,
`url`, `email`, `connection_info`, `traffic`, `cloud`, `risk_score`, `risk_level`, `fields.<custom>`.
`GET /alerts/{id}/ocsf` exports a Detection Finding (class 2004).

### 9.8 Two-way sync

Outbound: connector actions create/update/close external tickets and alerts (idempotent, dry-run). Inbound:
`case_event` sources map external changes. `external_refs[] {system, id, url, last_synced_at, sync_version}`; an
`origin` marker prevents loops. (Inbound case sync is designed, not built.)

### 9.9 Ingest, collector, processor

- **ingest:** authenticate; body ≤ 1 MB, ≤ 500 records, JSON depth ≤ 64; rate limits; parse, filter, map; failures go
  to `dlq.ingest` with the reason (never silently dropped); assign `event_id`, fingerprint; publish with
  `Nats-Msg-Id`; `202 {event_ids}` or `503`/`429` + `Retry-After`.
- **collector:** cursor saved only after JetStream acks the batch; one lease per pull source; backs off on errors.
- **processor:** fetch 256 → exact-duplicate guard (`seen`, create-only, marks `applied` in the same bulk) → group
  (upsert on fingerprint + 10-min bucket, increment `occurrence_count`) → observables → raw records → match triggers
  (compiled, reloaded every 10 s) for new alerts → create executions with deterministic ids → ack after bulk success.

### 9.10 Operations

Sources, mappings and filters hot-reload. Per-source health (last event, rate, errors, lag) at
`GET /sources/{id}/health`. Metrics `soar_source_events_total{source,result}`, `soar_source_lag_seconds`.

## 10. Actions and integrations

```yaml
id: http.request
description: Send an HTTP request            # required; human and LLM readable
side_effect: read                            # read | write | destructive
risk: low                                    # low | medium | high
supports_dry_run: true
params_schema: {...}
output_schema: {...}
retryable_errors: [network, timeout, http_5xx, http_429]
at_most_once: false
limits: { cpu: 0.5, memory_mb: 128, timeout_s: 60, egress: ["*"] }
```

- **Built-in (Go):** `http.request` (SSRF guard, `ca_pem`, 1 MB body), `transform.map`, `delay.sleep`, `notify.log`,
  `case.create|update|close`, `observable.add`, `alert.update`, `mapping.render`.
- **Integration package:** `integrations/<name>/manifest.yaml` (connection schema, auth type, actions, optional
  sources/mappings, optional `ingest:` entries that adapter `action` sources run, §9.3) + `actions/*.py` using
  `soar_sdk`. Each has `<name>.connection.test`.
- **Runner:** gRPC `Execute(ExecuteRequest) → stream {log | result | failure}`; each call in a child process with
  rlimits, empty environment, wall-clock kill, CPU budget `cpu × timeout`, secret scrubbing; container non-root,
  read-only, no capabilities, egress through an allowlisting proxy in production.
- **Worker:** pull → idempotency check (done → republish) → resolve connection, secrets, params → execute with limits
  → validate output → write step run + idempotency record → publish result → ack. Values a step used are replaced
  with `***` in its output, errors and logs.
- **Connections:** `PATCH /connections/{id}` edits name, auth, config and secret refs (connector fixed); a change that
  alters where credentials go needs the right to bind them again. `verify_tls: false` is allowed per connection but
  refuses host-scoped secrets.

### 10.1 Shipped integrations

| Package | Scope | Notes |
|---|---|---|
| `wazuh` | source push (Integrator `custom-soar`) + pull (indexer, UTC daily indices, `@timestamp` cursor with 60 s overlap); agent actions | push and pull share `system: wazuh-prod`; alert `id` = `external_id`. Mapping `wazuh_alert@2` (model + Windows content); v1 kept |
| `dfir_iris` (2.4.27) | cases, alerts, IOCs, assets, notes, timeline, tasks, merge | Bearer API key of one service account; type/TLP names resolved per instance; endpoint table `legacy_2_4` |
| `outlook` (Graph) | get, search, attachment, mark_read, move, reply, send, delete, purge; source `outlook-phish` | client credentials (certificate preferred); `mailbox_scope`; send at-most-once, approval > 50 recipients; delete/purge destructive |
| `fortigate` (7.4/7.6), `checkpoint` (R81.20/R82) | blocklist status, setup, block, unblock, list; Check Point publish + policy install | SOAR-named objects, `SOAR-Blocklist` group, deny rules at the top; private, reserved and `never_block` addresses never blocked |
| `fortisiem` | incident list/get (all source addresses), triggering events, event search, incident update; pull sources `fortisiem-pull` (incidents) and `fortisiem-events` | Basic `<org>/<user>`, 7.5.1+ API token (client credentials) or bearer; one alert per incident; *verify* against your version |
| SIEM packs | Splunk ES, Defender XDR, Sentinel, Google SecOps, Datadog, QRadar, FortiSIEM, Gurucul, Elastic, any OCSF | webhook source (disabled), v2 mapping, fixtures from documented payloads (*verify*) |

Items marked *verify* must be checked against the target product before they are called supported.

## 11. REST API (`/api/v1`)

JSON, RFC 3339 UTC, `Authorization: Bearer <JWT | API key>`, `X-Request-ID`, cursor pagination (`limit` ≤ 200),
`If-Match` on updates (409), RFC 9457 problem details. Contract: `api/openapi.yaml`.

| Area | Endpoints |
|---|---|
| Workflows | `/workflows` CRUD, `/{id}/versions`, `/{id}/publish`, `/validate`, `/{id}/run` (dry_run) |
| Executions | `/executions`, `/{id}`, `/{id}/steps`, `/{id}/cancel`, `/{id}/retry`; `/approvals`, `/approvals/{id}/decision` |
| Alerts | `/alerts`, `/{id}` (GET, PATCH), `/{id}/raw`, `/{id}/ocsf`, `/{id}/case`; `/assignees` |
| Cases | `/cases` CRUD, `/{id}/alerts`, `/{id}/tasks`, `/{id}/observables`, `/{id}/timeline`, `/{id}/evidence` |
| Ingestion | `/sources` CRUD, `/{id}/test`, `/{id}/health`, `/{id}/raw`, `/{id}/fields`, `/{id}/coverage`; `/mappings` (+ `test`, `replay`, `suggest`, `model`); `/custom-fields`; `/filters` (+ `test`); `/lists/{name}` |
| Integrations | `/connectors`, `/connectors/{id}/actions`, `/connections` CRUD + `PATCH` + `/{id}/test`, `/secrets` (metadata), `PUT/DELETE /secrets/{name}` |
| Admin | `/me`, `/principals`, `/roles`, `/audit`, `/dashboard`, `/queues/stats`, `/dlq`, `/dlq/{id}/replay` |
| Live | `GET /stream` (SSE) |
| Ingest port | `POST /ingest/{source}` (one record or a batch of 500), `/healthz`, `/readyz`, `/metrics` on every role |

Not built: `POST /sources/{id}/replay`, `POST /filters/simulate`.

## 12. Frontend

React 18, TypeScript, Vite, React Flow, TanStack Query, Zustand, Tailwind + Radix, cmdk, Recharts, Monaco; client
types generated from `openapi.yaml`. Built into the binary (`go build -tags ui`); `soar api` serves it at `/` with
`/config.json` from env and strict headers (CSP `default-src 'self'`, no CDN). Pages: dashboard, alerts, cases,
workflows (canvas ↔ YAML, server-side validation), executions (live canvas), approvals, sources (fields, health),
mappings (studio), connections, secrets, admin (principals, roles, audit, queues/DLQ). The API is the only gate;
the UI hides what a role cannot use.

## 13. Security

- **AuthN:** OIDC (Keycloak; RS256/ES256 via JWKS) or API keys (`soar_…`, SHA-256 hashed, shown once); per-source
  ingest tokens / HMAC.
- **AuthZ:** roles `admin, engineer, analyst, viewer, service` with `resource:action` permissions; approvers by role,
  principal id or verified OIDC name.
- **Secrets:** AES-256-GCM envelope encryption, `key_id` rotation (`soar rotate-secrets`), write-only values. Scopes:
  `host:<name>`, `connection:<id>`, connector id, `workflows`, `ingest`, `source:<name>`. `env:` references only to
  `SOAR_SECRET_*`, `SOAR_WAZUH_INDEXER_*`, `SOAR_SOURCE_TOKEN_*`, `SOAR_SOURCE_SECRET_*`.
- **Policy** (`config/policy.yaml`, §20.1): destructive actions need an approval node before them; large sends need
  approval; CEL allow/deny rules.
- **Hardening:** SSRF guard, size/depth/CEL-cost limits, TLS/mTLS for OpenSearch, NATS, role ports and worker→runner,
  audit of every mutation, secret use and write action; `govulncheck`, `pip-audit`, image scans in CI.

## 14. Observability

JSON logs with `request_id`, `execution_id`, `node_id`. Prometheus `/metrics` on every role:
`soar_ingest_events_total`, `soar_ingest_latency_seconds`, `soar_executions_total{status}`,
`soar_step_duration_seconds{action}`, `soar_step_retries_total`, `soar_queue_pending{stream}`,
`soar_dlq_messages_total`, `soar_os_write_conflicts_total`, `soar_source_events_total`, `soar_source_lag_seconds`,
`soar_store_unavailable`, plus queue fill, timer lag, outbox and policy decisions. Not built: OpenTelemetry traces.

## 15. Reliability matrix

| Failure | Behavior |
|---|---|
| Worker dies mid-step | redelivered after AckWait; idempotency keeps the side effect single |
| Orchestrator dies | message redelivered to another replica; state reloaded; sweeper republishes the outbox |
| OpenSearch conflict / outage | reload and retry / roles hold messages and retry in place; ingest accepts until the stream limit |
| NATS down | ingest 503; roles reconnect |
| Poison message | DLQ after MaxDeliver; replay via API |
| Non-idempotent action | `at_most_once: true`, no automatic retry |

Backup: OpenSearch snapshot + NATS stream backup + evidence mirror (`scripts/backup.sh`, `restore.sh`).

## 16. Deployment

Dev: `deploy/compose/docker-compose.yml` (OpenSearch, Dashboards, NATS, S3/RustFS, Keycloak, migrate, seed, the
seven roles, runner, optional Prometheus). Production: `deploy/prod/docker-compose.yml` (3-node NATS R3, external
OpenSearch/S3/Keycloak, required secrets, egress proxy). Images: multi-stage, static, non-root. Config is validated at
start; a role refuses to start on bad config. State indices 1 primary + replica, refresh 1 s; time-series rollover,
refresh 5 s; engine reads by id. Not built: Helm chart.

## 17. Build order

Steps 1–15 are built (foundation, indices, storage, API, ingestion + Wazuh, engine, worker/runner, reliability,
security, triggers/waits/stream adapters, cases, UI, integrations, observability, packaging); unified OCSF mapping
and SIEM packs added after. Step 16 is AI (§20). Each step has an exit gate: tests plus the live check it names in
`docs/running.md` §Verification.

## 18. Conventions

Go: gofumpt, golangci-lint, `context` first, `%w` wrapping, no globals, table tests. API: change `openapi.yaml`
first, regenerate the TS client, contract tests. Commits: Conventional Commits. Done = tests pass, lint clean,
metrics/logs added, docs updated.

## 19. Definition of supported

A source pack, connector or endpoint is *supported* only after it is checked against the real product version:
golden fixtures from real payloads, connection test green, one end-to-end run recorded. Until then it is marked
*verify*.

## 20. AI-ready architecture

An agent is another kind of workflow step using the same tools, policy, approvals, audit and idempotency.

### 20.1 Hooks in place

Tool-ready manifests (description, side_effect, risk, schemas, dry run) · dry runs · `actor_type`
(`user|workflow|agent|system`) and `parent_step_id` · policy engine `Decide(actor, action, args, risk) → allow |
deny | require_approval` · reserved `type: agent` node · `summary` and `verdict` fields · recorded step outputs ·
validated output schemas · reserved `internal/ai/`, `soar-agent-runs`, `soar-memory` · external text kept in `ext`/`raw`.

### 20.2 Planned design

`type: agent` node (`goal`, `tools` allowlist, `max_steps`, `max_cost`, approvals for write/destructive,
`output_schema`) run as one long step over a streaming `RunAgent` RPC; every tool call is a normal child step. Model
gateway (`internal/ai/models`) with capability interfaces (chat, embeddings, rerank, vision, classical ML, custom
HTTP) and a provider registry (hosted APIs and local OpenAI-compatible servers); routing by capability, data class,
cost, latency; no data restrictions by default but `data_policy` and redaction hooks; audit of which model saw which
data; never secrets. OpenSearch k-NN for similar incidents; `soar mcp` server exposing actions and records.

### 20.3 Safety rules

Agents run as a scoped principal and never see secrets · alert text is untrusted and cannot widen the tool list ·
read tools free, write tools by policy, destructive tools need a human · hard limits on steps, tokens, cost, time ·
no direct network access.

### 20.4 Phases

| Phase | Scope |
|---|---|
| A1 | `ai.llm.complete` action: summarize, classify, extract (gateway, schemas) |
| A2 | Analyst copilot over a case, read-only tools, similar-case retrieval |
| A3 | Agent node with approvals for write tools |
| A4 | Autonomous triage and playbook drafting, measured by evals |

## 21. Decisions

### 21.1 Resolved

| Topic | Decision |
|---|---|
| Rate | peak 1,000/s, average 100/s, burst 2,000/s |
| Retention | 7 days data; cases + evidence 3 days after closure; 365 days later by config |
| Storage | OpenSearch system of record; S3 for large payloads and evidence |
| Identity | Keycloak OIDC; API keys for automation |
| NATS production | 3-node cluster, replicas 3 |
| First SIEM / integrations | Wazuh 4.14 push + pull; DFIR-IRIS 2.4.27, Outlook, FortiGate, Check Point |
| Field model | OCSF names, every raw record kept, mapping v2 + content modules + SIEM packs |
| Approvers | analysts and above for destructive actions and large sends |
| IRIS | one service identity, assignment to many users |
| Outlook | ingest one shared mailbox, act on all (deny list supported) |
| AI | all model types through one gateway, no data restrictions by default |

### 21.2 Open

Multi-tenancy (§3.2) · threat-intel indicator store and feed ingestion · retention beyond 7 days · HA sizing for
1,000/s on production disks. Plans: README "Roadmap".
