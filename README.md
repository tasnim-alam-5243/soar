# SOAR platform

Security orchestration, automation and response: take alerts from any SIEM or tool, normalize them into one
model, run playbooks that enrich, decide, ask for approval and act (block, isolate, ticket, notify), and work the
results as alerts and cases. Built for 1,000 alerts/s with a queue that never loses an accepted event.

| Document | For |
|---|---|
| **README.md** (this file) | what it is, what is built, and the roadmap to enterprise SOAR |
| [docs/running.md](docs/running.md) | install, configure, connect sources and tools, operate, back up, upgrade, verify |
| [docs/workflow-guide.md](docs/workflow-guide.md) | writing playbooks: DSL, expressions, actions, templates |
| [SOAR_TECHNICAL_SPEC.md](SOAR_TECHNICAL_SPEC.md) | the design contracts code must keep |

---

## 1. What it does

- **Ingest anything:** webhook push, HTTP polling (cursor, paging), syslog, Kafka, S3/files, Microsoft 365 mail.
  Parsers for JSON, NDJSON, XML, CSV, CEF, LEEF, syslog, key-value, regex. Adding a source is configuration.
- **One alert model for every SIEM:** mappings turn vendor records into OCSF-named fields (`src_endpoint.ip`,
  `user.name`, `device.hostname`, `activity.status`), with observables carrying roles. Every raw record is kept;
  a field catalog shows what each source sends and what the mapping misses; a mapping studio builds mappings
  from real samples with replay. Packs: Wazuh, Splunk ES, Defender XDR, Sentinel, Google SecOps, Datadog, QRadar,
  FortiSIEM, Gurucul, Elastic, any OCSF producer.
- **Filter and group:** versioned filter sets (CEL, managed lists, Python scripts), exact-duplicate guard across
  push and pull, grouping of repeats into one alert with a count.
- **Playbooks:** visual editor and YAML, branches, parallel, foreach, waits (time or event), approvals,
  subworkflows, retries, timeouts, error paths, dry runs, cron triggers. Durable engine: steps run once even when
  processes crash.
- **Actions:** built-in (HTTP, cases, observables, alerts, mapping render) and Python connectors in a sandbox:
  DFIR-IRIS, Microsoft 365 mail, Wazuh, FortiSIEM (incidents and events pulled with user/password or API
  token), FortiGate and Check Point blocklists.
- **Cases:** alert → case → tasks, observables, timeline, evidence files, verdicts.
- **Security:** OIDC and API keys, five roles, encrypted secrets bound to endpoints, policy (destructive actions
  need approval), audit of every change and secret use, TLS/mTLS everywhere, SSRF guard.
- **Operations:** Prometheus metrics and alert rules, queue and DLQ tooling, backup/restore, production compose.

## 2. Architecture

```
 SIEMs, tools ─► ingest / collector ─► NATS EVENTS ─► processor ─► OpenSearch (alerts, raw, observables)
                                                          └─► executions ─► orchestrator ─► NATS STEPS ─► worker ─► Python runner ─► external APIs
 Browser ─► api (REST + web console)                                   ▲                                │
                                                                      └──────── NATS RESULTS ◄─────────┘
```

One Go binary, one image, role per subcommand (`api`, `ingest`, `collector`, `processor`, `orchestrator`,
`worker`, `scheduler`, `migrate`, `seed`), plus the sandboxed Python runner. OpenSearch holds all state, NATS
JetStream all work, S3 large payloads and evidence, Keycloak identities. Design: [spec](SOAR_TECHNICAL_SPEC.md) §2.

## 3. Quick start

```bash
sudo ./scripts/rocky10-setup.sh                      # once (Docker, Go, make, kernel setting); log out and in
cp deploy/compose/.env.example deploy/compose/.env   # set the master key, admin key and tokens (docs/running.md §1)
make up                                              # build, migrate, seed, start; waits until ready
# console: http://localhost:8080   (Keycloak dev users admin/admin, engineer/engineer, analyst/analyst, viewer/viewer)
```

Then connect a source ([running.md §5](docs/running.md#5-sources-getting-alerts-in)) and import a playbook
([workflow-guide.md §13](docs/workflow-guide.md#13-templates)).

## 4. Status

| Area | State |
|---|---|
| Ingestion, queue, processor, Wazuh push + pull | built; zero loss verified at 1,112/s on one node (fsync limited); 2,000/s burst with relaxed fsync |
| Engine, worker, runner, reliability | built; property/fuzz tests; chaos kills of every role and NATS lost nothing, side effects ran once |
| Security, policy, audit | built; `make test-security` passes |
| Triggers, waits, approvals, stream adapters | built; full-restart gate passed |
| Cases, observables, evidence | built |
| Web console (embedded) | built |
| Integrations: IRIS, Outlook, Wazuh, FortiSIEM, FortiGate, Check Point | built; endpoints marked *verify* until checked on real instances |
| Unified OCSF model, mapping v2, studio, catalog, SIEM packs | built; packs use documented payloads, verify with real samples |
| Observability, backup/restore, production compose | built; 24 h soak not yet run |
| Not built | Helm chart, OpenTelemetry traces, AMQP/SQS/SQL adapters, source replay, filter simulation, inbound case sync, threat-intel store, multi-tenancy, AI |

Known limits today: single tenant; 7-day retention (configurable); managed lists ≤ 100k items; `http.request`
bodies ≤ 1 MB; `foreach` ≤ 1,000 items; firewall blocks never expire on their own; ingest always creates alerts
(no indicator kind yet); mapping v2 with the catalog costs ~2–4 ms per record per core.

---

## 5. Roadmap: enterprise SOAR (FortiSOAR, Cortex XSOAR, Splunk SOAR class)

### 5.1 Where we stand

The hard core of an enterprise SOAR is in place: a durable, idempotent engine; queue-first ingestion at 1,000/s; a
vendor-neutral alert model; sandboxed connectors; policy, approvals and audit. What the commercial platforms add on
top is mostly **breadth and experience**: hundreds of connectors and content packs, threat-intel management, rich
case management, analyst collaboration, remote execution, multi-tenancy and HA packaging, and ML/AI assistance.

| Capability | Commercial SOARs | Here today | Phase |
|---|---|---|---|
| Playbook engine (visual, durable, approvals, sub-playbooks) | yes | **yes** | – |
| Ingestion from SIEMs, normalization | yes | **yes** (OCSF model, 11 packs) | 2 (pull APIs) |
| Integrations / content marketplace | hundreds of connectors, packs, versioned content | 6 connectors + SIEM packs, baked into the image | 2 |
| Threat-intel management (feeds, indicators, scoring, expiry) | yes | no (observables only) | 1 |
| Case management (incident types, layouts, SLA, phases, war room) | yes | basic cases, tasks, timeline, evidence | 3 |
| Human tasks and forms inside playbooks, chat approvals | yes | approval node only | 3 |
| Scripts / automations library, ad-hoc commands from a case | yes | no | 4 |
| Playbook debugger, test harness, run-from-step | yes | dry run only | 4 |
| Remote execution engines / agents behind firewalls | yes | no | 5 |
| Multi-tenancy (MSSP), granular RBAC, SCIM, external vaults | yes | single tenant, 5 roles | 5 |
| HA packaging (Kubernetes, Helm), DR, long retention | yes | prod compose, backups, 7 days | 5 |
| Dashboards, reports, SOC metrics | yes | overview dashboard | 3 |
| ML/AI (similar incidents, triage, copilots) | yes | hooks only | 6 |

### 5.2 Principles (keep these while growing)

1. **Configuration over code.** New sources are source + mapping; new tools are connector packages; new case types,
   SLAs, layouts and dashboards are data objects, not code changes.
2. **Everything through the action path.** Connectors, scripts, chat commands, AI tools: all run as steps with policy,
   secrets in the worker, idempotency and audit. No side channel.
3. **Playbooks read the model, never vendor paths.** New fields go into the OCSF model or `fields.*`.
4. **State in OpenSearch, work in NATS, blobs in S3.** New features add indices and subjects through `internal/store`
   and `queue.Subject`, so multi-tenancy and HA stay local changes.
5. **Every phase has an exit gate** with a measured result, like the existing steps.

### 5.3 Phases

#### Phase 1 – Threat intelligence and response lifecycle

**Goal:** feeds in, indicators scored and expiring, alerts enriched automatically, blocks that expire.

| Build | How |
|---|---|
| Indicator store | new index `soar-indicators`, id = hash(type, normalized value) so feeds upsert idempotently; fields: sources[] (feed, confidence, first/last seen, TLP, tags), score 0–100, verdict, `expires_at`, exclusion flag, related alerts/cases |
| `indicator` event kind | spec §9.2 already reserves it: ingest/collector publish `kind: indicator`; the processor bulk-upserts indicators instead of alerts and starts no workflows unless an `indicator` trigger asks |
| Feed adapters | TAXII 2.1 poller (cursor `added_after`), MISP `restSearch`, OpenCTI GraphQL, plain/CSV URL feeds (`poll_http` + `csv`), new `stix` parser; streamed in the collector, not through `http.request` |
| Scoring and expiry | per-feed confidence × age decay (config `config/ti.yaml`); scheduler job expires by `expires_at` (retention class `indicators`) |
| Exclusions | managed list `ti_exclusions` (CIDR, domains), sharing the firewall `never_block` logic |
| Automatic matching | processor batches an `mget` of observable ids against indicators while writing the alert and fills `observables[].reputation` (field exists, unused today) plus an alert `threat_intel` summary; triggers use `alert.observables.exists(o, o.reputation.verdict == "malicious")` |
| Retro-hunt | a new high-score indicator searches the last N days of alerts and raw records and raises a "retro-hunt hit" alert |
| Enrichment connectors | VirusTotal, AbuseIPDB, GreyNoise, Shodan, URLhaus, OTX; results cached as indicators with TTL to save API quota |
| Blocklist export and expiry | `GET /edl/{list}` plain-text external lists that FortiGate threat feeds and Palo Alto EDLs pull; every block recorded as an indicator with `expires_at`; the scheduler unblocks on expiry |
| Lift limits | managed lists > 100k move to the indicator index; bulk actions take arrays so `foreach` 1,000 stops mattering |

**Gate:** 1 M indicators from three feeds; matching adds < 1 ms p99 per alert at 1,000/s; expired blocks removed from
FortiGate and Check Point automatically; a seeded retro-hunt hit found within 5 minutes.

#### Phase 2 – Integration breadth and content

**Goal:** connect the common enterprise stack without writing core code; ship content like a marketplace.

| Build | How |
|---|---|
| Connector SDK and tooling | publish `soar_sdk` as a package; `soar connector new` scaffold, `soar connector test` with recorded HTTP fixtures, manifest lint in CI; semantic versions |
| Runtime content packs | signed zip packs (connectors, mappings, sources, workflows, dashboards) uploaded by `POST /packs`, stored in S3, loaded by the runner from a versioned directory; install, upgrade with a diff, roll back. Today packages are baked into the image |
| Data ingestion module | built: connectors declare `ingest:` entries, sources with adapter `action` run them on a schedule, and the console wizard (connector → connection → conditions → schedule → fetch sample → save) creates and edits them (running.md §5.7). Next: connectors with `ingest:` entries for the other SIEMs (QRadar offenses, Splunk notables, Sentinel incidents...), each checked against the real API; move FortiSIEM incidents off the Go adapter |
| Generic connectors | OpenAPI/Postman import generates actions with schemas; a REST connector with OAuth2 (client credentials, auth code + refresh), API key, HMAC, mTLS |
| Priority connectors | EDR: Defender for Endpoint, CrowdStrike, SentinelOne · Identity: Entra ID, Okta, Active Directory · Ticketing: Jira, ServiceNow, TheHive · Chat: Slack, Teams · Mail security: Proofpoint, Mimecast · Sandboxes: Any.Run, Joe, Hybrid Analysis · Cloud: AWS, Azure, GCP · Network: Palo Alto, Cisco · Vulnerability: Tenable, Qualys |
| SIEM pull | ship `poll_http` configs with OAuth2 for Sentinel, Defender, Splunk, QRadar, Google SecOps so customers need no webhooks; verify every pack against real payloads |
| Two-way sync | finish spec §9.8: `case_event` sources mirror status and comments with Jira, ServiceNow and IRIS, with `external_refs` and origin markers against loops |

**Gate:** 25 connectors each with a green connection test, recorded fixtures and one live run; a new SaaS tool connected
from its OpenAPI file in under an hour; a pack upgraded and rolled back without a restart.

#### Phase 3 – Case management and SOC workflow

**Goal:** analysts run whole incidents in SOAR, not just alerts.

| Build | How |
|---|---|
| Incident types | config objects with custom field sets (extend the custom-field registry to cases), layouts (UI sections), default playbook, SLA policy, phases and task templates (Splunk-style workbooks) |
| SLA engine | respond/resolve timers on the existing durable timers; breach and pre-breach escalation actions |
| Human task node | `type: task` in the DSL: assignee, form schema, due date; reuses the approval machinery; output = submitted form |
| Chat and e-mail interaction | Slack/Teams apps for approvals and forms with buttons; e-mail approvals with signed one-time links; notification rules on events |
| War room | case timeline with comments, @mentions and file drops; run any action or script against the case (`POST /cases/{id}/actions`) through the normal action path, recorded in the timeline |
| Assignment and queues | round-robin or skill-based assignment rules, workload view, shift handover |
| Dashboards and reports | widget dashboards from saved queries; scheduled PDF/HTML reports into `soar-exports`; MTTA, MTTR, automation rate, analyst time saved (per-action `manual_minutes` estimate) |
| Correlation | group alerts into incidents by shared observables and indicators (Phase 1), later by similarity (Phase 6) |

**Gate:** a phishing incident type worked end to end in the console (intake, tasks, SLA, approval in Teams, report),
with metrics on the dashboard.

#### Phase 4 – Playbook development experience

**Goal:** engineers build, test and reuse playbooks quickly and safely.

| Build | How |
|---|---|
| Debugger | run from a node, mocked step outputs, breakpoints; replay a past execution against a new version and diff the path (the engine is pure and deterministic, so replay is exact) |
| Playbook tests | YAML test cases (input alert, mocked actions, expected path and outputs) run by `soar workflow test` and in CI |
| Scripts library | versioned Python scripts stored in the database, run in the runner by `script.run`, callable from playbooks and the war room |
| Global variables and lists | `kv.get/set` actions on a `soar-kv` index with TTL; managed lists editable from playbooks |
| Message templates | template strings with CEL placeholders and Markdown for notes, tickets and chat |
| Library | curated playbooks per use case (phishing, brute force, malware, impossible travel, vulnerability, insider) shipped as content packs |

**Gate:** a playbook change is tested in CI with mocks and promoted draft → published with a recorded test run; a failed
production run is replayed against the fix before publishing.

#### Phase 5 – Enterprise platform

**Goal:** deployable for large organisations and MSSPs.

| Build | How |
|---|---|
| Remote engines | worker + runner deployed at a remote site, connected outbound through a NATS leaf node; connections name an `engine`, steps go to `steps.<priority>.engine-<site>`; secrets scoped `engine:<site>` are sealed to the engine's key, so the site never needs OpenSearch or the master key |
| Multi-tenancy | spec §3.2: `tenant_id` in mappings and store filters, tenant segment in subjects, fingerprints and idempotency keys, tenant resolver from the token, per-tenant limits and keys, MSSP views across tenants |
| Identity and access | SCIM provisioning, group → role mapping, permissions per workflow, connection and incident type, field-level masking, scoped and expiring API keys |
| External secret stores | HashiCorp Vault, AWS Secrets Manager, Azure Key Vault, CyberArk as secret backends resolved in the worker |
| Kubernetes | Helm chart, autoscaling on queue lag, pod security, NetworkPolicies isolating the runner |
| HA and DR | OpenSearch ≥ 3 nodes, NATS R3 (exists in prod compose), cross-site snapshot replication and NATS mirrors; RPO/RTO targets tested |
| Retention and audit | 365-day retention with hot/warm/cold ISM tiers and raw bodies moved to S3; 365-day tamper-evident audit (hash chain) exported to the SIEM |
| Observability | OpenTelemetry traces per execution (spec §14), usage metering per tenant |

**Gate:** two tenants isolated (security suite extended per tenant); a remote engine blocks on a firewall reachable only
from its site; Helm install < 30 minutes; a site failover within the RTO; 24 h soak at peak shape.

#### Phase 6 – AI assistance

Follow spec §20 (hooks already in place): **A1** `ai.llm.complete` action (summarize, classify, extract) behind a model
gateway; **A2** case copilot with read-only tools and similar-incident search (OpenSearch vectors); **A3** agent node
with approvals for write tools; **A4** autonomous triage and playbook drafting measured by evals on recorded verdicts.
Also: LLM-assisted mapping suggestions extending `/mappings/suggest`.

**Gate per sub-phase:** eval set with accuracy, cost and latency targets; no write action without policy approval.

### 5.4 Cross-cutting: performance and quality

- Field catalog sampling (profile 1 in N records per source once a source is learned) and cheaper coverage counting:
  target < 2 ms per record per core for Windows events with mapping v2 (4.4 ms today with the catalog).
- Load test at 1,000/s with v2 mappings on production disks; 24 h soak with hourly peaks.
- Every pack and connector moves from *verify* to *supported* only with real payloads and a recorded live run
  (spec §19).

### 5.5 Order and next steps

| Order | Phase | Why first | Depends on |
|---|---|---|---|
| 1 | TI and response lifecycle | the most-asked use case (feeds, enrichment, expiring blocks) and the biggest functional gap | – |
| 2 | Integration breadth | value grows with every connector; the SDK and packs make it cheap | – |
| 3 | Case management | turns alert automation into incident response | Phase 1 for correlation |
| 4 | Playbook experience | keeps a growing playbook library safe | Phase 2 packs |
| 5 | Enterprise platform | needed for MSSP and large deployments | – (can start in parallel) |
| 6 | AI | needs verdict history and the tool layer | Phases 3–4 |

Immediately:

1. Commit the current work; move live Wazuh sources to `wazuh_alert@2` ([running.md §5.3](docs/running.md#53-move-wazuh-to-mapping-v2-do-this-on-existing-installs)).
2. Check each SIEM pack you will use against a real payload in the mapping studio.
3. Implement catalog sampling and run the 1,000/s load test with v2.
4. Write the Phase 1 design (indicator store, feed adapters, EDL export, block expiry) and build it.
5. Start Phase 2 with the SDK scaffold and the Slack/Teams, VirusTotal, AbuseIPDB and Jira connectors.

## 6. Repository

```
cmd/soar/          the binary (all roles)            internal/       Go packages (spec §4)
integrations/      connector and SIEM packages       runner/python/  sandboxed runner + soar_sdk
web/               React console (embedded)          api/            OpenAPI and gRPC contracts
config/            retention, policy, filter scripts examples/       importable playbooks
deploy/            compose (dev, prod), Keycloak, NATS, Prometheus   scripts/  setup, backup, restore
```

`make help` lists every target; `make test-all` runs the Go, Python and UI tests (details in
[running.md §13](docs/running.md#13-development-and-tests)).
