# Running and maintaining SOAR

Everything an operator needs: install, configure, connect sources and tools, operate, back up, upgrade and verify.
Writing playbooks: [workflow-guide.md](workflow-guide.md). Design contracts: [../SOAR_TECHNICAL_SPEC.md](../SOAR_TECHNICAL_SPEC.md).

Commands run from the repository root. `[SOAR host]`, `[Wazuh manager]`, `[IRIS]`, `[FortiGate]`, `[SmartConsole]`
mark where a step happens.

**Contents**

1. [Install](#1-install)
2. [Access: ports, console, sign-in](#2-access-ports-console-sign-in)
3. [Configuration reference](#3-configuration-reference)
4. [Shell helpers and first checks](#4-shell-helpers-and-first-checks)
5. [Sources: getting alerts in](#5-sources-getting-alerts-in)
6. [Field mapping and normalization](#6-field-mapping-and-normalization)
7. [Connections and secrets](#7-connections-and-secrets)
8. [Integrations: IRIS, firewalls, Outlook, FortiSIEM](#8-integrations-iris-firewalls-outlook-fortisiem)
9. [Using the web console](#9-using-the-web-console)
10. [Operations](#10-operations)
11. [Backup, upgrade, key rotation, TLS](#11-backup-upgrade-key-rotation-tls)
12. [Production](#12-production)
13. [Development and tests](#13-development-and-tests)
14. [Verification gates](#14-verification-gates)
15. [Troubleshooting](#15-troubleshooting)

---

## 1. Install

**Host:** Rocky Linux 10 (any Linux with Docker CE + compose plugin works), 4+ cores, 16 GB RAM, `vm.max_map_count=262144`.

```bash
sudo ./scripts/rocky10-setup.sh                       # once: Docker CE, compose plugin, Go, make, vm.max_map_count
# log out and in so the docker group applies
cp -n deploy/compose/.env.example deploy/compose/.env
openssl rand -hex 32                                  # -> ingest token(s)
openssl rand -base64 32                               # -> secret-encryption master key
echo "soar_$(openssl rand -hex 24)"                   # -> admin API key (soar_ + at least 32 characters)
```

Edit `deploy/compose/.env` before the stack holds anything real (the compose defaults are public):

```bash
SOAR_MASTER_KEY_ID=k1
SOAR_MASTER_KEY=<base64 key>              # set BEFORE storing any secret; keep a copy in a vault
SOAR_BOOTSTRAP_API_KEY=soar_<48 hex>      # first admin key for CLI/scripts
SOAR_SOURCE_TOKEN_WAZUH_PROD=<64 hex>     # one token per push source you enable
S3_SECRET_KEY=<password>                  # object storage root password (only before the first start)
KEYCLOAK_ADMIN_PASSWORD=<password>
# SOAR_INGEST_PUBLISH=<LAN address>       # expose ingest :8081 so SIEMs can push
# SOAR_API_PUBLISH=<LAN address>          # expose the console/API :8080 (see section 2)
```

```bash
make up            # builds soar (UI embedded) and soar-runner, runs migrate + seed, starts everything, waits for /readyz
make ps            # every service healthy; migrate and seed exited (0)
```

`migrate` creates indices, ISM policies and buckets; `seed` installs the built-in packs (Wazuh, Outlook, SIEM packs,
content modules). Both are safe to repeat and never overwrite what you edited.

If `make up` ends with `container soar-api-1 is unhealthy`, the api refused its configuration:
`docker compose -f deploy/compose/docker-compose.yml logs api | grep -m1 'refusing to start'`, fix `.env`, `make up`.

| Target | Does |
|---|---|
| `make up` / `make down` / `make clean` | start / stop (keep data) / stop and **delete** data volumes |
| `make ps`, `make logs S=worker` | status, follow one service's log |
| `make migrate`, `make migrate-check` | apply index changes / verify, exit 1 on drift |
| `make seed` | install packs again (after setting new env such as the Wazuh indexer) |
| `make nats-relaxed`, `make nats-always` | NATS fsync every 200 ms / every write |
| `make help` | every target |

## 2. Access: ports, console, sign-in

All ports bind to `127.0.0.1` unless you publish them.

| Service | Port | Notes |
|---|---|---|
| api + web console | 8080 | UI at `/`, API at `/api/v1`, `/healthz`, `/readyz`, `/metrics`; `SOAR_API_PUBLISH` |
| ingest | 8081 | `POST /ingest/{source}`; `SOAR_INGEST_PUBLISH` |
| collector syslog | 5514 udp/tcp | only when a syslog source listens there |
| processor, collector, orchestrator, worker, scheduler | 8082–8086 | health, `/metrics`, `/stats` (compose network) |
| OpenSearch / Dashboards | 9200 / 5601 | security plugin off in dev |
| NATS | 4222 / 8222 | JetStream / monitoring |
| S3 (RustFS) | 9000 / 9001 | API / console; keys `S3_ACCESS_KEY` / `S3_SECRET_KEY` |
| Keycloak | 8180 | realm `soar`; dev users `admin/admin`, `engineer/engineer`, `analyst/analyst`, `viewer/viewer` |
| Prometheus | 9090 | `docker compose -f deploy/compose/docker-compose.yml --profile monitoring up -d` |

**Reaching the console from a workstation:**

1. *LAN + API key:* `SOAR_API_PUBLISH=<host address>`, `make up`, browse `http://<host>:8080`, sign in with an API
   key. Plain HTTP: trusted networks only. Single sign-on is off here because browsers allow PKCE only on HTTPS or
   `localhost`.
2. *SSH tunnel + single sign-on:* `ssh -L 8080:127.0.0.1:8080 -L 8180:127.0.0.1:8180 <user>@<soar-host>`, open
   `http://localhost:8080`.
3. *Production:* HTTPS (`SOAR_TLS_CERT_FILE`/`SOAR_TLS_KEY_FILE`) or a TLS proxy in front.

**Sign-in:** OIDC (authorization code + PKCE) or an API key; the token lives in the tab's `sessionStorage`. In
Keycloak the `soar-web` client needs the console's address in redirect URIs and web origins (the dev realm lists
`localhost:8080`, `127.0.0.1:8080` and `:3000`; an existing Keycloak keeps old client settings). Create real admins
(realm role `admin`), then remove `SOAR_BOOTSTRAP_API_KEY` and restart the api.

**Roles:** `admin` (everything, including principals and roles), `engineer` (workflows, sources, mappings, filters,
connections, secrets, queues, audit), `analyst` (alerts, cases, approvals, run and cancel workflows; read the rest),
`viewer` (read), `service` (automation: alerts, cases, run workflows). `GET /api/v1/roles` lists the permissions.

## 3. Configuration reference

Every role validates its environment at start and exits 2 on bad config.

| Variable | Default / meaning |
|---|---|
| `SOAR_OS_URLS`, `SOAR_OS_USER`, `SOAR_OS_PASSWORD` | OpenSearch URLs (required) and credentials |
| `SOAR_NATS_URL` | one or more `nats://` URLs (required) |
| `SOAR_PARTITIONS` | 8 orchestrator partitions (1–256) |
| `SOAR_INDEX_PREFIX` | `soar` |
| `SOAR_OS_STATE_REPLICAS`, `SOAR_OS_TS_REPLICAS` | 0; 1 in production |
| `SOAR_RETENTION_FILE`, `SOAR_POLICY_FILE` | `/etc/soar/retention.yaml`, `/etc/soar/policy.yaml` (from `config/`) |
| `SOAR_EVENTS_MAX_BYTES`, `SOAR_NATS_REPLICAS`, `SOAR_PROCESSOR_WORKERS` | 20 GiB (2 GiB in `.env.example`), 1, 2 |
| `SOAR_BLOB_ENDPOINT`, `_ACCESS_KEY`, `_SECRET_KEY`, `_REGION`, `_SSE`; `SOAR_BLOB_DIR` | S3 store, or a directory; neither: payloads inline |
| `SOAR_MASTER_KEY_ID`, `SOAR_MASTER_KEY`, `SOAR_OLD_MASTER_KEYS` | secret encryption (32 bytes base64); `id:key,...` during rotation |
| `SOAR_OIDC_ISSUER`, `SOAR_OIDC_AUDIENCE`, `SOAR_OIDC_JWKS_URL` | Keycloak realm, `soar-api`, discovered when empty |
| `SOAR_UI_ENABLED`, `SOAR_UI_OIDC_AUTHORITY`, `SOAR_UI_OIDC_CLIENT_ID` | true, issuer, `soar-web` |
| `SOAR_BOOTSTRAP_API_KEY` | first admin key (created once, never re-enabled on restart) |
| `SOAR_AUTH_DISABLED` | false; true makes every request admin (local experiments only) |
| `SOAR_CORS_ORIGINS` | only when the UI is served from another origin |
| `SOAR_RUNNER_ADDR`, `SOAR_RUNNER_CA_FILE`, `_CERT_FILE`, `_KEY_FILE`, `SOAR_RUNNER_INSECURE` | worker → runner (TLS unless same host or insecure) |
| `SOAR_WORKER_PRIORITIES`, `SOAR_WORKER_CLASSES`, `SOAR_WORKER_CONCURRENCY` | all, all, 16 (critical gets half, bulk a quarter) |
| `SOAR_INTEGRATIONS_DIR` | built-in integration packages |
| `SOAR_HTTP_ALLOW_LOOPBACK` | false (SSRF guard of `http.request`) |
| `SOAR_INGEST_DIRS`, `SOAR_STREAM_CERTS_DIR` | directories `file://` sources may read; where syslog/Kafka cert names resolve |
| `SOAR_SOURCE_TOKEN_<NAME>`, `SOAR_SOURCE_SECRET_<NAME>` | push-source tokens / HMAC secrets referenced as `env:` |
| `SOAR_SECRET_<NAME>` | integration secrets usable as `env:SOAR_SECRET_<NAME>` in connections |
| `SOAR_WAZUH_INDEXER_URL`, `_USER`, `_PASSWORD`, `_CA_FILE`, `_INSECURE` | Wazuh pull source |
| `SOAR_OS_CA_FILE`, `SOAR_OS_CERT_FILE`, `SOAR_OS_KEY_FILE`, `SOAR_OS_INSECURE` | OpenSearch TLS/mTLS |
| `SOAR_NATS_CA_FILE`, `SOAR_NATS_CERT_FILE`, `SOAR_NATS_KEY_FILE` | NATS TLS/mTLS (`tls://` URLs) |
| `SOAR_TLS_CERT_FILE`, `SOAR_TLS_KEY_FILE`, `SOAR_TLS_CLIENT_CA_FILE` | serve role ports over HTTPS; require client certs |

`env:NAME` references only resolve for `SOAR_SECRET_*`, `SOAR_WAZUH_INDEXER_*` (connections) and
`SOAR_SOURCE_TOKEN_*` / `SOAR_SOURCE_SECRET_*` (ingest), so a connection can never read the master key.

## 4. Shell helpers and first checks

Paste into a terminal in the repository (keys are read from `.env`, never typed):

```bash
export SOAR_KEY=$(grep -m1 '^SOAR_BOOTSTRAP_API_KEY=' deploy/compose/.env | cut -d= -f2-)
export TOKEN=$(grep -m1 '^SOAR_SOURCE_TOKEN_WAZUH_PROD=' deploy/compose/.env | cut -d= -f2-)
export API=http://localhost:8080/api/v1 INGEST=http://localhost:8081
api()  { curl -s -H "Authorization: Bearer $SOAR_KEY" -H 'Content-Type: application/json' -X "$1" "$API$2" "${@:3}"; }
push() { curl -s -w ' HTTP %{http_code}\n' -XPOST $INGEST/ingest/wazuh-prod \
           -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' "$@"; }
yaml2json() { runner/python/.venv/bin/python -c 'import json,sys,yaml; print(json.dumps(yaml.safe_load(open(sys.argv[1]))))' "$1"; }
```

(The dev defaults are `SOAR_KEY=soar_dev-bootstrap-key-change-me-0123456789abcdef`, `TOKEN=dev-wazuh-token-change-me`.
`yaml2json` needs `make runner-venv` once.)

```bash
api GET /me | jq -c .roles                     # ["admin"]
api GET /sources | jq -r '.items[] | "\(.name) \(.enabled)"'
curl -s -o /dev/null -w '%{http_code}\n' $INGEST/readyz      # 200
api GET /queues/stats | jq .                   # EVENTS pending near 0
```

## 5. Sources: getting alerts in

A source = adapter (how data arrives) + parser + filter sets + mapping. Every alert passes these stages; each is a
place to apply conditions:

| Stage | Where | Change applies | Use it to |
|---|---|---|---|
| 1. Sender | SIEM's own rule/integration filter | at the sender | coarse cut: keep it broad |
| 2. Filters | source `filters` + managed lists | seconds | drop noise, tag, change severity |
| 3. Mapping | source `mapping` | seconds (new version) | normalize fields, extract observables |
| 4. Grouping | mapping `dedup_key`, source `dedup.window` (10 m) | seconds | count repeats instead of new alerts |
| 5. Trigger | workflow `triggers[].match` | publish (+10 s reload) | which alerts start a workflow |
| 6. Workflow | `inputs`, `when`, `branch` | publish | what each step does |

### 5.1 Wazuh push (Integrator)

`[SOAR host]` set `SOAR_SOURCE_TOKEN_WAZUH_PROD` and `SOAR_INGEST_PUBLISH=<SOAR address>` in `.env`, `make up`. From
the manager, `curl -s -o /dev/null -w '%{http_code}\n' http://<soar-host>:8081/readyz` must print 200 (otherwise
`firewall-cmd --permanent --add-port=8081/tcp && firewall-cmd --reload` on the SOAR host).

`[Wazuh manager]` install the script (the name must start with `custom-`):

```bash
scp integrations/wazuh/push/custom-soar integrations/wazuh/push/custom-soar.py root@<wazuh-manager>:/tmp/   # on the SOAR host
install -o root -g wazuh -m 750 /tmp/custom-soar /tmp/custom-soar.py /var/ossec/integrations/              # on the manager
```

Inside `<ossec_config>` in `/var/ossec/etc/ossec.conf`, then `systemctl restart wazuh-manager`:

```xml
<integration>
  <name>custom-soar</name>
  <hook_url>http://<soar-host>:8081/ingest/wazuh-prod</hook_url>
  <api_key>VALUE OF SOAR_SOURCE_TOKEN_WAZUH_PROD</api_key>
  <level>5</level>                         <!-- coarse; fine filtering happens in SOAR -->
  <alert_format>json</alert_format>
  <options>{"timeout": 5, "retries": 2}</options>
</integration>
```

`options`: `timeout` (s per try), `retries` (after 429/5xx/network errors; Wazuh never retries), `backoff` (s), `ca_file`
(for an `https://` hook). Optional `<rule_id>`, `<group>`, `<location>` narrow what Wazuh sends; changing them needs a
manager restart, SOAR filter changes do not. `grep -i integrat /var/ossec/logs/ossec.log | tail -3` shows
`Enabling integration for: 'custom-soar'`.

Test without waiting for an attack (exactly as Wazuh calls it), with a fixture copied to the manager:

```bash
scp integrations/wazuh/testdata/05_sshd_auth_success.json root@<wazuh-manager>:/tmp/soar-test.alert       # on the SOAR host
sudo -u wazuh /var/ossec/integrations/custom-soar /tmp/soar-test.alert '<token>' http://<soar-host>:8081/ingest/wazuh-prod debug
echo $?; tail -3 /var/ossec/logs/integrations.log     # 0; "alert ... accepted by SOAR"
```

From the SOAR host: `push -d @integrations/wazuh/testdata/05_sshd_auth_success.json`, then
`api GET '/alerts?source_id=wazuh-prod&limit=5' | jq '.items[] | {title, severity, occurrence_count, observables}'`.
The same record sent again within 24 h is dropped as an exact duplicate (same `id`); edit its `"id"` to resend.
A real one: eight failed SSH logins with an unknown user within two minutes fire rule 5712 (level 10).

### 5.2 Wazuh pull (indexer)

Create a read-only indexer user, set `SOAR_WAZUH_INDEXER_URL`, `_USER`, `_PASSWORD` and `_CA_FILE` (or
`_INSECURE=true`, development only) in `.env`, then `make seed && make up`. The collector reads the last two UTC daily
indices (never `wazuh-alerts-*`), pages with `search_after` on `@timestamp` + `id`, moves the cursor only forward and
re-reads a 60 s overlap. Push and pull share `system: wazuh-prod` and the alert `id`, so an alert arriving both ways
is stored once. A stack seeded before the current paging keeps its old `wazuh-pull` config: `make sync-pull-source`
copies the pack config onto it.

### 5.3 Move Wazuh to mapping v2 (do this on existing installs)

Installs seeded before the OCSF model have the Wazuh sources on `wazuh_alert@1`, which has no model and does not read
Windows event fields (a Windows logon failure gives no source IP). `seed` installs `wazuh_alert@2` but never switches a
source:

1. **Mappings** → `wazuh_alert@2` → pick a recent `wazuh-prod` sample → **Replay** (shows what v2 adds or changes
   over stored raw records).
2. **Use in source** → `wazuh-prod` (and `wazuh-pull`). Ingest picks it up within ~10 s.
   API: `api PATCH /sources/<id> -d '{"mapping":"wazuh_alert@2"}'`.

v2 groups by model values (rule, agent, source address or file, target user), so failures from different addresses or
against different accounts become separate alerts; the agent observable gets role `device`.

### 5.4 Other SIEMs (packs)

`seed` installs, per SIEM, a webhook source (**disabled**), a v2 mapping and fixtures. Fixtures follow vendor
documentation and are not yet checked against real instances: paste one real alert into **Mappings** (or
`POST /mappings/test`) and compare before relying on a pack.

1. Set the token variable (below) in `.env` and `make up`, or store a secret and point the source's `auth.token_ref` at it.
2. Configure the SIEM to POST each alert as JSON to `http://<soar-host>:8081/ingest/<source>` with
   `Authorization: Bearer <token>` (or `X-Soar-Token`).
3. Enable the source on **Sources**, send a test alert, check **Sources → Fields**.

| SIEM | Source | Token variable | What to send |
|---|---|---|---|
| Wazuh | `wazuh-prod`, `wazuh-pull` | `SOAR_SOURCE_TOKEN_WAZUH_PROD` | Integrator script / indexer pull |
| Splunk ES | `splunk-notable` | `SOAR_SOURCE_TOKEN_SPLUNK` | webhook alert action payload, or a notable as JSON |
| Microsoft Defender XDR | `microsoft-defender` | `SOAR_SOURCE_TOKEN_DEFENDER` | Graph security alert v2 with `evidence` (e.g. Logic App) |
| Microsoft Sentinel | `microsoft-sentinel` | `SOAR_SOURCE_TOKEN_SENTINEL` | `SecurityAlert` record from an automation-rule playbook |
| Google SecOps | `google-secops` | `SOAR_SOURCE_TOKEN_GOOGLE_SECOPS` | detection with `collectionElements` (UDM) |
| Datadog Cloud SIEM | `datadog-signals` | `SOAR_SOURCE_TOKEN_DATADOG` | webhook template below, or OCSF output |
| IBM QRadar | `qradar-offenses` | `SOAR_SOURCE_TOKEN_QRADAR` | offense from `/api/siem/offenses`, or an AQL row |
| FortiSIEM | `fortisiem-incidents` (push); `fortisiem-pull`, `fortisiem-events` (pull, section 8.4) | `SOAR_SOURCE_TOKEN_FORTISIEM` (push only) | incident notification JSON; or let SOAR pull incidents/events with a connection |
| Gurucul | `gurucul-alerts` | `SOAR_SOURCE_TOKEN_GURUCUL` | risk alert (field names vary; common spellings tried) |
| Elastic Security | `elastic-alerts` | `SOAR_SOURCE_TOKEN_ELASTIC` | one alert document per request |
| Any OCSF producer | `ocsf-findings` | `SOAR_SOURCE_TOKEN_OCSF` | OCSF Detection Finding or event |

Datadog webhook (Integrations → Webhooks, then `@webhook-soar` in the rule's notification; check variable names for your site):

```json
{"id": "$ID", "title": "$EVENT_TITLE", "message": "$EVENT_MSG", "severity": "$SECURITY_SIGNAL_SEVERITY",
 "rule": {"name": "$SECURITY_RULE_NAME", "id": "$SECURITY_RULE_ID"}, "date": "$DATE", "link": "$LINK",
 "tags": "$TAGS", "attributes": $SECURITY_SIGNAL_ATTRIBUTES}
```

QRadar names the offense subject in `offense_source` according to `offense_type` (0 source IP, 1 destination IP,
3 user, 7 host). FortiSIEM source/target are attribute strings split with `kv()`. A SIEM with no pack: new webhook
source + new mapping built in the studio from a pasted sample (**Suggest** knows CEF, CIM, ASIM, UDM, ECS, QRadar
and FortiSIEM names).

### 5.5 Stream and file sources

| Adapter | Config | Notes |
|---|---|---|
| `syslog` | `listen` (`:5514`), `protocol` udp/tcp/tls (`tls_cert_file`, `tls_key_file`, `tls_client_ca_file` in `SOAR_STREAM_CERTS_DIR`), `max_message_bytes` | parser `syslog` (RFC 5424/3164); TCP back-pressures, UDP drops are counted |
| `kafka` | `config.connection` (brokers, `tls`, `ca_file`, SASL plain/scram with `secret_refs`), `topics`, `group`, `start` | offsets committed after the batch is queued; re-reads deduplicated |
| `file_object` | `url` `s3://bucket/prefix` (connection with endpoint, region, keys) or `file:///dir` (inside `SOAR_INGEST_DIRS`); `after` keep/delete; `schedule` | one collector replica (lease) |
| `graph_mail` | Outlook mailbox (section 8.3) | polling with overlap |

### 5.6 Filters and lists

The Wazuh default set drops rule ids in list `wazuh_noisy_rule_ids`, decoders in `ignored_decoders`, levels below 3, and
tags brute force / ransomware `priority-pattern`. Lists change at once:

```bash
api PUT /lists/wazuh_noisy_rule_ids -d '{"items":["5501","5502"]}' | jq .items
api POST /filters/test -d "{\"filter_set\":\"wazuh-default@1\",\"sample\": $(cat integrations/wazuh/testdata/05_sshd_auth_success.json)}" | jq '{drop, rule}'
```

Your own rules: copy the set, add rules, save (creates the next version), test, point the source at it.

```bash
api GET '/filters?name=wazuh-default' | jq '.items[] | select(.version==1) | {name, mode, default, rules}' > /tmp/fs.json
#   {"name":"drop-lab-agents","stage":"pre_map","action":"drop","when":"string(coalesce(get_path(raw, \"agent.name\"), \"\")).startsWith(\"lab-\")"}
#   {"name":"etc-high","stage":"pre_map","action":"set_severity","severity":4,"when":"string(coalesce(get_path(raw, \"syscheck.path\"), \"\")).startsWith(\"/etc/\")"}
api POST /filters --data-binary @/tmp/fs.json | jq -r .id                       # wazuh-default@2
SID=$(api GET /sources | jq -r '.items[] | select(.name=="wazuh-prod") | .id')
api PATCH /sources/$SID -d '{"filters":["wazuh-default@2"]}' | jq .filters
```

Actions: `keep`, `drop`, `tag`, `set_severity`, `route`. `mode: first_match` stops at the first match. Script filters
(`{script: filters/<name>.py}`, files in `config/filters/`) run `decide(events) -> list[str]` in the runner on batches of
256 and return `keep`, `drop`, `tag:<name>` or `severity:<1-5>` per event.

### 5.7 Pull through a connector action (adapter `action`)

The data-ingestion way to bring a product's records in: pick a connector and its connection, say which records
(conditions), how often, and which mapping. The collector then runs the connector's own read action on every poll,
with a moving time window, and every record goes through the source's filters, mapping and grouping like any other
alert. Nothing vendor-specific is written in Go: a connector offers this by declaring an `ingest:` entry in its
manifest (FortiSIEM: `fortisiem/incidents`). `api GET /connectors | jq '.items[] | {id, ingest: [.ingest[]?.id]}'`
lists what each connector offers; the entry's `conditions` are the action parameters a source may set.

**In the console** (*Sources > New source*, needs `sources:write`): 1. *Data*: the connector and what to pull;
2. *Connection*: only connections of that connector are listed; 3. *Conditions*: a form built from the action's
parameters, plus an optional *extra condition* (CEL over `raw`, checked by SOAR; saved as filter set
`<source>-filter`); 4. *Schedule*: poll interval, how far the first poll reaches back, records per call, the name;
5. *Preview*: *Fetch sample* runs the action once through the worker and shows, per record, whether it becomes an
alert or is dropped, and the alert the chosen mapping makes; 6. *Save*. *Edit* on an `action` source reopens the same
steps; on other pull sources it opens connection, schedule and settings. The preview is also an API call:

```bash
api POST /sources/sample -d '{"connection":"FortiSIEM","ingest":"fortisiem/incidents","params":{"status":[0]},
  "lookback":"6h","limit":20,"mapping":"fortisiem_incident@1",
  "filter":{"mode":"first_match","default":"drop","rules":[{"name":"high","stage":"pre_map","action":"keep",
            "when":"to_int(get_path(raw, \"eventSeverity\"), 0) >= 9"}]}}' | jq '{ok, error, kept, filtered, failed}'
```

```bash
api POST /sources -d '{
  "name": "fortisiem-high-incidents", "system": "fortisiem", "adapter": "action", "parser": "json",
  "mapping": "fortisiem_incident@1", "schedule": "every 60s", "filters": ["fortisiem-high@1"], "enabled": true,
  "config": {"connection": "FortiSIEM", "ingest": "fortisiem/incidents", "params": {"status": [0]},
             "page_size": 500, "cursor": {"initial": "1h", "overlap": "120s"}}}' | jq '{id, name, enabled}'
```

| Setting | Meaning |
|---|---|
| `config.connection` | a connection of the entry's connector, by exact name (case-sensitive). An enabled pull source that names a missing connection, or one of another connector, is refused with the names that would fit |
| `config.ingest` | `<connector>/<entry id>` |
| `config.params` | conditions sent to the product (only the entry's `conditions`; window, size and order are set by the collector) |
| `filters` | conditions SOAR checks itself (section 5.6), for what the product's API cannot filter, such as `to_int(get_path(raw, "eventSeverity"), 0) >= 9` |
| `page_size`, `cursor.initial`, `cursor.overlap`, `schedule` | records per call (≤ 1000), how far the first poll reaches back, the window re-read for late updates, how often |

The collector calls the action through the Python runner (it joins the internal `runner` network and uses
`SOAR_RUNNER_ADDR`, like the worker; mTLS settings in section 11.4 apply to both). The action's secrets are resolved
for that connection only and scrubbed from its output and logs. Errors show in `GET /sources/{id}/health`.

Declaring an entry (`integrations/<name>/manifest.yaml`); the loader checks it against the action's parameters:

```yaml
ingest:
  - id: incidents
    title: Incidents
    action: fortisiem.incident.list        # a read action of this connector
    records: incidents                     # where the list is in its output
    id_field: incidentId                   # skips records re-read in the overlap
    time_field: incidentLastSeen           # the time the cursor follows (epoch s/ms or RFC 3339)
    window: { from: time_from, to: time_to, size: size, format: epoch_ms }
    order: { oldest_first: { descending: false }, newest_first: { descending: true } }
    conditions: [status]
    defaults: { status: [0] }
    page_size: 500
    mapping: fortisiem_incident@1          # suggested
    schedule: every 60s                    # suggested
```

The action must accept a window start (and end) and return records sorted by `time_field` as asked; an API that only
returns the newest matches (FortiSIEM's event query) stays on its own adapter.

## 6. Field mapping and normalization

Every SIEM names the same fact differently (the attacker of a Windows logon is `data.win.eventdata.ipAddress` in Wazuh,
`src` in Splunk, `IpAddress` in Sentinel, `principal.ip` in Google SecOps). Mappings turn each into one **normalized
model** with [OCSF](https://schema.ocsf.io) names, so playbooks read `alert.src_endpoint.ip`, `alert.user.name`,
`alert.device.hostname` whatever the source. Every raw record is kept.

### 6.1 The model

| Path | Meaning |
|---|---|
| `activity.class_uid`, `class_name`, `activity_name`, `status`, `status_detail`, `logon_type` | OCSF class and what happened (`3002` Authentication, `Failure`) |
| `src_endpoint.ip`, `.port`, `.hostname` / `dst_endpoint.*` | where it came from / went |
| `user.name`, `.domain`, `.uid` | the account acted on (target) |
| `actor.user.name`, `actor.process.*` | who or what acted |
| `device.hostname`, `.ip`, `.uid` | the host that reported it (agent, sensor) |
| `process.*`, `file.path`, `file.hashes[{algorithm, value}]`, `url.url_string`, `email.from/.to/.subject` | process, file, URL, e-mail |
| `connection_info.*`, `traffic.*`, `cloud.*` | network and cloud context |
| `finding_info.analytic.uid/.name`, `metadata.product.name`, `metadata.event_code` | detection rule, producer |
| `risk_score`, `risk_level`, `fields.<name>` | UEBA scores, your custom fields |

Observables are derived with a role and the source path in `name`: `src_endpoint.*` → role `source`, `dst_endpoint.*`
→ `target`, `device.*` → `device`, `actor.user` → user `source`, `user` → user `target`, plus hashes, file paths, URLs,
domains, e-mails. `GET /mappings/model` (studio **Model** tab) lists every path.

### 6.2 Writing a mapping

```yaml
id: acme_siem                    # name; publishing creates the next immutable version
kind: alert                      # alert | content | outbound
classify: [{ when: 'has(raw.win)', family: windows }]
fields:                          # the envelope (strict)
  external_id: 'raw.id'
  title: 'raw.rule_name'
  severity: 'severity_map(lower(raw.severity), {"critical": 5, "high": 4, "medium": 3, "low": 2})'
  occurred_at: 'parse_time(raw.timestamp)'
set:                             # model path: CEL
  src_endpoint.ip: 'clean_ip(raw.src_ip)'
  user.name: 'raw.user'
include: [{ use: windows_security@1, at: 'raw.win', when: 'family == "windows"' }]
rules: [{ when: 'raw.outcome == "failure"', set: { activity.class_uid: '3002', activity.status: '"Failure"' } }]
tables: { sev: { critical: 5, high: 4 } }
extract: ['coalesce(get_path(raw, "message"), "")']     # IOCs from text (name "extracted", no role)
ignore: ['agent.ip']                                     # silence the gap detector for a field
dedup_key: ['coalesce(get_path(alert, "finding_info.analytic.uid"), "")', 'coalesce(get_path(alert, "src_endpoint.ip"), "")']
ext: 'raw'
```

- Order: `set` → `include` → `rules`; later wins, blanks never overwrite.
- Missing fields give nothing (no error) in `set`, `rules`, `include`, `classify`; the v1 `fields` envelope stays strict.
- Values are checked per path (ports are integers, IP fields valid addresses; `-`, `""`, loopback dropped); misfits are
  dropped with a **warning**, never an ingest failure. Unknown paths are refused at save with a suggestion.
- Variables: `raw`, `family`, `tables`; `src` in content modules; `alert` in `dedup_key` and outbound `render`.
- Helpers: `get_path` (dotted keys, list indexes), `coalesce` (≤ 8), `clean_ip`, `kv`, `split`, `join`, `to_int`, `first`,
  `lookup`, `as_list`, `parse_json`, `parse_time` (epochs too), `severity_map`, `level_map`, `regex_extract`,
  `extract_ips|urls|domains|emails|hashes`, `is_empty_hash`, `in_list`, `lower`.
- v1 mappings (`fields`, `observables`, `mitre`, `dedup_key`, `ext`) keep working.

**Content modules** (`kind: content`, `integrations/content/mappings/`) map content that looks the same in any SIEM;
an alert mapping includes them with `at`. `keys: insensitive` lower-cases keys (write paths in lower case). Built in:
`windows_security@1` (logons 4624/4625/4648/4771/4776, account changes, 4688, Sysmon 1/3/22), `splunk_cim@1`,
`google_udm@1`, `ocsf@1`, `elastic_ecs@1`. Nesting ≤ 4 levels.

### 6.3 Mapping studio (Mappings, `g f`)

Samples (a source's stored raw records or pasted JSON) · Fields (click to add a `set` line; yellow badge = IP/hash/
e-mail/URL not yet carried) · YAML editor with model-path completion · live Preview (model, observables, warnings,
dedup key or the failing expression) · **Suggest** · **Replay** (compare with the source's current mapping over recent
raw records; writes nothing) · Custom fields and Model tabs · **Publish** (next version, needs `mappings:write`) ·
**Use in source** (needs `sources:write`).

### 6.4 Raw records, catalog, gaps, coverage

- Every raw record is stored in `raw` (alert retention) with its `alert_id`; bodies ≤ 256 KB, larger keep size and hash.
  `GET /alerts/{id}/raw`, alert panel **Raw**.
- **Sources → Fields:** every raw path per source with types, samples, counts, mapped or not (written every 30 s).
- **Gaps:** a raw value that is an IP, hash, e-mail or URL but reached no observable; a new mapping version resets the count.
- **Coverage:** how many alerts of the current mapping version carried each key model path.

### 6.5 Custom fields, OCSF export, outbound mappings

Register `fields.<name>` under **Mappings → Custom fields** or `POST /custom-fields`
(`{"name":"business_unit","type":"string","label":"Business unit"}`); a mapping setting an unregistered field is
refused. `GET /alerts/{id}/ocsf` exports an OCSF Detection Finding. A `kind: outbound` mapping renders the model into
another system's shape and runs in a workflow with `mapping.render` (workflow guide §10).

| API | Does |
|---|---|
| `GET /mappings/model` | model paths, OCSF classes, custom fields, helpers |
| `POST /mappings`, `POST /mappings/test` | create next version / map a sample |
| `POST /mappings/replay`, `POST /mappings/suggest` | compare over raw records / propose `set` lines |
| `GET /sources/{id}/raw`, `/fields?filter=all\|gaps\|unmapped`, `/coverage` | raw records, catalog, coverage |
| `GET /alerts/{id}/raw`, `/alerts/{id}/ocsf` | an alert's raw records / OCSF export |

## 7. Connections and secrets

A **secret** is an encrypted value; a **connection** is a configured instance of a connector (URL, options) that
names secrets in `secret_refs`. Secrets never leave the worker.

**UI:** *Secrets* (`g k`) lists names, scopes, users and the `secrets.<name>` reference (values never shown; *Replace
value*). *Connections → New / Edit*: pick a stored secret from the list (or type a name or `env:VAR`), *New secret*
inline, *Verify TLS certificates* switch (writes `verify_tls: false`; a *TLS not verified* badge shows). The connector
of an existing connection cannot change. Secret names need `secrets:read_metadata` (admin, engineer).

**API:**

```bash
read -rs VALUE
api PUT /secrets/iris_api_key -d "{\"value\":\"$VALUE\",\"scope\":\"dfir_iris\"}" | jq '{name, scope}'; unset VALUE
api POST /connections -d '{"connector_id":"dfir_iris","name":"iris","auth_type":"bearer",
  "secret_refs":{"api_key":"iris_api_key"},"config":{"base_url":"https://<iris>","customer_id":1}}' | jq -r .id
api PATCH /connections/<id> -d '{"config":{"base_url":"https://<iris>","customer_id":1,"verify_tls":false}}'
api POST /connections/<id>/test | jq '{ok, error}'
```

| Scope | Who may use the secret |
|---|---|
| none | any connection (anyone who may create connections can bind it) |
| connector id (`dfir_iris`, `fortigate`) | connections of that connector |
| `connection:<id>` | that connection only |
| `host:<name>` | connections whose every endpoint is that host (refused with `verify_tls: false`) |
| `workflows` | `secrets.<name>` in workflow expressions |
| `ingest`, `source:<name>` | push-source auth |

`secret_refs` takes the bare name (no `secret:` prefix). A workflow can use a secret only if its name is a valid
identifier and the scope allows `workflows`.

## 8. Integrations: IRIS, firewalls, Outlook, FortiSIEM

### 8.1 DFIR-IRIS 2.4

**What SOAR calls:** `GET /api/ping` (test), `GET /manage/ioc-types/list`, `/manage/tlp/list`, `/manage/asset-type/list`
(names → instance ids), `POST /alerts/add`. Severity 3/4/5 → IRIS severity id 4/5/6; status 2 (New); IOC types ip →
`ip-any`, user → `account`, file_path → `filename`, hash → `md5`/`sha1`/`sha256`; asset `Linux - Server`, TLP `amber`
(workflow inputs). Unknown type names are skipped and listed in the step output.

`[IRIS]` create a service account with alert write and access to the customer; copy its API key (*My settings*); note
the customer id (first is 1). Check from the SOAR host:

```bash
read -rs IRIS_KEY; IRIS=https://<iris>:9443
curl -sk -H "Authorization: Bearer $IRIS_KEY" $IRIS/api/ping                                     # "status": "success"
curl -sk -H "Authorization: Bearer $IRIS_KEY" $IRIS/manage/ioc-types/list  | jq -r '.data[].type_name'  | grep -xE 'ip-any|account|filename|md5|sha1|sha256'
curl -sk -H "Authorization: Bearer $IRIS_KEY" $IRIS/manage/asset-type/list | jq -r '.data[].asset_name' | grep -x 'Linux - Server'
```

`[SOAR host]` store the key (scope `dfir_iris`), create connection `iris` (section 7, `verify_tls: false` for a
self-signed lab certificate), test, then install the workflow:

```bash
WF=$(api POST /workflows -d "{\"name\":\"wazuh-to-iris\",\"definition\":$(yaml2json examples/workflows/wazuh_to_iris.yaml)}" | jq -r .id)
api POST /workflows/$WF/publish | jq -r .status           # processors pick up triggers within 10 s
```

The shipped workflow sends Wazuh alerts above level 7 to IRIS; repeats within 10 minutes only increase the SOAR
alert's count. Verify: send a level 8+ alert, then
`api GET "/executions?workflow_id=$WF&limit=1"` → `status: succeeded`, `context.nodes.to_iris.output.alert_id`.

| Test result | Meaning |
|---|---|
| `http_401` / `http_403` | wrong key or missing permission |
| `CERTIFICATE_VERIFY_FAILED` | self-signed certificate and `verify_tls` not false |
| `timed out` / `refused` | port not reachable from the SOAR host |
| `missing_secret` | secret name or scope does not match the connection |

### 8.2 FortiGate and Check Point blocklists

Both connectors use one model, created on first use (`ensure: true`):

| Object | FortiGate (FortiOS 7.4/7.6) | Check Point (R81.20/R82) |
|---|---|---|
| per IOC | address `SOAR-IOC-<ioc>` (FQDN, `address6`) | host/network `SOAR-IOC-<ioc>`; dns-domain `.<domain>` |
| group | `SOAR-Blocklist` (+ `-v6`), shard groups of 500 | `SOAR-Blocklist` |
| rules | policies `SOAR-Blocklist-In` (`match-vip` on) / `-Out`, at the top | rules `SOAR-Blocklist-In` / `-Out`, at the top |
| takes effect | at once | after publish **and** policy install |

Never blocked: private, CGNAT, loopback, link-local, documentation, multicast, reserved, networks broader than /24
(v4) or /48 (v6), and the connection's `never_block` list (put your public ranges, resolvers, partners there).
URLs, hashes and e-mails are skipped. Nothing expires on its own: use `unblock`.

`[FortiGate]` admin profile `soar-blocklist` (read/write Firewall Address + Policy), REST API admin `soar` with that
profile and Trusted Host = the SOAR host; copy the token. Multi-VDOM: set `vdom`.
`[SmartConsole]` Management API accepts calls from GUI-client addresses (publish, `api restart`); administrator `soar`
with an API key and a profile that edits objects and the access policy and installs policy; note policy package,
layer and gateways.

```bash
api POST /connections -d '{"connector_id":"fortigate","name":"fortigate","auth_type":"bearer",
  "secret_refs":{"api_key":"fortigate_api_key"},
  "config":{"base_url":"https://<fortigate>","vdom":"root","verify_tls":false,
            "wan_interfaces":["wan1"],"lan_interfaces":["internal"],"never_block":["<public range>/24"]}}'
api POST /connections -d '{"connector_id":"checkpoint","name":"checkpoint","auth_type":"api_key",
  "secret_refs":{"api_key":"checkpoint_api_key"},
  "config":{"base_url":"https://<mgmt>","verify_tls":false,"layer":"Network","policy_package":"Standard",
            "install_targets":["<gateway>"],"never_block":["<public range>/24"]}}'
```

Check Point variants: password login (`config.username` + `secret_refs.password`), Multi-Domain (`domain`), Smart-1
Cloud (`web_api_path`). Workflows: `examples/workflows/fortigate_block_iocs.yaml`, `checkpoint_block_iocs.yaml`
(block → install), templates in the workflow guide §13. Import only the one for the firewall you have.

| Action | Use |
|---|---|
| `<fw>.blocklist.status` / `setup` | what exists (and position) / create what is missing |
| `<fw>.blocklist.block` / `unblock` | `{"iocs": ["1.2.3.4", {"type":"domain","value":"evil.example"}]}`; dry run supported |
| `<fw>.blocklist.list` | blocked objects with comments `SOAR <time> <reason>` |
| `checkpoint.policy.install` | install the package (after block/unblock) |

Errors: `auth` (token/profile/trusted host), `not_ready` (`ensure: false` and objects missing), `locked`/`busy`
(Check Point, retried), `install_failed` (see SmartConsole *Tasks*), `fortigate_error`. Built against API fakes:
verify member sub-table support, `any` interfaces and Check Point `dns-domain` group members on your version.

**When a block "succeeds" but nothing is blocked:** check the step output's `skipped` list (private/NAT addresses,
`never_block`), that the trigger alert really had a `source` IP observable (Wazuh Windows events need
`wazuh_alert@2`, section 5.3), and that Check Point ran `install`.

### 8.3 Microsoft 365 mail (Outlook)

App registration with application permissions `Mail.Read`, `Mail.ReadWrite`, `Mail.Send` (certificate credential
preferred). Connection `m365` (connector `outlook`): `config.tenant_id`, `client_id`, `default_mailbox`,
`mailbox_scope` (`allow`/`deny`), `max_mailboxes_per_run`; secrets `client_secret` or `certificate_pem` +
`private_key_pem`. The phishing source `outlook-phish` is disabled until configured:
`api PATCH /sources/<id> -d '{"enabled":true,"config":{"connection":"m365","mailbox":"phishing@corp.example","folder":"inbox"}}'`.
Delete/purge are destructive (approval by default); sends above 50 recipients need approval.

### 8.4 FortiSIEM: pull incidents and events, act on incidents

One connection (connector `fortisiem`) serves three things: the pull source `fortisiem-pull` (incidents through
the JSON incident API, FortiSIEM 6.3+, every 30 s), the pull source `fortisiem-events` (events chosen by a
FortiSIEM filter, through the event query API, every 60 s) and the playbook actions (workflow guide §10.5). The
push source `fortisiem-incidents` (section 5.4) needs no connection. Playbook: workflow guide §13.12.

**1. Credentials `[FortiSIEM]`**, one of:

| Option | On FortiSIEM | In the SOAR connection |
|---|---|---|
| User and password | a user whose role reads incidents and runs event queries (writing incidents needs more, for `fortisiem.incident.update`). Users log in as `<organization>/<user>`: `super/<user>` on an enterprise install, `<org>/<user>` for a service-provider organization | `auth_type: basic`; secrets `username` (or `config.username`) and `password`; `config.organization` (default `super`). A user written as `org/user` is used as is |
| API token (7.5.1+) | *Admin > Settings > System > API Token > +*: name, access-token and client-secret expiry, *Save*, *Copy All* (Client ID, Client Secret). It has its creator's privileges; Full Admins (or roles with *OAuth Tokens*) can create one | `auth_type: oauth2_client_credentials`; `config.client_id`; secret `client_secret`. SOAR exchanges it for access tokens and renews them |
| Access token | a token you already have | secret `api_key` (bearer) |

Check from the SOAR host (Basic):

```bash
read -rs FSM_PW; FSM=https://<supervisor>; NOW=$(date +%s)000
curl -sk -u "super/<user>:$FSM_PW" -X POST $FSM/phoenix/rest/pub/incident -H 'Content-Type: application/json' \
  -d "{\"filters\":{\"status\":[0]},\"start\":0,\"size\":1,\"orderBy\":\"incidentLastSeen\",\"descending\":true,
       \"fields\":[\"incidentId\",\"incidentTitle\",\"incidentSrc\",\"incidentLastSeen\"],\"timeFrom\":$((NOW-86400000)),\"timeTo\":$NOW}" | jq '{total, first: .data[0]}'
```

**2. Connection `[SOAR host]`** (name it `fortisiem`: the pull sources use that name; with another name, set the
sources' `config.connection` to it. Names are case-sensitive, and enabling a pull source that names a missing
connection is refused with the names that exist):

```bash
api PUT /secrets/fortisiem_password -d "{\"value\":\"$FSM_PW\",\"scope\":\"fortisiem\"}" | jq '{name, scope}'; unset FSM_PW
CID=$(api POST /connections -d '{"connector_id":"fortisiem","name":"fortisiem","auth_type":"basic",
  "secret_refs":{"password":"fortisiem_password"},
  "config":{"base_url":"https://<supervisor>","organization":"super","username":"soar_reader","verify_tls":false}}' | jq -r .id)
api POST /connections/$CID/test | jq '{ok, error, output}'      # output.auth "basic", output.incidents_last_hour
```

API token instead: `"auth_type":"oauth2_client_credentials"`, `"secret_refs":{"client_secret":"fortisiem_client_secret"}`,
`"config":{"base_url":"https://<supervisor>","client_id":"<Client ID>"}`. `verify_tls: false` only for a lab
supervisor with its factory certificate; otherwise put the CA in `ca_pem`.

**3. Incidents: enable `fortisiem-pull`**

```bash
SID=$(api GET /sources | jq -r '.items[] | select(.name=="fortisiem-pull") | .id')
api PATCH /sources/$SID -d '{"enabled": true}' | jq '{name, enabled}'
api GET /sources/$SID/health | jq .                               # after a minute
api GET '/alerts?source_id=fortisiem-pull&limit=5' | jq '.items[] | {title, severity, external_id, src: .src_endpoint.ip}'
```

- Each incident becomes one alert: `external_id` = incident id, `src_endpoint.ip` from `incidentSrc` (a `source`
  IP observable), target, user and reporting device from the incident; FortiSIEM severity 0–10 maps to 1–5
  (7–8 = 4, 9–10 = 5) and stays as `original_severity`. The same incident read again is dropped as a duplicate
  for 24 h; an incident still updated after that becomes a new alert.
- Source settings (`config`): `filters` (default `{status: [0]}` = active only; `{}` = every status; any other
  incident API filter), `page_size` (≤ 1000), `cursor.initial` (first poll reaches back 1 h), `cursor.overlap`
  (120 s re-read for late updates), `schedule`.
- Push and pull share `system: fortisiem`: with both enabled an incident is stored once.

**4. Events: enable `fortisiem-events`** (optional). Set the filter first; every matching event is read, and
events with the same type, source and destination within 10 minutes become one alert:

```bash
SID=$(api GET /sources | jq -r '.items[] | select(.name=="fortisiem-events") | .id')
api PATCH /sources/$SID -d '{"enabled": true, "config": {"connection": "fortisiem", "mode": "events", "page_size": 500,
  "query": {"filter": "eventSeverity >= 7 AND srcIpAddr IS NOT NULL", "organization": "all"},
  "cursor": {"initial": "15m", "overlap": "120s"}}}' | jq '{name, enabled}'
```

Events are read in closed windows (`query.max_window`, 10 m) that end `query.settle` (60 s) before now, so they
arrive one to two minutes after FortiSIEM receives them. `query.attributes` lists the attributes to fetch;
`query.timeout` (60 s) bounds one query.

**5. Playbook:** import and dry-run the FortiGate template, then publish:

```bash
WF=$(api POST /workflows -d "{\"name\":\"fortisiem-fortigate-block\",\"definition\":$(yaml2json examples/workflows/fortisiem_fortigate_block.yaml)}" | jq -r .id)
A=$(api GET '/alerts?source_id=fortisiem-pull&limit=1' | jq -r '.items[0].id')
api POST /workflows/$WF/run -d "{\"dry_run\": true, \"alert_id\": \"$A\"}" | jq -r .id     # check its steps in Executions
api POST /workflows/$WF/publish | jq -r .status
```

**Verify on your version.** Built from the FortiSIEM Integration API guide and tested against fake servers,
not a live supervisor. Check: which time the incident API's `timeFrom`/`timeTo` filter on (if it is the first
seen time, set `cursor.field: incidentFirstSeen`); the API token request (documented as GET with a form body;
`config.token_method: POST` if needed); the event query paths (7.5.1 deprecates `/phoenix/rest/query/*`: set
`query.submit_path`, `progress_path`, `results_path`), your filter syntax and the `phRecvTime` format; and
`triggeringEvents` (deprecated in 7.5.1: `incident.get` then reports `events_error` and keeps the incident's
own addresses).

| Problem | Look at |
|---|---|
| collector log `poll failed ... HTTP 401` | Basic user must be `<organization>/<user>`; API token or its secret expired; role cannot read incidents |
| health shows polls but no alerts | `filters` (cleared incidents are not active), `cursor.initial`, the time field above |
| `event query refused` | the filter syntax (test it in FortiSIEM's Analytics), the query paths |
| `event query ... not finished after 60s` | a narrower filter or a larger `query.timeout` |
| playbook blocked only one address | `steps.incident` failed or was skipped (event alert, `ask_fortisiem: false`); its error is in the execution |

## 9. Using the web console

- `⌘K`/`Ctrl K` command palette (pages, search, open an id, theme, time zone); `?` lists shortcuts; `g` + key jumps
  (`g f` Mappings, `g k` Secrets).
- **Alerts:** `j`/`k` move, `Enter` side panel, `x` select, `a` acknowledge, `i` assign to me, `c` close with verdict,
  `o` open/link case. Panel: *Normalized (OCSF)*, *Raw*, *OCSF*. Bulk actions apply one alert at a time.
- **Workflows:** canvas and YAML edit the same definition; the server validates every change; *Secrets* tab and
  `alert.`/`secrets.` completion; warning on `alert.ext`; *Test run* (dry run).
- **Executions:** live canvas, step inputs/outputs, retry/cancel. **Approvals:** pending decisions.
- **Sources:** health, *Fields* (catalog, gaps, coverage). **Mappings:** studio (section 6.3).
- **Admin:** principals and API keys, roles, audit, *Queues & DLQ*.
- Preferences and saved views are kept in the browser. Pages a role cannot read are hidden; the API stays the gate.
- UI development: `make web-dev` (hot reload on :3000, proxies to `127.0.0.1:8080` or `SOAR_API`).

## 10. Operations

### 10.1 Health and monitoring

- `/healthz` (alive) and `/readyz` (dependencies) on every role; `make smoke` checks the api.
- `/metrics` on every role; `deploy/prometheus/alerts.yml` holds the alerts (stream > 70 %, EVENTS lag, redeliveries,
  DLQ arrivals, ingest errors, outbox stuck, timer lag, store unavailable). Start Prometheus with the `monitoring` profile.
- `api GET /queues/stats` (stream fill, consumer lag), `api GET /sources/<id>/health`, scheduler `GET :8086/stats`
  (`leading: true` on one replica). Logs are JSON with `request_id`, `execution_id`, `node_id`.

### 10.2 Dead letters (`DeadLetters` alert)

`api GET /dlq` (UI: *Admin → Queues & DLQ*) shows origin, reason, delivery count.

- `dlq.ingest` / `dlq.events`: a record that failed parsing, mapping or storage. Fix the mapping, then
  `api POST /dlq/<seq>/replay`.
- `dlq.steps`: a step whose worker kept crashing; its execution already took its error path. Fix, then
  `api POST /executions/<id>/retry`.
- `dlq.results`: an orchestrator message that could not be applied; replay after fixing (duplicates are ignored).

### 10.3 Queue full, throughput (`StreamAlmostFull`, `IngestRejecting`)

Ingest answers 503 + `Retry-After` when EVENTS reaches its limit; nothing accepted is lost. Find the slow consumer in
`/queues/stats`. Processor behind: more `processor` replicas or `SOAR_PROCESSOR_WORKERS=4`; check OpenSearch write
rejections (`_cat/thread_pool/write`) and heap. NATS disk: with fsync on every write one node does ~1,100 events/s
(two fsyncs per event); `make nats-relaxed` (fsync every 200 ms, an acked event can be lost only on power loss or
kernel panic within 200 ms) or a faster disk; production uses a 3-node cluster with replicas 3.

### 10.4 Outages

- **OpenSearch down:** roles hold fetched work and retry in place (log `OpenSearch is unavailable: holding ...`, metric
  `soar_store_unavailable`); ingest accepts until the stream limit, then 503. The backlog drains after recovery;
  nothing reaches the DLQ because of an outage.
- **NATS node (R3):** one node down keeps quorum; two down stop publishing (ingest 503) until quorum returns.
- **Stuck executions:** `OutboxStuck` → check one scheduler leads and NATS is healthy (sweeper republishes every
  5 s). `TimerLag` → restart the scheduler if it lost its lease. Executions waiting on approval are under Approvals.

### 10.5 Scaling for 1,000 alerts/s

2–4 processors, `SOAR_PARTITIONS=8`, 2+ workers with `SOAR_WORKER_CONCURRENCY` sized to CPU, dedicated critical
workers (`SOAR_WORKER_PRIORITIES=critical`). Validate with `make loadtest RATE=1000 DURATION=30m` and `make loadtest-burst`.

### 10.6 Retention

Edit `config/retention.yaml` (7 days data, cases 3 days after closure), `make migrate`, `make migrate-check`. Raising
retention multiplies storage (~17 GB/day per 100 alerts/s for alerts alone, plus raw records); plan disk first.

## 11. Backup, upgrade, key rotation, TLS

### 11.1 Backup and restore

One-time: register a snapshot repository (create the `soar-backups` bucket in the S3 console first):

```bash
curl -XPUT localhost:9200/_snapshot/soar-backups -H 'Content-Type: application/json' \
  -d '{"type":"s3","settings":{"bucket":"soar-backups","endpoint":"s3:9000","protocol":"http","path_style_access":true}}'
```

(or `"type":"fs"` with `path.repo` on every node).

- `scripts/backup.sh [name]`: snapshot of every `soar-*` index, NATS stream backup (EVENTS, STEPS, RESULTS, DLQ),
  mirror of `soar-evidence` into `./backups/<name>`. Evidence copy needs `S3_URL` (dev `http://127.0.0.1:9000`),
  `S3_ACCESS_KEY`, `S3_SECRET_KEY`. Other variables: `OS_URL`, `OS_AUTH`, `SNAPSHOT_REPO`, `NATS_URL`, `BACKUP_DIR`.
- `scripts/restore.sh <name>` with the roles stopped
  (`docker compose -f deploy/compose/docker-compose.yml stop api ingest processor collector orchestrator worker scheduler`),
  then `make migrate-check` and start them.
- Keep `SOAR_MASTER_KEY` in a vault, outside the backups: stored secrets cannot be decrypted without it.

### 11.2 Upgrade

1. `scripts/backup.sh`. 2. Pull the new version, `make image`. 3. Run migrate (`make migrate`); additive changes apply
in place, a `v2` index needs the reindex in the release notes; `make migrate-check` must show no drift. 4. `make seed`
(new packs; existing sources untouched). 5. Restart roles one at a time (scheduler, processor, collector,
orchestrator, worker, ingest, api); each drains on SIGTERM and in-flight steps are answered from the idempotency
store, so nothing is lost. Or simply `make up` on a single host.

### 11.3 Rotate the master key

1. `openssl rand -base64 32`. 2. On every role: `SOAR_MASTER_KEY_ID=k2`, `SOAR_MASTER_KEY=<new>`,
`SOAR_OLD_MASTER_KEYS=k1:<old>`; restart. 3. `docker compose -f deploy/compose/docker-compose.yml run --rm migrate
rotate-secrets`; `api GET /secrets` shows `key_id: k2` everywhere. 4. Remove `SOAR_OLD_MASTER_KEYS`, restart.

### 11.4 TLS and mTLS

PEM files in `deploy/prod/certs/` (mounted at `/etc/soar/certs`), named in `.env` (section 3 lists the variables).
`SOAR_TLS_CLIENT_CA_FILE` requires client certificates everywhere except `/healthz` and `/readyz` (Prometheus then
needs a client certificate). Worker → runner: runner `SOAR_RUNNER_TLS_CERT_FILE`/`_KEY_FILE`/`_CLIENT_CA_FILE`,
worker `SOAR_RUNNER_CA_FILE` + client certificate. A bad file stops the role at start (exit 2, log names the
variable); the start log shows `os_tls`, `nats_tls`, `http_tls`, `runner_tls`.

HTTPS from Wazuh: certificate on ingest, `hook_url` `https://`, CA on the manager as `"ca_file"` in `<options>`.
Verified IRIS: reissue its certificate with the IP/name as SAN, put the CA in the connection's `ca_pem`, remove
`verify_tls`, then scope the secret to `host:<iris>`.

## 12. Production

`deploy/prod/docker-compose.yml` with `deploy/prod/.env` (copy `.env.example`; every value without a default is
required): external OpenSearch (replicas 1), S3 and Keycloak; 3-node NATS with replicas 3; 2 replicas of each role;
runner egress through an allowlisting proxy (`RUNNER_HTTPS_PROXY`); api bound to `SOAR_API_BIND` behind a TLS proxy.

```bash
docker compose -f deploy/prod/docker-compose.yml --env-file deploy/prod/.env up -d
```

Before production: replace every development default (master key, bootstrap key, S3 and Keycloak passwords, source
tokens); real OIDC admins, bootstrap key removed; HTTPS for ingest and console; TLS verification on for every
connection; `never_block` set on firewall connections; backups scheduled and one restore rehearsed; Prometheus alerts
routed; a load test on the production disks. Not built: Helm chart.

## 13. Development and tests

| Target | Does |
|---|---|
| `make build` / `make build-go` | `bin/soar` with the UI (needs Node 22) / without UI (no Node) |
| `make image`, `image-soar`, `image-runner` | container images |
| `make runner-venv`, `make web-install` | Python venv / UI dependencies (once) |
| `make test`, `make test-python`, `make web-test`, `make test-all` | Go / runner / UI / all three |
| `make test-race`, `make vet`, `make lint`, `make fmt` | race detector, vet, golangci-lint, gofumpt |
| `make test-integration` | against a running stack (`SOAR_API_KEY`, `SOAR_INDEX_PREFIX`, URLs default to `make up`) |
| `make test-security` | authZ matrix, API keys, secrets, audit, scrubbing, SSRF, TLS, limits, sandbox |
| `make vulncheck` | govulncheck + pip-audit |
| `make proto`, `make gen-api` | regenerate gRPC stubs / UI API types from `api/openapi.yaml` |
| `make check-steps` (`-step5/6/7`) | live PASS/FAIL checks of ingestion, engine, worker (~3 min) |

Golden fixtures: `go test ./integrations/... -update` regenerates `*.expected.json` after you replace a fixture with a
real sample; review the diff. API changes start in `api/openapi.yaml`; `go test ./internal/api` fails when routes and
the contract disagree.

## 14. Verification gates

| Area | How to verify | Pass |
|---|---|---|
| Install | fresh VM: setup script + `make up`, timed | < 15 min, all healthy |
| Indices | `make migrate` twice; `make migrate-check`; PUT an unknown field to `soar-workflows` | second run `unchanged`; exit 0; `strict_dynamic_mapping_exception` |
| Readiness | stop NATS | `/readyz` 503 within seconds, 200 after start |
| Ingestion | `make check-step5`; `make loadtest RATE=1000 DURATION=30m`; `make loadtest-burst` | zero loss, each event guarded once, p99 < 100 ms, drained < 5 min |
| Engine | `go test ./internal/engine`; `make check-step6` | property/fuzz tests, deterministic replay |
| Worker/runner | `make test-python`; `make check-step7` | timeout, CPU, memory limits; scrubbing; SSRF refused |
| Reliability | `go test ./internal/e2e -run Flow`; kill -9 processor/worker/orchestrator/NATS under load | no loss, side effects once, one case per execution |
| Security | `make test-security` | passes |
| Mapping | `go test ./integrations/...`; studio Replay on real samples | fixtures match; no unexpected losses |
| Integrations | connection test green; one dry run, one live run per connector | recorded result |
| Backup | `scripts/backup.sh chk`; delete a case; `scripts/restore.sh chk` | the case is back, `migrate-check` clean |
| Soak | 24 h with hourly 1,000/s peaks | no growth in lag, memory flat |

Measured on 2026-11-11 (one node, fsync always): 1,112/s sustained, zero loss; chaos kills of processor, worker,
orchestrator and NATS lost nothing and ran every side effect once; a 40 s OpenSearch cut at 1,000/s caused no
redeliveries.

## 15. Troubleshooting

| Symptom | Look at |
|---|---|
| `make up`: api unhealthy | `docker compose ... logs api \| grep -m1 'refusing to start'` (key too short, bad URL) |
| Nothing arrives from a SIEM | sender log (Wazuh `/var/ossec/logs/integrations.log`: `HTTP 401` token, `unreachable` network/`SOAR_INGEST_PUBLISH`); source enabled? |
| 503 from ingest | queue full or starting: `/queues/stats` (section 10.3) |
| 202 but no alert | `/dlq` (parse/mapping failures), `/filters/test` with the record, **Sources → Fields** |
| Alert has no IP/user | Mappings → sample → Preview; gaps on **Sources → Fields**; Wazuh on `wazuh_alert@1` (section 5.3) |
| Alert stored, no execution | trigger `match` (test it on the alert), workflow published, `source_id`, wait 10 s |
| Execution failed | `api GET /executions/<id>/steps \| jq '.items[] \| {node_id, status, error}'`; `make logs S=worker` |
| `runner_unavailable` | runner container down or `SOAR_RUNNER_ADDR` wrong |
| `missing_secret` | secret name/scope vs connection (section 7) |
| Connection test TLS error | CA in `ca_pem`, or the *Verify TLS* switch off (lab only) |
| Firewall block did nothing | section 8.2 last paragraph |
| UI login loops | Keycloak `soar-web` redirect URIs and web origins; PKCE needs HTTPS or localhost |
| Disk fills | `SOAR_EVENTS_MAX_BYTES` vs free disk (JetStream reserves it), retention, OpenSearch shards |
