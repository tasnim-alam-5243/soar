# Writing and running workflows (playbooks)

A **workflow**, also called a playbook, is a graph of steps that SOAR runs for you. It can start when an alert
arrives, on a schedule, or when someone clicks Run. The steps can extract data from the alert, call any
REST API or a connector (DFIR-IRIS, Wazuh, Microsoft 365), make decisions, wait for a person's approval, and
open or close cases.

This guide covers everything a definition can contain, with templates you can paste. Every example in it
passes the same validator as the editor's Problems tab. Related guides: [running.md](running.md) for installing, connecting sources and tools, and operating SOAR;
[../README.md](../README.md) for the overview and roadmap.

**Contents**

1. [Your first workflow in five minutes](#1-your-first-workflow-in-five-minutes)
2. [Lifecycle: draft, publish, versions](#2-lifecycle-draft-publish-versions)
3. [The shape of a definition](#3-the-shape-of-a-definition)
4. [Triggers](#4-triggers)
5. [Inputs](#5-inputs)
6. [Expressions](#6-expressions)
7. [How nodes connect and the order they run in](#7-how-nodes-connect-and-the-order-they-run-in)
8. [Node reference](#8-node-reference)
9. [Errors, retries and timeouts](#9-errors-retries-and-timeouts)
10. [Action catalog](#10-action-catalog)
11. [Secrets and connections](#11-secrets-and-connections)
12. [Running, testing and watching](#12-running-testing-and-watching)
13. [Templates](#13-templates)
14. [Limits](#14-limits)
15. [Troubleshooting](#15-troubleshooting)
16. [Adding your own actions](#16-adding-your-own-actions)

---

## 1. Your first workflow in five minutes

1. Open the console (`http://<soar-host>:8080`, or `http://localhost:8080` through your SSH tunnel) and go to
   **Workflows → New workflow**. Give it a name, for example `hello`, and click **Create draft**.
2. Open the **Definition** tab on the right, replace its content with the following and press **Ctrl/⌘ S**:

   ```yaml
   triggers:
     - type: manual
   inputs:
     - name: who
       default: "world"
   nodes:
     - id: greet
       action: notify.log
       params:
         message: '"Hello, " + inputs.who'
   ```

3. The **Problems** tab must show 0. Click **Test run**, set *Inputs (JSON)* to `{"who": "SOC"}` and click
   **Start dry run**.
4. Open the run under **Executions** and click the `greet` step: its output is
   `{"logged": true, "message": "Hello, SOC"}`.
5. Click **Publish**. The workflow is now live: published workflows react to their triggers, and a manual run
   of a published version has real effects unless you tick *Dry run*.

---

## 2. Lifecycle: draft, publish, versions

| State | Can edit | Runs on triggers | Manual run |
|---|---|---|---|
| **draft** | yes (Save, or `PUT /workflows/{id}`) | no | dry run only |
| **published** | no (immutable) | yes, if it is the newest published version of its name and it is **on** | real or dry run |
| **archived** | no | no | no |

**On / off.** Every published workflow has a switch (the **On** column under *Workflows*, or the switch next to
**Test run** in the editor; `POST /workflows/{id}/disable` and `/enable`, permission `workflows:write`). Off, its
alert triggers, its schedule and route filters no longer start it, within about 10 seconds; you can still run it
by hand, and a parent's `subworkflow` node still calls it. Schedule times that pass while it is off are skipped, so
switching it on again does not run a missed slot at once. The switch belongs to the name: every version shares it
and a new version keeps it. Turning it off while executions are still running or waiting (for example on an
approval) asks whether to let them finish or stop them (`{"cancel_running": true}`).

- To change a published workflow, click **New version**. That makes an editable copy (`version + 1`). Edit
  it, then publish. When the new version is published, it replaces the old one's triggers within about
  10 seconds; executions that are already running finish on the version they started with.
- **Publish** runs the full validation again and is refused while there are problems.
- Workflows are identified by **name**. The name is what a `subworkflow` node and a route filter refer to.

---

## 3. The shape of a definition

```yaml
name: my_workflow           # optional; the workflow's name is set when you create it
description: What it does   # optional
version: 1                  # optional, informational
deadline: 24h               # optional: the whole execution must finish within this (default 24h, max 30d)
triggers: [...]             # when it starts (section 4)
inputs: [...]               # named values computed when it starts (section 5)
nodes: [...]                # the steps (section 8); required, 1 to 500
edges: [...]                # "from -> to" connections (section 7)
outputs: {...}              # optional: the execution's result, name: expression
```

Unknown keys are reported as problems, so a typo such as `edge:` or `paramz:` is caught at save time instead
of being ignored.

Durations are written `500ms`, `30s`, `5m`, `2h`, `1d`, `1h30m`. A bare number means seconds.

---

## 4. Triggers

```yaml
triggers:
  - type: alert                      # a new alert was stored
    match: 'alert.severity >= 4 && alert.source_id == "wazuh-prod"'
  - type: schedule                   # a clock
    cron: "*/15 * * * *"             # 5-field cron in UTC, or @hourly, @daily, "@every 15m"
  - type: manual                     # documents that people start it (any workflow can be run by hand)
```

| Type | Fields | Starts when | `alert` in expressions |
|---|---|---|---|
| `alert` | `match` (CEL over `alert`), optional `kind` | a new alert matches `match` (no `match` = every alert) | the alert |
| `event` | same as `alert` | currently behaves exactly like `alert` | the alert |
| `schedule` | `cron` | at each cron time | empty |
| `manual` | – | someone clicks **Run** or calls `POST /workflows/{id}/run` | the alert you name, else empty |

Rules worth knowing:

- An alert starts each matching workflow **once**. Repeats that the grouping window folds into the same
  alert only raise its `occurrence_count`; they do not start the workflow again.
- `match` is only evaluated for **published** workflows that are **on**, and only the newest published version of each name
  counts.
- A match that raises an error, such as `alert.ext.rule.level > 7` on an alert without `ext.rule`, counts as
  *no match*. Guard optional fields with `has()` (section 6.4).
- A **route filter** (Sources → filters) can also start a workflow by name, whatever its triggers say.

Conditions to combine in `match` with `&&`, `||` and `!` (prefer model paths: they work for every SIEM):

| Condition | Expression |
|---|---|
| severity and source | `alert.severity >= 4 && alert.source_id in ["wazuh-prod", "splunk-notable"]` |
| a failed logon, any SIEM | `has(alert.activity) && alert.activity.class_uid == 3002 && alert.activity.status == "Failure"` |
| has a source IP | `alert.observables.exists(o, o.type == "ip" && o.role == "source")` |
| a public source IP | `alert.observables.exists(o, o.type == "ip" && o.role == "source" && !o.value.startsWith("10."))` |
| a MITRE technique | `has(alert.mitre) && "T1110" in alert.mitre.technique_ids` |
| a host name pattern | `has(alert.device) && alert.device.hostname.startsWith("web")` |
| the detection rule | `has(alert.finding_info) && alert.finding_info.analytic.uid in ["5712", "60204"]` |
| vendor severity above 5 | `has(alert.original_severity) && alert.original_severity.matches("^[0-9]+$") && int(alert.original_severity) > 5` |
| text in the log | `has(alert.description) && alert.description.matches("(?i)invalid user")` |
| a Wazuh-only field | `"authentication_failures" in coalesce(get_path(alert.ext, "rule.groups"), [])` (vendor path: only for that SIEM) |

---

## 5. Inputs

Inputs are named values computed once, when the execution starts. Later nodes read them as `inputs.<name>`.

```yaml
inputs:
  - name: src_ip
    from: 'has(alert.observables) && alert.observables.exists(o, o.type == "ip") ? alert.observables.filter(o, o.type == "ip")[0].value : null'
    required: true          # fail the run at once if there is no value
  - name: mailboxes
    default: []             # used when "from" is absent, fails or returns null
  - name: threshold
    default: 75
  - name: label
    from: '"IP " + inputs.src_ip'   # an input may use the inputs listed above it
```

| Field | Meaning |
|---|---|
| `name` | letters, digits and `_`, starting with a letter |
| `from` | CEL expression evaluated at start |
| `default` | value used when `from` is absent, fails, or returns `null` |
| `required` | `true` = the run fails at start if the value is still `null` |
| `description`, `type` | documentation only |

Values passed in a manual run (`"inputs": {...}`) override `from` and `default`.

---

## 6. Expressions

Expressions are written in [CEL](https://github.com/google/cel-spec/blob/master/doc/langdef.md), a small,
safe expression language with C-like syntax. They are used in `match`, `from`, `when`, `items`, `until`, and
in **every string inside `params`, `vars`, `message`, `inputs` (of a subworkflow) and `outputs`**.

### 6.1 Literal or expression? The one rule to remember

A string in `params` (or `vars`, `message`, `outputs`...) is an **expression if it compiles as CEL**.
Otherwise it is plain text.

```yaml
params:
  method: GET                         # text: GET is not a known variable
  status: closed                      # text
  command: firewall-drop              # text
  url: https://example.com/api        # text: not valid CEL
  severity: 4                         # a number (YAML value, not a string)
  title: '"Alert: " + alert.title'    # expression: "Alert: " joined with the alert's title
  ip: 'inputs.src_ip'                 # expression: the input's value
  note: '"inputs.src_ip"'             # text: inside double quotes it is a CEL string literal
```

- **Write text containing spaces or punctuation as a CEL string**: `'"Block this IP?"'`. The outer single
  quotes are YAML; the inner double quotes make it a CEL string. A bare `Block this IP?` is also accepted
  (it is not valid CEL), but quoting is clearer and always safe.
- **Watch for text that happens to be valid CEL**. `alert`, `true`, `null`, `123` and `inputs` are
  expressions. To send the word *alert* as text, write `'"alert"'`.
- Maps and lists in YAML are walked recursively, so every string inside them follows the same rule:
  `headers: { Authorization: '"Bearer " + secrets.token' }`.
- To build a whole map or list in CEL, write it as one string:
  `tags: '["phishing", alert.source_id]'`.

In YAML, wrap expressions in single quotes. Use `>-` for long ones:

```yaml
    summary: >-
      "Rule " + string(alert.ext.rule.id) + " on " + alert.ext.agent.name +
      (has(alert.description) ? "\n\n" + alert.description : "")
```

### 6.2 Variables

| Variable | What it holds |
|---|---|
| `alert` | the alert that started the run (empty for schedule runs and for manual runs without an alert) |
| `inputs` | the inputs (section 5) |
| `vars` | variables written by `set` nodes |
| `steps` | `steps.<node_id>.status`, `.output`, `.error`, `.attempt` of every node that has started |
| `secrets` | `secrets.<name>`, stored secrets (section 11), only in action params |
| `env` | `env.execution_id`, `env.workflow`, `env.workflow_id`, `env.workflow_version`, `env.dry_run` |
| `item`, `index` | inside a `foreach`: the current element and its 0-based position |

**`steps.<id>`**

| Field | Values |
|---|---|
| `status` | `running`, `retry_wait`, `waiting`, `succeeded`, `failed`, `skipped`, `cancelled` |
| `output` | whatever the node returned (see each node and action) |
| `error` | `{code, message, retryable}` when it failed |
| `attempt` | attempt number of an action |

**`alert`** (the normalized alert; fields marked * may be absent, so test them with `has()`)

| Field | Example / notes |
|---|---|
| `id` | `alt_9f2c...` |
| `source_id`, `kind`, `system`* | `wazuh-prod`, `alert` |
| `title`, `description`*, `summary`*, `category`* | text |
| `severity` | 1 (info) to 5 (critical); `original_severity`* is the source's own value |
| `status`*, `verdict`*, `assignee`*, `case_id`* | triage state |
| `tags`* | list of strings |
| `observables`* | list of `{type, value, role*, name*}`; types: `ip`, `domain`, `url`, `hash`, `email`, `host`, `user`, `file_path`; roles `source`, `target`, `device`; `name` is the model path the value came from |
| `entities`* | `{hosts*, users*, accounts*}`, lists of strings |
| `mitre`* | `{technique_ids*, techniques*, tactics*}` |
| `activity`*, `src_endpoint`*, `dst_endpoint`*, `user`*, `actor`*, `device`*, `process`*, `file`*, `url`*, `email`*, `finding_info`*, `metadata`*, `cloud`*, `risk_score`*, `fields`* | the **normalized model** (OCSF names), the same for every SIEM: `alert.src_endpoint.ip`, `alert.user.name`, `alert.activity.status`. Reference: [running.md](running.md) section 6 |
| `ext`* | the vendor's raw record, different for every SIEM. Wazuh: `ext.rule.id`, `ext.rule.level`, `ext.agent.name`, `ext.data...`. Prefer the model: the editor warns about `alert.ext` |
| `external_id`*, `external_url`*, `fingerprint`* | ids in the source system |
| `occurred_at`*, `received_at`, `last_seen`* | RFC 3339 timestamps (strings) |
| `occurrence_count` | how many times the grouping window folded repeats into it |

To see the real fields of your alerts, open an alert on the **Alerts** page. The side panel shows its
observables, the normalized model under **Normalized (OCSF)**, and the `ext` JSON under **Vendor fields**. In the
workflow editor, typing `alert.` suggests the model paths. `api GET /alerts/<id>`
(section 12.2) returns exactly what `alert` holds.

### 6.3 Functions

Standard CEL works:

| Kind | Examples |
|---|---|
| Logic and comparison | `&&`, <code>&#124;&#124;</code>, `!`, `==`, `!=`, `<`, `>=`, `cond ? a : b` |
| Arithmetic and joining | `+ - * / %`, `"a" + "b"`, `[1] + [2]` |
| Membership | `x in ["a", "b"]`, `"key" in some_map` |
| Strings | `s.contains("x")`, `s.startsWith("x")`, `s.endsWith("x")`, `s.matches("^re$")` (RE2), `size(s)` |
| Lists | `size(l)`, `l[0]`, `l.exists(x, ...)`, `l.all(x, ...)`, `l.exists_one(x, ...)`, `l.filter(x, ...)`, `l.map(x, ...)` |
| Presence | `has(a.b)` (field exists), `has(m.key)` |
| Conversion | `string(x)`, `int(x)`, `double(x)` |
| Time | `timestamp("2026-01-02T03:04:05Z")`, `duration("15m")`, `timestamp(t) + duration("1h")`, `.getHours()`, `.getDayOfWeek()` |

SOAR adds:

| Function | Returns |
|---|---|
| `extract_ips(text)` | list of IPv4 addresses found in `text`, de-duplicated |
| `extract_urls(text)` | list of `http(s)://` URLs |
| `extract_emails(text)` | list of e-mail addresses |
| `extract_domains(text)` | list of domain names (also those inside URLs and e-mail addresses) |
| `extract_hashes(text)` | list of MD5, SHA-1 and SHA-256 hex strings |
| `regex_extract(text, pattern)` | the **first capture group** of the first match, the whole match if there is no group, `""` if nothing matches (RE2 syntax) |
| `get_path(value, "a.b.c")` | the nested field, or `null` if any part is missing; it never fails |
| `coalesce(a, b, ...)` | (2 to 8 arguments) the first value that is not null, `""`, `[]` or `{}`; the last argument is the fallback |
| `lower(s)` | lower case |
| `parse_time(s)` / `parse_time(s, layout)` | RFC 3339 UTC string from common timestamp layouts, a Unix epoch (seconds, milliseconds or microseconds), or a Go layout |
| `clean_ip(v)` | a valid IP address, or null for `-`, empty, loopback and anything that is not an address |
| `split(s, sep)` | the non-empty, trimmed parts of `s` |
| `join(list, sep)` | the elements as text separated by `sep`, nulls and empty strings left out: `join(item.source_ips, ", ")` |
| `kv(s, ",", ":")` | a map from `"key:value,key:value"` text |
| `to_int(v, default)`, `first(list)`, `lookup(map, key, default)`, `as_list(v)`, `parse_json(s)` | see [running.md](running.md) section 6.2 |
| `is_empty_hash(h)` | true for blank and for the hashes of empty input |
| `severity_map(value, {"low": 2, "high": 4})` | an integer from a lookup table (default 3) |
| `level_map(level, [[0, 6, 2], [7, 11, 3], [12, 16, 5]])` | severity from numeric ranges `[low, high, severity]` (default 3) |

Not available: `replace`, `upper`, `trim`, `flatten`, and anything that reads the clock (`now`).
Workflows are deterministic, so the time of an execution comes from the alert or the step outputs. Managed
lists (`in_list(value, "list")`) work in source filters but not in workflows; inside a workflow, write the
list inline (`x in ["a", "b"]`) or keep it in an input's `default`.

### 6.4 Safe access: the most common mistake

Reading a field that does not exist is an error (`no such key`), and an error in a node's expression fails that
node. Use one of these instead:

```yaml
# guard with has()
'has(alert.ext.agent) ? alert.ext.agent.name : "unknown"'
# get_path never fails; combine it with coalesce for a default
'coalesce(get_path(alert, "ext.agent.name"), "unknown")'
# lists: check before indexing
'size(steps.extract.output.ips) > 0 ? steps.extract.output.ips[0] : ""'
```

`coalesce(alert.ext.agent.name, "x")` does **not** protect you: the first argument fails before `coalesce`
runs. Put `get_path` inside it.

Numbers: whole numbers from JSON behave as integers (`steps.a.output.count * 2` works), and comparisons
between integers and decimals work. Convert to text with `string(...)` before joining:
`"score " + string(vars.score)`.

---

## 7. How nodes connect and the order they run in

There are four ways to connect nodes. Use whichever reads best; they can be mixed:

```yaml
nodes:
  - id: extract
    action: transform.map
    params: { value: 'extract_ips(alert.title)' }
    next: [decide]                    # 1. next: on the node
  - id: decide
    type: branch                      # 2. a branch routes through cases and default
    cases:
      - when: 'size(steps.extract.output) > 0'
        next: [lookup]
    default: [nothing]
  - id: lookup
    action: http.request
    params: { url: '"https://ipinfo.io/" + steps.extract.output[0] + "/json"' }
    on_error: [failed]                # 3. on_error (and branches on parallel, on_reject on approval)
  - id: report
    action: notify.log
    params: { message: 'steps.lookup.output.body' }
  - id: failed
    action: notify.log
    params: { message: '"lookup failed: " + steps.lookup.error.message' }
  - { id: nothing, type: end }
edges:                                # 4. edges at the bottom ("from -> to")
  - lookup -> report
```

Drawing a connection on the canvas adds an edge to the definition.

**Execution rules**

1. Nodes without predecessors start first. Several entry nodes start together.
2. A node becomes **ready** when **all** of its predecessors have finished (succeeded, failed, or skipped).
   It **runs** if at least one of them *activated* it. Otherwise it is **skipped**, and it activates nothing.
   - A succeeded node activates its `next` targets and edges.
   - A branch activates only the chosen case (or `default`).
   - A failed node activates its `on_error` targets.
   - A rejected approval activates its `on_reject` targets.
3. Rule 2 is what makes **joins** work: a node after a `parallel` fan-out waits for every branch. A node
   after a `branch` runs once, whichever arm was taken; the arms that were not taken are skipped.
4. **`when`** on a node is a CEL condition checked when the node becomes ready. If it is false, the node is
   skipped, but its successors **still run**: `when` skips one step, not the path after it. To cut a path,
   use a `branch`.
5. The graph must not have cycles. To repeat work, use `foreach`.
6. The execution **succeeds** when nothing is left to run. It **fails** as soon as a node fails without
   `on_error` or `continue_on_error`. An `end` node finishes it at once.

---

## 8. Node reference

Fields every node accepts:

| Field | Meaning |
|---|---|
| `id` | required; letters, digits and `_`, starting with a letter, at most 64 characters, unique |
| `type` | `action` (default when `action:` is given), `branch`, `parallel`, `foreach`, `wait`, `approval`, `set`, `subworkflow`, `end` |
| `name`, `description` | shown in the editor |
| `when` | CEL condition; false = skip this node only (section 7, rule 4) |
| `next` | node id or list of ids to run after this one |
| `on_error` | node ids to run if this node fails (instead of failing the execution) |
| `continue_on_error` | `true` = carry on to `next` even if this node failed |
| `ui` | canvas position, written by the editor |

### 8.1 `action`: run one action

```yaml
- id: lookup
  action: http.request            # any id from the action catalog (section 10)
  params:                         # the action's parameters; strings follow the rule in 6.1
    url: '"https://ipinfo.io/" + inputs.src_ip + "/json"'
  retry: { max_attempts: 5, backoff: exponential, initial: 5s, max: 2m }
  timeout: 30s                    # per attempt; default 60s, max 1h
  priority: normal                # critical | normal | bulk (queue lane)
  idempotency_key: '"vt-" + inputs.src_ip'   # optional, see below
```

- **Output**: whatever the action returns (section 10). Read it as `steps.lookup.output...`.
- **retry** applies only to errors the action marks as temporary (network, timeout, HTTP 429/5xx, storage).
  Defaults: 3 attempts, exponential backoff from 2s up to 30s. A permanent error such as HTTP 404 or bad
  parameters fails at once.
- **idempotency_key**: steps with the same key run the action once within 7 days; later ones get the first
  result back. Without it every step is unique, and retries of the same step never repeat a finished action.
- **Destructive actions** (for example `outlook.mail.delete`) pause for a human approval unless an
  `approval` node directly before them was approved.

### 8.2 `branch`: choose a path

```yaml
- id: decide
  type: branch
  cases:                                  # checked in order; the first true one wins
    - when: 'vars.score >= 75'
      next: [contain]
    - when: 'vars.score >= 25'
      next: [ask_analyst]
  default: [close_benign]                 # when no case matches (may be empty: [])
```

- **Output**: `{case: <index>|"default", next: [...]}`.
- A branch has no `next` or outgoing edges; it routes only through `cases` and `default`.

### 8.3 `parallel`: run several paths at once

```yaml
- id: enrich_all
  type: parallel
  branches: [vt, abuse, whois]       # all start together
```

To join, give a node all the branches as predecessors (edges `vt -> report`, `abuse -> report`,
`whois -> report`). It waits for every branch. Add `continue_on_error: true` on branches that may fail
without stopping the others.

### 8.4 `foreach`: run one action for every item of a list

```yaml
- id: add_iocs
  type: foreach
  items: 'steps.extract.output.ips'      # CEL returning a list (max 1000 items)
  concurrency: 4                         # items in flight at once, 1-50, default 4
  action: observable.add
  params:
    type: ip
    value: 'item'                        # item = current element, index = its position (0-based)
  retry: { max_attempts: 3 }             # per item
  continue_on_error: true
```

- **Output**: a list with one entry per item: `{item, status, output, error?}`.
- The node fails if any item fails (`foreach_failed`, "2 of 9 items failed"); use `continue_on_error` or
  `on_error` to carry on.
- `when` on a foreach is checked once, before the loop; `item` is not available there. To skip some items,
  filter the list: `items: 'steps.x.output.users.filter(u, u != "root")'`.
- A foreach runs exactly one action per item. It cannot run a group of nodes per item.

### 8.5 `wait`: pause

Exactly one of `duration`, `until` or `event`:

```yaml
- id: cool_down
  type: wait
  duration: 15m                                   # a fixed time (max 30d)

- id: until_morning
  type: wait
  until: 'string(timestamp(alert.received_at) + duration("8h"))'   # CEL returning an RFC 3339 time

- id: watch_login
  type: wait
  event:
    match: 'event.source_id == wait.source && event.observables.exists(o, o.type == "ip" && o.value == wait.ip)'
    with: { ip: 'inputs.src_ip', source: 'alert.source_id' }   # fixed when the wait starts; read as wait.<name>
  timeout: 30m                                    # default 24h
  on_timeout: continue                            # fail (default) | continue
```

- **Output**: `{waited_until}` for `duration`/`until`. For `event`, `{event, received_at}` when a matching
  alert arrives, or `{timed_out: true}` with `on_timeout: continue`. Test which one happened with
  `has(steps.watch_login.output.event)`.
- `event.match` sees only `event` (the incoming alert, same fields as `alert`) and `wait` (the `with`
  values). Put everything it needs from this execution into `with`.
- Waiting costs nothing: no worker is busy while a wait, approval or subworkflow is pending.

### 8.6 `approval`: ask a person

```yaml
- id: ask
  type: approval
  message: '"Block " + inputs.src_ip + " on agent " + alert.ext.agent.name + "?"'
  approvers: [analyst, admin]       # roles, user:<name>, oidc:<subject> or prn_... ids; default analyst, engineer, admin
  timeout: 4h                       # default 24h
  on_timeout: reject                # reject (default) | approve
  on_reject: [note_declined]        # optional: where a rejection goes
```

- The request appears on the **Approvals** page; approvers decide there.
- **Approved**: the node succeeds and its `next`/edges run. **Rejected or timed out**: `on_reject` runs if
  given. Otherwise the node fails (`approval_rejected` / `approval_timeout`), which fails the execution unless
  `on_error` handles it.
- **Output**: `{approved, decided_by, comment, decided_at}`; `decided_by` is `timeout` when nobody answered.
- An approved `approval` node directly before a destructive action satisfies that action's approval rule.

### 8.7 `set`: compute variables

```yaml
- id: facts
  type: set
  vars:
    score: 'steps.lookup.output.body.data.abuseConfidenceScore'
    is_internal: 'inputs.src_ip.startsWith("10.") || inputs.src_ip.startsWith("192.168.")'
    label: '"IP " + inputs.src_ip'
```

- Later nodes read `vars.score`, `vars.is_internal`... A later `set` may overwrite a variable.
- **Output**: the assigned values.

### 8.8 `subworkflow`: call another workflow

```yaml
- id: enrich
  type: subworkflow
  workflow: enrich_ip                 # the name of a PUBLISHED workflow
  inputs: { ip: 'inputs.src_ip' }     # become the child's inputs
```

- The child runs as its own execution, using the newest published version of that name. It inherits dry run.
- It does **not** see the parent's `alert`; pass what it needs in `inputs`.
- **Output**: the child's `outputs` (or the `output` of the `end` node that finished it). The node fails if
  the child fails.

### 8.9 `end`: finish now

```yaml
- id: done
  type: end
  status: succeeded                   # succeeded (default) | failed
  output: '{"closed": true}'          # optional: the execution's result
```

Unfinished nodes are cancelled. Without an `end` node, the execution simply ends when nothing is left, and
its result is the top-level `outputs` if any.

---

## 9. Errors, retries and timeouts

| Mechanism | Where | Effect |
|---|---|---|
| `retry` | action, foreach | retries temporary errors with backoff |
| `timeout` | action, foreach | limit per attempt (default 60s, max 1h); a timeout counts as a temporary error |
| `on_error: [ids]` | any node | on failure, run these nodes instead of failing the execution |
| `continue_on_error: true` | any node | on failure, carry on to the normal successors |
| `deadline` | top level | the whole execution (default 24h, max 30d); then `timed_out` |

A typical error path:

```yaml
- id: block
  action: wazuh.active_response.run
  params: { agent_ids: '[alert.ext.agent.id]', command: firewall-drop, srcip: 'inputs.src_ip' }
  retry: { max_attempts: 3, initial: 5s }
  on_error: [note_failed]
- id: note_failed
  action: alert.update
  params:
    summary: '"Automatic block failed: " + steps.block.error.message'
```

Error codes you will meet in `steps.<id>.error.code`:

| Code | Meaning |
|---|---|
| `network`, `timeout`, `http_429`, `http_5xx`, `storage`, `conflict` | temporary; retried |
| `http_4xx`, e.g. `http_404` | the API refused; not retried (`fail_on_status: false` returns the response instead) |
| `invalid_params` | the parameters do not match the action |
| `expression_error` | an expression failed (often a missing field, see 6.4) |
| `missing_secret`, `invalid_connection` | secret or connection problem (section 11) |
| `ssrf_blocked` | `http.request` refused a loopback, link-local or cloud-metadata address |
| `not_found` | the case or alert does not exist (see section 15 for alerts that just arrived) |
| `foreach_failed`, `approval_rejected`, `approval_timeout`, `event_timeout` | from the node types |

---

## 10. Action catalog

The console lists every connector and its action ids under **Connections → Available connectors**.
`GET /api/v1/connectors/{id}/actions` returns the actions with their full parameter schemas. The tables below
cover everything shipped. Parameters marked **\*** are required.

**Side effect** decides what dry runs do: `read` actions always run; `write` actions only report what they
would do; `destructive` actions need an approval.

### 10.1 Built-in actions

| Action | Effect | Parameters | Output |
|---|---|---|---|
| `http.request` | read | `url`\*, `method` (GET, POST, PUT, PATCH, DELETE, HEAD; default GET), `headers` (map), `query` (map), `json` (any value, sent as JSON), `body` (string as is, other values as JSON), `fail_on_status` (default true), `ca_pem` (PEM of a private CA) | `{status, headers, body, truncated?}`. `body` is parsed when the response is JSON. |
| `transform.map` | read | `value` (anything) | `value`, or all params when `value` is absent |
| `notify.log` | read | `message`, `level` (debug, info, warn, error), `fields` (map) | `{logged, message}` (written to the worker log) |
| `delay.sleep` | read | `seconds`\* (0-3600) | `{slept_seconds}`; for long pauses use a `wait` node |
| `case.create` | write | `title`\*, `summary`, `severity` (1-5), `assignee`, `tags`, `alert_ids`, `link_trigger_alert` (default true) | `{case_id, created, linked_alerts}` |
| `case.update` | write | `case_id`\*, `title`, `summary`, `status` (open, in_progress, closed), `severity`, `assignee`, `tags`, `verdict`, `alert_ids` (links more) | `{case_id, changed}` |
| `case.close` | write | `case_id` (default: the triggering alert's case), `verdict`, `summary` | `{case_id, closed, reason?}` |
| `alert.update` | write | `alert_id` (default: the triggering alert), `status` (new, acknowledged, in_progress, closed), `verdict`, `summary` | `{alert_id}` |
| `observable.add` | write | `type`\* (ip, domain, url, hash, email, host, user, file_path), `value`\*, `case_id` | `{observable_id, created}` |
| `mapping.render` | read | `mapping`\* (`name@version` of a `kind: outbound` mapping), `input`\* (object, usually `alert`) | `{rendered}`: the other system's payload built from the normalized model ([running.md](running.md) section 6.5) |

Verdicts: `true_positive`, `false_positive`, `benign`, `unknown`. Closing a case also closes its linked alerts
with the case's verdict.

**`http.request` details**: 429 and 5xx responses are retried; other 4xx fail unless `fail_on_status: false`.
Responses over 1 MB are cut (`truncated: true`), and up to 5 redirects are followed. For SSRF protection,
loopback, link-local (including the cloud metadata address 169.254.169.254) and multicast addresses are
refused. Private networks such as `10.0.0.0/8` are allowed, so internal APIs work. Certificates are always
verified; for a private CA pass its PEM in `ca_pem`. A dry run still sends GET and HEAD requests, and only
reports the others.

### 10.2 DFIR-IRIS (`dfir_iris`)

| Action | Effect | Parameters | Output |
|---|---|---|---|
| `iris.connection.test` | read | – | |
| `iris.case.create` | write | `name`\*, `description`, `soar_case_id`, `classification_id`, `assignees` (IRIS user names) | `{case_id, url}` |
| `iris.case.update` | write | `case_id`\*, `name`, `description`, `tags`, `owner` | |
| `iris.case.close` | write | `case_id`\* | |
| `iris.alert.create` | write | `title`\*, `description`, `severity`, `source`, `source_ref`, `source_content`, `event_time`, `note`, `iocs`, `assets`, `tags` | `{alert_id, ...}` |
| `iris.alert.update` | write | `alert_id`\*, `status_id`, `severity`, `owner` | |
| `iris.alert.merge_into_case` | write | `alert_id`\*, `case_id`\*, `note` | |
| `iris.ioc.add` | write | `case_id`\*, `value`\*, `type`\*, `tlp`, `description`, `tags` | |
| `iris.ioc.list` | read | `case_id`\* | |
| `iris.asset.add` | write | `case_id`\*, `name`\*, `type`, `ip`, `description` | |
| `iris.note.add` | write | `case_id`\*, `title`\*, `content`\*, `group` | |
| `iris.timeline.event.add` | write | `case_id`\*, `title`\*, `date`\*, `content`, `category_id` | |
| `iris.task.create` | write | `case_id`\*, `title`\*, `description`, `assignees` | |

IOC `type`, asset `type` and `tlp` are names from your IRIS instance (IRIS → Manage). See
[running.md](running.md) section 8.1 for what SOAR sends to IRIS.

### 10.3 Wazuh (`wazuh`)

| Action | Effect | Parameters | Output |
|---|---|---|---|
| `wazuh.connection.test` | read | – | `{ok, api_version, hostname}` |
| `wazuh.agent.get` | read | `agent_id`\* | `{agent, found}` |
| `wazuh.agent.list` | read | `status`, `group`, `name`, `limit` | `{agents, total}` |
| `wazuh.agent.restart` | write | `agent_id`\* | `{restarted}` |
| `wazuh.active_response.run` | write | `agent_ids`\* (list), `command`\* (e.g. `firewall-drop`), `srcip`, `arguments` | |

### 10.4 Microsoft 365 mail (`outlook`)

| Action | Effect | Parameters | Output |
|---|---|---|---|
| `outlook.connection.test` | read | – | |
| `outlook.mail.get` | read | `mailbox`\*, `message_id`\*, `include_headers` | |
| `outlook.mail.search` | read | `mailbox` or `mailboxes`, `from`, `subject`, `internet_message_id`, `query`, `received_after`, `top` | `{messages, mailboxes_searched, errors}` |
| `outlook.mail.get_attachment` | read | `mailbox`\*, `message_id`\*, `attachment_id`\* | |
| `outlook.mail.mark_read` | write | `mailbox`\*, `message_id`\*, `read` | |
| `outlook.mail.move` | write | `mailbox`\*, `message_id`\*, `folder`\* | |
| `outlook.mail.reply` | write | `mailbox`\*, `message_id`\*, `comment`\* | |
| `outlook.mail.send` | write | `mailbox`, `to`, `cc`, `bcc`, `subject`\*, `body`\*, `html`, `batch_size` | needs approval above 50 recipients |
| `outlook.mail.delete` | **destructive** | `mailbox`\*, `message_id`\* | needs approval |
| `outlook.mail.purge` | **destructive** | `mailbox`\*, `message_id`\* | needs approval |

### 10.5 FortiSIEM (`fortisiem`)

| Action | Effect | Parameters | Output |
|---|---|---|---|
| `fortisiem.connection.test` | read | – | `{ok, auth, incidents_last_hour}` |
| `fortisiem.incident.list` | read | `time_from` (default `24h`), `time_to`, `status` (default `[0]` active), `incident_ids`, `size` (≤ 500), `start`, `order_by`, `descending` | `{total, incidents}`; each incident also has `source_ips`, `target_ips`, `source_hosts`, `users`, `status` |
| `fortisiem.incident.get` | read | `incident_id`\*, `include_events`, `events_size` (≤ 100) | `{incident, source_ips, target_ips, source_hosts, target_hosts, users, status}`; with `include_events` also `events`, `event_source_ips` (merged into `source_ips`) |
| `fortisiem.incident.events` | read | `incident_id`\*, `size` (≤ 100) | `{count, events, source_ips, destination_ips, ips_in_text}` |
| `fortisiem.events.search` | read | `filter`\* (FortiSIEM syntax, e.g. `srcIpAddr = 198.51.100.7 AND eventSeverity >= 5`), `time_from` (default `1h`), `time_to`, `attributes`, `organization`, `limit` (≤ 1000), `query_timeout_s` | `{count, total, events, source_ips}` |
| `fortisiem.incident.update` | write | `incident_id`\*, `ticket_id`\*, `ticket_state`, `ticket_type`, `user`, `cleared_time` | `{incident_id, updated}` (writes the incident's external ticket fields) |

Times are epoch (s or ms), ISO 8601, or relative (`30m`, `24h`, `7d`). An incident's `incidentSrc` can name
several source addresses; the alert's `src_endpoint.ip` keeps one, `incident.get` returns them all. Incident
alerts carry the incident id as `alert.external_id`.

### 10.6 Which connection a connector action uses

Every connector action also accepts a `connection` parameter: the name (or id) of a connection. Without it,
the action uses the **only** connection of that connector. If there are several, it fails with
`invalid_connection` ("several ... connections exist; name one with the connection parameter").

```yaml
- id: to_iris
  action: iris.alert.create
  params:
    connection: iris-prod          # pick one of several IRIS connections
    title: '"Wazuh: " + alert.title'
```

---

## 11. Secrets and connections

**Secrets** are stored encrypted and can never be read back. Create one under **Connections → New secret**
(name + value), or with `PUT /api/v1/secrets/{name}` and `{"value": "...", "scope": ""}`.

- In any action's params, `secrets.<name>` is replaced by the value **inside the worker, just before the
  action runs**. It never appears in the execution, its logs or the UI (they show `[secret:name]`).
- A secret can be used whole or joined to text: `'"Bearer " + secrets.token'`. Other functions cannot
  transform it.
- Its **scope** must allow workflows. Leave it empty (any use; this is what the console's New secret
  dialog does) or include `workflows`, for example `workflows,connection:iris-prod`.

```yaml
- id: vt
  action: http.request
  params:
    url: '"https://www.virustotal.com/api/v3/ip_addresses/" + inputs.src_ip'
    headers: { x-apikey: 'secrets.vt_api_key' }
```

**Connections** hold a connector's settings and the *names* of its secrets. Create one under
**Connections → New connection**:

| Field | Example (IRIS) |
|---|---|
| Connector | `dfir_iris` |
| Name | `iris-prod` |
| Auth | `bearer` |
| Config (JSON) | `{"base_url": "https://iris.example:9443", "customer_id": 1}` |
| Verify TLS certificates | on (switch under the config; off writes `"verify_tls": false`) |
| Secret references | `api_key` → `iris_api_key`: each credential picks a stored secret from a list of names |

Click **Test** on the connection; it runs the connector's `*.connection.test` action. **Edit** changes the
name, auth, config, TLS switch and secret references later (the connector is fixed). The next action uses the
new settings. If you rename a connection, also update the workflows that name it in `connection:`.
While a secret's scope is `connection:<this id>`, the config can only change in settings that cannot move the
connection to another endpoint: `vdom`, `timeout_s`, `username`, `customer_id`, object, group, rule and policy
names, `never_block` and the other blocklist limits, and the mailbox settings. Any other config change is
refused (409), because the change could send that secret somewhere else. That includes URLs, paths, tenants,
and TLS, CA or proxy settings. To make the change, delete the secret or store it under another scope, edit the connection, then
store the secret again. Storing a secret always takes its value, so only someone who knows the value can do
this.

Turn **Verify TLS certificates** off only for a lab system with a self-signed certificate. A private CA is
better handled with `ca_pem`. With checks off, every call logs a warning and host-pinned secrets are refused.
Each connector's config fields:

| Connector | Config | Secrets |
|---|---|---|
| `dfir_iris` | `base_url`\*, `customer_id`, `api_version`, `ca_pem`, `verify_tls` | `api_key` |
| `wazuh` | `base_url`\*, `username`\*, `ca_pem`, `verify_tls`, `timeout_s` | `password` |
| `fortigate` | `base_url`\*, `vdom`, `ca_pem`, `verify_tls`, `never_block`, ... ([running.md](running.md) section 8.2) | `api_key` |
| `checkpoint` | `base_url`\*, `policy_package`, `install_targets`, `ca_pem`, `verify_tls`, `never_block`, ... | `api_key` |
| `outlook` | `tenant_id`\*, `client_id`\*, `default_mailbox`, `mailbox_scope`, `max_mailboxes_per_run`, `graph_url`, `authority_url` | `client_secret` (or `certificate_pem` + `private_key_pem`) |
| `fortisiem` | `base_url`\*, `organization` (default `super`), `username`, `client_id` (API token), `auth_mode`, `ca_pem`, `verify_tls` ([running.md](running.md) section 8.4) | `username` + `password`, or `client_secret` (API token), or `api_key` (bearer) |

**A product with no connector?** Use `http.request` with a secret, as above. That covers most REST APIs. To
make it reusable, write it once as a small workflow, publish it, and call it with `subworkflow` (template
13.7).

---

## 12. Running, testing and watching

### 12.1 In the console

| Where | What |
|---|---|
| **Workflows → (workflow) → Test run** | Starts a run. Drafts always run **dry**. Set *Inputs (JSON)* and optionally an *Alert id* (`alt_...`, copy it from the Alerts page); the run then sees that alert as `alert`. |
| **Executions** | Every run, live. Open one to see the graph coloured by status, and each step's **input** (resolved params), **output**, error and attempts. **Retry** starts a new run with the same version, inputs and alert; **Cancel** stops a running one. |
| **Approvals** | Pending decisions. Approve or reject with a comment. |

**Testing loop:** write → Save → Problems = 0 → Test run against a real alert → read each step's output
→ fix paths like `steps.x.output.body.data...` → repeat → Publish.

**Dry runs**: `read` actions (including GET requests and IRIS/Wazuh lookups) really run. `write` actions return
`{"dry_run": true, ...}` describing what they would do. Steps after them see that dry-run output, so an
expression such as `steps.open_case.output.case_id` is empty in a dry run.

### 12.2 With the API

Set up the shell helpers once ([running.md](running.md) section 4):

```bash
export SOAR_KEY=$(grep -m1 '^SOAR_BOOTSTRAP_API_KEY=' deploy/compose/.env | cut -d= -f2-)
export API=http://localhost:8080/api/v1
api() { curl -s -H "Authorization: Bearer $SOAR_KEY" -H 'Content-Type: application/json' -X "$1" "$API$2" "${@:3}"; }
```

Convert a YAML file to the JSON the API takes (needs `make runner-venv` once, for PyYAML):

```bash
runner/python/.venv/bin/python - my_workflow.yaml > /tmp/wf.json <<'EOF'
import json, sys, yaml
print(json.dumps({"name": "my_workflow", "definition": yaml.safe_load(open(sys.argv[1]))}))
EOF
```

| Step | Command |
|---|---|
| Validate only | `jq '{definition}' /tmp/wf.json \| api POST /workflows/validate --data-binary @- \| jq` |
| Create a draft | `WF=$(api POST /workflows --data-binary @/tmp/wf.json \| jq -r .id)` |
| Dry run | `E=$(api POST /workflows/$WF/run -d '{"dry_run": true, "alert_id": "alt_...", "inputs": {}}' \| jq -r .id)` |
| Watch it | `api GET /executions/$E \| jq '{status, error, nodes: .context.nodes}'` |
| Step details | `api GET /executions/$E/steps \| jq '.items[] \| {node_id, status, input, output, error}'` |
| Publish | `api POST /workflows/$WF/publish \| jq -r .status` |
| New version | `NEW=$(jq '{definition}' /tmp/wf.json \| api POST /workflows/$WF/versions --data-binary @- \| jq -r .id)` then publish `$NEW` |
| Real manual run | `api POST /workflows/$WF/run -d '{"inputs": {"who": "SOC"}}'` |
| Approve | `api POST /approvals/<id>/decision -d '{"approved": true, "comment": "ok"}'` |
| Recent runs | `api GET "/executions?workflow_id=$WF&limit=5" \| jq '.items[] \| {id, status}'` |

A run is accepted with `202` and continues in the background. "Queue unavailable (503)" means the API has no
connection to NATS (section 15).

---

## 13. Templates

Each template is a complete definition. Paste it into the **Definition** tab of a new draft, adjust the
values marked in comments, Test run, then Publish. More complete examples ship in `examples/workflows/`:

- `wazuh_to_iris.yaml`: Wazuh level > 7 becomes an IRIS alert with IOCs and assets.
- `wazuh_ssh_root_login.yaml`: case, approval, Wazuh firewall-drop.
- `phishing_report.yaml`: reported phish, IRIS case, mailbox sweep, approval, delete.
- `fortisiem_fortigate_block.yaml`: FortiSIEM incident, all its source addresses, FortiGate block, note back on
  the incident (template 13.12).

Several templates begin with a 10-second `settle` wait. It works around the known issue described in
section 15, *not_found right after an alert arrives*. Keep it when the first steps change the triggering
alert or link it to a case.

### 13.1 Extract IOCs from the alert text and record them on a case

```yaml
# Pull IPs, domains, URLs and hashes out of the alert's title and description, open a case
# and add every indicator to it as an observable.
triggers:
  - type: alert
    match: 'alert.severity >= 3'                    # adjust
inputs:
  - name: text
    from: 'alert.title + " " + coalesce(get_path(alert, "description"), "")'
nodes:
  - id: extract
    action: transform.map
    params:
      value: >-
        {"ips":     extract_ips(inputs.text),
         "domains": extract_domains(inputs.text),
         "urls":    extract_urls(inputs.text),
         "hashes":  extract_hashes(inputs.text).filter(h, !is_empty_hash(h)),
         "user":    regex_extract(inputs.text, "user[=: ]+([A-Za-z0-9._-]+)")}
  - id: anything
    type: branch
    cases:
      - when: >-
          size(steps.extract.output.ips) + size(steps.extract.output.domains) +
          size(steps.extract.output.urls) + size(steps.extract.output.hashes) > 0
        next: [settle]
    default: []
  - { id: settle, type: wait, duration: 10s }       # see section 15
  - id: open_case
    action: case.create
    params:
      title: '"IOCs in: " + alert.title'
      severity: 'alert.severity'
      summary: >-
        steps.extract.output.user != "" ? "User in the alert: " + steps.extract.output.user : ""
      tags: '["ioc-extract"]'
  - id: collect
    type: set
    vars:
      iocs: >-
        steps.extract.output.ips.map(v, {"type": "ip", "value": v}) +
        steps.extract.output.domains.map(v, {"type": "domain", "value": v}) +
        steps.extract.output.urls.map(v, {"type": "url", "value": v}) +
        steps.extract.output.hashes.map(v, {"type": "hash", "value": v})
  - id: record
    type: foreach
    items: 'vars.iocs'
    concurrency: 8
    action: observable.add
    params:
      type: 'item.type'
      value: 'item.value'
      case_id: 'steps.open_case.output.case_id'
edges:
  - extract -> anything
  - settle -> open_case
  - open_case -> collect
  - collect -> record
```

### 13.2 Look up an IP on AbuseIPDB and decide

```yaml
# Needs secret abuseipdb_key (Connections > New secret). Bad IP: case. Clean IP: close the
# alert as benign. In between: write the score on the alert for an analyst.
triggers:
  - type: alert
    match: 'has(alert.observables) && alert.observables.exists(o, o.type == "ip")'
inputs:
  - name: ip
    from: 'alert.observables.filter(o, o.type == "ip")[0].value'
  - name: bad_from
    default: 75                                      # adjust: confidence % treated as malicious
nodes:
  - { id: settle, type: wait, duration: 10s }       # see section 15
  - id: lookup
    action: http.request
    params:
      method: GET
      url: https://api.abuseipdb.com/api/v2/check
      query: { ipAddress: 'inputs.ip', maxAgeInDays: 90 }
      headers: { Key: 'secrets.abuseipdb_key', Accept: application/json }
    retry: { max_attempts: 4, initial: 5s, max: 1m }
  - id: facts
    type: set
    vars:
      score: 'steps.lookup.output.body.data.abuseConfidenceScore'
      country: 'coalesce(get_path(steps.lookup.output.body, "data.countryCode"), "??")'
  - id: decide
    type: branch
    cases:
      - when: 'vars.score >= inputs.bad_from'
        next: [open_case]
      - when: 'vars.score == 0'
        next: [close_benign]
    default: [annotate]
  - id: open_case
    action: case.create
    params:
      title: '"Malicious IP " + inputs.ip + ": " + alert.title'
      severity: 4
      summary: '"AbuseIPDB confidence " + string(vars.score) + "% (" + vars.country + ")"'
      tags: '["abuseipdb", "malicious-ip"]'
  - id: close_benign
    action: alert.update
    params:
      status: closed
      verdict: benign
      summary: '"AbuseIPDB: no reports for " + inputs.ip'
  - id: annotate
    action: alert.update
    params:
      summary: '"AbuseIPDB confidence " + string(vars.score) + "% for " + inputs.ip + " (" + vars.country + ")"'
edges:
  - settle -> lookup
  - lookup -> facts
  - facts -> decide
```

### 13.3 Enrich from two services in parallel, then join

```yaml
# Needs secrets vt_api_key and ipinfo_token. A failing service does not stop the other.
triggers:
  - type: alert
    match: 'has(alert.observables) && alert.observables.exists(o, o.type == "ip")'
inputs:
  - name: ip
    from: 'alert.observables.filter(o, o.type == "ip")[0].value'
nodes:
  - id: fan_out
    type: parallel
    branches: [vt, geo, settle]
  - id: vt
    action: http.request
    params:
      url: '"https://www.virustotal.com/api/v3/ip_addresses/" + inputs.ip'
      headers: { x-apikey: 'secrets.vt_api_key' }
    continue_on_error: true
  - id: geo
    action: http.request
    params:
      url: '"https://ipinfo.io/" + inputs.ip + "/json"'
      headers: { Authorization: '"Bearer " + secrets.ipinfo_token' }
    continue_on_error: true
  - { id: settle, type: wait, duration: 10s }       # see section 15
  - id: report                                      # runs after vt, geo AND settle have finished
    action: alert.update
    params:
      summary: >-
        "VirusTotal malicious votes: " +
        (steps.vt.status == "succeeded"
          ? string(steps.vt.output.body.data.attributes.last_analysis_stats.malicious) : "n/a") +
        " | country: " +
        (steps.geo.status == "succeeded" ? coalesce(get_path(steps.geo.output.body, "country"), "?") : "n/a")
edges:
  - vt -> report
  - geo -> report
  - settle -> report
```

### 13.4 Approve, then contain (Wazuh active response)

```yaml
# A shorter form of examples/workflows/wazuh_ssh_root_login.yaml.
triggers:
  - type: alert
    match: >-
      alert.source_id in ["wazuh-prod", "wazuh-pull"] && has(alert.ext.rule) &&
      alert.ext.rule.id in ["5715", "5501"]
inputs:
  - name: src_ip
    from: 'has(alert.observables) && alert.observables.exists(o, o.type == "ip") ? alert.observables.filter(o, o.type == "ip")[0].value : ""'
nodes:
  - id: has_ip
    type: branch
    cases:
      - when: 'inputs.src_ip != "" && alert.ext.agent.id != "000"'
        next: [ask]
    default: []
  - id: ask
    type: approval
    message: '"Block " + inputs.src_ip + " on " + alert.ext.agent.name + "? (" + alert.title + ")"'
    approvers: [analyst, admin]
    timeout: 2h
    on_reject: [declined]
  - id: block
    action: wazuh.active_response.run
    params:
      agent_ids: '[alert.ext.agent.id]'
      command: firewall-drop
      srcip: 'inputs.src_ip'
    retry: { max_attempts: 3, initial: 5s }
    on_error: [failed]
  - id: done
    action: alert.update
    params: { status: in_progress, summary: '"Blocked by workflow, approved by " + steps.ask.output.decided_by' }
  - id: declined
    action: alert.update
    params: { summary: '"Block declined by " + steps.ask.output.decided_by + ": " + steps.ask.output.comment' }
  - id: failed
    action: alert.update
    params: { summary: '"Automatic block failed: " + steps.block.error.message' }
edges:
  - ask -> block
  - block -> done
```

### 13.5 Brute force followed by a successful login: wait for the second event

```yaml
# After an SSH brute-force alert, watch 30 minutes for a successful login from the same IP.
# Adjust the rule ids to your brute-force and login-success rules. (A "#" inside a >- block is
# part of the expression, not a comment, so keep comments outside it.)
triggers:
  - type: alert
    match: >-
      alert.source_id in ["wazuh-prod", "wazuh-pull"] && has(alert.ext.rule) &&
      alert.ext.rule.id in ["5712", "5720", "5763"]
inputs:
  - name: src_ip
    from: 'has(alert.observables) && alert.observables.exists(o, o.type == "ip") ? alert.observables.filter(o, o.type == "ip")[0].value : null'
    required: true
nodes:
  - id: watch
    type: wait
    event:
      match: >-
        event.source_id == wait.source && has(event.ext.rule) && event.ext.rule.id in ["5715", "5501"] &&
        has(event.observables) && event.observables.exists(o, o.type == "ip" && o.value == wait.ip)
      with: { ip: 'inputs.src_ip', source: 'alert.source_id' }
    timeout: 30m
    on_timeout: continue
  - id: outcome
    type: branch
    cases:
      - when: 'has(steps.watch.output.event)'
        next: [settle]
    default: []
  - { id: settle, type: wait, duration: 10s }       # see section 15
  - id: escalate
    action: case.create
    params:
      title: '"Login after brute force from " + inputs.src_ip'
      severity: 5
      alert_ids: '[steps.watch.output.event.id]'
      tags: '["brute-force", "compromise-suspected"]'
edges:
  - watch -> outcome
  - settle -> escalate
```

### 13.6 Scheduled check: disconnected Wazuh agents

```yaml
# Every hour on the hour (UTC): if agents are disconnected, open a case listing them.
triggers:
  - type: schedule
    cron: "0 * * * *"
nodes:
  - id: agents
    action: wazuh.agent.list
    params: { status: disconnected, limit: 500 }
  - id: any
    type: branch
    cases:
      - when: 'steps.agents.output.total > 0'
        next: [report]
    default: []
  - id: report
    action: case.create
    params:
      title: 'string(steps.agents.output.total) + " Wazuh agent(s) disconnected"'
      severity: 2
      tags: '["wazuh", "agent-health"]'
  - id: hosts
    type: foreach
    items: 'steps.agents.output.agents'
    action: observable.add
    params:
      type: host
      value: 'item.name'
      case_id: 'steps.report.output.case_id'
edges:
  - agents -> any
  - report -> hosts
```

### 13.7 A reusable lookup called as a subworkflow

Create and publish the child first, named `enrich_ip`:

```yaml
# Child: name it enrich_ip and publish it. Needs secret abuseipdb_key.
triggers:
  - type: manual
inputs:
  - name: ip
    required: true
nodes:
  - id: abuse
    action: http.request
    params:
      url: https://api.abuseipdb.com/api/v2/check
      query: { ipAddress: 'inputs.ip' }
      headers: { Key: 'secrets.abuseipdb_key', Accept: application/json }
    retry: { max_attempts: 3, initial: 5s }
outputs:
  ip: 'inputs.ip'
  score: 'steps.abuse.output.body.data.abuseConfidenceScore'
  reports: 'steps.abuse.output.body.data.totalReports'
```

Then call it from any workflow:

```yaml
triggers:
  - type: alert
    match: 'has(alert.observables) && alert.observables.exists(o, o.type == "ip")'
nodes:
  - id: enrich
    type: subworkflow
    workflow: enrich_ip
    inputs: { ip: 'alert.observables.filter(o, o.type == "ip")[0].value' }
  - id: log
    action: notify.log
    params:
      message: '"AbuseIPDB score for " + steps.enrich.output.ip + ": " + string(steps.enrich.output.score)'
edges:
  - enrich -> log
```

### 13.8 Auto-close known noise

```yaml
# Close alerts caused by the internal vulnerability scanners. (A source filter that drops
# them before they become alerts is cheaper, if you never need to see them.)
triggers:
  - type: alert
    match: >-
      has(alert.observables) &&
      alert.observables.exists(o, o.type == "ip" && o.value in ["10.10.5.20", "10.10.5.21"])
nodes:
  - { id: settle, type: wait, duration: 10s }       # see section 15
  - id: close
    action: alert.update
    params:
      status: closed
      verdict: benign
      summary: '"Closed automatically: traffic from an internal vulnerability scanner"'
edges:
  - settle -> close
```

### 13.9 Escalate to an IRIS case with IOCs and a note

```yaml
# Needs a dfir_iris connection. IOC types and TLP are names from IRIS > Manage.
triggers:
  - type: alert
    match: 'alert.severity >= 4'
nodes:
  - id: iris_case
    action: iris.case.create
    params:
      name: '"[SOAR] " + alert.title'
      description: 'coalesce(get_path(alert, "description"), alert.title)'
  - id: iocs
    type: foreach
    items: 'has(alert.observables) ? alert.observables.filter(o, o.type in ["ip", "domain", "url", "hash"]) : []'
    action: iris.ioc.add
    params:
      case_id: 'steps.iris_case.output.case_id'
      value: 'item.value'
      type: >-
        item.type == "ip" ? "ip-any" : item.type == "hash"
          ? (size(item.value) == 64 ? "sha256" : size(item.value) == 40 ? "sha1" : "md5")
          : item.type
      tlp: amber
      description: '"From SOAR alert " + alert.id'
    continue_on_error: true
  - id: note
    action: iris.note.add
    params:
      case_id: 'steps.iris_case.output.case_id'
      title: '"SOAR alert " + alert.id'
      content: '"Severity " + string(alert.severity) + "\n\n" + coalesce(get_path(alert, "description"), "")'
edges:
  - iris_case -> iocs
  - iocs -> note
```

### 13.10 Extract IPs and block them on a FortiGate (severity above 5)

SOAR's own `alert.severity` only goes from 1 to 5, so "above 5" uses the source's own value, which every
mapping keeps as text in `alert.original_severity`. For Wazuh that is the rule level (0-16): level 6 and up
maps to severity 2 and up. QRadar magnitude and FortiSIEM severity (0-10) work the same way. For a source with
named severities, match on `alert.severity >= 4` instead.

The workflow blocks the alert's **source** addresses: `alert.observables` with role `source`. Every mapping
fills that from the normalized model (`src_endpoint.ip`), whatever the SIEM: Linux sshd decoders, Windows
Security events, Splunk `src`, Defender evidence, and so on. With `scan_text` on, it also adds every IPv4
address in the alert's title and log line.

Wazuh installations seeded before mapping v2 must switch their sources to `wazuh_alert@2` first
([running.md](running.md) section 5.3). Mapping v1 does not read Windows event fields, so Windows
alerts have no source address and the run succeeds with `block` skipped.

You do not need to filter the list. The block action skips private, loopback and `never_block` addresses, and
networks broader than /24, and lists them under `skipped` in its output. It also removes duplicates. A log line
can still contain **your own public addresses** or a legitimate destination: add those to the connection's
`never_block`, or set `scan_text` to `false` so that only source addresses are blocked.
[running.md](running.md) section 8.2 covers the connection setup.

```yaml
# Source level above 5: block the alert's source addresses on the FortiGate
# (an address object SOAR-IOC-<ip> each, in group SOAR-Blocklist; FortiOS enforces it at once).
# Needs one fortigate connection. The result is written on the alert.
triggers:
  - type: alert
    match: 'has(alert.original_severity) && alert.original_severity.matches("^[0-9]+$") && int(alert.original_severity) > 5'   # adjust the level
inputs:
  - name: text
    from: 'alert.title + " " + coalesce(get_path(alert, "description"), "")'
  - name: scan_text                 # false = block only the source IP observables
    default: true
nodes:
  - id: extract
    type: set
    vars:
      ips: >-
        (has(alert.observables)
          ? alert.observables.filter(o, o.type == "ip" && has(o.role) && o.role == "source").map(o, o.value)
          : []) +
        (inputs.scan_text ? extract_ips(inputs.text) : [])
  - id: anything
    type: branch
    cases:
      - when: 'size(vars.ips) > 0'
        next: [block]
    default: []
  - id: block
    action: fortigate.blocklist.block
    params:
      iocs: 'vars.ips'
      reason: '"SOAR alert " + alert.id + " (level " + alert.original_severity + "): " + alert.title'
      ensure: true                  # creates the groups and deny policies on the first run
    retry: { max_attempts: 5, initial: 10s, max: 2m }
    on_error: [failed]
  - { id: settle, type: wait, duration: 10s }       # see section 15; runs alongside extract and block
  - id: record
    action: alert.update
    when: 'steps.block.status == "succeeded"'       # nothing to record when no IP was found
    params:
      summary: >-
        has(steps.block.output.dry_run)
          ? "Dry run: would block " + string(size(steps.block.output.would_block)) + " address(es) on the FortiGate"
          : "FortiGate: " + string(size(steps.block.output.added)) + " address(es) blocked, " +
            string(size(steps.block.output.already)) + " already blocked, " +
            string(size(steps.block.output.skipped)) + " skipped (see the execution)"
  - id: failed
    action: alert.update
    params: { summary: '"FortiGate block failed: " + steps.block.error.message' }
edges:
  - extract -> anything
  - block -> record
  - settle -> record
```

`record` waits for both `block` and `settle`. When no IP is found, `block` is skipped and `record` is skipped
by its `when`. The execution then ends as succeeded without touching the firewall.

### 13.11 Extract IPs and block them on Check Point (severity above 5)

Check Point needs one more step than 13.10. The block action publishes the change, but the gateways only
enforce it after a **policy install**. `install` runs only when the block added something, so an alert whose
addresses are all blocked already does not trigger a new install. The severity rule and the `never_block`
advice from 13.10 apply here too.

```yaml
# Source level above 5: add the alert's source addresses to the SOAR-Blocklist
# group on Check Point, publish, then install the policy. Needs one checkpoint connection
# (policy_package and install_targets in its config if not Standard / every target).
triggers:
  - type: alert
    match: 'has(alert.original_severity) && alert.original_severity.matches("^[0-9]+$") && int(alert.original_severity) > 5'   # adjust the level
inputs:
  - name: text
    from: 'alert.title + " " + coalesce(get_path(alert, "description"), "")'
  - name: scan_text                 # false = block only the source IP observables
    default: true
nodes:
  - id: extract
    type: set
    vars:
      ips: >-
        (has(alert.observables)
          ? alert.observables.filter(o, o.type == "ip" && has(o.role) && o.role == "source").map(o, o.value)
          : []) +
        (inputs.scan_text ? extract_ips(inputs.text) : [])
  - id: anything
    type: branch
    cases:
      - when: 'size(vars.ips) > 0'
        next: [block]
    default: []
  - id: block
    action: checkpoint.blocklist.block
    params:
      iocs: 'vars.ips'
      reason: '"SOAR alert " + alert.id + " (level " + alert.original_severity + "): " + alert.title'
      ensure: true                  # creates the group and Drop rules on the first run
    retry: { max_attempts: 5, initial: 15s, max: 2m }   # objects locked by another session, publish busy
    on_error: [failed]
  - id: install
    action: checkpoint.policy.install
    when: 'has(steps.block.output.changed) && steps.block.output.changed'   # a dry run has no "changed"
    retry: { max_attempts: 3, initial: 30s, max: 5m }   # another installation in progress
    on_error: [failed]
  - { id: settle, type: wait, duration: 10s }       # see section 15
  - id: record
    action: alert.update
    when: 'steps.block.status == "succeeded" && steps.install.status != "failed"'
    params:
      summary: >-
        has(steps.block.output.dry_run)
          ? "Dry run: would block " + string(size(steps.block.output.would_block)) + " address(es) on Check Point"
          : "Check Point: " + string(size(steps.block.output.added)) + " address(es) blocked, " +
            string(size(steps.block.output.already)) + " already blocked, " +
            string(size(steps.block.output.skipped)) + " skipped; " +
            (steps.install.status == "succeeded" ? "policy installed" : "no policy install needed")
  - id: failed
    action: alert.update
    params:
      summary: >-
        steps.block.status == "failed"
          ? "Check Point block failed: " + steps.block.error.message
          : "Blocked and published, but the policy install failed: " + steps.install.error.message
edges:
  - extract -> anything
  - block -> install
  - install -> record
  - settle -> record
```

When `install` fails, the addresses are already in the published group. Install the policy from SmartConsole
or retry the execution. Each step's output is in the execution view.

---

### 13.12 FortiSIEM incident: extract every source IP and block it on a FortiGate

Pulls nothing itself: the `fortisiem-pull` source (or the `fortisiem-incidents` push source, or
`fortisiem-events`) turns FortiSIEM incidents into alerts ([running.md](running.md) section 8.4). For each
alert of severity 4 or 5 (FortiSIEM `eventSeverity` 7 to 10) the workflow:

1. **incident** reads the incident from FortiSIEM with its triggering events (`fortisiem.incident.get`,
   `include_events`). An incident can list several source addresses, and its events can add more; the
   alert itself keeps one. Skipped for event alerts and when `ask_fortisiem` is false. If FortiSIEM cannot
   be reached the step fails but the flow goes on (`continue_on_error`) with the alert's own address.
2. **extract** joins the alert's source IP observables and the incident's `source_ips`.
3. **block** adds them to the FortiGate blocklist. Private, reserved and `never_block` addresses are skipped
   and listed; duplicates are removed.
4. **record** writes the result on the SOAR alert, and **note** writes it on the FortiSIEM incident as its
   external ticket (`SOAR-<alert id>`, state "FortiGate: 2 blocked, 0 already blocked, 0 skipped").

Needs a `fortisiem` connection (any of its three credential types) and a `fortigate` connection. Try it with
a dry run on a stored FortiSIEM alert first: **Test run** with its alert id. Shipped as
`examples/workflows/fortisiem_fortigate_block.yaml`.

```yaml
triggers:
  - type: alert
    match: 'alert.source_id in ["fortisiem-pull", "fortisiem-incidents", "fortisiem-events"] && alert.severity >= 4'
inputs:
  - name: incident_id               # incident alerts carry the FortiSIEM incident id as external_id
    from: 'alert.source_id in ["fortisiem-pull", "fortisiem-incidents"] && has(alert.external_id) ? alert.external_id : ""'
    default: ""
  - name: ask_fortisiem             # false = block only the address the alert carries
    default: true
  - name: update_incident           # false = do not write back to FortiSIEM
    default: true
nodes:
  - id: incident
    action: fortisiem.incident.get
    when: 'inputs.ask_fortisiem && inputs.incident_id != ""'
    params: { incident_id: 'inputs.incident_id', include_events: true, events_size: 20 }
    timeout: 60s
    continue_on_error: true
  - id: extract
    type: set
    vars:
      ips: >-
        (has(alert.observables)
          ? alert.observables.filter(o, o.type == "ip" && has(o.role) && o.role == "source").map(o, o.value)
          : []) +
        (steps.incident.status == "succeeded" && has(steps.incident.output.source_ips)
          ? steps.incident.output.source_ips
          : [])
  - id: anything
    type: branch
    cases:
      - when: 'size(vars.ips) > 0'
        next: [block]
    default: []
  - id: block
    action: fortigate.blocklist.block
    params:
      iocs: 'vars.ips'
      reason: >-
        "SOAR alert " + alert.id + " FortiSIEM " +
        (inputs.incident_id != "" ? "incident " + inputs.incident_id : "event") + ": " + alert.title
      ensure: true
    retry: { max_attempts: 5, initial: 10s, max: 2m }
    on_error: [failed]
  - { id: settle, type: wait, duration: 10s }
  - id: record
    action: alert.update
    when: 'steps.block.status == "succeeded"'
    params:
      summary: >-
        has(steps.block.output.dry_run)
          ? "Dry run: would block " + string(size(steps.block.output.would_block)) + " address(es) on the FortiGate"
          : "FortiGate: " + string(size(steps.block.output.added)) + " address(es) blocked, " +
            string(size(steps.block.output.already)) + " already blocked, " +
            string(size(steps.block.output.skipped)) + " skipped (see the execution)"
  - id: note
    action: fortisiem.incident.update
    when: >-
      inputs.update_incident && inputs.incident_id != "" && steps.block.status == "succeeded" &&
      !has(steps.block.output.dry_run)
    params:
      incident_id: 'inputs.incident_id'
      ticket_id: '"SOAR-" + alert.id'
      ticket_type: '"SOAR"'
      ticket_state: >-
        "FortiGate: " + string(size(steps.block.output.added)) + " blocked, " +
        string(size(steps.block.output.already)) + " already blocked, " +
        string(size(steps.block.output.skipped)) + " skipped"
      user: '"soar"'
    continue_on_error: true
  - id: failed
    action: alert.update
    params: { summary: '"FortiGate block failed: " + steps.block.error.message' }
edges:
  - incident -> extract
  - extract -> anything
  - block -> record
  - settle -> record
  - block -> note
```

Variations: to block only on incidents of certain FortiSIEM rules, add
`&& has(alert.finding_info) && alert.finding_info.analytic.uid in ["PH_RULE_..."]` to the trigger (the
incident's `eventType`). For Check Point, replace `block` with the two steps of template 13.11. To look for
more addresses of the same attacker before blocking, add a `fortisiem.events.search` step with a filter such
as `'"srcIpAddr = " + vars.ips[0]'`.

## 14. Limits

| Limit | Value |
|---|---|
| Nodes per workflow | 500 |
| Expression length | 4,000 characters |
| Expression cost | bounded; a runaway expression fails instead of hanging |
| `retry.max_attempts` | 1-10 (default 3); backoff default 2s doubling to 30s |
| Step `timeout` | default 60s, max 1h |
| `foreach` items / concurrency | 1,000 / 1-50 (default 4) |
| `wait`, `approval` timeout, `deadline` | max 30d (defaults: approval 24h, event wait 24h, deadline 24h) |
| `http.request` response body | 1 MB (then `truncated: true`) |
| Idempotency window | 7 days |

---

## 15. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Problems: `does not compile: undeclared reference to 'x'` | a misspelt variable; use `alert`, `inputs`, `vars`, `steps`, `secrets`, `env`, `item`, `index` |
| Problems: `is not a field of action nodes` / `unknown field` | a typo in a key, or a field of another node type |
| Problems: `is not a known parameter (allowed: ...)` | the action has no such parameter; the message lists the allowed ones |
| Problems: `unknown action "..."` | check the id under Connections → Available connectors |
| Problems: `node "x" is not reachable` / `contains a cycle` | fix the connections; loops are only possible with `foreach` |
| Step fails `expression_error ... no such key` | a missing field; see 6.4 |
| Workflow never starts on new alerts | it is not published, or it is switched **off**; or `match` is false or fails (test it with **Test run** and an alert id); or it is not the newest published version; or the alert was a repeat (it only raised `occurrence_count`) |
| `missing_secret` | the secret does not exist, or its scope does not include `workflows` |
| `invalid_connection` | no connection for that connector, or several: add `connection: <name>` |
| `ssrf_blocked` | `http.request` cannot call loopback (`127.0.0.1`, `localhost`), link-local or cloud-metadata addresses |
| `required input "x" has no value` | the input's `from` returned null and it is `required` |
| Run stays `waiting` | an approval is pending (Approvals page), or a wait/subworkflow is in progress |
| "Queue unavailable (503) ... no connection to NATS" | the api role started while NATS was down. Check `docker compose -f deploy/compose/docker-compose.yml logs nats`, then restart the api: `docker compose -f deploy/compose/docker-compose.yml restart api` |

**not_found right after an alert arrives (known issue).** Alert indices refresh every 5 seconds. An action that
loads the **triggering alert** from the store within those seconds fails with a permanent `not_found`; retrying
does not help. These are `case.create` (which links the alert), `alert.update`, and `case.close` without
`case_id`. Until this is fixed, start such workflows with a short wait, as the templates do:

```yaml
- { id: settle, type: wait, duration: 10s }
```

Expressions that only *read* `alert.*` are not affected: the execution carries its own copy of the alert.

---

## 16. Adding your own actions

For a REST API, `http.request` plus a secret is usually enough (section 11). For a reusable connector with its
own connection settings, add an **integration package**:

```
integrations/<name>/
  manifest.yaml        # connector, connection schema, secrets, actions with params_schema
  actions/<name>.py    # one Python function per action
```

`manifest.yaml` (shortened from `integrations/wazuh/manifest.yaml`):

```yaml
name: acme
title: ACME Firewall
description: Block and unblock addresses on the ACME firewall.
version: "1.0"
auth: { type: bearer }
connection_schema:
  type: object
  required: [base_url]
  properties:
    base_url: { type: string, format: uri }
secrets: [api_key]
defaults:
  class: python
  retryable_errors: [network, timeout, http_5xx, http_429]
  limits: { cpu: 0.5, memory_mb: 128, timeout_s: 60 }
actions:
  - id: acme.ip.block
    title: Block IP
    description: Add an address to the block list.
    side_effect: write            # read | write | destructive (destructive needs approval)
    risk: medium
    supports_dry_run: true
    entrypoint: "actions/acme.py:ip_block"
    params_schema:
      type: object
      additionalProperties: false
      required: [ip]
      properties: { ip: { type: string }, comment: { type: string } }
```

`actions/acme.py`:

```python
from soar_sdk import ActionError

def ip_block(ctx):
    ip = ctx.param("ip", required=True)
    if ctx.dry_run:
        return {"dry_run": True, "would_block": ip}
    api = ctx.http(auth="bearer")            # base_url, CA and the api_key secret come from the connection
    r = api.post("/v1/blocklist", json={"ip": ip, "comment": ctx.param("comment", "SOAR")})
    if r.status_code >= 400:
        raise ActionError("http_%d" % r.status_code, r.text[:300])
    return {"blocked": ip}
```

The Go roles read the manifests built into the binary, unless `SOAR_INTEGRATIONS_DIR` points at a directory of
packages. The runner image copies `integrations/`. After adding a package, run `make up`, which rebuilds both
images. The new connector then appears under **Connections → Available connectors**, and its actions can be
used in workflows. Look at `integrations/wazuh/actions/wazuh.py` and `runner/python/soar_sdk/__init__.py` for
the full `ctx` API (`param`, `secret`, `http`, `log`, `connection`, `dry_run`).
