"""FortiSIEM actions (spec 10.1): incident API (6.3+), triggering events, event queries and
incident updates. Credentials are described in ../manifest.yaml: Basic as
<organization>/<user>, a 7.5.1+ API token (OAuth client credentials), or a bearer token."""

import base64
import ipaddress
import re
import time
import urllib.parse
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from soar_sdk import ActionError

INCIDENT_PATH = "/phoenix/rest/pub/incident"
EVENTS_PATH = "/phoenix/rest/pub/incident/triggeringEvents"
UPDATE_PATH = "/phoenix/rest/pub/incident/update/"
TOKEN_PATH = "/phoenix/rest/pub/security/oauth/token"
SUBMIT_PATH = "/phoenix/rest/query/eventQuery"
PROGRESS_PATH = "/phoenix/rest/query/progress/"
RESULTS_PATH = "/phoenix/rest/query/events/"
POLL_S = 1.0

INCIDENT_FIELDS = [
    "incidentId", "incidentTitle", "eventName", "eventType", "eventSeverity", "eventSeverityCat",
    "incidentFirstSeen", "incidentLastSeen", "incidentSrc", "incidentTarget", "incidentDetail",
    "incidentRptIp", "incidentRptDevName", "incidentStatus", "incidentReso", "incidentComments",
    "customer", "count", "phIncidentCategory", "phSubIncidentCategory", "attackTactic", "attackTechnique",
    "incidentClearedReason", "incidentClearedTime", "incidentClearedUser",
    "incidentExtTicketId", "incidentExtTicketState", "incidentExtTicketType", "incidentExtUser",
]
EVENT_ATTRS = [
    "phRecvTime", "eventType", "eventName", "eventSeverity", "srcIpAddr", "destIpAddr", "srcIpPort",
    "destIpPort", "ipProto", "user", "hostName", "hostIpAddr", "srcName", "destName", "reptDevIpAddr",
    "reptDevName", "rawEventMsg",
]
SRC_KEYS = {"srcipaddr", "srcipaddrv6", "srcip", "sourceip", "sourceipaddress"}
DST_KEYS = {"destipaddr", "destipaddrv6", "dstip", "destinationip", "destinationipaddress", "hostipaddr"}
IPV4_RE = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
QUERY_ID_RE = re.compile(r"^[A-Za-z0-9,._-]{1,200}$")
STATUS = {0: "active", 1: "auto_cleared", 2: "manually_cleared", 3: "system_cleared"}


# ---------------------------------------------------------------- helpers

def _ip(v):
    """A valid address as text (IPv4-mapped IPv6 as IPv4), or None."""
    try:
        a = ipaddress.ip_address(str(v).strip())
    except ValueError:
        return None
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return str(a)


def _uniq(values):
    out, seen = [], set()
    for v in values:
        if v and v not in seen:
            seen.add(v)
            out.append(v)
    return out


def attr_pairs(text):
    """FortiSIEM attribute strings: "srcIpAddr:1.2.3.4,srcName:pc1," -> [(key, value), ...].
    Split at the first ':' of each part, so IPv6 values survive."""
    out = []
    for part in str(text or "").split(","):
        k, sep, v = part.partition(":")
        if sep and k.strip():
            out.append((k.strip(), v.strip()))
    return out


def summarize(inc):
    """Parsed addresses and names of an incident."""
    src = attr_pairs(inc.get("incidentSrc"))
    dst = attr_pairs(inc.get("incidentTarget"))
    pick = lambda pairs, keys: [v for k, v in pairs if k.lower() in keys]  # noqa: E731
    return {
        "source_ips": _uniq(_ip(v) for v in pick(src, SRC_KEYS)),
        "target_ips": _uniq(_ip(v) for v in pick(dst, DST_KEYS | {"destipaddr"})),
        "source_hosts": _uniq(pick(src, {"srcname", "hostname"})),
        "target_hosts": _uniq(pick(dst, {"hostname", "destname"})),
        "users": _uniq(pick(src + dst, {"user", "srcuser", "destuser"})),
        "status": STATUS.get(inc.get("incidentStatus"), inc.get("incidentStatus")),
    }


def collect_ips(obj, keys, out):
    """Addresses under any key in keys (case-insensitive), also in {"name": k, "value": v} pairs."""
    if isinstance(obj, dict):
        name = obj.get("name") or obj.get("attributeName")
        if isinstance(name, str) and name.lower() in keys and "value" in obj:
            out.append(_ip(obj.get("value")))
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                collect_ips(v, keys, out)
            elif isinstance(k, str) and k.lower() in keys:
                out.append(_ip(v))
    elif isinstance(obj, list):
        for v in obj:
            collect_ips(v, keys, out)
    return out


def to_ms(v, default_ms):
    """Epoch ms (or s), ISO 8601, or a relative duration back from now (30m, 24h, 7d)."""
    if v is None or v == "":
        return default_ms
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return int(v if v > 1e11 else v * 1000)
    s = str(v).strip()
    if re.fullmatch(r"\d+(\.\d+)?", s):
        return to_ms(float(s), default_ms)
    m = re.fullmatch(r"(\d+)\s*([smhd])", s)
    if m:
        mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
        return int(time.time() * 1000) - int(m.group(1)) * mult * 1000
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        raise ActionError("invalid_params", f"cannot read the time {s!r} (epoch, ISO 8601, or 30m / 24h / 7d)")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp() * 1000)


def query_xml(flt, org, attrs, low_s, high_s):
    esc = lambda s: str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")  # noqa: E731
    return (
        '<?xml version="1.0" encoding="UTF-8"?><Reports><Report baseline="" rsSync="">'
        "<Name>SOAR search</Name>"
        f"<custScope>{esc(org)}</custScope>"
        f"<SelectClause><AttrList>{esc(','.join(attrs))}</AttrList></SelectClause>"
        "<OrderByClause><AttrList>phRecvTime DESC</AttrList></OrderByClause>"
        f'<PatternClause window="{max(1, high_s - low_s)}"><SubPattern id="1" name="SOAR">'
        f"<SingleEvtConstr>{esc(flt)}</SingleEvtConstr></SubPattern></PatternClause>"
        f"<ReportInterval><Low>{low_s}</Low><High>{high_s}</High></ReportInterval>"
        "</Report></Reports>"
    )


def parse_events(text):
    """Event query results: every <event> with its simple children and named attributes.
    Documents with a DTD are refused before parsing (no entity expansion: the stdlib parser
    is used because connectors carry no third-party packages)."""
    if re.search(r"<!(DOCTYPE|ENTITY)", text, re.IGNORECASE):
        raise ActionError("fortisiem_error", "event results contain a DTD; refused")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as e:
        raise ActionError("fortisiem_error", f"event results are not XML: {e}")
    total = root.get("totalCount")
    out = []
    for ev in root.iter("event"):
        rec = {}
        for child in ev:
            if child.tag != "attributes" and len(child) == 0 and (child.text or "").strip():
                rec[child.tag] = child.text.strip()
        for a in ev.iter("attribute"):
            if a.get("name") and (a.text or "").strip():
                rec[a.get("name")] = a.text.strip()
        for k in ("id", "custId"):
            if ev.get(k):
                rec[k] = ev.get(k)
        out.append(rec)
    return out, (int(total) if total and total.isdigit() else None)


# ---------------------------------------------------------------- client

class FortiSIEM:
    def __init__(self, ctx):
        self.ctx = ctx
        cfg = ctx.connection
        self.cfg = cfg
        self.http = ctx.http()  # auth header added per request
        mode = cfg.get("auth_mode")
        if not mode:
            if ctx.secret("client_secret", required=False):
                mode = "token"
            elif ctx.secret("api_key", required=False):
                mode = "bearer"
            elif ctx.secret("password", required=False):
                mode = "basic"
            else:
                raise ActionError("missing_secret", "the connection needs a password (with username), client_secret (API token, with config client_id) or api_key secret")
        self.mode = mode
        self._token = None
        if mode == "basic":
            user = ctx.secret("username", required=False) or cfg.get("username") or ""
            if not user:
                raise ActionError("invalid_connection", "basic auth needs a username (secret username or config username)")
            if "/" not in user:
                user = f"{cfg.get('organization') or 'super'}/{user}"
            self._authz = "Basic " + base64.b64encode(f"{user}:{ctx.secret('password')}".encode()).decode()
        elif mode == "bearer":
            self._authz = "Bearer " + ctx.secret("api_key")
        elif mode == "token":
            self.client_id = ctx.secret("client_id", required=False) or cfg.get("client_id") or ""
            if not self.client_id:
                raise ActionError("invalid_connection", "an API token needs config client_id (the token's Client ID)")
            self.client_secret = ctx.secret("client_secret")
        else:
            raise ActionError("invalid_connection", "auth_mode must be basic, token or bearer")

    def _fetch_token(self):
        body = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": self.client_id,
                                       "client_secret": self.client_secret}).encode()
        path = self.cfg.get("token_path") or TOKEN_PATH
        method = str(self.cfg.get("token_method") or "GET").upper()
        for m in [method] + (["POST"] if method == "GET" else []):
            r = self.http.request(m, path, data=body, raise_for_status=False,
                                  headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"})
            if r.status == 405:
                continue
            try:
                data = r.json() or {}
            except ValueError:
                data = {}
            tok = data.get("access_token") if isinstance(data, dict) else None
            if r.status != 200 or not tok:
                raise ActionError("auth", f"token request: HTTP {r.status} (check the API token's client ID, secret and expiry)")
            return tok
        raise ActionError("auth", "the token endpoint refused GET and POST (HTTP 405); check token_path")

    def _header(self, refresh=False):
        if self.mode != "token":
            return self._authz
        if refresh or not self._token:
            self._token = self._fetch_token()
        return "Bearer " + self._token

    def req(self, method, path, params=None, json_body=None, data=None, ctype=None):
        for attempt in (0, 1):
            h = {"Authorization": self._header(refresh=attempt == 1)}
            if ctype:
                h["Content-Type"] = ctype
            r = self.http.request(method, path, params=params, json_body=json_body, data=data, headers=h, raise_for_status=False)
            if r.status == 401 and self.mode == "token" and attempt == 0:
                continue  # expired or revoked access token: fetch a new one once
            break
        if 200 <= r.status < 300:
            return r
        msg = f"{method} {path}: HTTP {r.status}"
        if r.status in (401, 403):
            raise ActionError("auth", msg + " (check the credentials and the user's role; Basic users are <organization>/<user>, for example super/admin)")
        if r.status == 404:
            raise ActionError("not_found", msg)
        if r.status == 429:
            raise ActionError("http_429", msg, retryable=True)
        if r.status >= 500:
            raise ActionError("http_5xx", msg, retryable=True)
        raise ActionError("fortisiem_error", msg + ": " + r.text[:300])

    def json(self, method, path, **kw):
        r = self.req(method, path, **kw)
        try:
            return r.json()
        except ValueError:
            raise ActionError("fortisiem_error", f"{method} {path}: the answer is not JSON: {r.text[:200]}")

    def incidents(self, body):
        doc = self.json("POST", INCIDENT_PATH, json_body=body)
        if isinstance(doc, list):
            return doc, len(doc)
        if not isinstance(doc, dict):
            return [], 0
        data = doc.get("data")
        if data is None and isinstance(doc.get("pagedData"), dict):
            data = doc["pagedData"].get("data")
        data = [d for d in data or [] if isinstance(d, dict)]
        return data, doc.get("total", len(data))

    def triggering_events(self, incident_id, size):
        doc = self.json("GET", EVENTS_PATH, params={"incidentId": incident_id, "size": size})
        if isinstance(doc, dict):
            doc = doc.get("data") or doc.get("events") or []
        return [e for e in doc or [] if isinstance(e, dict)]


def _incident_id(v):
    s = str(v if v is not None else "").strip()
    if not re.fullmatch(r"\d{1,20}", s):
        raise ActionError("invalid_params", f"incident_id must be a FortiSIEM incident number, got {v!r}")
    return int(s)


def _events_summary(events):
    return {
        "source_ips": _uniq(collect_ips(events, SRC_KEYS, [])),
        "destination_ips": _uniq(collect_ips(events, DST_KEYS, [])),
        "ips_in_text": _uniq(_ip(m) for e in events for m in IPV4_RE.findall(str(e.get("rawMessage") or e.get("rawEventMsg") or ""))),
    }


# ---------------------------------------------------------------- actions

def connection_test(ctx):
    f = FortiSIEM(ctx)
    now = int(time.time() * 1000)
    _, total = f.incidents({"filters": {}, "start": 0, "size": 1, "fields": INCIDENT_FIELDS,
                            "orderBy": "incidentLastSeen", "descending": True, "timeFrom": now - 3600_000, "timeTo": now})
    return {"ok": True, "auth": f.mode, "incidents_last_hour": total}


def incident_list(ctx):
    f = FortiSIEM(ctx)
    now = int(time.time() * 1000)
    status = ctx.param("status", [0])
    filters = {"status": status} if status else {}
    body = {"start": int(ctx.param("start", 0)), "size": int(ctx.param("size", 100)), "fields": INCIDENT_FIELDS,
            "orderBy": ctx.param("order_by", "incidentLastSeen"), "descending": bool(ctx.param("descending", True))}
    ids = ctx.param("incident_ids")
    if ids:
        filters["incidentId"] = [_incident_id(i) for i in ids]
    else:
        body["timeFrom"] = to_ms(ctx.param("time_from"), now - 24 * 3600_000)
        body["timeTo"] = to_ms(ctx.param("time_to"), now)
    body["filters"] = filters
    data, total = f.incidents(body)
    return {"total": total, "incidents": [dict(inc, **summarize(inc)) for inc in data]}


def incident_get(ctx):
    f = FortiSIEM(ctx)
    iid = _incident_id(ctx.param("incident_id", required=True))
    data, _ = f.incidents({"filters": {"incidentId": [iid]}, "start": 0, "size": 1, "fields": INCIDENT_FIELDS})
    inc = next((d for d in data if str(d.get("incidentId")) == str(iid)), None)
    if inc is None:
        raise ActionError("not_found", f"incident {iid} does not exist (or the user cannot see its organization)")
    out = {"incident": inc}
    out.update(summarize(inc))
    if ctx.param("include_events", False):
        try:
            events = f.triggering_events(iid, int(ctx.param("events_size", 20)))
        except ActionError as e:
            if e.retryable or e.code == "auth":
                raise
            # triggeringEvents is deprecated in 7.5.1: keep the incident's own addresses
            out["events_error"] = e.message
            return out
        ev = _events_summary(events)
        out["events"] = events
        out["event_source_ips"] = ev["source_ips"]
        out["source_ips"] = _uniq(out["source_ips"] + ev["source_ips"])
    return out


def incident_events(ctx):
    f = FortiSIEM(ctx)
    iid = _incident_id(ctx.param("incident_id", required=True))
    events = f.triggering_events(iid, int(ctx.param("size", 20)))
    out = {"incident_id": iid, "count": len(events), "events": events}
    out.update(_events_summary(events))
    return out


def events_search(ctx):
    f = FortiSIEM(ctx)
    now = int(time.time() * 1000)
    low = to_ms(ctx.param("time_from"), now - 3600_000) // 1000
    high = to_ms(ctx.param("time_to"), now) // 1000
    if high <= low:
        raise ActionError("invalid_params", "time_to must be after time_from")
    limit = int(ctx.param("limit", 100))
    xml = query_xml(ctx.param("filter", required=True), ctx.param("organization", "all"),
                    ctx.param("attributes") or EVENT_ATTRS, low, high)
    qid = f.req("POST", SUBMIT_PATH, data=xml.encode(), ctype="text/xml").text.strip()
    if not QUERY_ID_RE.match(qid):
        raise ActionError("fortisiem_error", f"event query refused: {qid[:300]}")
    deadline = time.monotonic() + min(float(ctx.param("query_timeout_s", 60)), ctx.remaining() - 5)
    while True:
        m = re.search(r"-?\d+", f.req("GET", PROGRESS_PATH + qid).text)
        if m and int(m.group(0)) >= 100:
            break
        if time.monotonic() > deadline:
            raise ActionError("timeout", f"event query {qid} did not finish in time", retryable=True)
        time.sleep(POLL_S)
    events, total = parse_events(f.req("GET", f"{RESULTS_PATH}{qid}/0/{limit}").text)
    return {"count": len(events), "total": total, "events": events,
            "source_ips": _uniq(_ip(e.get("srcIpAddr")) for e in events)}


def incident_update(ctx):
    iid = _incident_id(ctx.param("incident_id", required=True))
    body = {"incidentExtTicketId": ctx.param("ticket_id", required=True)}
    for p, k in (("ticket_state", "incidentExtTicketState"), ("ticket_type", "incidentExtTicketType"), ("user", "incidentExtUser")):
        if ctx.param(p):
            body[k] = ctx.param(p)
    if ctx.param("cleared_time") is not None:
        body["incidentExtClearedTime"] = to_ms(ctx.param("cleared_time"), None)
    if ctx.dry_run:
        return {"incident_id": iid, "updated": False, "dry_run": True, "would_send": body}
    r = FortiSIEM(ctx).req("POST", UPDATE_PATH + str(iid), json_body=body)
    try:
        resp = r.json()
    except ValueError:
        resp = r.text[:500]
    return {"incident_id": iid, "updated": True, "response": resp}
