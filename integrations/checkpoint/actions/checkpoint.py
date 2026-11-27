"""Check Point Management API blocklist actions (spec 10.1). Names and the publish / install
model are described in ../manifest.yaml. Every action runs in its own Management API session:
login -> commands -> publish (write actions) -> logout; on an error before publish the session
is discarded so no half-made change stays locked."""

import time
from datetime import datetime, timezone

from soar_sdk import ActionError
from soar_sdk import iocs as ioclib

NAME_MAX = 100
POLL_S = 3.0  # task polling interval (publish, install-policy)
SHOW = {"host": "show-host", "network": "show-network", "fqdn": "show-dns-domain"}
ADD = {"host": "add-host", "network": "add-network", "fqdn": "add-dns-domain"}
DELETE = {"host": "delete-host", "network": "delete-network", "fqdn": "delete-dns-domain"}


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _messages(data):
    out = []
    for k in ("blocking-errors", "errors", "warnings"):
        for e in data.get(k) or []:
            m = e.get("message") if isinstance(e, dict) else str(e)
            if m:
                out.append(m)
    return out


class Session:
    """One Management API session. Use as a context manager."""

    def __init__(self, ctx, read_only=False):
        cfg = ctx.connection
        self.ctx = ctx
        self.cfg = cfg
        self.read_only = read_only
        self.root = "/" + str(cfg.get("web_api_path") or "/web_api").strip("/")
        self.group = str(cfg.get("group_name") or "SOAR-Blocklist")
        self.rule = str(cfg.get("rule_name") or "SOAR-Blocklist")
        self.prefix = str(cfg.get("object_prefix") or "SOAR-IOC-")
        self.layer = str(cfg.get("layer") or "Network")
        self.position = cfg.get("rule_position") or "top"
        self.http = ctx.http()
        self.sid = None
        self.dirty = False
        self.published = False
        self.login_info = {}

    # ---- session ----

    def __enter__(self):
        body = {"session-name": ("SOAR " + (self.ctx.action_id or "action"))[:60],
                "session-description": f"SOAR execution {self.ctx.execution_id} step {self.ctx.node_id}"[:200]}
        key = self.ctx.secret("api_key", required=False)
        if key:
            body["api-key"] = key
        else:
            user = self.cfg.get("username")
            if not user:
                raise ActionError("invalid_connection", "set the secret api_key, or username in the config with the secret password")
            body["user"], body["password"] = user, self.ctx.secret("password")
        if self.cfg.get("domain"):
            body["domain"] = self.cfg["domain"]
        if self.read_only:
            body["read-only"] = True
        self.login_info = self.call("login", body)
        self.sid = self.login_info.get("sid")
        if not self.sid:
            raise ActionError("auth", "login returned no session id")
        self.http.headers["X-chkp-sid"] = self.sid
        return self

    def __exit__(self, exc_type, exc, tb):
        if self.sid is None:
            return False
        try:
            if exc_type is not None and self.dirty and not self.published:
                self.call("discard", {})
            self.call("logout", {})
        except ActionError as e:  # the session times out on its own; never hide the real error
            self.ctx.log(f"closing the Management API session: {e.message}")
        return False

    def call(self, command, body=None, missing_ok=False):
        r = self.http.request("POST", f"{self.root}/{command}", json_body=body if body is not None else {}, raise_for_status=False)
        try:
            data = r.json() or {}
        except ValueError:
            data = {}
        if r.status == 200:
            return data
        code = str(data.get("code", ""))
        text = "; ".join([str(data.get("message", ""))] + _messages(data)).strip("; ")
        if (r.status == 404 or code == "generic_err_object_not_found") and missing_ok:
            return None
        msg = f"{command}: HTTP {r.status} {code} {text}".strip()[:600]
        low = text.lower()
        if r.status in (401, 403) or code in ("err_login_failed", "generic_err_wrong_session_id", "err_forbidden"):
            raise ActionError("auth", msg)
        if r.status == 404 or code == "generic_err_object_not_found":
            raise ActionError("not_found", msg)
        if "lock" in low:
            raise ActionError("locked", msg, retryable=True)
        if "in progress" in low or "busy" in low:
            raise ActionError("busy", msg, retryable=True)
        if r.status == 429:
            raise ActionError("http_429", msg, retryable=True)
        if r.status >= 500:
            raise ActionError("http_5xx", msg, retryable=True)
        err = ActionError("checkpoint_error", msg)
        err.cp_code, err.text = code, low
        raise err

    def wait_task(self, task_id, what):
        deadline = time.monotonic() + self.ctx.remaining() - 5
        while True:
            d = self.call("show-task", {"task-id": task_id, "details-level": "full"})
            t = (d.get("tasks") or [{}])[0]
            st = str(t.get("status", "")).lower()
            if st == "succeeded":
                return t
            if st in ("failed", "partially succeeded"):
                detail = t.get("comments") or str(t.get("task-details") or "")[:400]
                raise ActionError(f"{what}_failed", f"{what} {st} (task {task_id}): {detail}")
            if time.monotonic() > deadline:
                raise ActionError("timeout", f"{what} still {st or 'running'} (task {task_id}); check SmartConsole > Tasks")
            time.sleep(POLL_S)

    def publish(self):
        d = self.call("publish", {})
        if d.get("task-id"):
            self.wait_task(d["task-id"], "publish")
        self.published = True

    # ---- objects ----

    def rule_name(self, direction):
        return f"{self.rule}-{direction}"

    def object_for(self, ind, reason):
        """(kind, object name, add body) for an indicator."""
        comments = (f"SOAR {_now()}" + (f" {reason}" if reason else ""))[:250]
        if ind["kind"] == "fqdn":
            name = "." + ind["value"]
            return "fqdn", name, {"name": name, "is-sub-domain": self.cfg.get("domain_subdomains") is True,
                                  "comments": comments, "color": "red", "ignore-warnings": True}
        name = ioclib.object_name(self.prefix, ind["value"], NAME_MAX)
        body = {"name": name, "comments": comments, "color": "red", "ignore-warnings": True}
        if ind["kind"] == "host":
            body["ip-address"] = ind["value"]
        else:
            subnet, prefix = ind["value"].split("/")
            body["subnet"], body["mask-length"] = subnet, int(prefix)
        return ind["kind"], name, body

    def ensure_object(self, kind, name, body):
        if self.call(SHOW[kind], {"name": name}, missing_ok=True) is not None:
            return False
        try:
            self.call(ADD[kind], body)
        except ActionError as e:
            if "more than one object" not in getattr(e, "text", ""):  # created meanwhile by another session
                raise
        self.dirty = True
        return True

    def group_members(self, details="standard"):
        g = self.call("show-group", {"name": self.group, "details-level": details}, missing_ok=True)
        return None if g is None else g.get("members") or []

    def find_rule(self, direction):
        return self.call("show-access-rule", {"layer": self.layer, "name": self.rule_name(direction)}, missing_ok=True)

    def ensure(self, apply=True):
        """Create the group and rules when missing. Returns what was created (or is missing)."""
        done = []
        if self.call("show-group", {"name": self.group, "details-level": "uid"}, missing_ok=True) is None:
            done.append(f"group {self.group}")
            if apply:
                self.call("add-group", {"name": self.group, "color": "red", "comments": "SOAR blocklist: managed by SOAR, keep the name"})
                self.dirty = True
        for direction in ("In", "Out"):
            if self.find_rule(direction) is not None:
                continue
            done.append(f"rule {self.rule_name(direction)} in layer {self.layer}")
            if not apply:
                continue
            src, dst = (self.group, "Any") if direction == "In" else ("Any", self.group)
            self.call("add-access-rule", {"layer": self.layer, "position": self.position, "name": self.rule_name(direction),
                                          "source": src, "destination": dst, "service": "Any", "action": "Drop",
                                          "track": {"type": "Log"}, "enabled": True, "ignore-warnings": True,
                                          "comments": "SOAR blocklist: managed by SOAR, keep the name"})
            self.dirty = True
        return done


# ---- actions ----

def connection_test(ctx):
    with Session(ctx, read_only=True) as cp:
        v = cp.call("show-api-versions", {})
    return {"ok": True, "api_server_version": cp.login_info.get("api-server-version"), "current_version": v.get("current-version")}


def status(ctx):
    with Session(ctx, read_only=True) as cp:
        missing = cp.ensure(apply=False)
        members = cp.group_members(details="uid") or []
        rules = {}
        for direction in ("In", "Out"):
            r = cp.find_rule(direction)
            name = cp.rule_name(direction)
            rules[name] = {"exists": False} if r is None else {
                "exists": True, "uid": r.get("uid"), "enabled": r.get("enabled"),
                "action": (r.get("action") or {}).get("name") if isinstance(r.get("action"), dict) else r.get("action")}
    group_ok = not any(m.startswith("group ") for m in missing)
    return {"ready": not missing, "missing": missing, "layer": cp.layer,
            "group": {"name": cp.group, "exists": group_ok, "members": len(members) if group_ok else 0}, "rules": rules}


def setup(ctx):
    with Session(ctx, read_only=ctx.dry_run) as cp:
        if ctx.dry_run:
            missing = cp.ensure(apply=False)
            return {"dry_run": True, "would_create": missing}
        created = cp.ensure()
        if created:
            cp.publish()
    return {"created": created, "published": bool(created), "changed": bool(created)}


def block(ctx):
    items, skipped = ioclib.parse(ctx.param("iocs", required=True), ctx.connection)
    if not items and not ctx.dry_run:
        return {"added": [], "already": [], "skipped": skipped, "created": [], "published": False, "changed": False}
    reason = ctx.param("reason", "") or (f"execution {ctx.execution_id}" if ctx.execution_id else "")
    with Session(ctx, read_only=ctx.dry_run) as cp:
        if ctx.dry_run:
            missing = cp.ensure(apply=False) if items else []
            return {"dry_run": True, "would_block": [cp.object_for(i, "")[1] for i in items], "skipped": skipped, "would_create": missing}
        if ctx.param("ensure", True):
            created = cp.ensure()
        else:
            created = []
            missing = cp.ensure(apply=False)
            if missing:
                raise ActionError("not_ready", "missing on the management server: " + ", ".join(missing) + " (run checkpoint.blocklist.setup or pass ensure: true)")
        current = {m.get("name") for m in cp.group_members() or []}
        added, already, new = [], [], []
        for ind in items:
            kind, name, body = cp.object_for(ind, reason)
            if name in current:
                already.append(ind["value"])
                continue
            cp.ensure_object(kind, name, body)
            new.append(name)
            current.add(name)
            added.append(ind["value"])
        if new:
            cp.call("set-group", {"name": cp.group, "members": {"add": new}})
            cp.dirty = True
        changed = bool(new or created)
        if changed:
            cp.publish()
    return {"added": added, "already": already, "skipped": skipped, "created": created, "published": changed, "changed": changed}


def unblock(ctx):
    # no guards here: an address blocked before never_block changed must still come off
    items, skipped = ioclib.parse(ctx.param("iocs", required=True), {"allow_private": True, "min_prefix_v4": 0, "min_prefix_v6": 0})
    with Session(ctx, read_only=ctx.dry_run) as cp:
        plan = [(cp.object_for(i, ""), i) for i in items]
        if ctx.dry_run:
            return {"dry_run": True, "would_unblock": [p[0][1] for p in plan], "skipped": skipped}
        current = {m.get("name") for m in cp.group_members() or []}
        hits = [(kind, name, ind) for (kind, name, _), ind in plan if name in current]
        not_found = [ind["value"] for (_, name, _), ind in plan if name not in current]
        if hits:
            cp.call("set-group", {"name": cp.group, "members": {"remove": [n for _, n, _ in hits]}})
            cp.dirty = True
        kept = []
        for kind, name, ind in hits:
            obj = cp.call(SHOW[kind], {"name": name}, missing_ok=True)
            if obj is None or not str(obj.get("comments", "")).startswith("SOAR"):
                continue  # not created by SOAR: leave it
            try:
                cp.call(DELETE[kind], {"name": name})
            except ActionError as e:
                if e.code != "checkpoint_error":
                    raise
                kept.append({"value": ind["value"], "reason": "object is still used elsewhere; removed from the blocklist only"})
        if hits:
            cp.publish()
    out = {"removed": [ind["value"] for _, _, ind in hits], "not_found": not_found, "skipped": skipped,
           "published": bool(hits), "changed": bool(hits)}
    if kept:
        out["kept_objects"] = kept
    return out


def list_blocked(ctx):
    with Session(ctx, read_only=True) as cp:
        members = cp.group_members(details="full")
    if members is None:
        raise ActionError("not_ready", f"group {cp.group} does not exist (run checkpoint.blocklist.setup)")
    items = []
    for m in members:
        value = m.get("ipv4-address") or m.get("ipv6-address") or ""
        if not value and (m.get("subnet4") or m.get("subnet6")):
            value = f"{m.get('subnet4') or m.get('subnet6')}/{m.get('mask-length4') or m.get('mask-length6')}"
        if not value and m.get("type") == "dns-domain":
            value = str(m.get("name", "")).lstrip(".")
        items.append({"name": m.get("name"), "type": m.get("type"), "value": value, "comment": m.get("comments", "")})
    return {"items": items, "total": len(items)}


def install(ctx):
    pkg = ctx.param("policy_package") or ctx.connection.get("policy_package") or "Standard"
    targets = list(ctx.param("targets") or ctx.connection.get("install_targets") or [])
    if ctx.dry_run:
        return {"dry_run": True, "would_install": pkg, "targets": targets}
    with Session(ctx) as cp:
        body = {"policy-package": pkg, "access": True, "threat-prevention": False}
        if targets:
            body["targets"] = targets
        d = cp.call("install-policy", body)
        task_id = d.get("task-id")
        if task_id:
            cp.wait_task(task_id, "install")
    return {"installed": True, "policy_package": pkg, "targets": targets, "task_id": task_id}
