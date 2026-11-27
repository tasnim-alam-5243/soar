"""FortiGate blocklist actions, FortiOS 7.4 / 7.6 REST API (spec 10.1). Names and layout are
described in ../manifest.yaml: IOC address objects live in shard groups (<group>-01, -02, ...)
inside the parent group <group> (IPv4 and FQDN) or <group>-v6 (IPv6); the deny policies
<policy>-In and <policy>-Out reference only the parent groups."""

import ipaddress
import urllib.parse
from datetime import datetime, timezone

from soar_sdk import ActionError
from soar_sdk import iocs as ioclib

NAME_MAX = 79       # FortiOS address and group names
POLICY_NAME_MAX = 35
FAMILY = {
    4: {"addr": "firewall/address", "grp": "firewall/addrgrp", "suffix": "", "src": "srcaddr", "dst": "dstaddr"},
    6: {"addr": "firewall/address6", "grp": "firewall/addrgrp6", "suffix": "-v6", "src": "srcaddr6", "dst": "dstaddr6"},
}
DIRECTIONS = ("In", "Out")


def _q(name):
    return urllib.parse.quote(str(name), safe="")


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class FortiGate:
    def __init__(self, ctx):
        cfg = ctx.connection
        self.ctx = ctx
        self.vdom = str(cfg.get("vdom") or "root")
        self.group = str(cfg.get("group_name") or "SOAR-Blocklist")
        self.policy = str(cfg.get("policy_name") or "SOAR-Blocklist")
        self.prefix = str(cfg.get("object_prefix") or "SOAR-IOC-")
        self.capacity = max(10, int(cfg.get("group_capacity") or 500))
        self.ipv6 = cfg.get("ipv6", True) is not False
        self.wan = list(cfg.get("wan_interfaces") or ["any"])
        self.lan = list(cfg.get("lan_interfaces") or ["any"])
        self.position = str(cfg.get("policy_position") or "top")
        if len(self.policy) + 4 > POLICY_NAME_MAX:
            raise ActionError("invalid_connection", f"policy_name {self.policy!r} is too long (FortiOS policy names have at most {POLICY_NAME_MAX} characters, with -Out)")
        self.http = ctx.http(auth="bearer")

    # ---- REST ----

    def req(self, method, path, body=None, params=None, missing_ok=False):
        q = {"vdom": self.vdom}
        q.update(params or {})
        r = self.http.request(method, "/api/v2/" + path, params=q, json_body=body, raise_for_status=False)
        try:
            data = r.json() if r.body else {}
        except ValueError:
            data = {}
        if r.status == 404 and missing_ok:
            return None
        if r.status < 400 and not (isinstance(data, dict) and data.get("status") == "error"):
            return data if isinstance(data, dict) else {"results": data}
        code = data.get("error") if isinstance(data, dict) else None
        msg = f"{method} /api/v2/{path}: HTTP {r.status}" + (f", FortiOS error {code}" if code is not None else "")
        if r.status in (401, 403):
            err = ActionError("auth", msg + " (check the API token, its admin profile and trusted hosts)")
        elif r.status == 429:
            err = ActionError("http_429", msg, retryable=True)
        elif r.status >= 500 and code is None:
            err = ActionError("http_5xx", msg, retryable=True)
        elif r.status == 404:
            err = ActionError("not_found", msg)
        else:
            err = ActionError("fortigate_error", msg + (": " + str(data.get("cli_error"))[:300] if isinstance(data, dict) and data.get("cli_error") else ""))
        err.status, err.fortios_code = r.status, code
        raise err

    def get_one(self, table, name):
        d = self.req("GET", f"cmdb/{table}/{_q(name)}", missing_ok=True)
        res = (d or {}).get("results") or []
        return res[0] if res else None

    def members(self, table, name):
        g = self.get_one(table, name)
        return None if g is None else [m.get("name") for m in g.get("member") or [] if m.get("name")]

    def add_member(self, table, group, member):
        try:
            self.req("POST", f"cmdb/{table}/{_q(group)}/member", body={"name": member})
        except ActionError as e:
            if getattr(e, "fortios_code", None) == -5:  # already a member (another run added it)
                return
            if getattr(e, "status", 0) not in (404, 405):
                raise
            # no member sub-table on this build: rewrite the list
            names = self.members(table, group) or []
            if member not in names:
                self.req("PUT", f"cmdb/{table}/{_q(group)}", body={"member": [{"name": n} for n in names + [member]]})

    def remove_member(self, table, group, member):
        try:
            self.req("DELETE", f"cmdb/{table}/{_q(group)}/member/{_q(member)}")
        except ActionError as e:
            if getattr(e, "status", 0) not in (404, 405):
                raise
            names = self.members(table, group) or []
            if member in names:
                self.req("PUT", f"cmdb/{table}/{_q(group)}", body={"member": [{"name": n} for n in names if n != member]})

    # ---- names ----

    def families(self):
        return [4, 6] if self.ipv6 else [4]

    def group_name(self, fam):
        return self.group + FAMILY[fam]["suffix"]

    def shard_name(self, fam, i):
        return f"{self.group_name(fam)}-{i:02d}"

    def placeholder(self, fam):
        # FortiOS groups cannot be empty: every shard keeps an address that matches nothing real
        if fam == 6:
            return self.prefix + "placeholder6", {"ip6": "::/128"}
        return self.prefix + "placeholder", {"subnet": "0.0.0.0 255.255.255.255"}

    def policy_name(self, direction):
        return f"{self.policy}-{direction}"

    def object_for(self, ind, reason):
        """(family table key, object name, create body) for an indicator."""
        fam = 6 if ind["family"] == 6 else 4
        name = ioclib.object_name(self.prefix, ind["value"], NAME_MAX)
        comment = (f"SOAR {_now()}" + (f" {reason}" if reason else ""))[:255]
        if ind["kind"] == "fqdn":
            body = {"name": name, "type": "fqdn", "fqdn": ind["value"]}
        elif fam == 6:
            body = {"name": name, "ip6": ind["value"] if "/" in ind["value"] else ind["value"] + "/128"}
        else:
            net = ipaddress.ip_network(ind["value"], strict=False)
            body = {"name": name, "subnet": f"{net.network_address} {net.netmask}"}
        body.update({"comment": comment, "color": 6})
        return fam, name, body

    # ---- state ----

    def shards(self, fam):
        """[(shard name, [members])] of a parent group, in order; None when the parent is missing."""
        t = FAMILY[fam]
        parent = self.members(t["grp"], self.group_name(fam))
        if parent is None:
            return None
        out = []
        for s in sorted(n for n in parent if n.startswith(self.group_name(fam) + "-")):
            out.append((s, self.members(t["grp"], s) or []))
        return out

    def find_policy(self, name):
        d = self.req("GET", "cmdb/firewall/policy", params={"filter": f"name=={name}"})
        res = [p for p in d.get("results") or [] if p.get("name") == name]
        return res[0] if res else None

    def policy_order(self):
        d = self.req("GET", "cmdb/firewall/policy", params={"format": "policyid|name"})
        return [p.get("policyid") for p in d.get("results") or []]

    def policy_body(self, direction):
        src_if, dst_if = (self.wan, self.lan) if direction == "In" else (self.lan, self.wan)
        b = {"name": self.policy_name(direction), "srcintf": [{"name": i} for i in src_if], "dstintf": [{"name": i} for i in dst_if],
             "action": "deny", "status": "enable", "schedule": "always", "service": [{"name": "ALL"}], "logtraffic": "all",
             "comments": "SOAR blocklist: managed by SOAR, keep the name"}
        for fam in self.families():
            t, g = FAMILY[fam], self.group_name(fam)
            b[t["src"]], b[t["dst"]] = ([{"name": g}], [{"name": "all"}]) if direction == "In" else ([{"name": "all"}], [{"name": g}])
        if direction == "In":
            b["match-vip"] = "enable"  # a deny policy skips port-forwarded (VIP) traffic without it
        return b

    def ensure(self, apply=True):
        """Create what is missing. Returns the names created (or missing, when apply is False)."""
        done = []
        for fam in self.families():
            t = FAMILY[fam]
            parent = self.group_name(fam)
            if self.get_one(t["grp"], parent) is not None:
                continue
            ph, ph_body = self.placeholder(fam)
            shard = self.shard_name(fam, 1)
            if not apply:
                done.append(f"address group {parent}")
                continue
            if self.get_one(t["addr"], ph) is None:
                self.req("POST", f"cmdb/{t['addr']}", body={"name": ph, "comment": "SOAR blocklist placeholder (matches nothing)", **ph_body})
            if self.get_one(t["grp"], shard) is None:
                self.req("POST", f"cmdb/{t['grp']}", body={"name": shard, "member": [{"name": ph}], "comment": "SOAR blocklist shard"})
            self.req("POST", f"cmdb/{t['grp']}", body={"name": parent, "member": [{"name": shard}],
                                                       "comment": "SOAR blocklist: managed by SOAR, keep the name"})
            done.append(f"address group {parent}")
        new_ids = []
        for direction in DIRECTIONS:
            name = self.policy_name(direction)
            if self.find_policy(name) is not None:
                continue
            done.append(f"policy {name}")
            if apply:
                d = self.req("POST", "cmdb/firewall/policy", body=self.policy_body(direction))
                if d.get("mkey") is not None:
                    new_ids.append(d["mkey"])
        if new_ids and self.position == "top":
            self.move_to_top(new_ids)
        return done

    def move_to_top(self, ids):
        order = self.policy_order()
        others = [p for p in order if p not in ids]
        if not others:
            return
        first = others[0]
        for pid in ids:  # -In then -Out, each just above the first other policy
            if pid in order and order.index(pid) > order.index(first):
                self.req("PUT", f"cmdb/firewall/policy/{pid}", params={"action": "move", "before": first})

    def add(self, fam, state, name):
        """Add an address object to the last shard of fam, starting a new shard when it is full."""
        t = FAMILY[fam]
        if state and len(state[-1][1]) < self.capacity:
            self.add_member(t["grp"], state[-1][0], name)
            state[-1][1].append(name)
            return
        ph, _ = self.placeholder(fam)
        shard = self.shard_name(fam, len(state) + 1)
        if self.get_one(t["grp"], shard) is None:
            self.req("POST", f"cmdb/{t['grp']}", body={"name": shard, "member": [{"name": ph}, {"name": name}], "comment": "SOAR blocklist shard"})
        else:
            self.add_member(t["grp"], shard, name)
        self.add_member(t["grp"], self.group_name(fam), shard)
        state.append((shard, [ph, name]))


# ---- actions ----

def connection_test(ctx):
    d = FortiGate(ctx).req("GET", "monitor/system/status")
    res = d.get("results") or {}
    return {"ok": True, "version": d.get("version"), "build": d.get("build"), "hostname": res.get("hostname"), "vdom": d.get("vdom")}


def status(ctx):
    fg = FortiGate(ctx)
    missing, groups, policies = [], {}, {}
    for fam in fg.families():
        shards = fg.shards(fam)
        name = fg.group_name(fam)
        if shards is None:
            missing.append(f"address group {name}")
            groups[name] = {"exists": False}
            continue
        ph, _ = fg.placeholder(fam)
        groups[name] = {"exists": True, "shards": [s for s, _ in shards],
                        "members": sum(len([m for m in ms if m != ph]) for _, ms in shards)}
    order = fg.policy_order()
    for direction in DIRECTIONS:
        name = fg.policy_name(direction)
        p = fg.find_policy(name)
        if p is None:
            missing.append(f"policy {name}")
            policies[name] = {"exists": False}
            continue
        pid = p.get("policyid")
        policies[name] = {"exists": True, "policyid": pid, "position": order.index(pid) + 1 if pid in order else None,
                          "status": p.get("status"), "action": p.get("action")}
    return {"ready": not missing, "missing": missing, "groups": groups, "policies": policies}


def setup(ctx):
    fg = FortiGate(ctx)
    if ctx.dry_run:
        missing = fg.ensure(apply=False)
        return {"dry_run": True, "would_create": missing, "ready": not missing}
    created = fg.ensure()
    return {"created": created, "ready": True, "changed": bool(created)}


def block(ctx):
    items, skipped = ioclib.parse(ctx.param("iocs", required=True), ctx.connection)
    fg = FortiGate(ctx)
    if not fg.ipv6:
        skipped += [{"value": i["value"], "reason": "IPv6 is off on this connection (ipv6: false)"} for i in items if i["family"] == 6]
        items = [i for i in items if i["family"] != 6]
    if ctx.dry_run:
        missing = fg.ensure(apply=False) if items else []
        return {"dry_run": True, "would_block": [i["value"] for i in items], "skipped": skipped, "would_create": missing}
    if not items:
        return {"added": [], "already": [], "skipped": skipped, "created": [], "changed": False}
    if ctx.param("ensure", True):
        created = fg.ensure()
    else:
        created = []
        missing = fg.ensure(apply=False)
        if missing:
            raise ActionError("not_ready", "missing on the FortiGate: " + ", ".join(missing) + " (run fortigate.blocklist.setup or pass ensure: true)")
    reason = ctx.param("reason", "") or (f"execution {ctx.execution_id}" if ctx.execution_id else "")
    state = {fam: fg.shards(fam) for fam in fg.families()}
    added, already = [], []
    for ind in items:
        fam, name, body = fg.object_for(ind, reason)
        t = FAMILY[fam]
        if any(name in ms for _, ms in state[fam]):
            already.append(ind["value"])
            continue
        if fg.get_one(t["addr"], name) is None:
            try:
                fg.req("POST", f"cmdb/{t['addr']}", body=body)
            except ActionError as e:
                if getattr(e, "fortios_code", None) != -5:  # -5: created meanwhile by another run
                    raise
        fg.add(fam, state[fam], name)
        added.append(ind["value"])
    return {"added": added, "already": already, "skipped": skipped, "created": created, "changed": bool(added or created)}


def unblock(ctx):
    # no guards here: an address blocked before never_block changed must still come off
    items, skipped = ioclib.parse(ctx.param("iocs", required=True), {"allow_private": True, "min_prefix_v4": 0, "min_prefix_v6": 0})
    fg = FortiGate(ctx)
    plan = [(fg.object_for(i, ""), i) for i in items if i["family"] != 6 or fg.ipv6]
    if ctx.dry_run:
        return {"dry_run": True, "would_unblock": [p[0][1] for p in plan], "skipped": skipped}
    state = {fam: fg.shards(fam) or [] for fam in fg.families()}
    removed, not_found, kept = [], [], []
    for (fam, name, _), ind in plan:
        t = FAMILY[fam]
        hits = [s for s, ms in state[fam] if name in ms]
        for s in hits:
            fg.remove_member(t["grp"], s, name)
        try:
            gone = fg.req("DELETE", f"cmdb/{t['addr']}/{_q(name)}", missing_ok=True) is not None
        except ActionError as e:
            if e.code != "fortigate_error":
                raise
            gone = False
            kept.append({"value": ind["value"], "reason": "address object is still used elsewhere; removed from the blocklist only"})
        (removed if hits or gone else not_found).append(ind["value"])
    out = {"removed": removed, "not_found": not_found, "skipped": skipped, "changed": bool(removed)}
    if kept:
        out["kept_objects"] = kept
    return out


def list_blocked(ctx):
    fg = FortiGate(ctx)
    limit = int(ctx.param("limit", 1000))
    out, total = [], 0
    for fam in fg.families():
        t = FAMILY[fam]
        ph, _ = fg.placeholder(fam)
        names = [m for _, ms in (fg.shards(fam) or []) for m in ms if m != ph]
        total += len(names)
        objs = fg.req("GET", f"cmdb/{t['addr']}", params={"filter": f"name=@{fg.prefix}"}).get("results") or []
        by_name = {o.get("name"): o for o in objs}
        for n in names:
            if len(out) >= limit:
                break
            o = by_name.get(n, {})
            value = o.get("fqdn") or o.get("ip6") or o.get("subnet") or ""
            out.append({"name": n, "value": value, "comment": o.get("comment", ""), "group": fg.group_name(fam)})
    return {"items": out, "total": total, "truncated": total > len(out)}
