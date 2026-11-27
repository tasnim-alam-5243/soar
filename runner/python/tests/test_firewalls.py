"""FortiGate and Check Point blocklist actions against fake FortiOS / Management API servers,
plus the shared IOC guards (soar_sdk.iocs).

FortiGate: an empty firewall gets placeholder addresses, shard and parent groups and the -In /
-Out deny policies moved above the existing policy; IOCs land in the shard, a full shard starts
the next one, repeats are reported as already blocked, unblock removes and deletes, and the
member list is rewritten when the build has no member sub-table.
Check Point: the group and both Drop rules are created in the same session as the IOC objects,
then published; nothing is published when every IOC was already there; an error discards the
session; install-policy waits for its task.
"""
import json
import os
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))  # soar_sdk
sys.path.insert(0, HERE)

from soar_sdk import ActionContext, ActionError, iocs  # noqa: E402
from test_integrations import ROOT, load  # noqa: E402

FGT = load(os.path.join(ROOT, "fortigate", "actions", "fortigate.py"))
CP = load(os.path.join(ROOT, "checkpoint", "actions", "checkpoint.py"))
CP.POLL_S = 0.01


def serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, "http://127.0.0.1:%d" % srv.server_address[1]


def ctx(base, params=None, dry_run=False, secrets=None, **cfg):
    req = {"action_id": "test.action", "params": params or {}, "connection": {"base_url": base, **cfg},
           "secrets": secrets if secrets is not None else {"api_key": "tok"}, "dry_run": dry_run,
           "execution_id": "exe_1", "node_id": "block", "limits": {"timeout_s": 30}}
    return ActionContext(req, log=lambda m: None)


# ---------------------------------------------------------------- IOC guards

def test_iocs_parse_guards():
    items, skipped = iocs.parse([
        "1.2.3.4", {"type": "ip", "value": "1.2.3.4"}, "10.0.0.5", "127.0.0.1", "5.6.7.0/24", "5.6.0.0/16",
        {"type": "domain", "value": "Evil.Example."}, {"type": "url", "value": "http://evil.example/x"},
        {"type": "hash", "value": "d41d8cd98f00b204e9800998ecf8427e"}, "2a00:1450:4001::1", "8.8.8.8", "mail.partner.example",
        {"type": "ip", "value": "not-an-ip"},
    ], {"never_block": ["8.8.8.0/24", "partner.example"]})
    assert [(i["kind"], i["value"]) for i in items] == [
        ("host", "1.2.3.4"), ("network", "5.6.7.0/24"), ("fqdn", "evil.example"), ("host", "2a00:1450:4001::1")]
    reasons = {s["value"]: s["reason"] for s in skipped}
    assert "private" in reasons["10.0.0.5"] and "private" in reasons["127.0.0.1"]
    assert "broader than /24" in reasons["5.6.0.0/16"]
    assert "type 'url'" in reasons["http://evil.example/x"] and "type 'hash'" in reasons["d41d8cd98f00b204e9800998ecf8427e"]
    assert reasons["8.8.8.8"] == "overlaps never_block" and reasons["mail.partner.example"] == "listed in never_block"
    assert "not a valid IP" in reasons["not-an-ip"]
    items, _ = iocs.parse(["10.0.0.5"], {"allow_private": True})
    assert items[0]["value"] == "10.0.0.5"


def test_iocs_guards_cover_carrier_space_embedded_ipv4_and_broad_networks():
    cfg = {"never_block": ["8.8.8.0/24", "::ffff:9.9.9.9", "mail.partner.example"], "min_prefix_v4": 1}
    items, skipped = iocs.parse([
        "100.64.0.1", "100.127.255.0/24",          # shared carrier space (CGNAT, RFC 6598)
        "128.0.0.0/1",                              # broad network whose first address is public but covers 192.168/16
        "::ffff:10.0.0.5", "::ffff:8.8.8.8",        # IPv4 written as IPv6
        "::ffff:1.2.3.4",                           # ... is blocked as the IPv4 address
        "9.9.9.9",                                  # never_block written as IPv6 still protects it
        "64:ff9b::808:808", "64:ff9b::a00:5",       # NAT64 of 8.8.8.8 (never_block) and 10.0.0.5 (private)
        "64:ff9b::/120",                            # network that embeds IPv4
        "2002:808:808::1",                          # 6to4
        "partner.example", "example",               # parent of a never_block name; not a domain
    ], cfg)
    assert [(i["kind"], i["value"]) for i in items] == [("host", "1.2.3.4")]
    reasons = {s["value"]: s["reason"] for s in skipped}
    for v in ("100.64.0.1", "100.127.255.0/24", "128.0.0.0/1", "::ffff:10.0.0.5", "64:ff9b::a00:5", "2002:808:808::1"):
        assert "CGNAT" in reasons[v], (v, reasons[v])
    for v in ("::ffff:8.8.8.8", "9.9.9.9", "64:ff9b::808:808"):
        assert reasons[v] == "overlaps never_block", (v, reasons[v])
    assert "embeds IPv4" in reasons["64:ff9b::/120"]
    assert reasons["partner.example"] == "would also cover never_block mail.partner.example"
    # allow_private still refuses never_block, through the embedded address too
    items, skipped = iocs.parse(["2002:808:808::1", "100.64.0.1"], {"allow_private": True, "never_block": ["8.8.8.8"]})
    assert [i["value"] for i in items] == ["100.64.0.1"] and skipped[0]["reason"] == "overlaps never_block"


def test_object_name_is_safe_and_bounded():
    assert iocs.object_name("SOAR-IOC-", "2a00:1450::1", 79) == "SOAR-IOC-2a00_1450__1"
    long = iocs.object_name("SOAR-IOC-", "a" * 70 + ".example", 79)
    assert len(long) == 79 and long.startswith("SOAR-IOC-aaa")


# ---------------------------------------------------------------- FortiGate

class FakeFortiGate(BaseHTTPRequestHandler):
    tables = {}
    order = []          # policy ids in sequence
    calls = []
    child_tables = True
    next_id = [100]

    @classmethod
    def reset(cls, child_tables=True):
        cls.tables = {"firewall/address": {}, "firewall/address6": {}, "firewall/addrgrp": {}, "firewall/addrgrp6": {}, "firewall/policy": {}}
        cls.tables["firewall/policy"][1] = {"policyid": 1, "name": "LAN-to-WAN", "action": "accept"}
        cls.order = [1]
        cls.calls = []
        cls.child_tables = child_tables
        cls.next_id = [100]

    def log_message(self, *_):
        pass

    def reply(self, status=200, results=None, **extra):
        body = {"http_status": status, "status": "success" if status < 400 else "error", "vdom": "root", **extra}
        if results is not None:
            body["results"] = results
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def route(self, method):
        u = urllib.parse.urlparse(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        body = None
        if self.headers.get("Content-Length"):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])) or b"null")
        FakeFortiGate.calls.append((method, u.path, q, body))
        if self.headers.get("Authorization") != "Bearer tok":
            return self.reply(401)
        assert q.get("vdom") == "root"
        parts = [urllib.parse.unquote(p) for p in u.path.split("/")[3:]]  # after /api/v2/
        if parts[:3] == ["monitor", "system", "status"]:
            return self.reply(results={"hostname": "fgt-lab"}, version="v7.6.1", build=3510)
        assert parts[0] == "cmdb"
        table = "/".join(parts[1:3])
        rows = FakeFortiGate.tables[table]
        rest = parts[3:]
        if table == "firewall/policy":
            return self.policy(method, rest, q, body)
        if not rest:
            if method == "GET":
                items = list(rows.values())
                f = q.get("filter", "")
                if f.startswith("name=@"):
                    items = [r for r in items if f[6:] in r["name"]]
                return self.reply(results=items)
            if method == "POST":
                if body["name"] in rows:
                    return self.reply(500, error=-5)
                if table.endswith("addrgrp") or table.endswith("addrgrp6"):
                    if not body.get("member"):
                        return self.reply(500, error=-651)
                rows[body["name"]] = dict(body)
                return self.reply(mkey=body["name"])
        name = rest[0]
        if name not in rows:
            return self.reply(404)
        if len(rest) == 1:
            if method == "GET":
                return self.reply(results=[rows[name]])
            if method == "PUT":
                if "member" in body and not body["member"]:
                    return self.reply(500, error=-651)
                rows[name].update(body)
                return self.reply(mkey=name)
            if method == "DELETE":
                used = any(name in [m["name"] for m in g.get("member", [])] for t in ("firewall/addrgrp", "firewall/addrgrp6")
                           for g in FakeFortiGate.tables[t].values())
                if used:
                    return self.reply(500, error=-23)
                del rows[name]
                return self.reply()
        if rest[1] == "member":
            if not FakeFortiGate.child_tables:
                return self.reply(404)
            members = rows[name].setdefault("member", [])
            if method == "POST":
                if any(m["name"] == body["name"] for m in members):
                    return self.reply(500, error=-5)
                members.append({"name": body["name"]})
                return self.reply()
            if method == "DELETE":
                if len(members) == 1:
                    return self.reply(500, error=-651)
                rows[name]["member"] = [m for m in members if m["name"] != rest[2]]
                return self.reply()
        return self.reply(400)

    def policy(self, method, rest, q, body):
        rows = FakeFortiGate.tables["firewall/policy"]
        if not rest and method == "GET":
            items = [rows[i] for i in FakeFortiGate.order]
            if q.get("filter", "").startswith("name=="):
                items = [r for r in items if r["name"] == q["filter"][6:]]
            return self.reply(results=items)
        if not rest and method == "POST":
            pid = FakeFortiGate.next_id[0]
            FakeFortiGate.next_id[0] += 1
            rows[pid] = {"policyid": pid, **body}
            FakeFortiGate.order.append(pid)
            return self.reply(mkey=pid)
        if method == "PUT" and q.get("action") == "move":
            pid, before = int(rest[0]), int(q["before"])
            FakeFortiGate.order.remove(pid)
            FakeFortiGate.order.insert(FakeFortiGate.order.index(before), pid)
            return self.reply()
        return self.reply(400)

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def do_PUT(self):
        self.route("PUT")

    def do_DELETE(self):
        self.route("DELETE")


@pytest.fixture()
def fgt():
    FakeFortiGate.reset()
    srv, base = serve(FakeFortiGate)
    yield base
    srv.shutdown()


def members(table, name):
    return [m["name"] for m in FakeFortiGate.tables[table][name]["member"]]


def test_fortigate_block_sets_up_and_adds(fgt):
    out = FGT.block(ctx(fgt, {"iocs": [{"type": "ip", "value": "1.2.3.4"}, "5.6.7.0/24", "evil.example", "2a00:1450::1",
                                       "192.168.1.10", "http://x.example/a"]}))
    assert out["added"] == ["1.2.3.4", "5.6.7.0/24", "evil.example", "2a00:1450::1"]
    assert {s["value"] for s in out["skipped"]} == {"192.168.1.10", "http://x.example/a"}
    assert out["changed"] and "policy SOAR-Blocklist-In" in out["created"] and "address group SOAR-Blocklist-v6" in out["created"]
    t = FakeFortiGate.tables
    assert members("firewall/addrgrp", "SOAR-Blocklist") == ["SOAR-Blocklist-01"]
    assert members("firewall/addrgrp", "SOAR-Blocklist-01") == ["SOAR-IOC-placeholder", "SOAR-IOC-1.2.3.4", "SOAR-IOC-5.6.7.0_24", "SOAR-IOC-evil.example"]
    assert members("firewall/addrgrp6", "SOAR-Blocklist-v6-01") == ["SOAR-IOC-placeholder6", "SOAR-IOC-2a00_1450__1"]
    assert t["firewall/address"]["SOAR-IOC-1.2.3.4"]["subnet"] == "1.2.3.4 255.255.255.255"
    assert t["firewall/address"]["SOAR-IOC-5.6.7.0_24"]["subnet"] == "5.6.7.0 255.255.255.0"
    assert t["firewall/address"]["SOAR-IOC-evil.example"]["type"] == "fqdn"
    assert t["firewall/address6"]["SOAR-IOC-2a00_1450__1"]["ip6"] == "2a00:1450::1/128"
    assert t["firewall/address"]["SOAR-IOC-1.2.3.4"]["comment"].endswith("execution exe_1")
    pin, pout = t["firewall/policy"][100], t["firewall/policy"][101]
    assert pin["name"] == "SOAR-Blocklist-In" and pin["action"] == "deny" and pin["match-vip"] == "enable"
    assert pin["srcaddr"] == [{"name": "SOAR-Blocklist"}] and pin["dstaddr"] == [{"name": "all"}]
    assert pin["srcaddr6"] == [{"name": "SOAR-Blocklist-v6"}]
    assert pout["dstaddr"] == [{"name": "SOAR-Blocklist"}] and pout["srcaddr"] == [{"name": "all"}] and "match-vip" not in pout
    assert FakeFortiGate.order == [100, 101, 1]  # above the existing allow policy

    # second run: everything exists, only the new IOC is added; nothing is re-created
    n_policies = len(t["firewall/policy"])
    out = FGT.block(ctx(fgt, {"iocs": ["1.2.3.4", "9.9.9.9"]}))
    assert out == {"added": ["9.9.9.9"], "already": ["1.2.3.4"], "skipped": [], "created": [], "changed": True}
    assert len(t["firewall/policy"]) == n_policies

    st = FGT.status(ctx(fgt))
    assert st["ready"] and st["groups"]["SOAR-Blocklist"]["members"] == 4
    assert st["policies"]["SOAR-Blocklist-In"]["position"] == 1

    listed = FGT.list_blocked(ctx(fgt))
    assert {i["name"] for i in listed["items"]} >= {"SOAR-IOC-9.9.9.9", "SOAR-IOC-2a00_1450__1"} and listed["total"] == 5

    out = FGT.unblock(ctx(fgt, {"iocs": ["1.2.3.4", "4.4.4.4"]}))
    assert out["removed"] == ["1.2.3.4"] and out["not_found"] == ["4.4.4.4"]
    assert "SOAR-IOC-1.2.3.4" not in members("firewall/addrgrp", "SOAR-Blocklist-01")
    assert "SOAR-IOC-1.2.3.4" not in t["firewall/address"]


def test_fortigate_full_shard_starts_the_next(fgt):
    c = dict(group_capacity=10, ipv6=False)
    FGT.block(ctx(fgt, {"iocs": [f"1.1.1.{i}" for i in range(1, 10)]}, **c))  # placeholder + 9 = full
    assert len(members("firewall/addrgrp", "SOAR-Blocklist-01")) == 10
    out = FGT.block(ctx(fgt, {"iocs": ["1.1.1.10", "1.1.1.11"]}, **c))
    assert out["added"] == ["1.1.1.10", "1.1.1.11"]
    assert members("firewall/addrgrp", "SOAR-Blocklist") == ["SOAR-Blocklist-01", "SOAR-Blocklist-02"]
    assert members("firewall/addrgrp", "SOAR-Blocklist-02") == ["SOAR-IOC-placeholder", "SOAR-IOC-1.1.1.10", "SOAR-IOC-1.1.1.11"]
    assert "firewall/addrgrp6" not in {c[1].split("/api/v2/cmdb/")[-1].rsplit("/", 1)[0] for c in FakeFortiGate.calls if c[0] == "POST"}
    assert FGT.status(ctx(fgt, **c))["groups"]["SOAR-Blocklist"]["members"] == 11


def test_fortigate_without_member_subtable_rewrites_the_list(fgt):
    FakeFortiGate.child_tables = False
    FGT.block(ctx(fgt, {"iocs": ["1.2.3.4", "2.2.2.2"]}, ipv6=False))
    assert members("firewall/addrgrp", "SOAR-Blocklist-01") == ["SOAR-IOC-placeholder", "SOAR-IOC-1.2.3.4", "SOAR-IOC-2.2.2.2"]
    FGT.unblock(ctx(fgt, {"iocs": ["1.2.3.4"]}, ipv6=False))
    assert members("firewall/addrgrp", "SOAR-Blocklist-01") == ["SOAR-IOC-placeholder", "SOAR-IOC-2.2.2.2"]


def test_fortigate_not_ready_and_dry_run_write_nothing(fgt):
    with pytest.raises(ActionError) as e:
        FGT.block(ctx(fgt, {"iocs": ["1.2.3.4"], "ensure": False}))
    assert e.value.code == "not_ready" and "SOAR-Blocklist-In" in e.value.message
    out = FGT.block(ctx(fgt, {"iocs": ["1.2.3.4"]}, dry_run=True))
    assert out["would_block"] == ["1.2.3.4"] and "policy SOAR-Blocklist-Out" in out["would_create"]
    out = FGT.setup(ctx(fgt, dry_run=True))
    assert not out["ready"]
    assert all(c[0] == "GET" for c in FakeFortiGate.calls)
    assert FGT.connection_test(ctx(fgt))["version"] == "v7.6.1"


def test_fortigate_bad_token_is_an_auth_error(fgt):
    with pytest.raises(ActionError) as e:
        FGT.connection_test(ctx(fgt, secrets={"api_key": "wrong"}))
    assert e.value.code == "auth" and not e.value.retryable


# ---------------------------------------------------------------- Check Point

class FakeCheckPoint(BaseHTTPRequestHandler):
    objects = {}
    rules = {}
    calls = []
    sessions = {}
    fail = {}

    @classmethod
    def reset(cls):
        cls.objects, cls.rules, cls.calls, cls.sessions, cls.fail = {}, {}, [], {}, {}

    def log_message(self, *_):
        pass

    def reply(self, data, status=200):
        raw = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    @staticmethod
    def full(o):  # what show-group details-level full returns per member
        if o["type"] == "host":
            return {**o, "ipv4-address": o["ip-address"]}
        if o["type"] == "network":
            return {**o, "subnet4": o["subnet"], "mask-length4": o["mask-length"]}
        return o

    def missing(self, what):
        self.reply({"code": "generic_err_object_not_found", "message": f"Requested object [{what}] not found"}, 404)

    def do_POST(self):
        cmd = self.path.rsplit("/", 1)[-1]
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        sid = self.headers.get("X-chkp-sid")
        FakeCheckPoint.calls.append((cmd, body, sid))
        if cmd in FakeCheckPoint.fail:
            return self.reply(*FakeCheckPoint.fail[cmd])
        if cmd == "login":
            if body.get("api-key") != "tok" and (body.get("user"), body.get("password")) != ("soar", "pw"):
                return self.reply({"code": "err_login_failed", "message": "Authentication to server failed."}, 400)
            sid = "sid%d" % (len(FakeCheckPoint.sessions) + 1)
            FakeCheckPoint.sessions[sid] = {"read_only": body.get("read-only", False), "open": True}
            return self.reply({"sid": sid, "api-server-version": "2.0"})
        if sid not in FakeCheckPoint.sessions or not FakeCheckPoint.sessions[sid]["open"]:
            return self.reply({"code": "generic_err_wrong_session_id", "message": "Wrong session id"}, 401)
        write = cmd.split("-")[0] in ("add", "set", "delete", "publish", "install")
        if write and FakeCheckPoint.sessions[sid]["read_only"]:
            return self.reply({"code": "generic_err_command_not_allowed", "message": "read-only session"}, 403)
        if cmd == "logout":
            FakeCheckPoint.sessions[sid]["open"] = False
            return self.reply({"message": "OK"})
        if cmd in ("discard", "show-api-versions"):
            return self.reply({"message": "OK", "current-version": "2.0"})
        if cmd in ("publish", "install-policy"):
            return self.reply({"task-id": cmd + "-task"})
        if cmd == "show-task":
            n = sum(1 for c in FakeCheckPoint.calls if c[0] == "show-task" and c[1]["task-id"] == body["task-id"])
            return self.reply({"tasks": [{"task-id": body["task-id"], "status": "succeeded" if n >= 2 else "in progress"}]})
        if cmd == "show-access-rule":
            r = FakeCheckPoint.rules.get((body["layer"], body["name"]))
            return self.reply(r) if r else self.missing(body["name"])
        if cmd == "add-access-rule":
            FakeCheckPoint.rules[(body["layer"], body["name"])] = {"uid": "r-" + body["name"], "enabled": True, "action": {"name": body["action"]}, **body}
            return self.reply({"uid": "r-" + body["name"]})
        kind = cmd.split("-", 1)[1]
        name = body.get("name")
        if cmd.startswith("show-"):
            o = FakeCheckPoint.objects.get(name)
            if not o or o["type"] != kind:
                return self.missing(name)
            if kind == "group" and body.get("details-level") == "full":
                return self.reply({**o, "members": [self.full(FakeCheckPoint.objects[m]) for m in o["members"]]})
            if kind == "group":
                return self.reply({**o, "members": [{"name": m} for m in o["members"]]})
            return self.reply(o)
        if cmd.startswith("add-"):
            if name in FakeCheckPoint.objects:
                return self.reply({"code": "err_validation_failed", "message": "Validation failed",
                                   "errors": [{"message": f"More than one object named '{name}' exists."}]}, 400)
            FakeCheckPoint.objects[name] = {"type": kind, "members": [], **body}
            return self.reply({"uid": "u-" + name, "name": name})
        if cmd == "set-group":
            g = FakeCheckPoint.objects[name]
            g["members"] = [m for m in g["members"] if m not in body["members"].get("remove", [])] + body["members"].get("add", [])
            return self.reply(g)
        if cmd.startswith("delete-"):
            if any(name in o.get("members", []) for o in FakeCheckPoint.objects.values()):
                return self.reply({"code": "err_validation_failed", "message": "Object is used"}, 400)
            del FakeCheckPoint.objects[name]
            return self.reply({"message": "OK"})
        return self.reply({"code": "generic_err_command_not_found", "message": cmd}, 404)


@pytest.fixture()
def cp():
    FakeCheckPoint.reset()
    srv, base = serve(FakeCheckPoint)
    yield base
    srv.shutdown()


def cmds():
    return [c[0] for c in FakeCheckPoint.calls]


def test_checkpoint_block_sets_up_publishes_then_install(cp):
    out = CP.block(ctx(cp, {"iocs": [{"type": "ip", "value": "1.2.3.4"}, "5.6.7.0/24", {"type": "domain", "value": "evil.example"}, "10.1.1.1"]}))
    assert out["added"] == ["1.2.3.4", "5.6.7.0/24", "evil.example"] and out["published"] and out["changed"]
    assert out["skipped"][0]["value"] == "10.1.1.1"
    assert out["created"] == ["group SOAR-Blocklist", "rule SOAR-Blocklist-In in layer Network", "rule SOAR-Blocklist-Out in layer Network"]
    o, r = FakeCheckPoint.objects, FakeCheckPoint.rules
    assert o["SOAR-Blocklist"]["members"] == ["SOAR-IOC-1.2.3.4", "SOAR-IOC-5.6.7.0_24", ".evil.example"]
    assert o["SOAR-IOC-1.2.3.4"]["ip-address"] == "1.2.3.4" and o["SOAR-IOC-1.2.3.4"]["ignore-warnings"] is True
    assert (o["SOAR-IOC-5.6.7.0_24"]["subnet"], o["SOAR-IOC-5.6.7.0_24"]["mask-length"]) == ("5.6.7.0", 24)
    assert o[".evil.example"]["type"] == "dns-domain" and o[".evil.example"]["is-sub-domain"] is False
    rin, rout = r[("Network", "SOAR-Blocklist-In")], r[("Network", "SOAR-Blocklist-Out")]
    assert (rin["source"], rin["destination"], rin["action"], rin["position"]) == ("SOAR-Blocklist", "Any", "Drop", "top")
    assert (rout["source"], rout["destination"]) == ("Any", "SOAR-Blocklist")
    seq = cmds()
    assert seq[0] == "login" and seq[-1] == "logout" and "publish" in seq and "discard" not in seq
    assert seq.index("set-group") < seq.index("publish")
    login = FakeCheckPoint.calls[0][1]
    assert login["api-key"] == "tok" and "read-only" not in login and login["session-description"].startswith("SOAR execution exe_1")

    FakeCheckPoint.calls.clear()
    out = CP.install(ctx(cp, policy_package="Corp", install_targets=["gw1", "gw2"]))
    assert out["installed"] and out["targets"] == ["gw1", "gw2"]
    inst = [c for c in FakeCheckPoint.calls if c[0] == "install-policy"][0][1]
    assert inst == {"policy-package": "Corp", "access": True, "threat-prevention": False, "targets": ["gw1", "gw2"]}
    assert cmds().count("show-task") == 2 and cmds()[-1] == "logout"

    # everything already there: no publish, so the workflow skips the install
    FakeCheckPoint.calls.clear()
    out = CP.block(ctx(cp, {"iocs": ["1.2.3.4"]}))
    assert out == {"added": [], "already": ["1.2.3.4"], "skipped": [], "created": [], "published": False, "changed": False}
    assert "publish" not in cmds() and not any(c.startswith("add-") for c in cmds())

    st = CP.status(ctx(cp))
    assert st["ready"] and st["group"]["members"] == 3 and st["rules"]["SOAR-Blocklist-In"]["action"] == "Drop"
    assert FakeCheckPoint.sessions[FakeCheckPoint.calls[-1][2]]["read_only"] is True

    listed = CP.list_blocked(ctx(cp))
    assert [i["value"] for i in listed["items"]] == ["1.2.3.4", "5.6.7.0/24", "evil.example"] and listed["total"] == 3

    out = CP.unblock(ctx(cp, {"iocs": ["1.2.3.4", "evil.example", "4.4.4.4"]}))
    assert out["removed"] == ["1.2.3.4", "evil.example"] and out["not_found"] == ["4.4.4.4"] and out["published"]
    assert o["SOAR-Blocklist"]["members"] == ["SOAR-IOC-5.6.7.0_24"]
    assert "SOAR-IOC-1.2.3.4" not in o and ".evil.example" not in o


def test_checkpoint_existing_setup_only_adds_iocs(cp):
    CP.setup(ctx(cp))
    FakeCheckPoint.calls.clear()
    out = CP.block(ctx(cp, {"iocs": ["9.9.9.9"]}))
    assert out["created"] == [] and out["added"] == ["9.9.9.9"]
    assert "add-group" not in cmds() and "add-access-rule" not in cmds()


def test_checkpoint_error_discards_the_session(cp):
    FakeCheckPoint.fail["add-host"] = ({"code": "generic_err_invalid_parameter", "message": "Invalid parameter"}, 400)
    with pytest.raises(ActionError) as e:
        CP.block(ctx(cp, {"iocs": ["1.2.3.4"]}))
    assert e.value.code == "checkpoint_error"
    seq = cmds()
    assert "publish" not in seq and seq[-2:] == ["discard", "logout"]


def test_checkpoint_lock_is_retryable(cp):
    FakeCheckPoint.fail["add-group"] = ({"code": "err_validation_failed", "message": "Object is locked by another session"}, 409)
    with pytest.raises(ActionError) as e:
        CP.setup(ctx(cp))
    assert e.value.code == "locked" and e.value.retryable


def test_checkpoint_password_login_and_bad_credentials(cp):
    out = CP.connection_test(ctx(cp, secrets={"password": "pw"}, username="soar", domain="Global"))
    assert out == {"ok": True, "api_server_version": "2.0", "current_version": "2.0"}
    login = FakeCheckPoint.calls[0][1]
    assert (login["user"], login["domain"], login["read-only"]) == ("soar", "Global", True)
    with pytest.raises(ActionError) as e:
        CP.connection_test(ctx(cp, secrets={"api_key": "nope"}))
    assert e.value.code == "auth"


def test_checkpoint_dry_run_uses_a_read_only_session(cp):
    out = CP.block(ctx(cp, {"iocs": ["1.2.3.4"]}, dry_run=True))
    assert out["would_block"] == ["SOAR-IOC-1.2.3.4"] and len(out["would_create"]) == 3
    assert FakeCheckPoint.objects == {} and FakeCheckPoint.calls[0][1]["read-only"] is True
