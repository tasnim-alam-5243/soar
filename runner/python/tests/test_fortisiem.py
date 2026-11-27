"""FortiSIEM actions against a fake supervisor: Basic auth as <organization>/<user>, the API
token exchange (GET, 405, POST) and its refresh after a 401, incident list/get with parsed
addresses, triggering events, the event query flow (XML, progress, results), incident
updates (dry run writes nothing) and error mapping."""
import base64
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

from soar_sdk import ActionContext, ActionError  # noqa: E402
from test_integrations import ROOT, load  # noqa: E402

FSM = load(os.path.join(ROOT, "fortisiem", "actions", "fortisiem.py"))
FSM.POLL_S = 0.01

INCIDENT = {
    "incidentId": 7713, "incidentTitle": "Brute force from 203.0.113.140", "eventSeverity": 9, "incidentStatus": 0,
    "incidentSrc": "srcIpAddr:203.0.113.140,srcName:attacker,srcIpAddr:198.51.100.9,srcIpAddr:2001:db8::7,",
    "incidentTarget": "hostIpAddr:10.0.3.22, hostName:win-srv02,user:jdoe,",
    "incidentLastSeen": 1795759422000,
}
EVENTS = [
    {"id": "1", "eventType": "Win-Security-4625", "rawMessage": "failed logon from 203.0.113.140 to 10.0.3.22",
     "attributes": {"7": "203.0.113.140"}, "eventAttributes": [{"name": "srcIpAddr", "value": "203.0.113.140"},
                                                                {"name": "destIpAddr", "value": "10.0.3.22"}]},
    {"id": "2", "eventType": "Win-Security-4625", "srcIpAddr": "198.51.100.77", "rawMessage": "from 198.51.100.77"},
]
RESULTS_XML = """<?xml version="1.0"?><queryResult totalCount="2"><events>
<event id="9001" custId="1"><eventType>FortiGate-ips</eventType><attributes>
<attribute name="srcIpAddr">198.51.100.7</attribute><attribute name="eventSeverity">9</attribute></attributes></event>
<event id="9002" custId="1"><attributes><attribute name="srcIpAddr">198.51.100.7</attribute></attributes></event>
</events></queryResult>"""


class Fake:
    def __init__(self):
        self.requests = []
        self.tokens = 0
        self.revoke_first_token = False
        self.progress_calls = 0


def make_handler(fake):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, body=b"", ctype="application/json"):
            if isinstance(body, (dict, list)):
                body = json.dumps(body).encode()
            elif isinstance(body, str):
                body = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _handle(self):
            u = urllib.parse.urlparse(self.path)
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n).decode() if n else ""
            auth = self.headers.get("Authorization", "")
            fake.requests.append((self.command, u.path, urllib.parse.parse_qs(u.query), body, auth))
            if u.path == "/phoenix/rest/pub/security/oauth/token":
                if self.command == "GET":
                    return self._send(405)
                form = urllib.parse.parse_qs(body)
                if form.get("client_id") != ["cid"] or form.get("client_secret") != ["csec"] or form.get("grant_type") != ["client_credentials"]:
                    return self._send(401, {"error": "invalid_client"})
                fake.tokens += 1
                return self._send(200, {"access_token": f"tok{fake.tokens}", "token_type": "Bearer", "expires_in": 3600})
            ok = auth in ("Basic " + base64.b64encode(b"super/admin:pw").decode(),
                          "Basic " + base64.b64encode(b"org1/analyst:pw").decode(), "Bearer static", "Bearer tok2") \
                or (auth == "Bearer tok1" and not fake.revoke_first_token)
            if not ok:
                return self._send(401, {"error": "unauthorized"})
            if u.path == "/phoenix/rest/pub/incident" and self.command == "POST":
                req = json.loads(body)
                ids = (req.get("filters") or {}).get("incidentId")
                if ids and 7713 not in ids:
                    return self._send(200, {"total": 0, "data": []})
                return self._send(200, {"total": 1, "start": 0, "size": 1, "data": [INCIDENT]})
            if u.path == "/phoenix/rest/pub/incident/triggeringEvents":
                return self._send(200, EVENTS)
            if u.path.startswith("/phoenix/rest/pub/incident/update/"):
                return self._send(200, {"status": "ok"})
            if u.path == "/phoenix/rest/query/eventQuery":
                return self._send(200, "4711,1795760000000", "text/plain")
            if u.path == "/phoenix/rest/query/progress/4711,1795760000000":
                fake.progress_calls += 1
                return self._send(200, "50" if fake.progress_calls == 1 else "100", "text/plain")
            if u.path == "/phoenix/rest/query/events/4711,1795760000000/0/50":
                return self._send(200, RESULTS_XML, "text/xml")
            return self._send(404, {"error": "not found"})

        do_GET = do_POST = _handle

    return H


@pytest.fixture
def fake():
    f = Fake()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(f))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    f.base = "http://127.0.0.1:%d" % srv.server_address[1]
    yield f
    srv.shutdown()


def ctx(base, params=None, secrets=None, dry_run=False, **cfg):
    req = {"action_id": "fortisiem.test", "params": params or {}, "connection": {"base_url": base, **cfg},
           "secrets": secrets if secrets is not None else {"username": "admin", "password": "pw"},
           "dry_run": dry_run, "limits": {"timeout_s": 30}}
    return ActionContext(req, log=lambda m: None)


def test_basic_auth_uses_organization_and_lists_incidents(fake):
    out = FSM.incident_list(ctx(fake.base, {"time_from": "2h", "size": 10}))
    method, path, _, body, auth = fake.requests[-1]
    assert (method, path) == ("POST", "/phoenix/rest/pub/incident")
    assert base64.b64decode(auth.split()[1]).decode() == "super/admin:pw"
    sent = json.loads(body)
    assert sent["filters"] == {"status": [0]} and sent["size"] == 10 and sent["descending"] is True
    assert sent["timeTo"] - sent["timeFrom"] == pytest.approx(2 * 3600_000, abs=5000)
    assert "incidentId" in sent["fields"] and sent["orderBy"] in sent["fields"]
    inc = out["incidents"][0]
    assert out["total"] == 1 and inc["source_ips"] == ["203.0.113.140", "198.51.100.9", "2001:db8::7"]
    assert inc["target_ips"] == ["10.0.3.22"] and inc["users"] == ["jdoe"] and inc["status"] == "active"
    # an explicit organization in the user name is kept
    FSM.connection_test(ctx(fake.base, secrets={"password": "pw"}, username="org1/analyst"))
    assert base64.b64decode(fake.requests[-1][4].split()[1]).decode() == "org1/analyst:pw"


def test_api_token_exchange_and_refresh(fake):
    fake.revoke_first_token = True
    c = ctx(fake.base, {"incident_id": "7713"}, secrets={"client_secret": "csec"}, client_id="cid")
    out = FSM.incident_get(c)
    assert out["incident"]["incidentId"] == 7713
    calls = [(m, p, a) for m, p, _, _, a in fake.requests]
    assert calls == [
        ("GET", "/phoenix/rest/pub/security/oauth/token", ""),     # documented GET ...
        ("POST", "/phoenix/rest/pub/security/oauth/token", ""),    # ... 405, so POST
        ("POST", "/phoenix/rest/pub/incident", "Bearer tok1"),     # revoked: 401
        ("GET", "/phoenix/rest/pub/security/oauth/token", ""),
        ("POST", "/phoenix/rest/pub/security/oauth/token", ""),
        ("POST", "/phoenix/rest/pub/incident", "Bearer tok2"),     # retried once with a new token
    ]
    with pytest.raises(ActionError) as e:
        FSM.connection_test(ctx(fake.base, secrets={"client_secret": "wrong"}, client_id="cid"))
    assert e.value.code == "auth"


def test_incident_get_with_events_and_events_action(fake):
    c = ctx(fake.base, {"incident_id": 7713, "include_events": True}, secrets={"api_key": "static"})
    out = FSM.incident_get(c)
    assert out["source_ips"] == ["203.0.113.140", "198.51.100.9", "2001:db8::7", "198.51.100.77"]
    assert "events_error" not in out
    assert out["event_source_ips"] == ["203.0.113.140", "198.51.100.77"]
    ev = FSM.incident_events(ctx(fake.base, {"incident_id": "7713", "size": 5}, secrets={"api_key": "static"}))
    assert ev["count"] == 2 and ev["destination_ips"] == ["10.0.3.22"]
    assert ev["ips_in_text"] == ["203.0.113.140", "10.0.3.22", "198.51.100.77"]
    q = fake.requests[-1][2]
    assert q == {"incidentId": ["7713"], "size": ["5"]}
    with pytest.raises(ActionError) as e:
        FSM.incident_get(ctx(fake.base, {"incident_id": 1}, secrets={"api_key": "static"}))
    assert e.value.code == "not_found"


def test_incident_get_survives_a_missing_triggering_events_endpoint(fake, monkeypatch):
    monkeypatch.setattr(FSM, "EVENTS_PATH", "/phoenix/rest/pub/incident/removed")
    out = FSM.incident_get(ctx(fake.base, {"incident_id": 7713, "include_events": True}, secrets={"api_key": "static"}))
    assert out["source_ips"] == ["203.0.113.140", "198.51.100.9", "2001:db8::7"] and "HTTP 404" in out["events_error"]
    with pytest.raises(ActionError) as e:
        FSM.incident_get(ctx(fake.base, {"incident_id": "7713; drop"}, secrets={"api_key": "static"}))
    assert e.value.code == "invalid_params"


def test_events_search_runs_the_query_flow(fake):
    out = FSM.events_search(ctx(fake.base, {"filter": "srcIpAddr = 198.51.100.7 AND eventSeverity >= 5", "time_from": "1h", "limit": 50},
                                secrets={"api_key": "static"}))
    submit = next(r for r in fake.requests if r[1] == "/phoenix/rest/query/eventQuery")
    assert "eventSeverity &gt;= 5" in submit[3] and "<custScope>all</custScope>" in submit[3]
    assert fake.progress_calls == 2
    assert out["count"] == 2 and out["total"] == 2 and out["source_ips"] == ["198.51.100.7"]
    assert out["events"][0] == {"eventType": "FortiGate-ips", "srcIpAddr": "198.51.100.7", "eventSeverity": "9", "id": "9001", "custId": "1"}


def test_parse_events_refuses_dtd():
    with pytest.raises(ActionError):
        FSM.parse_events('<!DOCTYPE x [<!ENTITY a "aaaa">]><queryResult><events/></queryResult>')


def test_incident_update_dry_run_and_live(fake):
    params = {"incident_id": 7713, "ticket_id": "SOAR-exe_1", "ticket_state": "Blocked on FortiGate", "user": "soar"}
    out = FSM.incident_update(ctx(fake.base, params, dry_run=True))
    assert out["dry_run"] is True and out["would_send"]["incidentExtTicketState"] == "Blocked on FortiGate"
    assert fake.requests == []
    out = FSM.incident_update(ctx(fake.base, params))
    method, path, _, body, _ = fake.requests[-1]
    assert (method, path) == ("POST", "/phoenix/rest/pub/incident/update/7713") and out["updated"] is True
    assert json.loads(body) == {"incidentExtTicketId": "SOAR-exe_1", "incidentExtTicketState": "Blocked on FortiGate", "incidentExtUser": "soar"}


def test_credentials_are_required_and_401_maps_to_auth(fake):
    with pytest.raises(ActionError) as e:
        FSM.FortiSIEM(ctx(fake.base, secrets={}))
    assert e.value.code == "missing_secret"
    with pytest.raises(ActionError) as e:
        FSM.connection_test(ctx(fake.base, secrets={"username": "admin", "password": "bad"}))
    assert e.value.code == "auth" and "super/admin" in e.value.message


def test_attr_pairs_and_times():
    assert FSM.attr_pairs("srcIpAddr:2001:db8::1,srcName:a b,,junk") == [("srcIpAddr", "2001:db8::1"), ("srcName", "a b")]
    assert FSM.to_ms(1795759422, 0) == 1795759422000 and FSM.to_ms("1795759422000", 0) == 1795759422000
    assert FSM.to_ms("2026-11-27T06:00:00Z", 0) == 1795759200000
    with pytest.raises(ActionError):
        FSM.to_ms("yesterday", 0)
