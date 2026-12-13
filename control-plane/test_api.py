#!/usr/bin/env python3
"""Actual HTTP service, SQLite, RSA JWT and SSE; deterministic agent Unix socket.
Use --approvals-only for the Phase 3 FR-304 HTTP review. Other arguments run a browser command.
On Linux pass ALD_TEST_ELF and ALD_TEST_ARTIFACT_TOOL to exercise real ELF upload.
"""
import base64
import hashlib
import hmac
import re
import http.server
import queue
import json
import os
from pathlib import Path
import socket
import socketserver
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
ADMIN, VIEWER, PEER = "alice", "bob", "casey"
APP = "orders"
FIELD = dict(application_id=APP, function="observe", variable="value",
             location=dict(kind="source_line", line=2))
TEXT = dict(FIELD, variable="label")
SOURCE = "fn observe(value: u64, label: &str) {\n    inspect(value);\n}\n"
CANARY = "ALD_SECRET_CANARY_d137f"


def token(directory, actor, *, alg="RS256", **claims):
    def encode(raw):
        return base64.urlsafe_b64encode(raw).rstrip(b"=")
    parts = [encode(json.dumps(x).encode()) for x in [
        {"alg": alg, "typ": "JWT"},
        dict({"iss": "fixture-idp", "aud": "ald-api", "sub": actor,
              "exp": int(time.time()) + 300}, **claims)]]
    payload = b".".join(parts)
    if alg == "none":
        return (payload + b".").decode()
    if alg == "HS256":
        return (payload + b"." + encode(hmac.digest(b"fixture-hmac-key",payload,"sha256"))).decode()
    sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", directory / "key.pem"],
                         input=payload, stdout=subprocess.PIPE, check=True).stdout
    return (payload + b"." + encode(sig)).decode()


class Agent(socketserver.StreamRequestHandler):
    def handle(self):
        message = json.loads(self.rfile.read(struct.unpack(">I", self.rfile.read(4))[0]))
        cmd = message["command"]
        op, a = cmd["operation"], cmd["arguments"]
        if op == self.server.paused_operation:
            self.server.operation_started.set()
            assert self.server.release_operation.wait(timeout=10)
        with self.server.lock:
            result = self.dispatch(op, a)
        reply = json.dumps({"version": 1, "response": {"status": "ok", "result": result}}).encode()
        self.wfile.write(struct.pack(">I", len(reply)) + reply)

    def dispatch(self, op, args):
        sessions = self.server.sessions
        if op == "register":
            return self.server.identity
        if op in ("resolve","inspect"):
            assert args["expected_target"]=={k:v for k,v in self.server.identity.items() if k!="application_id"}
            field = TEXT if args["variable"] == "label" else FIELD
            kind = "&str" if field == TEXT else "u64"
        if op == "resolve":
            return {"status": "available", "type": kind, "variable": field["variable"], "location": FIELD["location"], "pc": 12345}
        if op == "inspect":
            sid = len(sessions) + 1
            results = self.server.text_results if field == TEXT else [
                {"status":"read_failed"},{"status":"captured","value":18446744073709551615}]
            ev = [{"function":field["function"],"timestamp_ns":i,"result":r} for i,r in enumerate(results)]
            ev[-1]["thread_id"] = 53  # Previous agent event shape.
            sessions[sid] = (time.monotonic() + args.get("duration_seconds", 15),
                             dict(field, session_id=sid, build_id=self.server.identity["build_id"],
                                  policy_id="fixture-policy",approval_ref="CHG-1",type=kind, status="active", captured=1, dropped=1,
                                  events=ev, probe_detached=False, reason=None))
            return sessions[sid][1]
        expires, snapshot = sessions[args["session_id"]]
        if op == "cancel":
            snapshot.update(status="cancelled", reason="cancelled", probe_detached=True)
        elif time.monotonic() >= expires and not snapshot["probe_detached"]:
            snapshot.update(status="expired", reason="ttl", probe_detached=True)
        return snapshot


class Collector(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        assert self.path == "/v1/logs"
        self.server.received.put(self.rfile.read(int(self.headers["Content-Length"])))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args):
        pass


def assert_schema(value, schema, doc):
    """Check the advertised response types, required properties, bounds and enums."""
    if "$ref" in schema:
        referenced = doc
        for segment in schema["$ref"].split("/")[1:]:
            referenced = referenced[segment]
        schema = referenced
    if "oneOf" in schema:
        matches = 0
        for variant in schema["oneOf"]:
            try:
                assert_schema(value,variant,doc)
                matches += 1
            except AssertionError:
                pass
        assert matches == 1
        return
    if "const" in schema:
        assert value == schema["const"]
    expected = schema.get("type")
    if isinstance(value,dict) and schema.get("additionalProperties") is False:
        assert value.keys() <= schema["properties"].keys()
    if "maximum" in schema:
        assert value <= schema["maximum"]
    types = {str:"string",int:"integer",bool:"boolean",dict:"object",list:"array",type(None):"null"}
    assert expected is None or types[type(value)] in ([expected] if isinstance(expected,str) else expected), (value,schema)
    if "enum" in schema:
        assert value in schema["enum"]
    if "minimum" in schema:
        assert value >= schema["minimum"]
    if "pattern" in schema:
        assert re.fullmatch(schema["pattern"],value)
    for key in schema.get("required",[]):
        assert key in value, (key,value)
    for key,sub in schema.get("properties",{}).items():
        if key in value:
            assert_schema(value[key],sub,doc)
    if "items" in schema:
        for item in value:
            assert_schema(item,schema["items"],doc)


def run(tmp, *, approvals=False):
    collector=http.server.ThreadingHTTPServer(("127.0.0.1",0),Collector)
    collector.received=queue.Queue()
    threading.Thread(target=collector.serve_forever,daemon=True).start()
    key = tmp / "key.pem"
    subprocess.run(["openssl","genrsa","-out",key,"2048"], check=True, capture_output=True)
    subprocess.run(["openssl","rsa","-in",key,"-pubout","-out",tmp/"pub.pem"], check=True,capture_output=True)
    (tmp/"source.rs").write_text(SOURCE)
    trace = dict(request_id=5, span_id=1, operation="sql", phase="end",
                 elapsed_us=50000, http_status=None, query_fingerprint="pg_sleep_length_v1", execution={"thread_id":53})
    trace_bytes=(Path(os.environ["ALD_E2E_TRACE"]).read_bytes() if os.environ.get("ALD_E2E_TRACE")
                 else (json.dumps(trace)+"\n").encode())
    (tmp/"trace").write_bytes(trace_bytes)
    tool = os.environ.get("ALD_TEST_ARTIFACT_TOOL")
    elf = os.environ.get("ALD_TEST_ELF")
    if bool(elf) != bool(tool):
        raise ValueError("set both ALD_TEST_ELF and ALD_TEST_ARTIFACT_TOOL")
    artifact = json.loads(subprocess.check_output([tool,elf])) if elf else {"sha256":"a"*64,"build_id":"b1"}
    ident = dict(application_id=APP,pid=47,boot_id="boot-1",start_time_ticks=200,**artifact)
    agent = socketserver.ThreadingUnixStreamServer(str(tmp/"agent.sock"),Agent)
    agent.sessions, agent.identity, agent.lock = {}, ident, threading.Lock()
    agent.paused_operation = None
    agent.operation_started, agent.release_operation = threading.Event(), threading.Event()
    # Exercise the production sanitizer with actual private bytes and a public
    # positive control. The Unix-socket fixture transports its serialized results.
    agent.text_results = [json.loads(subprocess.check_output(
        ["cargo","run","--quiet","--locked","--manifest-path",str(ROOT/"control-plane/Cargo.toml"),
         "--example","fixture_sanitize"],input=value.encode())) for value in (CANARY,"ready")]
    assert agent.text_results == [{"status":"redacted"},{"status":"captured","value":"ready"}]
    threading.Thread(target=agent.serve_forever, daemon=True).start()
    app = dict(ident, approver="supervisor", fields=[FIELD,TEXT],source_revision="v1",
               source_sha256=hashlib.sha256(SOURCE.encode()).hexdigest(),
               source=str(tmp/"source.rs"),timeline=dict(path=str(tmp/"trace"),sha256=hashlib.sha256(trace_bytes).hexdigest(),started_at=int(time.time())))
    del app["application_id"]
    cfg = dict(issuer="fixture-idp", audience="ald-api", public_key=str(tmp/"pub.pem"),
               database=str(tmp/"db"), artifact_tool=tool or "/nonexistent", symbol_directory=str(tmp),
               applications={APP:app}, actors={a:dict(role=r,applications=[APP]) for a,r in
               [(ADMIN,"admin"),(VIEWER,"viewer"),(PEER,"operator")]}, dashboard=str(ROOT/"dashboard"))
    if approvals:
        app["approval_reviewer"] = ADMIN
    cfg["otlp_collector"]=f"127.0.0.1:{collector.server_port}"
    cfg["applications"]["stale"]=dict(app, fields=[],timeline=dict(app["timeline"],started_at=1))
    cfg["actors"][ADMIN]["applications"].append("stale")
    if elf:
        for name, patch in [("malformed",dict(sha256=hashlib.sha256(b"junk").hexdigest())),
                            ("wrongbuild",dict(build_id="abcd"))]:
            cfg["applications"][name]=dict(app, fields=[], **patch)
            cfg["actors"][ADMIN]["applications"].append(name)
    (tmp/"config").write_text(json.dumps(cfg))
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        port = sock.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    binary = Path(os.environ.get("ALD_CONTROL_BIN",ROOT/"control-plane/target/debug/ald-control-plane"))
    log = (tmp/"service.log").open("wb")
    proc = subprocess.Popen([binary,tmp/"config"],stdout=log,stderr=subprocess.STDOUT,env=dict(os.environ,ALD_SOCKET=str(tmp/"agent.sock"),
                           ALD_HTTP_LISTEN=f"127.0.0.1:{port}"))
    doc = None
    observed = set()
    def request(path, auth=None, method="GET", data=None, status=200, **headers):
        if auth: headers["Authorization"] = "Bearer "+auth
        if isinstance(data,dict):
            headers["Content-Type"]="application/json"
            data=json.dumps(data).encode()
        req=urllib.request.Request(base+"/api/v1"+path,headers=headers,data=data,method=method)
        try: response=urllib.request.urlopen(req,timeout=8)
        except urllib.error.HTTPError as e: response=e
        with response:
            raw=response.read()
            assert response.status in (status if isinstance(status, tuple) else (status,)), (path,response.status,status,raw[:300])
            media = response.headers.get_content_type()
            value = json.loads(raw) if media == "application/json" else raw.decode()
            if doc is not None:
                actual = path.split("?")[0]
                route = next(template for template in doc["paths"]
                             if re.fullmatch(re.sub(r"\{[^}]+\}", "[^/]+",template),actual))
                operation = doc["paths"][route][method.lower()]
                code = "200" if response.status == 200 else "default"
                schema = operation["responses"][code]["content"][media]["schema"]
                assert_schema(value,schema,doc)
                if code == "200":
                    if "requestBody" in operation:
                        body = operation["requestBody"]["content"]
                        if "application/json" in body:
                            assert_schema(json.loads(data),body["application/json"]["schema"],doc)
                        else:
                            assert "application/octet-stream" in body and isinstance(data,bytes)
                    observed.add((route,method.lower()))
            assert CANARY.encode() not in raw
            return value
    try:
        for _ in range(200):
            try:
                urllib.request.urlopen(base,timeout=.2).close()
                break
            except OSError:
                assert proc.poll() is None
                time.sleep(.025)
        admin,viewer,peer=[token(tmp,a) for a in (ADMIN,VIEWER,PEER)]
        doc=request("/openapi.json",admin)
        assert "condition" not in json.dumps(doc)
        for route in ("/sessions", "/probes/resolve"):
            request(route,peer,"POST",dict(FIELD,condition={"op":"==","value":1}),400)
        request("/openapi.json",admin)
        with urllib.request.urlopen(base) as dashboard:
            assert "frame-ancestors 'none'" in dashboard.headers["Content-Security-Policy"]
        for bad in (token(tmp,ADMIN,alg="none"),token(tmp,ADMIN,alg="HS256"),None,"invalid",token(tmp,ADMIN,exp=0),token(tmp,ADMIN,aud="wrong"),token(tmp,ADMIN,iss="wrong")):
            assert request("/me",bad,status=401)=={"error":"unauthorized"}
        request("/me",token(tmp,"unknown"),status=403)
        request("/sessions",viewer,"POST",FIELD,403)
        request("/audit",peer,status=403)
        request("/sessions",peer,"POST",dict(FIELD,expected_target=None),400)
        request("/symbols/orders",viewer,"POST",b"",403)
        request("/sessions",peer,"POST",dict(FIELD,variable=CANARY),403)
        request("/sessions",peer,"POST",FIELD,400)
        if elf:
            request("/symbols/orders",admin,"POST",b"junk",409)
            assert request("/symbols/malformed",admin,"POST",b"junk",400)=={"error":"malformed_elf"}
            assert request("/symbols/wrongbuild",admin,"POST",Path(elf).read_bytes(),409)=={"error":"build_mismatch"}
            request("/symbols/orders",admin,"POST",Path(elf).read_bytes())
        else:
            # macOS has no Linux seccomp. Seed only the registry row.
            with sqlite3.connect(tmp/"db") as db:
                db.execute("INSERT INTO symbols VALUES(?,?,?,?)",(APP,artifact["sha256"],artifact["build_id"],"v1"))
        assert "pc" not in request("/probes/resolve",viewer,"POST",FIELD)
        assert request("/probes/resolve",peer,"POST",FIELD)["pc"] == 12345
        if approvals:
            from concurrent.futures import ThreadPoolExecutor
            review = "/approvals/" + PEER
            request(review,admin,"POST",dict(FIELD,condition=None),400)
            request("/sessions",peer,"POST",FIELD,403)
            request("/approvals/" + ADMIN,admin,"POST",FIELD,403)
            request(review,viewer,"POST",FIELD,403)
            request(review,peer,"POST",FIELD,403)
            request("/approvals/" + VIEWER,admin,"POST",FIELD,403)
            # Expiration is independent of the requested session TTL.
            short = token(tmp, ADMIN, exp=int(time.time())+3)
            first = request(review,short,"POST",FIELD)
            while time.time() < first["expires_at"]:
                time.sleep(.05)
            request("/sessions",peer,"POST",FIELD,403)
            approved = request(review,admin,"POST",FIELD)
            assert approved["plan"]["target"] == ident
            assert approved["plan"]["role"] == "operator"
            canonical = json.dumps(approved["plan"], sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
            assert hashlib.sha256(canonical).hexdigest() == approved["sha256"]
            replacement = request(review,admin,"POST",TEXT)
            assert approved["sha256"] != replacement["sha256"]
            request("/sessions",peer,"POST",FIELD,403)
            assert request(review,admin,"POST",FIELD)["sha256"] == approved["sha256"]
            for change in (dict(max_events=2), dict(duration_seconds=1), dict(variable="other")):
                request("/sessions",peer,"POST",dict(FIELD,**change),403)
            assert not agent.sessions
            def attempt(_):
                reply = request("/sessions",peer,"POST",FIELD,status=(200,403))
                if "session_id" in reply:
                    return reply["session_id"]
                assert reply == {"error":"unauthorized"}
                return None
            with ThreadPoolExecutor(2) as pool:
                results = list(pool.map(attempt, range(2)))
            assert len(agent.sessions) == 1 and results.count(None) == 1
            request("/sessions",peer,"POST",FIELD,403)
            audit = request("/audit",admin)
            for action in ("approve","consume_approval","attach"):
                assert any(r["action"] == action and approved["sha256"] in r["details"].values() for r in audit), action
            # A pending target check must not delay revocation or issue an approval afterwards.
            request(review,admin,"POST",TEXT)
            agent.paused_operation = "register"
            with ThreadPoolExecutor(1) as pool:
                pending = pool.submit(request,review,admin,"POST",FIELD,403)
                try:
                    assert agent.operation_started.wait(2)
                    assert request("/actors/"+ADMIN,admin,"DELETE")["revoked"]
                finally:
                    agent.release_operation.set()
                assert pending.result() == {"error":"unauthorized"}
            request("/sessions",peer,"POST",TEXT,403)
            assert len(agent.sessions) == 1
            print("Phase 3 FR-304 HTTP: roles, plan digest, expiry, replacement, one concurrent attach, audit and reviewer revocation passed")
            return
        assert request("/source/orders",peer)["source"]==SOURCE
        (tmp/"source.rs").write_text(CANARY)
        assert request("/source/orders",peer,status=409)=={"error":"build_mismatch"}
        (tmp/"source.rs").write_text(SOURCE)
        rows=request("/timeline?application_id=orders&limit=1",peer)
        assert rows==[json.loads(trace_bytes.splitlines()[0])]
        request("/timeline?application_id=orders&thread_id=53",peer,status=400)
        assert request("/timeline?application_id=stale",admin,status=400)=={"error":"unavailable"}
        (tmp/"trace").write_text(json.dumps(dict(trace,query_fingerprint=CANARY))+"\n")
        assert request("/timeline?application_id=orders",peer,status=409)=={"error":"build_mismatch"}
        (tmp/"trace").write_bytes(trace_bytes)
        doc=request("/openapi.json",admin)
        assert doc["paths"]["/sessions/{id}/events"]["get"]["parameters"][1]["name"]=="Last-Event-ID"
        s=request("/sessions",peer,"POST",FIELD)
        assert s["events"][-1]["execution"] == {"thread_id":53} and "thread_id" not in s["events"][-1]
        path=f"/sessions/{s['session_id']}"
        assert {"http","sql","sync","future"}.issubset({r["probe"] for r in request("/probes",viewer)["probes"]})
        request("/me",viewer)
        request("/applications",viewer)
        request("/builds/orders",viewer)
        request("/sessions",peer)
        held=[]
        try:
            for _ in range(4):
                req=urllib.request.Request(base+"/api/v1"+path+"/events",headers={"Authorization":"Bearer "+peer})
                held.append(urllib.request.urlopen(req,timeout=5))
            request(path+"/events",peer,status=429)
            assert request(path,peer)["status"]=="active"
            request(path,peer,"DELETE")
        finally:
            for res in held: res.close()
        for suffix in ["","/events"]:
            request(path+suffix,admin,status=403)
        request(path,admin,"DELETE",status=403)
        request(path,peer,"DELETE")
        # Simulate a detached snapshot persisted before the event-shape update.
        with sqlite3.connect(tmp/"db") as db:
            db.execute("""UPDATE sessions SET snapshot=json_set(json_remove(snapshot,'$.events[1].execution'),'$.events[1].thread_id',53) WHERE id=?""",(s["session_id"],))
        event = request(path,peer)["events"][1]
        assert event["execution"] == {"thread_id":53} and "thread_id" not in event
        frames=request(path+"/events",peer,**{"Last-Event-ID":"1"})
        assert json.loads(frames.split("data: ",1)[1].splitlines()[0]) == event
        assert "id: 1\n" not in frames and "event: gap" in frames and "event: status" in frames
        exported=collector.received.get(timeout=5)
        records=json.loads(exported)["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
        assert [r["body"]["stringValue"] for r in records]==["read_failed","captured"]
        assert b"ready" not in exported and CANARY.encode() not in exported and b"18446744073709551615" not in exported
        text_session=request("/sessions",peer,"POST",TEXT)
        assert [e["result"] for e in text_session["events"]] == agent.text_results
        text_path=f"/sessions/{text_session['session_id']}"
        request(text_path,peer,"DELETE")
        frames=request(text_path+"/events",peer)
        assert '"redacted"' in frames and '"ready"' in frames
        exported=collector.received.get(timeout=5)
        records=json.loads(exported)["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
        assert [r["body"]["stringValue"] for r in records]==["redacted","captured"]
        assert b"ready" not in exported and CANARY.encode() not in exported
        rows=request("/audit?actor=casey&target=orders",admin)
        assert "ready" not in json.dumps(rows)
        assert {r["action"] for r in rows}=={"attach","stop"} and all(r["actor"]==PEER for r in rows)
        attach=next(r for r in rows if r["action"]=="attach")
        assert attach["details"]["policy_id"]=="fixture-policy" and attach["details"]["target"]["sha256"]==artifact["sha256"]
        # Browser runs with its own admin-owned sessions; revocation is tested on peer only.
        s=request("/sessions",peer,"POST",FIELD)
        # Retention must erase captured values without orphaning a live probe.
        with sqlite3.connect(tmp/"db") as db:
            db.execute("UPDATE sessions SET created=0 WHERE id=?",(s["session_id"],))
        assert request(f"/sessions/{s['session_id']}",peer)["events"]==[]
        # A stalled viewer resolve must not delay cancellation or revocation.
        # Subscribe to a retained, active session and consume its existing captures.
        active=request("/sessions",peer,"POST",FIELD)
        stream_req=urllib.request.Request(base+f"/api/v1/sessions/{active['session_id']}/events",
                                         headers={"Authorization":"Bearer "+peer})
        from concurrent.futures import ThreadPoolExecutor
        with urllib.request.urlopen(stream_req,timeout=4) as stream, ThreadPoolExecutor(1) as pool:
            for _ in active["events"]:
                while stream.readline().strip():
                    pass
            agent.paused_operation = "resolve"
            resolving=pool.submit(request,"/probes/resolve",viewer,"POST",FIELD)
            assert agent.operation_started.wait(2)
            try:
                result=request("/actors/casey",admin,"DELETE")
                assert stream.read() == b""
            finally:
                agent.release_operation.set()
            assert resolving.result()["status"] == "available"
        assert result=={"revoked":True,"detach_pending":0}
        with sqlite3.connect(tmp/"db") as db:
            db.execute("DELETE FROM audit WHERE action='denied' AND actor=?",(PEER,))
        request("/me",peer,status=403)
        request("/me",peer,status=403)
        assert sum(r["action"]=="denied" for r in request("/audit?actor="+PEER,admin))==1
        assert agent.sessions[s["session_id"]][1]["probe_detached"]
        with sqlite3.connect(tmp/"db") as db:
            db.executemany("INSERT INTO audit VALUES(unixepoch(),'foreign','other','attach','{}')",
                           [()] * 1001)
        page=request("/audit?limit=1",admin)
        assert len(page)==1
        next_page=request(f"/audit?limit=2&before={page[0]['id']}",admin)
        assert len(next_page)==2 and page[0]["id"]>next_page[0]["id"]>next_page[1]["id"]
        assert all(r["target"]!="other" for r in page+next_page)
        request("/audit?before=0",admin,status=400)
        with sqlite3.connect(tmp/"db") as db:
            raw_snapshots = list(db.execute("SELECT snapshot FROM sessions"))
            assert any("ready" in row for row, in raw_snapshots)
            assert all(CANARY not in row for row, in raw_snapshots)
            assert CANARY.encode() not in (tmp/"db").read_bytes()
            db.execute("UPDATE sessions SET created=0")
            db.execute("UPDATE audit SET at=0")
        for _ in range(25):
            if not request("/audit",admin): break
            time.sleep(.1)
        assert request("/audit",admin)==[]
        assert CANARY.encode() not in (tmp/"db").read_bytes()
        if len(sys.argv)>1:
            subprocess.run(sys.argv[1:],check=True,cwd=ROOT,env=dict(os.environ,ALD_E2E_URL=base,
                           ALD_E2E_ADMIN=admin,ALD_E2E_VIEWER=viewer))
        expected={(p,m) for p,methods in doc["paths"].items() for m in methods}
        expected.discard(("/approvals/{actor}","post"))  # exercised in the approval run
        if not elf:
            expected.discard(("/symbols/{application_id}","post"))
        assert expected <= observed, expected-observed
        print("HTTP, signed JWT RBAC, actor/app isolation, approved build binding, bounded SSE/replay, audit retention, revocation, OTLP and canary checks passed")
        print("Registry:", "real Linux sandbox accepted verified ELF and rejected malformed ELF, SHA and build ID mismatch" if elf else "preseeded test registry (Linux parser not exercised)")
    finally:
        proc.terminate();proc.wait(timeout=5)
        log.close()
        assert CANARY.encode() not in (tmp/"service.log").read_bytes()
        agent.shutdown();agent.server_close()
        collector.shutdown();collector.server_close()


if __name__=="__main__":
    if sys.argv[1:] != ["--approvals-only"]:
        with tempfile.TemporaryDirectory() as tmp:
            run(Path(tmp))
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp), approvals=True)
