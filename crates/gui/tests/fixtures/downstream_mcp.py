#!/usr/bin/python3
"""Local modern MCP fixture. No third-party modules or external network."""
import base64
import hashlib
import http.server
import json
import urllib.parse
import os
import pathlib
import sys
import threading
import time

state_path = pathlib.Path(sys.argv[2])


def state():
    return json.loads(state_path.read_text())


def reply(request):
    if state().get("require_env"):
        assert os.environ.get("FIXTURE_SECRET") == "fixture-secret-value"
    method = request.get("method")
    if method == "server/discover":
        result = {"resultType": "complete", "supportedVersions": ["2026-07-28"],
                  "capabilities": {"tools": {"listChanged": True}}, "ttlMs": 0,
                  "cacheScope": "private", "_meta": {
                      "io.modelcontextprotocol/serverInfo": {"name": "local-fixture", "version": "1"}}}
    elif method == "tools/list":
        result = {"tools": state()["tools"]}
    elif method == "tools/call":
        result = {"content": [{"type": "text", "text": "called:" + request["params"]["name"]}], "isError": False}
    elif method == "ping":
        result = {}
    else:
        return {"jsonrpc": "2.0", "id": request.get("id"), "error": {"code": -32601, "message": "not implemented"}}
    return {"jsonrpc": "2.0", "id": request["id"], "result": result}


                                                                      
oauth = {"challenge": None, "redirect_uri": None, "access": None, "refresh": None, "issued": 0}
OAUTH_CLIENT = "brossh-fixture"


def log_grant(entry):
    path = state_path.with_suffix(".grants")
    grants = json.loads(path.read_text()) if path.exists() else []
    grants.append(entry)
    path.write_text(json.dumps(grants))


def issue():
    oauth["issued"] += 1
    oauth["access"] = f"fixture-access-{oauth['issued']}"
    oauth["refresh"] = f"fixture-refresh-{oauth['issued']}"
    return {"access_token": oauth["access"], "token_type": "Bearer",
            "expires_in": state().get("expires_in", 3600), "refresh_token": oauth["refresh"]}


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def base(self):
        return f"http://127.0.0.1:{self.server.server_port}"

    def send_json(self, status, body, headers=()):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        query = dict(urllib.parse.parse_qsl(url.query))
        base = self.base()
        if url.path == "/.well-known/oauth-protected-resource/mcp":
            return self.send_json(200, {"resource": base + "/mcp", "authorization_servers": [base + "/as"],
                                        "scopes_supported": ["fixture.read"]})
        if url.path == "/.well-known/oauth-authorization-server/as":
            return self.send_json(200, {"issuer": base + "/as", "authorization_endpoint": base + "/as/authorize",
                                        "token_endpoint": base + "/as/token",
                                        "code_challenge_methods_supported": ["S256"]})
        if url.path == "/as/authorize":
            if (query.get("response_type") != "code" or query.get("code_challenge_method") != "S256"
                    or query.get("client_id") != OAUTH_CLIENT or query.get("resource") != base + "/mcp"
                    or not query.get("code_challenge") or not query.get("state")):
                return self.send_json(400, {"error": "invalid_request"})
            oauth["challenge"] = query["code_challenge"]
            oauth["redirect_uri"] = query["redirect_uri"]
            returned = "forged" if state().get("forge_state") else query["state"]
            location = query["redirect_uri"] + "?" + urllib.parse.urlencode(
                {"code": "fixture-code", "state": returned, "iss": base + "/as"})
            self.send_response(302)
            self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
                                                                        
        state_path.with_suffix(".get").write_text("unexpected GET")
        self.send_error(405)

    def token(self, form):
        grant = form.get("grant_type")
        log_grant({"grant_type": grant, "resource": form.get("resource"), "client_id": form.get("client_id")})
        if form.get("client_id") != OAUTH_CLIENT or form.get("resource") != self.base() + "/mcp":
            return self.send_json(400, {"error": "invalid_target"})
        if grant == "authorization_code":
            verifier = form.get("code_verifier", "")
            derived = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
            if (form.get("code") != "fixture-code" or derived != oauth["challenge"]
                    or form.get("redirect_uri") != oauth["redirect_uri"]):
                return self.send_json(400, {"error": "invalid_grant"})
            return self.send_json(200, issue())
        if grant == "refresh_token":
            if state().get("refresh_fails") or form.get("refresh_token") != oauth["refresh"]:
                return self.send_json(400, {"error": "invalid_grant"})
            return self.send_json(200, issue())
        return self.send_json(400, {"error": "unsupported_grant_type"})

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if urllib.parse.urlsplit(self.path).path == "/as/token":
            return self.token(dict(urllib.parse.parse_qsl(body.decode())))
        request = json.loads(body)
        current = state()
        if current.get("require_bearer"):
            assert self.headers.get("Authorization") == "Bearer fixture-secret-value"
        assert "application/json" in self.headers.get("Accept", "")
        assert "text/event-stream" in self.headers.get("Accept", "")
        assert self.headers.get("Origin") == f"http://127.0.0.1:{self.server.server_port}"
        assert "Mcp-Session-Id" not in self.headers
        if current.get("oauth") and (oauth["access"] is None
                                     or self.headers.get("Authorization") != "Bearer " + oauth["access"]):
            challenge = f'Bearer resource_metadata="{self.base()}/.well-known/oauth-protected-resource/mcp", scope="fixture.read"'
            return self.send_json(401, {"error": "invalid_token"}, [("WWW-Authenticate", challenge)])
        if current.get("reject_origin"):
            self.send_response(403)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        response = json.dumps(reply(request)).encode()
        sse = current.get("sse", False)
        if sse:
            response = b"event: message\ndata: " + response + b"\n\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream" if sse else "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)


if sys.argv[1] == "http":
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    print(server.server_port, flush=True)
    server.serve_forever()
else:
    write_lock = threading.Lock()
    listen_id = None

    def emit(response):
        with write_lock:
            print(json.dumps(response), flush=True)

                                                                     
    def watch():
        previous = state_path.read_bytes()
        while True:
            time.sleep(0.03)
            current = state_path.read_bytes()
            if current != previous:
                previous = current
                params = {} if listen_id is None else {"_meta": {"io.modelcontextprotocol/subscriptionId": listen_id}}
                emit({"jsonrpc": "2.0", "method": "notifications/tools/list_changed", "params": params})

    threading.Thread(target=watch, daemon=True).start()
    for line in sys.stdin:
        request = json.loads(line)
        if request.get("method") == "subscriptions/listen":
            listen_id = request["id"]
            state_path.with_suffix(".listen").write_text("listening")
            emit({"jsonrpc": "2.0", "method": "notifications/subscriptions/acknowledged", "params": {
                "_meta": {"io.modelcontextprotocol/subscriptionId": listen_id},
                "notifications": request["params"]["notifications"]}})
            continue
        if "id" in request:
            emit(reply(request))
