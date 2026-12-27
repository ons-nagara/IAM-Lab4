import base64, html, json, secrets, threading, urllib.error, urllib.parse, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

OIDC = "http://keycloak.lab.local:8080/realms/lab-realm/protocol/openid-connect"
PORTALS = {9001: "engineering-portal", 9002: "finance-portal"}
SECRETS = json.load(open("secrets.json"))
SESSIONS = {}

def token(client, **data):
    data.update(client_id=client, client_secret=SECRETS[client])
    body = urllib.parse.urlencode(data).encode()
    with urllib.request.urlopen(OIDC + "/token", body) as r:
        return json.load(r)

def claims(jwt):
    part = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))

class Portal(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def send(self, code, body="", **headers):
        self.send_response(code)
        for k, v in headers.items():
            self.send_header(k.replace("_", "-"), v)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        port = self.server.server_port
        client = PORTALS[port]
        home = f"http://localhost:{port}/"
        url = urllib.parse.urlparse(self.path)
        query = dict(urllib.parse.parse_qsl(url.query))
        cookies = dict(c.strip().split("=", 1) for c in self.headers.get("Cookie", "").split(";") if "=" in c)
        sid = cookies.get(client, "")
        session = SESSIONS.get(sid)

        if url.path == "/callback":
            if not session or query.get("state") != session.get("state") or "code" not in query:
                return self.send(400, "Login failed: " + html.escape(query.get("error", "bad state")))
            SESSIONS[sid] = token(client, grant_type="authorization_code", code=query["code"], redirect_uri=home + "callback")
            return self.send(302, Location="/")

        if url.path == "/logout" and session:
            SESSIONS.pop(sid)
            hint = urllib.parse.urlencode({"id_token_hint": session.get("id_token", "")})
            return self.send(302, Location=OIDC + "/logout?" + hint)

        if url.path != "/":
            return self.send(404, "Not found")

        # Every page load refreshes the token: roles are current, revoked sessions are refused
        if session and "refresh_token" in session:
            try:
                SESSIONS[sid] = token(client, grant_type="refresh_token", refresh_token=session["refresh_token"])
                return self.page(client, claims(SESSIONS[sid]["access_token"]))
            except urllib.error.HTTPError:
                SESSIONS.pop(sid, None)

        sid, state = secrets.token_urlsafe(24), secrets.token_urlsafe(16)
        SESSIONS[sid] = {"state": state}
        login = urllib.parse.urlencode({"client_id": client, "response_type": "code", "scope": "openid",
                                        "redirect_uri": home + "callback", "state": state})
        self.send(302, Location=OIDC + "/auth?" + login, Set_Cookie=f"{client}={sid}; HttpOnly; Path=/")

    def page(self, client, c):
        ok = "access" in c.get("resource_access", {}).get(client, {}).get("roles", [])
        rows = {"User": c.get("name"), "Login": c.get("preferred_username"), "Department": c.get("department"),
                "Title": c.get("title"), "AD groups": ", ".join(c.get("groups", [])),
                "Realm roles": ", ".join(r for r in c.get("realm_access", {}).get("roles", []) if r.endswith("-user"))}
        table = "".join(f"<tr><th>{k}</th><td>{html.escape(str(v or '-'))}</td></tr>" for k, v in rows.items())
        color, text = ("#1a7f37", "ACCESS GRANTED") if ok else ("#b42318", "ACCESS DENIED (403)")
        self.send(200 if ok else 403, f"""<!doctype html><title>{client}</title><style>
body{{font:18px sans-serif;max-width:640px;margin:40px auto}}th{{text-align:left;padding:8px 24px 8px 0}}
b{{display:block;background:{color};color:#fff;padding:14px;margin:16px 0}}</style>
<h1>{client}</h1><b>{text}</b><table>{table}</table><p><a href="/logout">Log out</a></p>""")

for port in PORTALS:
    threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", port), Portal).serve_forever).start()
print("Portals ready: http://localhost:9001 and http://localhost:9002", flush=True)
