import json, os, urllib.parse, urllib.request
KC = "http://keycloak.lab.local:8080"
form = urllib.parse.urlencode({"grant_type": "password", "client_id": "admin-cli",
                               "username": "admin", "password": "Admin@KC2024!"}).encode()
admin = json.load(urllib.request.urlopen(KC + "/realms/master/protocol/openid-connect/token", form))["access_token"]

def api(path, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(KC + "/admin/realms/lab-realm" + path, data,
                                 {"Authorization": "Bearer " + admin, "Content-Type": "application/json"})
    text = urllib.request.urlopen(req).read()
    return json.loads(text) if text else None

if not api("/clients?clientId=session-revoker"):
    api("/clients", {"clientId": "session-revoker", "publicClient": False, "serviceAccountsEnabled": True,
                     "standardFlowEnabled": False, "directAccessGrantsEnabled": False})
client = api("/clients?clientId=session-revoker")[0]["id"]
account = api(f"/clients/{client}/service-account-user")["id"]
manager = api("/clients?clientId=realm-management")[0]["id"]
roles = [api(f"/clients/{manager}/roles/{name}") for name in ("view-users", "manage-users")]
api(f"/users/{account}/role-mappings/clients/{manager}", roles)
with open("revoker.json", "w") as f:
    json.dump({"secret": api(f"/clients/{client}/client-secret")["value"]}, f)
os.chmod("revoker.json", 0o600)
print("session-revoker ready with roles:", ", ".join(r["name"] for r in roles))
