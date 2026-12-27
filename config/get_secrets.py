import json, os, urllib.parse, urllib.request
KC = "http://keycloak.lab.local:8080"
form = urllib.parse.urlencode({"grant_type": "password", "client_id": "admin-cli",
                               "username": "admin", "password": "Admin@KC2024!"}).encode()
admin = json.load(urllib.request.urlopen(KC + "/realms/master/protocol/openid-connect/token", form))["access_token"]

def get(path):
    req = urllib.request.Request(KC + "/admin/realms/lab-realm/clients" + path, headers={"Authorization": "Bearer " + admin})
    return json.load(urllib.request.urlopen(req))

result = {}
for name in ("engineering-portal", "finance-portal"):
    result[name] = get("/" + get("?clientId=" + name)[0]["id"] + "/client-secret")["value"]
json.dump(result, open("secrets.json", "w"))
os.chmod("secrets.json", 0o600)
print("Client secrets saved for:", ", ".join(result))
